// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Optional Tier-2 display-coupled active optics safety controller, stimulus
//! timeline scheduler, opportunistic NIR pupillary light reflex (PLR) trace
//! analyzer, and deny-only evidence combiner (`Phase 5A`).
//!
//! Pure deterministic `std` `f64`/`u64` arithmetic in safe Rust with zero
//! RNG (`ADR-0038`, `ADR-0039`) and zero external crates (`ADR-0049`). All
//! `.log_tag()` outputs obey `ADR-0008` log hygiene.

/// Maximum luminance flashes permitted in a single Tier-2 challenge run
/// (1-flash safety margin below WCAG 2.2 SC 2.3.1/2.3.2 3-flash ceiling).
pub const TIER2_MAX_FLASHES_PER_CHALLENGE: u8 = 2;

/// Maximum luminance flashes permitted in any rolling `1,000 ms` window across
/// consecutive runs, retries, and mid-run aborts.
pub const TIER2_MAX_FLASHES_PER_ROLLING_SEC: usize = 2;

/// Hard minimum inter-run cooldown in milliseconds (ITU-R BT.1702-3).
pub const TIER2_MIN_COOLDOWN_MS: u64 = 2_500;

/// Default inter-run cooldown in milliseconds.
pub const TIER2_DEFAULT_COOLDOWN_MS: u64 = 3_000;

/// Maximum retries permitted per session (`<= 3` total runs).
pub const TIER2_MAX_RETRIES_PER_SESSION: u8 = 2;

/// Cumulative active luminance modulation ceiling in milliseconds (strictly
/// below the `5,000 ms` ITU-R BT.1702-3 Annex 1 limit).
pub const TIER2_MAX_CUMULATIVE_EXPOSURE_MS: u64 = 4_900;

/// Minimum raised-cosine temporal ramp duration in milliseconds (ISO 9241-391).
pub const TIER2_MIN_RAMP_MS: u64 = 33;

/// Maximum raised-cosine temporal ramp duration in milliseconds (ISO 9241-391).
pub const TIER2_MAX_RAMP_MS: u64 = 50;

/// Minimum post-transition settle duration in milliseconds before accepting
/// steady hold frames.
pub const TIER2_MIN_SETTLE_MS: u64 = 100;

/// Maximum compositor presentation-feedback delay offset accepted by
/// [`Tier2StimulusScheduler::observe_frame_with_presentation_offset`].
pub const TIER2_MAX_PRESENTATION_DELAY_MS: u64 = 250;

/// Minimum caller-supplied pre-baseline hold jitter in milliseconds.
pub const TIER2_MIN_BASELINE_PRE_MS: u64 = 66;

/// Maximum caller-supplied pre-baseline hold jitter in milliseconds.
pub const TIER2_MAX_BASELINE_PRE_MS: u64 = 166;

/// Minimum linear per-channel intensity for neutral/cool white stimuli.
pub const TIER2_MIN_CHANNEL_LINEAR: f64 = 0.50;

/// Minimum normalized red chromaticity fraction `R / (R + G + B)`.
pub const TIER2_MIN_RED_CHROMATICITY_FRAC: f64 = 0.25;

/// Strict upper bound on normalized red chromaticity fraction `R / (R + G + B)`.
pub const TIER2_MAX_RED_CHROMATICITY_FRAC: f64 = 0.35;

/// Minimum normalized green and blue chromaticity fractions `G / sum`, `B / sum`.
pub const TIER2_MIN_GB_CHROMATICITY_FRAC: f64 = 0.30;

/// Maximum spatial light-dark pairs permitted (uniform panel or single split).
pub const TIER2_MAX_LIGHT_DARK_PAIRS: u8 = 1;

/// Minimum dark-adapted baseline pupil diameter in pixels for 480p NIR PLR.
pub const PLR_MIN_BASELINE_PUPIL_PX: f64 = 4.5;

/// Maximum ambient room illuminance (lux) for opportunistic NIR PLR.
pub const PLR_MAX_AMBIENT_LUX: f64 = 150.0;

/// Minimum bilateral area-ratio constriction drop for `LiveReflexConsistent`.
pub const PLR_MIN_CONSTRICTION_DROP: f64 = 0.12;

/// Maximum bilateral area-ratio constriction drop for `StaticNoReflex`.
pub const PLR_STATIC_MAX_DROP: f64 = 0.05;

/// Minimum bilateral Pearson cross-correlation for `LiveReflexConsistent`.
pub const PLR_MIN_BILATERAL_CORR: f64 = 0.65;

/// Disjoint baseline window upper offset from light onset in milliseconds.
pub const PLR_BASELINE_END_MS: u64 = 150;

/// Minimum physiological PLR onset latency in milliseconds (disjoint from baseline).
pub const PLR_ONSET_MIN_MS: u64 = 160;

/// Maximum physiological PLR onset latency in milliseconds.
pub const PLR_ONSET_MAX_MS: u64 = 450;

/// Minimum physiological PLR peak constriction offset in milliseconds.
pub const PLR_PEAK_MIN_MS: u64 = 600;

/// Maximum physiological PLR peak constriction offset in milliseconds
/// (strictly inside the `1,250 ms` `OpportunisticPlrStep` white hold).
pub const PLR_PEAK_MAX_MS: u64 = 1_200;

/// Minimum eye aspect ratio (EAR) for open-eye PLR samples.
pub const PLR_MIN_EAR_OPEN: f64 = 0.20;

/// Maximum intra-trace EAR drift from baseline median (dazzle squint guard).
pub const PLR_MAX_EAR_DRIFT: f64 = 0.04;

/// Maximum relative intra-trace iris radius drift from baseline median.
pub const PLR_MAX_IRIS_RADIUS_DRIFT: f64 = 0.10;

/// Maximum relative intra-trace NIR iris reflectance drift (camera AE guard).
pub const PLR_MAX_IRIS_AE_DRIFT: f64 = 0.10;

/// Minimum post-settle steady hold duration in milliseconds (one 30 fps frame).
const TIER2_MIN_HOLD_STEADY_MS: u64 = 33;

/// Rolling flash window width in milliseconds (WCAG 2.2 SC 2.3.1/2.3.2).
const TIER2_ROLLING_WINDOW_MS: u64 = 1_000;

/// Floor added to rolling-shutter luma denominators to prevent division by zero.
const ROLLING_SHUTTER_LUMA_EPS: f64 = 1e-4;

/// Pre-onset baseline window lookback before `onset_ms` in milliseconds.
const PLR_BASELINE_PRE_LOOKBACK_MS: u64 = 200;

/// Active white-hold ceiling for PLR analysis relative to `onset_ms` in ms.
const PLR_HOLD_WINDOW_END_MS: u64 = 1_250;

/// Minimum post-onset trace coverage endpoint relative to `onset_ms` in ms.
const PLR_MIN_COVERAGE_END_MS: u64 = 950;

/// Blink adjacency exclusion radius in milliseconds.
const PLR_BLINK_ADJACENT_MS: u64 = 70;

/// Maximum allowed baseline `|c_e|` excursion before firing `UnstableBaseline`.
const PLR_MAX_BASELINE_ABS_CONSTRICTION: f64 = 0.10;

/// Interior single-frame impulse deviation ceiling in normalized constriction units.
const PLR_MAX_IMPULSE_DELTA: f64 = 0.35;

/// Endpoint single-frame impulse deviation ceiling (`1.5 * PLR_MAX_IMPULSE_DELTA`).
const PLR_ENDPOINT_IMPULSE_DELTA: f64 = 1.5 * PLR_MAX_IMPULSE_DELTA;

/// Denominator stabilizer for normalized area-ratio constriction `c_e(t)`.
const PLR_CONSTRICTION_EPS: f64 = 1e-6;

/// Caller-supplied lateral polarity nonce for split-screen `C_LR` illumination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitPolarity {
    /// `HoldStimulusA` illuminates camera `+X` (user-left); `HoldStimulusB` illuminates `-X`.
    PosXFirst,
    /// `HoldStimulusA` illuminates camera `-X` (user-right); `HoldStimulusB` illuminates `+X`.
    NegXFirst,
}

impl SplitPolarity {
    /// Compact `ADR-0008`-clean log tag for this split polarity.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::PosXFirst => "pos_first",
            Self::NegXFirst => "neg_first",
        }
    }
}

/// Supported Tier-2 active display challenge modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier2ChallengeMode {
    /// Split-screen left/right active 3D photometric stereo (`C_LR`).
    SplitScreenClr,
    /// Single white-flash diffuse and corneal specular photometry (`SpecDiff`).
    SpecDiffWhite,
    /// Unified white-flash (`SpecDiff`) plus split-screen (`C_LR`) sequence.
    UnifiedClrAndSpecDiff,
    /// Single long white-step stimulus (`1,250 ms` hold) for opportunistic NIR PLR.
    OpportunisticPlrStep,
}

impl Tier2ChallengeMode {
    /// Compact `ADR-0008`-clean log tag for this challenge mode.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::SplitScreenClr => "clr",
            Self::SpecDiffWhite => "specdiff",
            Self::UnifiedClrAndSpecDiff => "unified",
            Self::OpportunisticPlrStep => "plr",
        }
    }

    /// Number of global luminance flash transitions emitted by one complete run.
    #[must_use]
    pub const fn flash_count(self) -> u8 {
        match self {
            Self::SplitScreenClr | Self::UnifiedClrAndSpecDiff => 2,
            Self::SpecDiffWhite | Self::OpportunisticPlrStep => 1,
        }
    }
}

/// Hard photosensitive safety or scheduler preflight rejection reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafetyRejection {
    /// Tier-2 active display modulation is disabled by default opt-in policy.
    DisabledByDefault,
    /// Desktop reduced-motion or photosensitive preference is active.
    ReducedMotionActive,
    /// Stimulus linear RGB falls outside the closed white/cool-white polytope.
    InvalidChromaticity,
    /// Raised-cosine ramp duration lies outside `[33, 50]` ms.
    RampDurationOutOfBounds,
    /// Configured inter-run cooldown is below `2,500 ms`.
    CooldownTooShort,
    /// Inter-run cooldown has not elapsed since the previous run ended or aborted.
    CooldownActive,
    /// Configured or active session retry count exceeds `2` retries (`3` total runs).
    SessionRetryCapReached,
    /// Single-run or cumulative active modulation exceeds `4,900 ms`.
    CumulativeExposureExceeded,
    /// Configured spatial light-dark pair count exceeds `1`.
    PatternStripeViolation,
    /// Flash count limit is invalid (`0`, `> 2`, below mode requirement, or rolling-1s cap).
    InvalidFlashLimit,
    /// Timing configuration violates settle, hold, gap, or drift threshold bounds.
    InvalidTimingConfig,
    /// A challenge run is already in flight and must complete or abort first.
    RunAlreadyActive,
    /// Requested run start timestamp precedes a previously observed timestamp.
    NonMonotonicStartTime,
    /// Caller-supplied pre-baseline jitter lies outside `[66, 166]` ms.
    BaselineJitterOutOfBounds,
}

impl SafetyRejection {
    /// Compact `ADR-0008`-clean log tag for this safety rejection.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::DisabledByDefault => "disabled",
            Self::ReducedMotionActive => "red_motion",
            Self::InvalidChromaticity => "bad_chroma",
            Self::RampDurationOutOfBounds => "bad_ramp",
            Self::CooldownTooShort => "short_cd",
            Self::CooldownActive => "cd_active",
            Self::SessionRetryCapReached => "retry_cap",
            Self::CumulativeExposureExceeded => "exp_cap",
            Self::PatternStripeViolation => "pattern",
            Self::InvalidFlashLimit => "flash_cap",
            Self::InvalidTimingConfig => "bad_timing",
            Self::RunAlreadyActive => "run_active",
            Self::NonMonotonicStartTime => "bad_start_ts",
            Self::BaselineJitterOutOfBounds => "bad_jitter",
        }
    }
}

/// Static photosensitive safety envelope enforcing WCAG 2.2 SC 2.3.1/2.3.2,
/// ITU-R BT.1702-3, and ISO 9241-391:2016 constraints.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tier2SafetyPolicy {
    /// Explicit opt-in flag (`false` by default).
    pub enabled: bool,
    /// OS reduced-motion / photosensitive preference (`true` blocks unconditionally).
    pub reduced_motion_active: bool,
    /// Linear RGB stimulus chromaticity `[R, G, B]` in `[0.50, 1.0]`.
    pub stimulus_linear_rgb: [f64; 3],
    /// Raised-cosine temporal ramp duration in milliseconds (`[33, 50]`).
    pub ramp_ms: u64,
    /// Maximum flashes allowed per challenge run (`1..=2`).
    pub max_flashes_per_challenge: u8,
    /// Minimum cooldown between runs in milliseconds (`>= 2,500`).
    pub min_cooldown_ms: u64,
    /// Maximum retries per session (`0..=2`).
    pub max_retries_per_session: u8,
    /// Maximum spatial light-dark pairs (`0..=1`).
    pub spatial_light_dark_pairs: u8,
}

impl Default for Tier2SafetyPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            reduced_motion_active: false,
            stimulus_linear_rgb: [1.0, 1.0, 1.0],
            ramp_ms: 40,
            max_flashes_per_challenge: TIER2_MAX_FLASHES_PER_CHALLENGE,
            min_cooldown_ms: TIER2_DEFAULT_COOLDOWN_MS,
            max_retries_per_session: TIER2_MAX_RETRIES_PER_SESSION,
            spatial_light_dark_pairs: TIER2_MAX_LIGHT_DARK_PAIRS,
        }
    }
}

impl Tier2SafetyPolicy {
    /// Validate static photosensitive safety invariants.
    ///
    /// # Errors
    /// Returns [`SafetyRejection`] on disabled opt-in, reduced-motion,
    /// chromaticity, ramp, cooldown, retry-cap, flash-limit, or
    /// spatial-pattern violations.
    pub fn validate(&self) -> Result<(), SafetyRejection> {
        if !self.enabled {
            return Err(SafetyRejection::DisabledByDefault);
        }
        if self.reduced_motion_active {
            return Err(SafetyRejection::ReducedMotionActive);
        }

        let [r, g, b] = self.stimulus_linear_rgb;
        if !(r.is_finite()
            && g.is_finite()
            && b.is_finite()
            && (TIER2_MIN_CHANNEL_LINEAR..=1.0).contains(&r)
            && (TIER2_MIN_CHANNEL_LINEAR..=1.0).contains(&g)
            && (TIER2_MIN_CHANNEL_LINEAR..=1.0).contains(&b))
        {
            return Err(SafetyRejection::InvalidChromaticity);
        }
        let sum = r + g + b;
        let r_frac = r / sum;
        let g_frac = g / sum;
        let b_frac = b / sum;
        if !((TIER2_MIN_RED_CHROMATICITY_FRAC..TIER2_MAX_RED_CHROMATICITY_FRAC).contains(&r_frac)
            && g_frac >= TIER2_MIN_GB_CHROMATICITY_FRAC
            && b_frac >= TIER2_MIN_GB_CHROMATICITY_FRAC)
        {
            return Err(SafetyRejection::InvalidChromaticity);
        }

        if self.ramp_ms < TIER2_MIN_RAMP_MS || self.ramp_ms > TIER2_MAX_RAMP_MS {
            return Err(SafetyRejection::RampDurationOutOfBounds);
        }
        if self.max_flashes_per_challenge == 0
            || self.max_flashes_per_challenge > TIER2_MAX_FLASHES_PER_CHALLENGE
        {
            return Err(SafetyRejection::InvalidFlashLimit);
        }
        if self.min_cooldown_ms < TIER2_MIN_COOLDOWN_MS {
            return Err(SafetyRejection::CooldownTooShort);
        }
        if self.max_retries_per_session > TIER2_MAX_RETRIES_PER_SESSION {
            return Err(SafetyRejection::SessionRetryCapReached);
        }
        if self.spatial_light_dark_pairs > TIER2_MAX_LIGHT_DARK_PAIRS {
            return Err(SafetyRejection::PatternStripeViolation);
        }
        Ok(())
    }

    /// Evaluate the ISO 9241-391 raised-cosine temporal ramp weight in `[0.0, 1.0]`.
    #[must_use]
    pub fn cosine_ramp_weight(elapsed_ms: u64, ramp_ms: u64) -> f64 {
        if ramp_ms == 0 {
            return 1.0;
        }
        if elapsed_ms == 0 {
            return 0.0;
        }
        if elapsed_ms >= ramp_ms {
            return 1.0;
        }
        let u = (elapsed_ms as f64 / ramp_ms as f64).clamp(0.0, 1.0);
        0.5 * (1.0 - (std::f64::consts::PI * u).cos())
    }
}

/// Current phase of a [`Tier2StimulusScheduler`] state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StimulusPhase {
    /// No challenge run has started yet.
    Idle,
    /// Unmodulated dark pre-baseline capture window.
    BaselinePre,
    /// Raised-cosine ramp from dark baseline to full white hold.
    RampUpWhite,
    /// Full white display hold (`SpecDiffWhite`, `UnifiedClrAndSpecDiff`, `OpportunisticPlrStep`).
    HoldWhite,
    /// Raised-cosine ramp from dark baseline to split-screen stimulus A (`SplitScreenClr`).
    RampUp,
    /// Raised-cosine transition from full white hold to split-screen stimulus A.
    TransitionToA,
    /// Steady split-screen stimulus A hold.
    HoldStimulusA,
    /// Raised-cosine transition from split-screen stimulus A to stimulus B.
    TransitionToB,
    /// Steady split-screen stimulus B hold.
    HoldStimulusB,
    /// Raised-cosine ramp back down to dark baseline.
    RampDown,
    /// Unmodulated dark post-baseline capture window.
    BaselinePost,
    /// Challenge timeline finished normally.
    Complete,
    /// Challenge timeline aborted early with recorded safety accounting.
    Aborted(Tier2AbortReason),
}

impl StimulusPhase {
    /// Return whether this phase represents an in-flight (active) run.
    const fn is_active(self) -> bool {
        !matches!(self, Self::Idle | Self::Complete | Self::Aborted(_))
    }
}

/// Reason a Tier-2 stimulus timeline aborted before completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier2AbortReason {
    /// Blocked by photosensitive safety policy.
    SafetyBlocked(SafetyRejection),
    /// Observed frame timestamp moved backwards or repeated.
    NonMonotonicTimestamp,
    /// Inter-frame gap exceeded `max_frame_gap_ms`.
    FrameDropoutTimeout,
    /// Pairwise rolling-shutter tear check rejected frames.
    RollingShutterTear,
    /// Fewer than the required steady tear-free frames were captured in an active hold.
    InsufficientSteadyFrames,
    /// Caller explicitly aborted the in-flight run.
    CallerAborted,
}

impl Tier2AbortReason {
    /// Compact `ADR-0008`-clean log tag for this abort reason.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::SafetyBlocked(r) => r.log_tag(),
            Self::NonMonotonicTimestamp => "non_mono_ts",
            Self::FrameDropoutTimeout => "frame_gap",
            Self::RollingShutterTear => "rs_tear",
            Self::InsufficientSteadyFrames => "few_steady",
            Self::CallerAborted => "aborted",
        }
    }
}

/// Per-mode timing and pairwise rolling-shutter drift thresholds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StimulusTimingConfig {
    /// Default pre-baseline dark duration in milliseconds (`[66, 166]`).
    pub baseline_pre_ms: u64,
    /// Post-transition settle discard duration in milliseconds (`>= 100`).
    pub settle_ms: u64,
    /// Post-settle steady acceptance window duration in milliseconds.
    pub hold_steady_ms: u64,
    /// Unmodulated post-baseline dark duration in milliseconds.
    pub baseline_post_ms: u64,
    /// Maximum allowed inter-frame timestamp gap in milliseconds.
    pub max_frame_gap_ms: u64,
    /// Maximum allowed relative consecutive steady face-luma drift in `(0.0, 0.20]`.
    pub max_steady_luma_drift: f64,
    /// Maximum allowed consecutive top/bottom luma ratio drift in `(0.0, 0.25]`.
    pub max_top_bot_ratio_drift: f64,
}

impl StimulusTimingConfig {
    /// Construct canonical default timing parameters for the given challenge mode.
    #[must_use]
    pub fn default_for_mode(mode: Tier2ChallengeMode) -> Self {
        match mode {
            Tier2ChallengeMode::SplitScreenClr
            | Tier2ChallengeMode::SpecDiffWhite
            | Tier2ChallengeMode::UnifiedClrAndSpecDiff => Self {
                baseline_pre_ms: TIER2_MIN_BASELINE_PRE_MS,
                settle_ms: 115,
                hold_steady_ms: 70,
                baseline_post_ms: 33,
                max_frame_gap_ms: 250,
                max_steady_luma_drift: 0.04,
                max_top_bot_ratio_drift: 0.06,
            },
            Tier2ChallengeMode::OpportunisticPlrStep => Self {
                baseline_pre_ms: 100,
                settle_ms: 115,
                hold_steady_ms: 1_135,
                baseline_post_ms: 33,
                max_frame_gap_ms: 400,
                max_steady_luma_drift: 0.04,
                max_top_bot_ratio_drift: 0.06,
            },
        }
    }

    /// Validate all timing bounds, finite drift thresholds, and single-run
    /// exposure ceiling.
    ///
    /// # Errors
    /// Returns [`SafetyRejection::InvalidTimingConfig`] or
    /// [`SafetyRejection::CumulativeExposureExceeded`] on invalid or
    /// exposure-exceeding timing.
    pub fn validate(
        &self,
        policy: &Tier2SafetyPolicy,
        mode: Tier2ChallengeMode,
    ) -> Result<(), SafetyRejection> {
        if self.baseline_pre_ms < TIER2_MIN_BASELINE_PRE_MS
            || self.baseline_pre_ms > TIER2_MAX_BASELINE_PRE_MS
        {
            return Err(SafetyRejection::InvalidTimingConfig);
        }
        if self.settle_ms < TIER2_MIN_SETTLE_MS {
            return Err(SafetyRejection::InvalidTimingConfig);
        }
        if self.hold_steady_ms < TIER2_MIN_HOLD_STEADY_MS {
            return Err(SafetyRejection::InvalidTimingConfig);
        }
        let Some(hold_total) = self.settle_ms.checked_add(self.hold_steady_ms) else {
            return Err(SafetyRejection::InvalidTimingConfig);
        };
        if matches!(mode, Tier2ChallengeMode::OpportunisticPlrStep) && hold_total < PLR_PEAK_MAX_MS
        {
            return Err(SafetyRejection::InvalidTimingConfig);
        }
        if self.max_frame_gap_ms == 0 || self.max_frame_gap_ms > TIER2_MAX_CUMULATIVE_EXPOSURE_MS {
            return Err(SafetyRejection::InvalidTimingConfig);
        }
        if !(self.max_steady_luma_drift.is_finite()
            && self.max_steady_luma_drift > 0.0
            && self.max_steady_luma_drift <= 0.20)
        {
            return Err(SafetyRejection::InvalidTimingConfig);
        }
        if !(self.max_top_bot_ratio_drift.is_finite()
            && self.max_top_bot_ratio_drift > 0.0
            && self.max_top_bot_ratio_drift <= 0.25)
        {
            return Err(SafetyRejection::InvalidTimingConfig);
        }

        let Some(active_ms) = self.checked_active_modulation_ms(policy.ramp_ms, mode) else {
            return Err(SafetyRejection::CumulativeExposureExceeded);
        };
        if active_ms > TIER2_MAX_CUMULATIVE_EXPOSURE_MS {
            return Err(SafetyRejection::CumulativeExposureExceeded);
        }
        if self
            .baseline_pre_ms
            .checked_add(active_ms)
            .and_then(|t| t.checked_add(self.baseline_post_ms))
            .is_none()
        {
            return Err(SafetyRejection::InvalidTimingConfig);
        }
        Ok(())
    }

    /// Checked single-run active modulation duration returning `None` on overflow.
    fn checked_active_modulation_ms(&self, ramp_ms: u64, mode: Tier2ChallengeMode) -> Option<u64> {
        let hold_ms = self.settle_ms.checked_add(self.hold_steady_ms)?;
        match mode {
            Tier2ChallengeMode::SplitScreenClr => {
                ramp_ms.checked_mul(3)?.checked_add(hold_ms.checked_mul(2)?)
            }
            Tier2ChallengeMode::SpecDiffWhite | Tier2ChallengeMode::OpportunisticPlrStep => {
                ramp_ms.checked_mul(2)?.checked_add(hold_ms)
            }
            Tier2ChallengeMode::UnifiedClrAndSpecDiff => {
                ramp_ms.checked_mul(4)?.checked_add(hold_ms.checked_mul(3)?)
            }
        }
    }

    /// Total active modulation duration (ramps plus active holds) in milliseconds
    /// for one complete run.
    #[must_use]
    pub fn active_modulation_ms(&self, ramp_ms: u64, mode: Tier2ChallengeMode) -> u64 {
        self.checked_active_modulation_ms(ramp_ms, mode)
            .unwrap_or(u64::MAX)
    }
}

/// Disposition assigned to an observed frame by [`Tier2StimulusScheduler::observe_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramePhaseDisposition {
    /// Frame fell inside a ramp, settle window, or post-completion tail and is discarded.
    DiscardTransition,
    /// Frame accepted as pre-baseline dark reference.
    AcceptBaselinePre,
    /// Frame accepted as steady post-settle full-white hold sample.
    AcceptSteadyWhite,
    /// Frame accepted as steady post-settle split-screen stimulus A sample.
    AcceptSteadyStimulusA,
    /// Frame accepted as steady post-settle split-screen stimulus B sample.
    AcceptSteadyStimulusB,
    /// Frame accepted as post-baseline dark reference.
    AcceptBaselinePost,
    /// Frame rejected by pairwise rolling-shutter luma/ratio tear check.
    RejectRollingShutterTear,
    /// Timeline aborted during or prior to this frame.
    Aborted(Tier2AbortReason),
}

/// Internal classification of a frame timestamp offset `dt` within a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhaseSlot {
    /// Unmodulated pre-baseline window.
    BaselinePre,
    /// Ramp or transition window (frames discarded).
    Transition(StimulusPhase),
    /// Active hold window with elapsed milliseconds since hold start.
    ActiveHold {
        phase: StimulusPhase,
        offset_in_hold_ms: u64,
    },
    /// Unmodulated post-baseline window.
    BaselinePost,
    /// Past the end of the timeline (`Complete`).
    Complete,
}

/// Deterministic photosensitive-safe Tier-2 stimulus timeline state machine.
#[derive(Clone, Debug, PartialEq)]
pub struct Tier2StimulusScheduler {
    policy: Tier2SafetyPolicy,
    timing: StimulusTimingConfig,
    mode: Tier2ChallengeMode,
    polarity: SplitPolarity,
    active_baseline_pre_ms: u64,
    active_run_ramp_ms: u64,
    phase: StimulusPhase,
    run_start_ms: Option<u64>,
    last_frame_ms: Option<u64>,
    last_seen_ts_ms: Option<u64>,
    last_run_end_ms: Option<u64>,
    runs_started: u8,
    cumulative_active_ms: u64,
    run_active_charged_ms: u64,
    flash_history_ms: [Option<u64>; 8],
    flash_history_len: usize,
    run_flashes_recorded: u8,
    prev_hold_luma: Option<(StimulusPhase, f64, f64)>,
    hold_anchor_luma: Option<(StimulusPhase, f64)>,
    max_effective_dt: Option<u64>,
}

impl Tier2StimulusScheduler {
    /// Construct a validated scheduler.
    ///
    /// # Errors
    /// Returns [`SafetyRejection`] if `policy` or `timing` violates any hard safety bound.
    pub fn new(
        policy: Tier2SafetyPolicy,
        mode: Tier2ChallengeMode,
        timing: StimulusTimingConfig,
    ) -> Result<Self, SafetyRejection> {
        policy.validate()?;
        if mode.flash_count() > policy.max_flashes_per_challenge {
            return Err(SafetyRejection::InvalidFlashLimit);
        }
        if policy.spatial_light_dark_pairs == 0
            && matches!(
                mode,
                Tier2ChallengeMode::SplitScreenClr | Tier2ChallengeMode::UnifiedClrAndSpecDiff
            )
        {
            return Err(SafetyRejection::PatternStripeViolation);
        }
        timing.validate(&policy, mode)?;
        Ok(Self {
            policy,
            timing,
            mode,
            polarity: SplitPolarity::PosXFirst,
            active_baseline_pre_ms: timing.baseline_pre_ms,
            active_run_ramp_ms: policy.ramp_ms,
            phase: StimulusPhase::Idle,
            run_start_ms: None,
            last_frame_ms: None,
            last_seen_ts_ms: None,
            last_run_end_ms: None,
            runs_started: 0,
            cumulative_active_ms: 0,
            run_active_charged_ms: 0,
            flash_history_ms: [None; 8],
            flash_history_len: 0,
            run_flashes_recorded: 0,
            prev_hold_luma: None,
            hold_anchor_luma: None,
            max_effective_dt: None,
        })
    }

    /// Compute scheduled flash midpoint offsets relative to `run_start_ms` for
    /// a given `baseline_pre_ms` and `ramp_ms`.
    fn flash_offsets_for(&self, baseline_pre_ms: u64, ramp_ms: u64) -> ([u64; 2], usize) {
        let r = ramp_ms;
        let half_r = r / 2;
        let hold = self
            .timing
            .settle_ms
            .saturating_add(self.timing.hold_steady_ms);
        let f1 = baseline_pre_ms.saturating_add(half_r);
        match self.mode {
            Tier2ChallengeMode::SplitScreenClr => {
                let f2 = baseline_pre_ms
                    .saturating_add(r)
                    .saturating_add(hold)
                    .saturating_add(half_r);
                ([f1, f2], 2)
            }
            Tier2ChallengeMode::UnifiedClrAndSpecDiff => {
                // First brightening transition is RampUpWhite (b0 + r/2).
                // Second brightening transition of the right half's 2-cycle modulation
                // is TransitionToB (b0 + 2*r + 2*hold + r/2). Aborting prior to
                // TransitionToB charges only f1 via charge_up_to, matching emitted light.
                let f2 = baseline_pre_ms
                    .saturating_add(r.saturating_mul(2))
                    .saturating_add(hold.saturating_mul(2))
                    .saturating_add(half_r);
                ([f1, f2], 2)
            }
            Tier2ChallengeMode::SpecDiffWhite | Tier2ChallengeMode::OpportunisticPlrStep => {
                ([f1, 0], 1)
            }
        }
    }

    /// Incrementally record all scheduled flashes and active modulation elapsed
    /// at or before `ts_ms` for the currently active (or aborted) run using the
    /// `ramp_ms` captured when that run started.
    fn charge_up_to(&mut self, ts_ms: u64) {
        let start_ms = match self.run_start_ms {
            Some(s) => s,
            None => return,
        };
        if ts_ms < start_ms {
            return;
        }
        let dt = ts_ms - start_ms;

        let (offsets, count) =
            self.flash_offsets_for(self.active_baseline_pre_ms, self.active_run_ramp_ms);
        let already = usize::from(self.run_flashes_recorded);
        for &offset in offsets.iter().take(count).skip(already) {
            if dt >= offset {
                let flash_ts = start_ms.saturating_add(offset);
                if let Some(slot) = self.flash_history_ms.get_mut(self.flash_history_len) {
                    *slot = Some(flash_ts);
                    self.flash_history_len += 1;
                }
                self.run_flashes_recorded = self.run_flashes_recorded.saturating_add(1);
            }
        }

        let active_total = self
            .timing
            .active_modulation_ms(self.active_run_ramp_ms, self.mode);
        let elapsed_active = dt
            .saturating_sub(self.active_baseline_pre_ms)
            .min(active_total);
        let delta = elapsed_active.saturating_sub(self.run_active_charged_ms);
        if delta > 0 {
            self.run_active_charged_ms = self.run_active_charged_ms.saturating_add(delta);
            self.cumulative_active_ms = self.cumulative_active_ms.saturating_add(delta);
        }
    }

    /// Map elapsed milliseconds `dt` since `run_start_ms` onto the exact mode timeline.
    fn classify_offset(&self, dt: u64) -> PhaseSlot {
        let b0 = self.active_baseline_pre_ms;
        let r = self.active_run_ramp_ms;
        let h = self
            .timing
            .settle_ms
            .saturating_add(self.timing.hold_steady_ms);
        let b1 = self.timing.baseline_post_ms;

        if dt < b0 {
            return PhaseSlot::BaselinePre;
        }
        let mut cursor = b0;

        match self.mode {
            Tier2ChallengeMode::SplitScreenClr => {
                if dt < cursor.saturating_add(r) {
                    return PhaseSlot::Transition(StimulusPhase::RampUp);
                }
                cursor = cursor.saturating_add(r);
                if dt < cursor.saturating_add(h) {
                    return PhaseSlot::ActiveHold {
                        phase: StimulusPhase::HoldStimulusA,
                        offset_in_hold_ms: dt - cursor,
                    };
                }
                cursor = cursor.saturating_add(h);
                if dt < cursor.saturating_add(r) {
                    return PhaseSlot::Transition(StimulusPhase::TransitionToB);
                }
                cursor = cursor.saturating_add(r);
                if dt < cursor.saturating_add(h) {
                    return PhaseSlot::ActiveHold {
                        phase: StimulusPhase::HoldStimulusB,
                        offset_in_hold_ms: dt - cursor,
                    };
                }
                cursor = cursor.saturating_add(h);
            }
            Tier2ChallengeMode::SpecDiffWhite | Tier2ChallengeMode::OpportunisticPlrStep => {
                if dt < cursor.saturating_add(r) {
                    return PhaseSlot::Transition(StimulusPhase::RampUpWhite);
                }
                cursor = cursor.saturating_add(r);
                if dt < cursor.saturating_add(h) {
                    return PhaseSlot::ActiveHold {
                        phase: StimulusPhase::HoldWhite,
                        offset_in_hold_ms: dt - cursor,
                    };
                }
                cursor = cursor.saturating_add(h);
            }
            Tier2ChallengeMode::UnifiedClrAndSpecDiff => {
                if dt < cursor.saturating_add(r) {
                    return PhaseSlot::Transition(StimulusPhase::RampUpWhite);
                }
                cursor = cursor.saturating_add(r);
                if dt < cursor.saturating_add(h) {
                    return PhaseSlot::ActiveHold {
                        phase: StimulusPhase::HoldWhite,
                        offset_in_hold_ms: dt - cursor,
                    };
                }
                cursor = cursor.saturating_add(h);
                if dt < cursor.saturating_add(r) {
                    return PhaseSlot::Transition(StimulusPhase::TransitionToA);
                }
                cursor = cursor.saturating_add(r);
                if dt < cursor.saturating_add(h) {
                    return PhaseSlot::ActiveHold {
                        phase: StimulusPhase::HoldStimulusA,
                        offset_in_hold_ms: dt - cursor,
                    };
                }
                cursor = cursor.saturating_add(h);
                if dt < cursor.saturating_add(r) {
                    return PhaseSlot::Transition(StimulusPhase::TransitionToB);
                }
                cursor = cursor.saturating_add(r);
                if dt < cursor.saturating_add(h) {
                    return PhaseSlot::ActiveHold {
                        phase: StimulusPhase::HoldStimulusB,
                        offset_in_hold_ms: dt - cursor,
                    };
                }
                cursor = cursor.saturating_add(h);
            }
        }

        if dt < cursor.saturating_add(r) {
            return PhaseSlot::Transition(StimulusPhase::RampDown);
        }
        cursor = cursor.saturating_add(r);
        if dt < cursor.saturating_add(b1) {
            return PhaseSlot::BaselinePost;
        }
        PhaseSlot::Complete
    }

    /// Start a new challenge run at monotonic `now_ms` with caller-supplied `polarity`
    /// and pre-baseline hold jitter `baseline_pre_ms` in `[66, 166]`.
    ///
    /// # Errors
    /// Returns [`SafetyRejection`] on active-run re-entrancy, backwards `now_ms`,
    /// out-of-range jitter, cooldown active, rolling 1s flash limit, retry cap, or
    /// cumulative exposure cap.
    pub fn begin_run(
        &mut self,
        now_ms: u64,
        polarity: SplitPolarity,
        baseline_pre_ms: u64,
    ) -> Result<StimulusPhase, SafetyRejection> {
        if self.phase.is_active() {
            return Err(SafetyRejection::RunAlreadyActive);
        }
        self.policy.validate()?;

        if let Some(last_seen) = self.last_seen_ts_ms {
            if now_ms < last_seen {
                return Err(SafetyRejection::NonMonotonicStartTime);
            }
        }
        if !(TIER2_MIN_BASELINE_PRE_MS..=TIER2_MAX_BASELINE_PRE_MS).contains(&baseline_pre_ms) {
            return Err(SafetyRejection::BaselineJitterOutOfBounds);
        }

        let max_runs = self.policy.max_retries_per_session.saturating_add(1);
        if self.runs_started >= max_runs {
            return Err(SafetyRejection::SessionRetryCapReached);
        }

        if let Some(end_ms) = self.last_run_end_ms {
            if now_ms.saturating_sub(end_ms) < self.policy.min_cooldown_ms {
                return Err(SafetyRejection::CooldownActive);
            }
        }

        let run_active = self
            .timing
            .active_modulation_ms(self.policy.ramp_ms, self.mode);
        let projected_active = match self.cumulative_active_ms.checked_add(run_active) {
            Some(total) if total <= TIER2_MAX_CUMULATIVE_EXPOSURE_MS => total,
            _ => return Err(SafetyRejection::CumulativeExposureExceeded),
        };
        let _ = projected_active;

        if now_ms
            .checked_add(baseline_pre_ms)
            .and_then(|t| t.checked_add(run_active))
            .and_then(|t| t.checked_add(self.timing.baseline_post_ms))
            .is_none()
        {
            return Err(SafetyRejection::InvalidTimingConfig);
        }

        let (offsets, count) = self.flash_offsets_for(baseline_pre_ms, self.policy.ramp_ms);
        if self.flash_history_len.saturating_add(count) > self.flash_history_ms.len() {
            return Err(SafetyRejection::InvalidFlashLimit);
        }
        let mut projected_ts = [0u64; 2];
        for i in 0..count {
            projected_ts[i] = now_ms.saturating_add(offsets[i]);
        }
        for (i, &cand_ts) in projected_ts.iter().take(count).enumerate() {
            let hist_count = self.flashes_in_rolling_second(cand_ts);
            let new_in_window = projected_ts
                .iter()
                .take(i + 1)
                .filter(|&&other_ts| {
                    other_ts <= cand_ts
                        && cand_ts.saturating_sub(other_ts) <= TIER2_ROLLING_WINDOW_MS
                })
                .count();
            if hist_count.saturating_add(new_in_window) > TIER2_MAX_FLASHES_PER_ROLLING_SEC {
                return Err(SafetyRejection::InvalidFlashLimit);
            }
        }

        self.polarity = polarity;
        self.active_baseline_pre_ms = baseline_pre_ms;
        self.active_run_ramp_ms = self.policy.ramp_ms;
        self.phase = StimulusPhase::BaselinePre;
        self.run_start_ms = Some(now_ms);
        self.last_frame_ms = None;
        self.last_seen_ts_ms = Some(now_ms);
        self.runs_started = self.runs_started.saturating_add(1);
        self.run_active_charged_ms = 0;
        self.run_flashes_recorded = 0;
        self.prev_hold_luma = None;
        self.hold_anchor_luma = None;
        self.max_effective_dt = None;
        Ok(StimulusPhase::BaselinePre)
    }

    /// Abort an in-flight run using
    /// `effective_ts = abort_ts_ms.max(self.last_seen_ts_ms.unwrap_or(0))`,
    /// charging all already-emitted flashes and active modulation elapsed up to
    /// `effective_ts`, and setting both `last_run_end_ms` and `last_seen_ts_ms`
    /// to `Some(effective_ts)` so a backwards timestamp can never backdate the
    /// cooldown anchor. Non-active states remain idempotent.
    pub fn abort(&mut self, abort_ts_ms: u64, reason: Tier2AbortReason) {
        if !self.phase.is_active() {
            return;
        }
        let effective_ts = abort_ts_ms.max(self.last_seen_ts_ms.unwrap_or(0));
        self.charge_up_to(effective_ts);
        self.last_run_end_ms = Some(effective_ts);
        self.last_seen_ts_ms = Some(effective_ts);
        self.prev_hold_luma = None;
        self.hold_anchor_luma = None;
        self.max_effective_dt = None;
        self.phase = StimulusPhase::Aborted(reason);
    }

    /// Cleanly complete an in-flight run once it has reached
    /// [`StimulusPhase::RampDown`] or [`StimulusPhase::BaselinePost`].
    ///
    /// Charges flashes and active exposure up to
    /// `effective_ts = finish_ts_ms.max(self.last_seen_ts_ms.unwrap_or(0))` and
    /// clears transient hold tracking. Returns `false` without mutating state
    /// in every other phase so callers fall back to [`Self::abort`].
    pub fn complete_early(&mut self, finish_ts_ms: u64) -> bool {
        if !matches!(
            self.phase,
            StimulusPhase::RampDown | StimulusPhase::BaselinePost
        ) {
            return false;
        }
        let effective_ts = finish_ts_ms.max(self.last_seen_ts_ms.unwrap_or(0));
        self.charge_up_to(effective_ts);
        self.last_run_end_ms = Some(
            self.last_run_end_ms
                .map_or(effective_ts, |prev| prev.max(effective_ts)),
        );
        self.last_seen_ts_ms = Some(effective_ts);
        self.prev_hold_luma = None;
        self.hold_anchor_luma = None;
        self.max_effective_dt = None;
        self.phase = StimulusPhase::Complete;
        true
    }

    /// Observe one timestamped camera frame and classify its phase disposition.
    #[must_use]
    pub fn observe_frame(
        &mut self,
        frame_ts_ms: u64,
        face_luma_lin: f64,
        top_luma_lin: f64,
        bot_luma_lin: f64,
    ) -> FramePhaseDisposition {
        self.observe_frame_with_presentation_offset(
            frame_ts_ms,
            0,
            face_luma_lin,
            top_luma_lin,
            bot_luma_lin,
        )
    }

    /// Observe one timestamped camera frame together with a compositor
    /// `wp_presentation_feedback` delay offset in milliseconds.
    ///
    /// Raw `frame_ts_ms` monotonicity, dropout gap limits, flash recording,
    /// exposure charging, and cooldown anchors are always enforced against the
    /// raw timestamp so no client can backdate safety accounting. Only phase
    /// classification uses `effective_dt = (frame_ts_ms - start_ms).saturating_sub(presentation_delay_ms)`,
    /// which is itself required to be monotonically non-decreasing.
    #[must_use]
    pub fn observe_frame_with_presentation_offset(
        &mut self,
        frame_ts_ms: u64,
        presentation_delay_ms: u64,
        face_luma_lin: f64,
        top_luma_lin: f64,
        bot_luma_lin: f64,
    ) -> FramePhaseDisposition {
        match self.phase {
            StimulusPhase::Aborted(reason) => return FramePhaseDisposition::Aborted(reason),
            StimulusPhase::Idle | StimulusPhase::Complete => {
                return FramePhaseDisposition::DiscardTransition;
            }
            _ => {}
        }

        let start_ms = match self.run_start_ms {
            Some(s) => s,
            None => return FramePhaseDisposition::DiscardTransition,
        };

        if frame_ts_ms < start_ms {
            self.abort(frame_ts_ms, Tier2AbortReason::NonMonotonicTimestamp);
            return FramePhaseDisposition::Aborted(Tier2AbortReason::NonMonotonicTimestamp);
        }
        if let Some(prev_ts) = self.last_frame_ms {
            if frame_ts_ms <= prev_ts {
                self.abort(frame_ts_ms, Tier2AbortReason::NonMonotonicTimestamp);
                return FramePhaseDisposition::Aborted(Tier2AbortReason::NonMonotonicTimestamp);
            }
            if frame_ts_ms - prev_ts > self.timing.max_frame_gap_ms {
                self.abort(frame_ts_ms, Tier2AbortReason::FrameDropoutTimeout);
                return FramePhaseDisposition::Aborted(Tier2AbortReason::FrameDropoutTimeout);
            }
        } else if frame_ts_ms - start_ms > self.timing.max_frame_gap_ms {
            self.abort(frame_ts_ms, Tier2AbortReason::FrameDropoutTimeout);
            return FramePhaseDisposition::Aborted(Tier2AbortReason::FrameDropoutTimeout);
        }

        if presentation_delay_ms > TIER2_MAX_PRESENTATION_DELAY_MS {
            self.abort(frame_ts_ms, Tier2AbortReason::FrameDropoutTimeout);
            return FramePhaseDisposition::Aborted(Tier2AbortReason::FrameDropoutTimeout);
        }

        let raw_dt = frame_ts_ms - start_ms;
        let effective_dt = raw_dt.saturating_sub(presentation_delay_ms);
        if self
            .max_effective_dt
            .is_some_and(|prev| effective_dt < prev)
        {
            self.abort(frame_ts_ms, Tier2AbortReason::NonMonotonicTimestamp);
            return FramePhaseDisposition::Aborted(Tier2AbortReason::NonMonotonicTimestamp);
        }

        self.last_frame_ms = Some(frame_ts_ms);
        self.last_seen_ts_ms = Some(
            self.last_seen_ts_ms
                .map_or(frame_ts_ms, |prev| prev.max(frame_ts_ms)),
        );
        self.max_effective_dt = Some(effective_dt);
        self.charge_up_to(frame_ts_ms);

        let luma_valid = face_luma_lin.is_finite()
            && top_luma_lin.is_finite()
            && bot_luma_lin.is_finite()
            && face_luma_lin >= 0.0
            && top_luma_lin >= 0.0
            && bot_luma_lin >= 0.0;

        match self.classify_offset(effective_dt) {
            PhaseSlot::BaselinePre => {
                self.phase = StimulusPhase::BaselinePre;
                self.prev_hold_luma = None;
                self.hold_anchor_luma = None;
                if luma_valid {
                    FramePhaseDisposition::AcceptBaselinePre
                } else {
                    FramePhaseDisposition::DiscardTransition
                }
            }
            PhaseSlot::Transition(tr_phase) => {
                self.phase = tr_phase;
                self.prev_hold_luma = None;
                self.hold_anchor_luma = None;
                FramePhaseDisposition::DiscardTransition
            }
            PhaseSlot::ActiveHold {
                phase: hold_phase,
                offset_in_hold_ms,
            } => {
                self.phase = hold_phase;
                if offset_in_hold_ms < self.timing.settle_ms {
                    self.prev_hold_luma = None;
                    self.hold_anchor_luma = None;
                    return FramePhaseDisposition::DiscardTransition;
                }
                if !luma_valid {
                    return FramePhaseDisposition::RejectRollingShutterTear;
                }
                let anchor_face = match self.hold_anchor_luma {
                    Some((anchor_phase, anchor)) if anchor_phase == hold_phase => {
                        let anchor_denom = face_luma_lin.max(anchor).max(ROLLING_SHUTTER_LUMA_EPS);
                        let drift_from_anchor = (face_luma_lin - anchor).abs() / anchor_denom;
                        if drift_from_anchor > 3.0 * self.timing.max_steady_luma_drift {
                            return FramePhaseDisposition::RejectRollingShutterTear;
                        }
                        anchor
                    }
                    _ => face_luma_lin,
                };
                let tb_ratio = top_luma_lin / bot_luma_lin.max(ROLLING_SHUTTER_LUMA_EPS);
                if let Some((prev_phase, prev_face, prev_tb)) = self.prev_hold_luma {
                    if prev_phase == hold_phase {
                        let denom = face_luma_lin.max(prev_face).max(ROLLING_SHUTTER_LUMA_EPS);
                        let delta_mean = (face_luma_lin - prev_face).abs() / denom;
                        let delta_tb = (tb_ratio - prev_tb).abs() / tb_ratio.max(prev_tb).max(1.0);
                        if delta_mean > self.timing.max_steady_luma_drift
                            || delta_tb > self.timing.max_top_bot_ratio_drift
                        {
                            return FramePhaseDisposition::RejectRollingShutterTear;
                        }
                    }
                }
                self.hold_anchor_luma = Some((hold_phase, anchor_face));
                self.prev_hold_luma = Some((hold_phase, face_luma_lin, tb_ratio));
                match hold_phase {
                    StimulusPhase::HoldWhite => FramePhaseDisposition::AcceptSteadyWhite,
                    StimulusPhase::HoldStimulusA => FramePhaseDisposition::AcceptSteadyStimulusA,
                    StimulusPhase::HoldStimulusB => FramePhaseDisposition::AcceptSteadyStimulusB,
                    _ => FramePhaseDisposition::DiscardTransition,
                }
            }
            PhaseSlot::BaselinePost => {
                self.phase = StimulusPhase::BaselinePost;
                self.prev_hold_luma = None;
                self.hold_anchor_luma = None;
                if luma_valid {
                    FramePhaseDisposition::AcceptBaselinePost
                } else {
                    FramePhaseDisposition::DiscardTransition
                }
            }
            PhaseSlot::Complete => {
                self.phase = StimulusPhase::Complete;
                self.prev_hold_luma = None;
                self.hold_anchor_luma = None;
                self.max_effective_dt = None;
                self.last_run_end_ms = Some(frame_ts_ms);
                FramePhaseDisposition::DiscardTransition
            }
        }
    }

    /// Replace the scheduler's safety policy between runs while preserving
    /// accumulated cooldown, retry count, rolling flash history, and cumulative
    /// active-exposure accounting.
    ///
    /// # Errors
    /// Returns [`SafetyRejection::RunAlreadyActive`] if a run is currently
    /// in flight, or the relevant [`SafetyRejection`] if `policy` violates any
    /// hard bound or is incompatible with this scheduler's mode or timing.
    pub fn update_policy(&mut self, policy: Tier2SafetyPolicy) -> Result<(), SafetyRejection> {
        if self.phase.is_active() {
            return Err(SafetyRejection::RunAlreadyActive);
        }
        policy.validate()?;
        if self.mode.flash_count() > policy.max_flashes_per_challenge {
            return Err(SafetyRejection::InvalidFlashLimit);
        }
        if policy.spatial_light_dark_pairs == 0
            && matches!(
                self.mode,
                Tier2ChallengeMode::SplitScreenClr | Tier2ChallengeMode::UnifiedClrAndSpecDiff
            )
        {
            return Err(SafetyRejection::PatternStripeViolation);
        }
        self.timing.validate(&policy, self.mode)?;
        self.policy = policy;
        Ok(())
    }

    /// Extend flash, active-exposure, and cooldown accounting for an already
    /// aborted run through `final_ts_ms` (for example, when a parallel NIR
    /// stream continues past an RGB-triggered abort). No-op unless the
    /// scheduler is in [`StimulusPhase::Aborted`].
    pub fn finalize_aborted_through(&mut self, final_ts_ms: u64) {
        if !matches!(self.phase, StimulusPhase::Aborted(_)) {
            return;
        }
        let effective_ts = final_ts_ms.max(self.last_seen_ts_ms.unwrap_or(0));
        self.charge_up_to(effective_ts);
        self.last_run_end_ms = Some(
            self.last_run_end_ms
                .map_or(effective_ts, |prev| prev.max(effective_ts)),
        );
        self.last_seen_ts_ms = Some(effective_ts);
    }

    /// Return the configured [`Tier2ChallengeMode`].
    #[must_use]
    pub const fn mode(&self) -> Tier2ChallengeMode {
        self.mode
    }

    /// Return the configured [`StimulusTimingConfig`].
    #[must_use]
    pub const fn timing(&self) -> StimulusTimingConfig {
        self.timing
    }

    /// Count recorded luminance flashes inside the rolling `1,000 ms` window
    /// ending at `window_end_ms`.
    #[must_use]
    pub fn flashes_in_rolling_second(&self, window_end_ms: u64) -> usize {
        self.flash_history_ms
            .iter()
            .take(self.flash_history_len)
            .flatten()
            .filter(|&&ts| {
                ts <= window_end_ms && window_end_ms.saturating_sub(ts) <= TIER2_ROLLING_WINDOW_MS
            })
            .count()
    }

    /// Return the active run's caller-supplied [`SplitPolarity`].
    #[must_use]
    pub fn polarity(&self) -> SplitPolarity {
        self.polarity
    }

    /// Return the current [`StimulusPhase`].
    #[must_use]
    pub fn phase(&self) -> StimulusPhase {
        self.phase
    }

    /// Return total cumulative active modulation duration charged in milliseconds.
    #[must_use]
    pub fn cumulative_active_ms(&self) -> u64 {
        self.cumulative_active_ms
    }
}

/// Single bilateral 850 nm NIR pupillometry observation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlrSample {
    /// Monotonic frame timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Dimensionless scale-, gain-, and pedestal-invariant left pupil-to-iris
    /// area ratio `rho_pi^2 = (r_eff / r_iris)^2`.
    pub left_pupil_area_ratio: f64,
    /// Dimensionless right pupil-to-iris area ratio `rho_pi^2`.
    pub right_pupil_area_ratio: f64,
    /// Left iris radius in pixels.
    pub left_iris_radius_px: f64,
    /// Right iris radius in pixels.
    pub right_iris_radius_px: f64,
    /// Left outer iris NIR reflectance baseline (DN).
    pub left_iris_reflectance: f64,
    /// Right outer iris NIR reflectance baseline (DN).
    pub right_iris_reflectance: f64,
    /// Left effective pupil diameter in pixels.
    pub left_pupil_eff_px: f64,
    /// Right effective pupil diameter in pixels.
    pub right_pupil_eff_px: f64,
    /// Left 6-point eye aspect ratio (EAR).
    pub left_ear: f64,
    /// Right 6-point eye aspect ratio (EAR).
    pub right_ear: f64,
    /// Whether the left eye measurement passed per-frame NIR validity checks.
    pub left_valid: bool,
    /// Whether the right eye measurement passed per-frame NIR validity checks.
    pub right_valid: bool,
}

/// Reason the opportunistic NIR PLR analyzer abstained fail-safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlrAbstainReason {
    /// Room ambient illuminance reached or exceeded the dim-room ceiling.
    BrightAmbient,
    /// Baseline pupil diameter fell below the `4.5 px` resolution floor.
    SmallBaselinePupilOrMiosis,
    /// Too few clean baseline, post-onset, or peak-window samples survived.
    InsufficientCleanSamples,
    /// Intra-trace EAR drift exceeded `0.04` (dazzle squint or lid droop).
    DazzleSquintOrLidDrift,
    /// Intra-trace iris radius drift exceeded `10%` (head-distance shift).
    IrisRadiusDrift,
    /// Intra-trace NIR iris reflectance drift exceeded `10%` (camera AE drift).
    CameraAeDrift,
    /// Pre-onset baseline pupil area ratio fluctuated by `> 10%`.
    UnstableBaseline,
    /// A constriction step appeared before physiological `160 ms` minimum latency.
    PrematureNonPhysiologicalStep,
    /// Response fell in the ambiguous zone between static and live reflex criteria.
    AmbiguousOrLowSnr,
    /// Input timestamps were not strictly monotonic increasing.
    NonMonotonicTimestamps,
}

impl PlrAbstainReason {
    /// Compact `ADR-0008`-clean log tag for this PLR abstention reason.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::BrightAmbient => "plr_bright",
            Self::SmallBaselinePupilOrMiosis => "plr_small",
            Self::InsufficientCleanSamples => "plr_few",
            Self::DazzleSquintOrLidDrift => "plr_squint",
            Self::IrisRadiusDrift => "plr_rdrift",
            Self::CameraAeDrift => "plr_ae",
            Self::UnstableBaseline => "plr_base",
            Self::PrematureNonPhysiologicalStep => "plr_early",
            Self::AmbiguousOrLowSnr => "plr_low_snr",
            Self::NonMonotonicTimestamps => "plr_non_mono",
        }
    }
}

/// Opportunistic dim-room NIR pupillary light reflex classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlrOutcome {
    /// Bilateral constriction matched physiological latency, peak, and correlation.
    LiveReflexConsistent,
    /// Clean trace showed no measurable constriction (`max(A_L, A_R) < 0.05`).
    StaticNoReflex,
    /// Trace abstained fail-safe without claiming reflex or static spoof.
    Abstain(PlrAbstainReason),
}

impl PlrOutcome {
    /// Compact `ADR-0008`-clean log tag for this PLR outcome.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::LiveReflexConsistent => "plr_live",
            Self::StaticNoReflex => "plr_static",
            Self::Abstain(r) => r.log_tag(),
        }
    }
}

/// Detailed diagnostic report returned by [`PlrTraceAnalyzer::analyze`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlrAnalysisReport {
    /// Final opportunistic PLR outcome.
    pub outcome: PlrOutcome,
    /// Count of clean open-eye non-blink-adjacent samples in the active window.
    pub clean_sample_count: usize,
    /// Minimum of left and right baseline median pupil diameters in pixels.
    pub baseline_pupil_min_px: f64,
    /// Peak normalized area-ratio constriction drop for the left eye.
    pub peak_drop_left: f64,
    /// Peak normalized area-ratio constriction drop for the right eye.
    pub peak_drop_right: f64,
    /// Mean bilateral constriction onset latency relative to `onset_ms`, if detected.
    pub onset_latency_ms: Option<u64>,
    /// Mean bilateral peak constriction time relative to `onset_ms`, if detected.
    pub peak_time_ms: Option<u64>,
    /// Bilateral Pearson temporal cross-correlation `r_LR`.
    pub bilateral_corr: f64,
    /// Maximum relative intra-trace NIR iris reflectance drift.
    pub iris_ae_drift: f64,
    /// Maximum relative intra-trace iris radius drift.
    pub iris_radius_drift: f64,
    /// Maximum absolute intra-trace EAR drift from baseline median.
    pub ear_drift: f64,
    /// Whether ambient room illuminance was supplied by a caller sensor (`Some`).
    pub ambient_lux_known: bool,
}

impl PlrAnalysisReport {
    /// Construct a baseline report initialized to an early abstention outcome.
    fn abstain(reason: PlrAbstainReason, ambient_lux_known: bool) -> Self {
        Self {
            outcome: PlrOutcome::Abstain(reason),
            clean_sample_count: 0,
            baseline_pupil_min_px: 0.0,
            peak_drop_left: 0.0,
            peak_drop_right: 0.0,
            onset_latency_ms: None,
            peak_time_ms: None,
            bilateral_corr: 0.0,
            iris_ae_drift: 0.0,
            iris_radius_drift: 0.0,
            ear_drift: 0.0,
            ambient_lux_known,
        }
    }
}

/// Threshold configuration for [`PlrTraceAnalyzer`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlrTraceConfig {
    /// Dim-room ambient illuminance ceiling in lux (`< max_ambient_lux`).
    pub max_ambient_lux: f64,
    /// Minimum baseline pupil diameter in pixels (`>= 4.5`).
    pub min_baseline_pupil_px: f64,
    /// Minimum bilateral peak constriction drop for `LiveReflexConsistent`.
    pub min_constriction_drop: f64,
    /// Maximum peak constriction drop for `StaticNoReflex`.
    pub static_max_drop: f64,
    /// Minimum bilateral Pearson correlation for `LiveReflexConsistent`.
    pub min_bilateral_corr: f64,
    /// Minimum EAR to treat an eye as open.
    pub min_ear_open: f64,
    /// Maximum intra-trace EAR drift from baseline median.
    pub max_ear_drift: f64,
    /// Maximum relative intra-trace iris radius drift.
    pub max_iris_radius_drift: f64,
    /// Maximum relative intra-trace NIR iris reflectance drift.
    pub max_iris_ae_drift: f64,
    /// Minimum clean post-onset samples required (`>= 3`, default `5`).
    pub min_clean_post_onset: usize,
}

impl Default for PlrTraceConfig {
    fn default() -> Self {
        Self {
            max_ambient_lux: PLR_MAX_AMBIENT_LUX,
            min_baseline_pupil_px: PLR_MIN_BASELINE_PUPIL_PX,
            min_constriction_drop: PLR_MIN_CONSTRICTION_DROP,
            static_max_drop: PLR_STATIC_MAX_DROP,
            min_bilateral_corr: PLR_MIN_BILATERAL_CORR,
            min_ear_open: PLR_MIN_EAR_OPEN,
            max_ear_drift: PLR_MAX_EAR_DRIFT,
            max_iris_radius_drift: PLR_MAX_IRIS_RADIUS_DRIFT,
            max_iris_ae_drift: PLR_MAX_IRIS_AE_DRIFT,
            min_clean_post_onset: 5,
        }
    }
}

/// Internal normalized constriction sample pair for PLR temporal analysis.
#[derive(Clone, Copy, Debug)]
struct ConstrictionPoint {
    timestamp_ms: u64,
    c_l: f64,
    c_r: f64,
}

/// Panic-free exact median over a field extracted from clean PLR samples.
fn baseline_median(samples: &[&PlrSample], field: impl Fn(&PlrSample) -> f64) -> Option<f64> {
    let values: Vec<f64> = samples.iter().map(|s| field(s)).collect();
    median_f64(&values)
}

/// Panic-free exact median over finite `f64` values.
fn median_f64(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted.get(mid).copied()
    } else {
        let lo = *sorted.get(mid.saturating_sub(1))?;
        let hi = *sorted.get(mid)?;
        Some(0.5 * (lo + hi))
    }
}

/// Numerically stable Pearson correlation clamped to `[-1.0, 1.0]`.
fn pearson_corr(xs: &[f64], ys: &[f64]) -> f64 {
    let n = xs.len().min(ys.len());
    if n < 2 {
        return 0.0;
    }
    let inv_n = 1.0 / (n as f64);
    let mean_x = xs[..n].iter().sum::<f64>() * inv_n;
    let mean_y = ys[..n].iter().sum::<f64>() * inv_n;
    let mut num = 0.0;
    let mut var_x = 0.0;
    let mut var_y = 0.0;
    for (&x, &y) in xs[..n].iter().zip(ys[..n].iter()) {
        let dx = x - mean_x;
        let dy = y - mean_y;
        num += dx * dy;
        var_x += dx * dx;
        var_y += dy * dy;
    }
    let denom = (var_x * var_y).sqrt();
    if denom <= 1e-12 || !denom.is_finite() {
        0.0
    } else {
        (num / denom).clamp(-1.0, 1.0)
    }
}

/// Check whether a single [`PlrSample`] has valid open-eye finite measurements.
fn sample_is_clean_open(sample: &PlrSample, min_ear_open: f64) -> bool {
    sample.left_valid
        && sample.right_valid
        && sample.left_ear.is_finite()
        && sample.right_ear.is_finite()
        && sample.left_ear >= min_ear_open
        && sample.right_ear >= min_ear_open
        && sample.left_pupil_area_ratio.is_finite()
        && sample.right_pupil_area_ratio.is_finite()
        && sample.left_pupil_area_ratio > 0.0
        && sample.right_pupil_area_ratio > 0.0
        && sample.left_iris_radius_px.is_finite()
        && sample.right_iris_radius_px.is_finite()
        && sample.left_iris_radius_px > 0.0
        && sample.right_iris_radius_px > 0.0
        && sample.left_iris_reflectance.is_finite()
        && sample.right_iris_reflectance.is_finite()
        && sample.left_iris_reflectance >= 0.0
        && sample.right_iris_reflectance >= 0.0
        && sample.left_pupil_eff_px.is_finite()
        && sample.right_pupil_eff_px.is_finite()
        && sample.left_pupil_eff_px > 0.0
        && sample.right_pupil_eff_px > 0.0
}

/// Scale-, gain-, and pedestal-invariant opportunistic NIR PLR temporal analyzer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlrTraceAnalyzer {
    config: PlrTraceConfig,
}

impl PlrTraceAnalyzer {
    /// Construct a validated analyzer, returning `None` if any threshold is
    /// non-finite, out of range, or contradictory.
    #[must_use]
    pub fn new(config: PlrTraceConfig) -> Option<Self> {
        let valid = config.max_ambient_lux.is_finite()
            && config.max_ambient_lux > 0.0
            && config.min_baseline_pupil_px.is_finite()
            && config.min_baseline_pupil_px >= PLR_MIN_BASELINE_PUPIL_PX
            && config.min_constriction_drop.is_finite()
            && config.min_constriction_drop > 0.0
            && config.min_constriction_drop < 1.0
            && config.static_max_drop.is_finite()
            && config.static_max_drop >= 0.0
            && config.static_max_drop < config.min_constriction_drop
            && config.min_bilateral_corr.is_finite()
            && config.min_bilateral_corr > 0.0
            && config.min_bilateral_corr <= 1.0
            && config.min_ear_open.is_finite()
            && config.min_ear_open > 0.0
            && config.min_ear_open < 1.0
            && config.max_ear_drift.is_finite()
            && config.max_ear_drift > 0.0
            && config.max_ear_drift < 1.0
            && config.max_iris_radius_drift.is_finite()
            && config.max_iris_radius_drift > 0.0
            && config.max_iris_radius_drift < 1.0
            && config.max_iris_ae_drift.is_finite()
            && config.max_iris_ae_drift > 0.0
            && config.max_iris_ae_drift < 1.0
            && config.min_clean_post_onset >= 3;
        if valid {
            Some(Self { config })
        } else {
            None
        }
    }

    /// Analyze a monotonic bilateral NIR sample trace around stimulus `onset_ms`.
    #[must_use]
    pub fn analyze(
        &self,
        onset_ms: u64,
        ambient_lux: Option<f64>,
        samples: &[PlrSample],
    ) -> PlrAnalysisReport {
        let ambient_lux_known = ambient_lux.is_some();
        if let Some(lux) = ambient_lux {
            if !lux.is_finite() || lux >= self.config.max_ambient_lux {
                return PlrAnalysisReport::abstain(
                    PlrAbstainReason::BrightAmbient,
                    ambient_lux_known,
                );
            }
        }

        for pair in samples.windows(2) {
            if pair[1].timestamp_ms <= pair[0].timestamp_ms {
                return PlrAnalysisReport::abstain(
                    PlrAbstainReason::NonMonotonicTimestamps,
                    ambient_lux_known,
                );
            }
        }
        if samples.is_empty() {
            return PlrAnalysisReport::abstain(
                PlrAbstainReason::InsufficientCleanSamples,
                ambient_lux_known,
            );
        }

        let raw_clean: Vec<bool> = samples
            .iter()
            .map(|s| sample_is_clean_open(s, self.config.min_ear_open))
            .collect();

        let base_start = onset_ms.saturating_sub(PLR_BASELINE_PRE_LOOKBACK_MS);
        let base_end = onset_ms.saturating_add(PLR_BASELINE_END_MS);
        let post_start = onset_ms.saturating_add(PLR_ONSET_MIN_MS);
        let hold_end = onset_ms.saturating_add(PLR_HOLD_WINDOW_END_MS);
        let peak_start = onset_ms.saturating_add(PLR_PEAK_MIN_MS);
        let peak_end = onset_ms.saturating_add(PLR_PEAK_MAX_MS);
        let onset_max = onset_ms.saturating_add(PLR_ONSET_MAX_MS);
        let min_cov_end = onset_ms.saturating_add(PLR_MIN_COVERAGE_END_MS);

        // Exclude every valid sample within PLR_BLINK_ADJACENT_MS (70 ms) of
        // ANY invalid/blink sample in either direction (linear two-pass scan
        // exploiting the validated strictly-monotonic timestamp order).
        let mut excluded_by_blink = vec![false; samples.len()];
        let mut prev_invalid_ts: Option<u64> = None;
        for (i, sample) in samples.iter().enumerate() {
            if !raw_clean[i] {
                prev_invalid_ts = Some(sample.timestamp_ms);
            } else if let Some(inv_ts) = prev_invalid_ts {
                if sample.timestamp_ms.saturating_sub(inv_ts) <= PLR_BLINK_ADJACENT_MS {
                    excluded_by_blink[i] = true;
                }
            }
        }
        let mut next_invalid_ts: Option<u64> = None;
        for (i, sample) in samples.iter().enumerate().rev() {
            if !raw_clean[i] {
                next_invalid_ts = Some(sample.timestamp_ms);
            } else if let Some(inv_ts) = next_invalid_ts {
                if inv_ts.saturating_sub(sample.timestamp_ms) <= PLR_BLINK_ADJACENT_MS {
                    excluded_by_blink[i] = true;
                }
            }
        }

        let mut clean_window: Vec<&PlrSample> = Vec::with_capacity(samples.len());
        for (i, sample) in samples.iter().enumerate() {
            if !raw_clean[i] || excluded_by_blink[i] {
                continue;
            }
            if sample.timestamp_ms >= base_start && sample.timestamp_ms <= hold_end {
                clean_window.push(sample);
            }
        }

        let mut report = PlrAnalysisReport::abstain(
            PlrAbstainReason::InsufficientCleanSamples,
            ambient_lux_known,
        );
        report.clean_sample_count = clean_window.len();

        let baseline: Vec<&PlrSample> = clean_window
            .iter()
            .copied()
            .filter(|s| s.timestamp_ms <= base_end)
            .collect();
        let post_raw: Vec<&PlrSample> = clean_window
            .iter()
            .copied()
            .filter(|s| s.timestamp_ms >= post_start)
            .collect();

        if baseline.len() < 2 || post_raw.len() < self.config.min_clean_post_onset {
            return report;
        }
        let (first_post_t, last_post_t) = match (post_raw.first(), post_raw.last()) {
            (Some(first), Some(last)) => (first.timestamp_ms, last.timestamp_ms),
            _ => return report,
        };
        let has_peak_sample = post_raw
            .iter()
            .any(|s| s.timestamp_ms >= peak_start && s.timestamp_ms <= peak_end);
        if first_post_t > onset_max || last_post_t < min_cov_end || !has_peak_sample {
            return report;
        }

        let Some(rho0_l) = baseline_median(&baseline, |s| s.left_pupil_area_ratio) else {
            return report;
        };
        let Some(rho0_r) = baseline_median(&baseline, |s| s.right_pupil_area_ratio) else {
            return report;
        };
        let Some(r0_l) = baseline_median(&baseline, |s| s.left_iris_radius_px) else {
            return report;
        };
        let Some(r0_r) = baseline_median(&baseline, |s| s.right_iris_radius_px) else {
            return report;
        };
        let Some(i0_l) = baseline_median(&baseline, |s| s.left_iris_reflectance) else {
            return report;
        };
        let Some(i0_r) = baseline_median(&baseline, |s| s.right_iris_reflectance) else {
            return report;
        };
        let Some(ear0_l) = baseline_median(&baseline, |s| s.left_ear) else {
            return report;
        };
        let Some(ear0_r) = baseline_median(&baseline, |s| s.right_ear) else {
            return report;
        };
        let Some(d0_l) = baseline_median(&baseline, |s| s.left_pupil_eff_px) else {
            return report;
        };
        let Some(d0_r) = baseline_median(&baseline, |s| s.right_pupil_eff_px) else {
            return report;
        };

        report.baseline_pupil_min_px = d0_l.min(d0_r);
        if report.baseline_pupil_min_px < self.config.min_baseline_pupil_px {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::SmallBaselinePupilOrMiosis);
            return report;
        }

        let mut max_ear_drift = 0.0f64;
        let mut max_r_drift = 0.0f64;
        let mut max_ae_drift = 0.0f64;
        let i0_l_den = i0_l.max(1.0);
        let i0_r_den = i0_r.max(1.0);
        for s in &clean_window {
            let de = (s.left_ear - ear0_l)
                .abs()
                .max((s.right_ear - ear0_r).abs());
            let dr = ((s.left_iris_radius_px - r0_l).abs() / r0_l)
                .max((s.right_iris_radius_px - r0_r).abs() / r0_r);
            let dae = ((s.left_iris_reflectance - i0_l).abs() / i0_l_den)
                .max((s.right_iris_reflectance - i0_r).abs() / i0_r_den);
            max_ear_drift = max_ear_drift.max(de);
            max_r_drift = max_r_drift.max(dr);
            max_ae_drift = max_ae_drift.max(dae);
        }
        report.ear_drift = max_ear_drift;
        report.iris_radius_drift = max_r_drift;
        report.iris_ae_drift = max_ae_drift;

        if max_ear_drift > self.config.max_ear_drift {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::DazzleSquintOrLidDrift);
            return report;
        }
        if max_r_drift > self.config.max_iris_radius_drift {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::IrisRadiusDrift);
            return report;
        }
        if max_ae_drift > self.config.max_iris_ae_drift {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::CameraAeDrift);
            return report;
        }

        let to_point = |s: &PlrSample| ConstrictionPoint {
            timestamp_ms: s.timestamp_ms,
            c_l: (rho0_l - s.left_pupil_area_ratio) / (rho0_l + PLR_CONSTRICTION_EPS),
            c_r: (rho0_r - s.right_pupil_area_ratio) / (rho0_r + PLR_CONSTRICTION_EPS),
        };

        let base_pts: Vec<ConstrictionPoint> = baseline.iter().map(|s| to_point(s)).collect();
        let early_pts: Vec<ConstrictionPoint> = clean_window
            .iter()
            .filter(|s| s.timestamp_ms > onset_ms && s.timestamp_ms < post_start)
            .map(|s| to_point(s))
            .collect();
        let post_pts_raw: Vec<ConstrictionPoint> = post_raw.iter().map(|s| to_point(s)).collect();

        // Pass 1: drop single-frame endpoint spikes (> 1.5 * PLR_MAX_IMPULSE_DELTA = 0.525)
        // only when the endpoint diverges from BOTH adjacent points on the same eye, so an
        // interior spike at k = 1 or k = last - 1 never drops a clean endpoint.
        let endpoint_filtered: Vec<ConstrictionPoint> = if post_pts_raw.len() >= 3 {
            let last = post_pts_raw.len() - 1;
            post_pts_raw
                .iter()
                .enumerate()
                .filter_map(|(k, pt)| {
                    let drop = if k == 0 {
                        ((pt.c_l - post_pts_raw[1].c_l).abs() > PLR_ENDPOINT_IMPULSE_DELTA
                            && (pt.c_l - post_pts_raw[2].c_l).abs() > PLR_ENDPOINT_IMPULSE_DELTA)
                            || ((pt.c_r - post_pts_raw[1].c_r).abs() > PLR_ENDPOINT_IMPULSE_DELTA
                                && (pt.c_r - post_pts_raw[2].c_r).abs()
                                    > PLR_ENDPOINT_IMPULSE_DELTA)
                    } else if k == last {
                        ((pt.c_l - post_pts_raw[last - 1].c_l).abs() > PLR_ENDPOINT_IMPULSE_DELTA
                            && (pt.c_l - post_pts_raw[last - 2].c_l).abs()
                                > PLR_ENDPOINT_IMPULSE_DELTA)
                            || ((pt.c_r - post_pts_raw[last - 1].c_r).abs()
                                > PLR_ENDPOINT_IMPULSE_DELTA
                                && (pt.c_r - post_pts_raw[last - 2].c_r).abs()
                                    > PLR_ENDPOINT_IMPULSE_DELTA)
                    } else {
                        false
                    };
                    (!drop).then_some(*pt)
                })
                .collect()
        } else {
            post_pts_raw
        };

        // Pass 2: drop single-frame interior post-onset impulse outliers (> 0.35 from 3-point
        // median) over the endpoint-cleaned slice so a large spike at k never contaminates its
        // clean neighbors k - 1 or k + 1 while monotonic ramps and 2-frame steps remain intact.
        let median3 = |a: f64, b: f64, c: f64| -> f64 { a.min(b).max(a.max(b).min(c)) };
        let mut filtered_post: Vec<ConstrictionPoint> = Vec::with_capacity(endpoint_filtered.len());
        for (k, pt) in endpoint_filtered.iter().enumerate() {
            let is_impulse = if k > 0 && k + 1 < endpoint_filtered.len() {
                let med_l = median3(
                    endpoint_filtered[k - 1].c_l,
                    pt.c_l,
                    endpoint_filtered[k + 1].c_l,
                );
                let med_r = median3(
                    endpoint_filtered[k - 1].c_r,
                    pt.c_r,
                    endpoint_filtered[k + 1].c_r,
                );
                (pt.c_l - med_l).abs() > PLR_MAX_IMPULSE_DELTA
                    || (pt.c_r - med_r).abs() > PLR_MAX_IMPULSE_DELTA
            } else {
                false
            };
            if !is_impulse {
                filtered_post.push(*pt);
            }
        }

        if filtered_post.len() < self.config.min_clean_post_onset {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples);
            return report;
        }

        let (filtered_first_t, filtered_last_t) =
            match (filtered_post.first(), filtered_post.last()) {
                (Some(first), Some(last)) => (first.timestamp_ms, last.timestamp_ms),
                _ => {
                    report.outcome =
                        PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples);
                    return report;
                }
            };
        let has_filtered_peak_window_sample = filtered_post
            .iter()
            .any(|pt| pt.timestamp_ms >= peak_start && pt.timestamp_ms <= peak_end);
        if filtered_first_t > onset_max
            || filtered_last_t < min_cov_end
            || !has_filtered_peak_window_sample
        {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples);
            return report;
        }

        // Locate each eye's true constriction peak across the entire clean
        // post-onset hold first so `peak_in_range` validates the real peak's
        // physiological latency rather than masking an early/late maximum.
        let mut peak_l: Option<(f64, u64)> = None;
        let mut peak_r: Option<(f64, u64)> = None;
        for pt in &filtered_post {
            if peak_l.is_none_or(|(best, _)| pt.c_l > best) {
                peak_l = Some((pt.c_l, pt.timestamp_ms));
            }
            if peak_r.is_none_or(|(best, _)| pt.c_r > best) {
                peak_r = Some((pt.c_r, pt.timestamp_ms));
            }
        }
        let ((a_l, t_peak_l), (a_r, t_peak_r)) = match (peak_l, peak_r) {
            (Some(l), Some(r)) => (l, r),
            _ => {
                report.outcome = PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples);
                return report;
            }
        };

        let peak_lat_l = t_peak_l.saturating_sub(onset_ms);
        let peak_lat_r = t_peak_r.saturating_sub(onset_ms);
        report.peak_drop_left = a_l;
        report.peak_drop_right = a_r;
        report.peak_time_ms = Some(peak_lat_l.saturating_add(peak_lat_r) / 2);

        let theta_l = (0.20 * a_l).max(self.config.static_max_drop);
        let theta_r = (0.20 * a_r).max(self.config.static_max_drop);
        let onset_lat_l = if a_l >= self.config.static_max_drop {
            filtered_post
                .iter()
                .find(|pt| pt.c_l >= theta_l)
                .map(|pt| pt.timestamp_ms.saturating_sub(onset_ms))
        } else {
            None
        };
        let onset_lat_r = if a_r >= self.config.static_max_drop {
            filtered_post
                .iter()
                .find(|pt| pt.c_r >= theta_r)
                .map(|pt| pt.timestamp_ms.saturating_sub(onset_ms))
        } else {
            None
        };
        report.onset_latency_ms = match (onset_lat_l, onset_lat_r) {
            (Some(l), Some(r)) => Some(l.saturating_add(r) / 2),
            _ => None,
        };

        let mut corr_l: Vec<f64> = Vec::with_capacity(base_pts.len() + filtered_post.len());
        let mut corr_r: Vec<f64> = Vec::with_capacity(base_pts.len() + filtered_post.len());
        for pt in base_pts.iter().chain(filtered_post.iter()) {
            corr_l.push(pt.c_l);
            corr_r.push(pt.c_r);
        }
        report.bilateral_corr = pearson_corr(&corr_l, &corr_r);

        // Conditional pre-reflex artifact guard: only fires when a real peak exists
        // AND an early sample in (onset, onset + 160) already exceeds 0.50 * A_e and static_max_drop.
        let premature = early_pts.iter().any(|pt| {
            let left_premature = a_l >= self.config.static_max_drop
                && pt.c_l > 0.50 * a_l
                && pt.c_l >= self.config.static_max_drop;
            let right_premature = a_r >= self.config.static_max_drop
                && pt.c_r > 0.50 * a_r
                && pt.c_r >= self.config.static_max_drop;
            left_premature || right_premature
        });
        if premature {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::PrematureNonPhysiologicalStep);
            return report;
        }

        // Pre-onset baseline stability guard over disjoint baseline window t <= onset + 150.
        let baseline_unstable = base_pts.iter().any(|pt| {
            pt.c_l.abs() > PLR_MAX_BASELINE_ABS_CONSTRICTION
                || pt.c_r.abs() > PLR_MAX_BASELINE_ABS_CONSTRICTION
        });
        if baseline_unstable {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::UnstableBaseline);
            return report;
        }

        if a_l.max(a_r) < self.config.static_max_drop {
            report.outcome = PlrOutcome::StaticNoReflex;
            return report;
        }

        let onset_in_range = match (onset_lat_l, onset_lat_r) {
            (Some(l), Some(r)) => {
                (PLR_ONSET_MIN_MS..=PLR_ONSET_MAX_MS).contains(&l)
                    && (PLR_ONSET_MIN_MS..=PLR_ONSET_MAX_MS).contains(&r)
            }
            _ => false,
        };
        let peak_in_range = (PLR_PEAK_MIN_MS..=PLR_PEAK_MAX_MS).contains(&peak_lat_l)
            && (PLR_PEAK_MIN_MS..=PLR_PEAK_MAX_MS).contains(&peak_lat_r);

        if a_l.min(a_r) >= self.config.min_constriction_drop
            && onset_in_range
            && peak_in_range
            && report.bilateral_corr >= self.config.min_bilateral_corr
        {
            report.outcome = PlrOutcome::LiveReflexConsistent;
        } else {
            report.outcome = PlrOutcome::Abstain(PlrAbstainReason::AmbiguousOrLowSnr);
        }
        report
    }
}

/// Specific physical spoof mechanism detected by a Tier-2 active optical cue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier2SpoofReason {
    /// Split-screen `C_LR` proved planar, cylindrical, or pinched-nose 2D spoof.
    PlanarOrCylinderClr,
    /// Split-screen `C_LR` detected a flat glossy mirror-step reflection.
    GlossyMirrorStepClr,
    /// Linearized `SpecDiff` proved flat diffuse surface modulation.
    SpecDiffFlatDiffuse,
    /// Linearized `SpecDiff` detected matte painted eyes lacking corneal compactness.
    SpecDiffNoCornealCompactness,
}

impl Tier2SpoofReason {
    /// Compact `ADR-0008`-clean log tag for this spoof reason.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::PlanarOrCylinderClr => "clr_flat_cyl",
            Self::GlossyMirrorStepClr => "clr_mirror",
            Self::SpecDiffFlatDiffuse => "sd_flat",
            Self::SpecDiffNoCornealCompactness => "sd_glare",
        }
    }
}

/// Fail-safe abstention reason for a Tier-2 cue or combined verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier2AbstainReason {
    /// Blocked by photosensitive safety policy before capture.
    SafetyDisabledOrBlocked(SafetyRejection),
    /// Stimulus timeline aborted before collecting required steady frames.
    TimelineAborted(Tier2AbortReason),
    /// Room ambient light overwhelmed display irradiance.
    AmbientTooBright,
    /// Linear signal-to-noise ratio fell below safe classification floor.
    LowSnrOrDarkSkin,
    /// Strong directional room ambient invalidated isotropic `SpecDiff` baseline.
    DirectionalAmbientUnsupported,
    /// No valid disjoint background region was available for AE gain rescue.
    BackgroundUnavailable,
    /// Camera auto-exposure gain pump exceeded `35%`.
    AeGainPumpExceeded,
    /// Display light spilled non-uniformly onto a close background wall.
    BackgroundSpillNonUniform,
    /// Face core clipped near sensor saturation during flash.
    FaceSpecularClipped,
    /// Inter-frame landmark motion or blur exceeded tolerance.
    LandmarkDriftOrBlur,
    /// Fewer than required canonical skin mesh vertices were visible.
    InsufficientSkinVertices,
    /// Legacy 468-point mesh or invalid iris geometry prevented ocular check.
    Legacy468OrInvalidIris,
    /// Eyeglass lens reflection obscured ocular specular assessment.
    SpectacleGlareOnly,
    /// Cue was not executed or inputs were structurally unavailable.
    CueUnavailable,
}

impl Tier2AbstainReason {
    /// Compact `ADR-0008`-clean log tag for this abstention reason.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::SafetyDisabledOrBlocked(r) => r.log_tag(),
            Self::TimelineAborted(a) => a.log_tag(),
            Self::AmbientTooBright => "bright_amb",
            Self::LowSnrOrDarkSkin => "low_snr",
            Self::DirectionalAmbientUnsupported => "dir_amb",
            Self::BackgroundUnavailable => "no_bg",
            Self::AeGainPumpExceeded => "ae_pump",
            Self::BackgroundSpillNonUniform => "bg_spill",
            Self::FaceSpecularClipped => "face_clip",
            Self::LandmarkDriftOrBlur => "lm_drift",
            Self::InsufficientSkinVertices => "few_skin",
            Self::Legacy468OrInvalidIris => "bad_iris",
            Self::SpectacleGlareOnly => "spec_glare",
            Self::CueUnavailable => "unavail",
        }
    }
}

/// Per-cue outcome mapped from `irlume-vision` into `irlume-core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CueVerdict {
    /// Cue observed optical response consistent with a live 3D face.
    LiveConsistent,
    /// Cue affirmatively detected a physical presentation attack.
    DetectedSpoof(Tier2SpoofReason),
    /// Cue abstained fail-safe without asserting live or spoof.
    Abstain(Tier2AbstainReason),
}

impl CueVerdict {
    /// Compact `ADR-0008`-clean log tag for this cue verdict.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::LiveConsistent => "live",
            Self::DetectedSpoof(r) => r.log_tag(),
            Self::Abstain(r) => r.log_tag(),
        }
    }
}

/// Combined deny-only Tier-2 active liveness verdict (`ADR-0013`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier2Verdict {
    /// Primary or secondary 3D optical cues were consistent with a live face.
    LiveConsistent,
    /// Active optical evidence affirmatively detected a presentation attack.
    DetectedSpoof(Tier2SpoofReason),
    /// Insufficient optical evidence; fail-safe abstain.
    Abstain(Tier2AbstainReason),
}

impl Tier2Verdict {
    /// Compact `ADR-0008`-clean log tag for this combined verdict.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::LiveConsistent => "live",
            Self::DetectedSpoof(r) => r.log_tag(),
            Self::Abstain(r) => r.log_tag(),
        }
    }
}

/// Full structured output of [`combine_tier2_evidence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier2CombinedDecision {
    /// Final combined Tier-2 verdict.
    pub verdict: Tier2Verdict,
    /// Primary split-screen `C_LR` cue verdict.
    pub clr_verdict: CueVerdict,
    /// Secondary linearized `SpecDiff` cue verdict.
    pub specdiff_verdict: CueVerdict,
    /// Opportunistic dim-room NIR PLR outcome.
    pub plr_outcome: PlrOutcome,
    /// Whether `LiveConsistent` was additionally corroborated by `LiveReflexConsistent`.
    pub plr_corroborated: bool,
}

/// Combine primary split-screen `C_LR`, secondary `SpecDiff`, and opportunistic
/// NIR PLR evidence under deny-only `ADR-0013` physical-consistency rules.
#[must_use]
pub fn combine_tier2_evidence(
    clr: CueVerdict,
    specdiff: CueVerdict,
    plr: PlrOutcome,
) -> Tier2CombinedDecision {
    let verdict = match (clr, specdiff) {
        (CueVerdict::DetectedSpoof(reason), _) => Tier2Verdict::DetectedSpoof(reason),
        (
            CueVerdict::LiveConsistent,
            CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness),
        ) => Tier2Verdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness),
        (CueVerdict::LiveConsistent, _) => Tier2Verdict::LiveConsistent,
        (CueVerdict::Abstain(_), CueVerdict::DetectedSpoof(reason)) => {
            Tier2Verdict::DetectedSpoof(reason)
        }
        (CueVerdict::Abstain(_), CueVerdict::LiveConsistent) => Tier2Verdict::LiveConsistent,
        (CueVerdict::Abstain(clr_reason), CueVerdict::Abstain(spec_reason)) => {
            if clr_reason == Tier2AbstainReason::CueUnavailable {
                Tier2Verdict::Abstain(spec_reason)
            } else {
                Tier2Verdict::Abstain(clr_reason)
            }
        }
    };
    let plr_corroborated = matches!(verdict, Tier2Verdict::LiveConsistent)
        && matches!(plr, PlrOutcome::LiveReflexConsistent);
    Tier2CombinedDecision {
        verdict,
        clr_verdict: clr,
        specdiff_verdict: specdiff,
        plr_outcome: plr,
        plr_corroborated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SplitMix64 {
        state: u64,
    }

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_f64_unit(&mut self) -> f64 {
            let bits = self.next_u64() >> 11;
            (bits as f64) * (1.0 / ((1u64 << 53) as f64))
        }

        fn next_standard_normal(&mut self) -> f64 {
            let u1 = self.next_f64_unit().max(1e-12);
            let u2 = self.next_f64_unit();
            (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
        }
    }

    fn enabled_policy() -> Tier2SafetyPolicy {
        Tier2SafetyPolicy {
            enabled: true,
            ..Tier2SafetyPolicy::default()
        }
    }

    fn make_plr_sample(
        timestamp_ms: u64,
        rho: [f64; 2],
        r_iris: [f64; 2],
        i_ref: [f64; 2],
        ear: [f64; 2],
        valid: [bool; 2],
    ) -> PlrSample {
        PlrSample {
            timestamp_ms,
            left_pupil_area_ratio: rho[0],
            right_pupil_area_ratio: rho[1],
            left_iris_radius_px: r_iris[0],
            right_iris_radius_px: r_iris[1],
            left_iris_reflectance: i_ref[0],
            right_iris_reflectance: i_ref[1],
            left_pupil_eff_px: 2.0 * r_iris[0] * rho[0].max(0.0).sqrt(),
            right_pupil_eff_px: 2.0 * r_iris[1] * rho[1].max(0.0).sqrt(),
            left_ear: ear[0],
            right_ear: ear[1],
            left_valid: valid[0],
            right_valid: valid[1],
        }
    }

    #[test]
    fn safety_policy_default_blocks_and_enforces_closed_chromaticity_polytope() {
        assert_eq!(
            Tier2SafetyPolicy::default().validate(),
            Err(SafetyRejection::DisabledByDefault)
        );

        let mut p = enabled_policy();
        p.reduced_motion_active = true;
        assert_eq!(p.validate(), Err(SafetyRejection::ReducedMotionActive));

        // Allowed neutral white and cool blue-white.
        for rgb in [[1.0, 1.0, 1.0], [0.80, 0.92, 1.0]] {
            let mut pol = enabled_policy();
            pol.stimulus_linear_rgb = rgb;
            assert_eq!(pol.validate(), Ok(()), "expected allowed rgb {rgb:?}");
        }

        // Rejected chromaticities: pure green, pure blue, neon cyan, near-black,
        // warm red, boundary R_frac == 0.35, low R_frac < 0.25, NaN, Inf, > 1.0.
        for rgb in [
            [0.0, 1.0, 0.0],
            [0.0, 0.0, 1.0],
            [0.0, 1.0, 1.0],
            [0.01, 0.01, 0.01],
            [1.0, 0.50, 0.50],
            [0.70, 0.65, 0.65],
            [0.50, 1.0, 1.0],
            [f64::NAN, 1.0, 1.0],
            [f64::INFINITY, 1.0, 1.0],
            [1.05, 1.0, 1.0],
        ] {
            let mut pol = enabled_policy();
            pol.stimulus_linear_rgb = rgb;
            assert_eq!(
                pol.validate(),
                Err(SafetyRejection::InvalidChromaticity),
                "expected InvalidChromaticity for {rgb:?}"
            );
        }

        // Ramp bounds [33, 50].
        for bad_ramp in [0, 32, 51, 100] {
            let mut pol = enabled_policy();
            pol.ramp_ms = bad_ramp;
            assert_eq!(
                pol.validate(),
                Err(SafetyRejection::RampDurationOutOfBounds)
            );
        }
        for ok_ramp in [33, 40, 50] {
            let mut pol = enabled_policy();
            pol.ramp_ms = ok_ramp;
            assert_eq!(pol.validate(), Ok(()));
        }

        // Cooldown >= 2500.
        let mut pol = enabled_policy();
        pol.min_cooldown_ms = 2_499;
        assert_eq!(pol.validate(), Err(SafetyRejection::CooldownTooShort));
        pol.min_cooldown_ms = 2_500;
        assert_eq!(pol.validate(), Ok(()));

        // Retries <= 2.
        let mut pol = enabled_policy();
        pol.max_retries_per_session = 3;
        assert_eq!(pol.validate(), Err(SafetyRejection::SessionRetryCapReached));
        pol.max_retries_per_session = 0;
        assert_eq!(pol.validate(), Ok(()));

        // Flashes in 1..=2.
        for bad_flashes in [0, 3] {
            let mut pol = enabled_policy();
            pol.max_flashes_per_challenge = bad_flashes;
            assert_eq!(pol.validate(), Err(SafetyRejection::InvalidFlashLimit));
        }

        // Spatial pairs <= 1.
        let mut pol = enabled_policy();
        pol.spatial_light_dark_pairs = 2;
        assert_eq!(pol.validate(), Err(SafetyRejection::PatternStripeViolation));
        pol.spatial_light_dark_pairs = 0;
        assert_eq!(pol.validate(), Ok(()));

        // Raised-cosine ramp monotonicity and endpoints.
        assert!((Tier2SafetyPolicy::cosine_ramp_weight(0, 40) - 0.0).abs() < 1e-12);
        assert!((Tier2SafetyPolicy::cosine_ramp_weight(20, 40) - 0.5).abs() < 1e-12);
        assert!((Tier2SafetyPolicy::cosine_ramp_weight(40, 40) - 1.0).abs() < 1e-12);
        assert!((Tier2SafetyPolicy::cosine_ramp_weight(99, 40) - 1.0).abs() < 1e-12);
        assert!((Tier2SafetyPolicy::cosine_ramp_weight(0, 0) - 1.0).abs() < 1e-12);
        let mut prev = -1.0;
        for ms in 0..=40 {
            let w = Tier2SafetyPolicy::cosine_ramp_weight(ms, 40);
            assert!(w >= prev && (0.0..=1.0).contains(&w));
            prev = w;
        }
    }

    #[test]
    fn timing_config_validation_and_exact_active_modulation_arithmetic() {
        let pol = enabled_policy();
        let expected = [
            (Tier2ChallengeMode::SplitScreenClr, 2u8, 490u64, 1_470u64),
            (Tier2ChallengeMode::SpecDiffWhite, 1u8, 265u64, 795u64),
            (
                Tier2ChallengeMode::UnifiedClrAndSpecDiff,
                2u8,
                715u64,
                2_145u64,
            ),
            (
                Tier2ChallengeMode::OpportunisticPlrStep,
                1u8,
                1_330u64,
                3_990u64,
            ),
        ];

        for (mode, flashes, single_ms, three_run_ms) in expected {
            assert_eq!(mode.flash_count(), flashes);
            let timing = StimulusTimingConfig::default_for_mode(mode);
            assert_eq!(timing.validate(&pol, mode), Ok(()));
            let active = timing.active_modulation_ms(pol.ramp_ms, mode);
            assert_eq!(active, single_ms);
            assert_eq!(active * 3, three_run_ms);
            assert!(three_run_ms < TIER2_MAX_CUMULATIVE_EXPOSURE_MS);
        }

        // Invalid settle_ms < 100.
        let mut bad = StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SplitScreenClr);
        bad.settle_ms = 99;
        assert_eq!(
            bad.validate(&pol, Tier2ChallengeMode::SplitScreenClr),
            Err(SafetyRejection::InvalidTimingConfig)
        );

        // Invalid baseline_pre_ms outside [66, 166].
        for bad_b0 in [65, 167] {
            let mut cfg =
                StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SplitScreenClr);
            cfg.baseline_pre_ms = bad_b0;
            assert_eq!(
                cfg.validate(&pol, Tier2ChallengeMode::SplitScreenClr),
                Err(SafetyRejection::InvalidTimingConfig)
            );
        }

        // Invalid hold_steady_ms too small (RGB) or < 1200 - settle_ms (PLR).
        let mut bad_rgb_hold =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
        bad_rgb_hold.hold_steady_ms = 10;
        assert_eq!(
            bad_rgb_hold.validate(&pol, Tier2ChallengeMode::SpecDiffWhite),
            Err(SafetyRejection::InvalidTimingConfig)
        );

        let mut bad_plr_hold =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep);
        bad_plr_hold.hold_steady_ms = PLR_PEAK_MAX_MS - bad_plr_hold.settle_ms - 1;
        assert_eq!(
            bad_plr_hold.validate(&pol, Tier2ChallengeMode::OpportunisticPlrStep),
            Err(SafetyRejection::InvalidTimingConfig)
        );

        // Non-finite or out-of-range drift thresholds.
        for bad_luma in [0.0, -0.01, 0.21, f64::NAN, f64::INFINITY] {
            let mut cfg =
                StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SplitScreenClr);
            cfg.max_steady_luma_drift = bad_luma;
            assert_eq!(
                cfg.validate(&pol, Tier2ChallengeMode::SplitScreenClr),
                Err(SafetyRejection::InvalidTimingConfig)
            );
        }
        for bad_tb in [0.0, -0.01, 0.26, f64::NAN, f64::INFINITY] {
            let mut cfg =
                StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SplitScreenClr);
            cfg.max_top_bot_ratio_drift = bad_tb;
            assert_eq!(
                cfg.validate(&pol, Tier2ChallengeMode::SplitScreenClr),
                Err(SafetyRejection::InvalidTimingConfig)
            );
        }

        // Single-run active exposure > 4900 ms.
        let mut too_long =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep);
        too_long.hold_steady_ms = 4_800;
        assert_eq!(
            too_long.validate(&pol, Tier2ChallengeMode::OpportunisticPlrStep),
            Err(SafetyRejection::CumulativeExposureExceeded)
        );

        // 1-flash policy cannot construct a 2-flash SplitScreenClr scheduler.
        let mut one_flash_pol = enabled_policy();
        one_flash_pol.max_flashes_per_challenge = 1;
        assert_eq!(
            Tier2StimulusScheduler::new(
                one_flash_pol,
                Tier2ChallengeMode::SplitScreenClr,
                StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SplitScreenClr),
            ),
            Err(SafetyRejection::InvalidFlashLimit)
        );
    }

    #[test]
    fn scheduler_full_fsm_polarity_hold_white_tears_and_mid_run_abort_hammer() {
        let mut pol = enabled_policy();
        pol.min_cooldown_ms = TIER2_MIN_COOLDOWN_MS;

        // 1. Walk all 4 modes through complete frame timelines.
        let mode_cases = [
            (
                Tier2ChallengeMode::SplitScreenClr,
                SplitPolarity::PosXFirst,
                66u64,
                20u64,
                false,
                true,
                true,
            ),
            (
                Tier2ChallengeMode::SpecDiffWhite,
                SplitPolarity::NegXFirst,
                80u64,
                20u64,
                true,
                false,
                false,
            ),
            (
                Tier2ChallengeMode::UnifiedClrAndSpecDiff,
                SplitPolarity::NegXFirst,
                90u64,
                20u64,
                true,
                true,
                true,
            ),
            (
                Tier2ChallengeMode::OpportunisticPlrStep,
                SplitPolarity::PosXFirst,
                100u64,
                133u64,
                true,
                false,
                false,
            ),
        ];

        for (mode, polarity, b0, step_ms, expect_white, expect_a, expect_b) in mode_cases {
            let timing = StimulusTimingConfig::default_for_mode(mode);
            let expected_active = timing.active_modulation_ms(pol.ramp_ms, mode);
            let mut sched =
                Tier2StimulusScheduler::new(pol, mode, timing).expect("valid scheduler");
            assert_eq!(sched.phase(), StimulusPhase::Idle);
            // Abort on Idle is idempotent.
            sched.abort(500, Tier2AbortReason::CallerAborted);
            assert_eq!(sched.phase(), StimulusPhase::Idle);
            // Frame observed while Idle is discarded cleanly.
            assert_eq!(
                sched.observe_frame(500, 0.2, 0.2, 0.2),
                FramePhaseDisposition::DiscardTransition
            );
            assert_eq!(
                sched.begin_run(1_000, polarity, b0),
                Ok(StimulusPhase::BaselinePre)
            );
            assert_eq!(sched.polarity(), polarity);

            let mut pre_n = 0usize;
            let mut white_n = 0usize;
            let mut a_n = 0usize;
            let mut b_n = 0usize;
            let mut post_n = 0usize;
            let mut seen_phases: Vec<StimulusPhase> = Vec::new();

            let total_span = b0 + expected_active + timing.baseline_post_ms + step_ms * 2;
            let mut t = 1_000u64;
            while t <= 1_000 + total_span {
                let disp = sched.observe_frame(t, 0.30, 0.30, 0.30);
                let ph = sched.phase();
                if seen_phases.last().copied() != Some(ph) {
                    seen_phases.push(ph);
                }
                match disp {
                    FramePhaseDisposition::AcceptBaselinePre => pre_n += 1,
                    FramePhaseDisposition::AcceptSteadyWhite => white_n += 1,
                    FramePhaseDisposition::AcceptSteadyStimulusA => a_n += 1,
                    FramePhaseDisposition::AcceptSteadyStimulusB => b_n += 1,
                    FramePhaseDisposition::AcceptBaselinePost => post_n += 1,
                    FramePhaseDisposition::DiscardTransition => {}
                    FramePhaseDisposition::RejectRollingShutterTear
                    | FramePhaseDisposition::Aborted(_) => {
                        panic!("unexpected failure disposition {disp:?} in mode {mode:?}");
                    }
                }
                t += step_ms;
            }

            assert_eq!(sched.phase(), StimulusPhase::Complete);
            // Abort on Complete is idempotent.
            sched.abort(9_999, Tier2AbortReason::CallerAborted);
            assert_eq!(sched.phase(), StimulusPhase::Complete);
            assert_eq!(sched.cumulative_active_ms(), expected_active);
            assert!(pre_n >= 1);
            assert_eq!(
                white_n >= 2,
                expect_white,
                "mode {mode:?} white_n={white_n}"
            );
            assert_eq!(a_n >= 2, expect_a, "mode {mode:?} a_n={a_n}");
            assert_eq!(b_n >= 2, expect_b, "mode {mode:?} b_n={b_n}");
            if step_ms <= 20 {
                assert!(post_n >= 1);
            }
            assert!(
                sched.flashes_in_rolling_second(1_000 + b0 + expected_active)
                    <= TIER2_MAX_FLASHES_PER_ROLLING_SEC
            );
            if mode == Tier2ChallengeMode::UnifiedClrAndSpecDiff {
                assert!(seen_phases.contains(&StimulusPhase::RampUpWhite));
                assert!(seen_phases.contains(&StimulusPhase::HoldWhite));
                assert!(seen_phases.contains(&StimulusPhase::TransitionToA));
                assert!(seen_phases.contains(&StimulusPhase::HoldStimulusA));
                assert!(seen_phases.contains(&StimulusPhase::TransitionToB));
                assert!(seen_phases.contains(&StimulusPhase::HoldStimulusB));
                assert!(seen_phases.contains(&StimulusPhase::RampDown));
                assert!(seen_phases.contains(&StimulusPhase::BaselinePost));
                assert_eq!(seen_phases.last().copied(), Some(StimulusPhase::Complete));
            }
        }

        // 2. Rolling-shutter tear injection mid-hold (delta_mean > 0.04, delta_tb > 0.06, NaN)
        // must reject without clobbering the steady reference frame.
        {
            let mode = Tier2ChallengeMode::SpecDiffWhite;
            let mut timing = StimulusTimingConfig::default_for_mode(mode);
            timing.hold_steady_ms = 120;
            let mut sched =
                Tier2StimulusScheduler::new(pol, mode, timing).expect("valid scheduler");
            assert_eq!(
                sched.begin_run(1_000, SplitPolarity::PosXFirst, 66),
                Ok(StimulusPhase::BaselinePre)
            );
            assert_eq!(
                sched.observe_frame(1_010, 0.20, 0.20, 0.20),
                FramePhaseDisposition::AcceptBaselinePre
            );
            assert_eq!(
                sched.observe_frame(1_225, 0.50, 0.50, 0.50),
                FramePhaseDisposition::AcceptSteadyWhite
            );
            assert_eq!(
                sched.observe_frame(1_245, 0.5435, 0.5435, 0.5435),
                FramePhaseDisposition::RejectRollingShutterTear
            );
            assert_eq!(
                sched.observe_frame(1_265, 0.50, 0.55, 0.50),
                FramePhaseDisposition::RejectRollingShutterTear
            );
            assert_eq!(
                sched.observe_frame(1_285, f64::NAN, 0.50, 0.50),
                FramePhaseDisposition::RejectRollingShutterTear
            );
            assert_eq!(
                sched.observe_frame(1_305, 0.505, 0.505, 0.50),
                FramePhaseDisposition::AcceptSteadyWhite
            );

            assert_eq!(
                sched.begin_run(1_310, SplitPolarity::NegXFirst, 66),
                Err(SafetyRejection::RunAlreadyActive)
            );
            sched.abort(1_310, Tier2AbortReason::CallerAborted);
            assert_eq!(
                sched.begin_run(1_300, SplitPolarity::PosXFirst, 66),
                Err(SafetyRejection::NonMonotonicStartTime)
            );
            assert_eq!(
                sched.begin_run(4_000, SplitPolarity::PosXFirst, 65),
                Err(SafetyRejection::BaselineJitterOutOfBounds)
            );
            assert_eq!(
                sched.begin_run(4_000, SplitPolarity::PosXFirst, 167),
                Err(SafetyRejection::BaselineJitterOutOfBounds)
            );
        }

        // 3. Adversarial mid-run abort with BACKWARDS abort_ts_ms + 50 ms retry hammer.
        {
            let mode = Tier2ChallengeMode::SplitScreenClr;
            let timing = StimulusTimingConfig::default_for_mode(mode);
            let mut sched =
                Tier2StimulusScheduler::new(pol, mode, timing).expect("valid scheduler");
            assert_eq!(
                sched.begin_run(1_000, SplitPolarity::PosXFirst, 66),
                Ok(StimulusPhase::BaselinePre)
            );
            let _ = sched.observe_frame(1_020, 0.20, 0.20, 0.20);
            let _ = sched.observe_frame(1_120, 0.40, 0.40, 0.40);
            assert_eq!(sched.flashes_in_rolling_second(1_120), 1);
            // Rolling 1s boundary exactness (Flash 1 recorded at 1000 + 66 + 20 = 1086).
            assert_eq!(sched.flashes_in_rolling_second(1_085), 0);
            assert_eq!(sched.flashes_in_rolling_second(1_086), 1);
            assert_eq!(sched.flashes_in_rolling_second(2_086), 1);
            assert_eq!(sched.flashes_in_rolling_second(2_087), 0);
            assert_eq!(sched.cumulative_active_ms(), 1_120 - 1_066);

            // Abort with BACKWARDS abort_ts_ms (1050 < 1120): cooldown anchor MUST clamp to 1120.
            sched.abort(1_050, Tier2AbortReason::CallerAborted);
            assert_eq!(
                sched.phase(),
                StimulusPhase::Aborted(Tier2AbortReason::CallerAborted)
            );
            assert_eq!(sched.flashes_in_rolling_second(1_120), 1);
            assert_eq!(sched.cumulative_active_ms(), 54);
            // Second abort is idempotent.
            sched.abort(900, Tier2AbortReason::FrameDropoutTimeout);
            assert_eq!(
                sched.phase(),
                StimulusPhase::Aborted(Tier2AbortReason::CallerAborted)
            );
            // Subsequent observe_frame reports Aborted cleanly.
            assert_eq!(
                sched.observe_frame(1_200, 0.2, 0.2, 0.2),
                FramePhaseDisposition::Aborted(Tier2AbortReason::CallerAborted)
            );

            assert_eq!(
                sched.begin_run(1_119, SplitPolarity::PosXFirst, 66),
                Err(SafetyRejection::NonMonotonicStartTime)
            );
            assert_eq!(
                sched.begin_run(3_619, SplitPolarity::PosXFirst, 66),
                Err(SafetyRejection::CooldownActive)
            );

            let mut runs_ok = 1u8;
            let mut saw_retry_cap = false;
            let mut t = 1_120u64;
            while t <= 16_120 {
                match sched.begin_run(t, SplitPolarity::NegXFirst, 66) {
                    Ok(_) => {
                        runs_ok += 1;
                        if runs_ok == 2 {
                            let _ = sched.observe_frame(t + 120, 0.40, 0.40, 0.40);
                            sched.abort(t + 50, Tier2AbortReason::CallerAborted);
                            t += 120;
                        } else {
                            let mut ft = t;
                            while ft <= t + 650 {
                                let _ = sched.observe_frame(ft, 0.30, 0.30, 0.30);
                                ft += 30;
                            }
                            assert_eq!(sched.phase(), StimulusPhase::Complete);
                            t = ft;
                        }
                    }
                    Err(SafetyRejection::CooldownActive) => {}
                    Err(SafetyRejection::SessionRetryCapReached) => {
                        saw_retry_cap = true;
                    }
                    Err(other) => panic!("unexpected rejection {other:?} at t={t}"),
                }
                t += 50;
            }
            assert_eq!(runs_ok, 3);
            assert!(saw_retry_cap);
            assert!(sched.cumulative_active_ms() <= TIER2_MAX_CUMULATIVE_EXPOSURE_MS);

            for ms in 0..=17_000u64 {
                assert!(
                    sched.flashes_in_rolling_second(ms) <= TIER2_MAX_FLASHES_PER_ROLLING_SEC,
                    "rolling 1s flash limit exceeded at ms={ms}"
                );
            }
        }

        // 4. Non-monotonic observe_frame, frame dropout timeout, and multi-run cumulative exposure cap.
        {
            let mode = Tier2ChallengeMode::SpecDiffWhite;
            let timing = StimulusTimingConfig::default_for_mode(mode);
            let mut sched =
                Tier2StimulusScheduler::new(pol, mode, timing).expect("valid scheduler");
            assert_eq!(
                sched.begin_run(1_000, SplitPolarity::PosXFirst, 66),
                Ok(StimulusPhase::BaselinePre)
            );
            let _ = sched.observe_frame(1_020, 0.2, 0.2, 0.2);
            assert_eq!(
                sched.observe_frame(1_020, 0.2, 0.2, 0.2),
                FramePhaseDisposition::Aborted(Tier2AbortReason::NonMonotonicTimestamp)
            );

            assert_eq!(
                sched.begin_run(3_600, SplitPolarity::PosXFirst, 66),
                Ok(StimulusPhase::BaselinePre)
            );
            let _ = sched.observe_frame(3_620, 0.2, 0.2, 0.2);
            assert_eq!(
                sched.observe_frame(3_900, 0.2, 0.2, 0.2),
                FramePhaseDisposition::Aborted(Tier2AbortReason::FrameDropoutTimeout)
            );
            // Flash 1 midpoint (3600 + 66 + 20 = 3686) elapsed during dropout must still be charged!
            assert_eq!(sched.flashes_in_rolling_second(3_900), 1);

            // Multi-run cumulative exposure cap: 2600 ms/run -> Run 2 blocked by CumulativeExposureExceeded.
            let mut long_timing =
                StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep);
            long_timing.hold_steady_ms = 2_405; // active = 80 + 115 + 2405 = 2600 ms
            let mut long_sched = Tier2StimulusScheduler::new(
                pol,
                Tier2ChallengeMode::OpportunisticPlrStep,
                long_timing,
            )
            .expect("valid single-run scheduler");
            assert_eq!(
                long_sched.begin_run(1_000, SplitPolarity::PosXFirst, 100),
                Ok(StimulusPhase::BaselinePre)
            );
            let mut ft = 1_000u64;
            while ft <= 4_000 {
                let _ = long_sched.observe_frame(ft, 0.3, 0.3, 0.3);
                ft += 200;
            }
            assert_eq!(long_sched.phase(), StimulusPhase::Complete);
            assert_eq!(long_sched.cumulative_active_ms(), 2_600);
            assert_eq!(
                long_sched.begin_run(10_000, SplitPolarity::PosXFirst, 100),
                Err(SafetyRejection::CumulativeExposureExceeded)
            );
        }
    }

    #[test]
    fn plr_trace_analyzer_live_anisocoria_confounds_unstable_baseline_and_static_monte_carlo() {
        // Invalid configs rejected.
        let mut bad_cfg = PlrTraceConfig::default();
        bad_cfg.static_max_drop = bad_cfg.min_constriction_drop;
        assert!(PlrTraceAnalyzer::new(bad_cfg).is_none());

        let bad_nan = PlrTraceConfig {
            max_ambient_lux: f64::NAN,
            ..PlrTraceConfig::default()
        };
        assert!(PlrTraceAnalyzer::new(bad_nan).is_none());

        let bad_min_n = PlrTraceConfig {
            min_clean_post_onset: 2,
            ..PlrTraceConfig::default()
        };
        assert!(PlrTraceAnalyzer::new(bad_min_n).is_none());

        let analyzer = PlrTraceAnalyzer::new(PlrTraceConfig::default()).expect("default valid");
        let onset = 1_000u64;

        // 1. Live 7.5 fps D1 strobe trace with 18% physiological anisocoria + 140 ms blink
        // (left_valid = false + adjacent sample within <= 70 ms excluded).
        let rho0_l = 0.2025; // d0_l = 2 * 7.0 * 0.45 = 6.3 px
        let rho0_r = 0.1369; // d0_r = 2 * 7.0 * 0.37 = 5.18 px (~18% anisocoria)
        let mut live_samples = Vec::new();
        let timestamps = [
            867u64, 1_000, 1_133, 1_267, 1_317, 1_400, 1_533, 1_667, 1_800, 1_933, 2_067, 2_200,
        ];
        for &ts in &timestamps {
            let dt = ts.saturating_sub(onset);
            let frac = if dt <= 200 {
                0.0
            } else {
                0.36 * (1.0 - (-((dt - 200) as f64) / 220.0).exp())
            };
            let (l_val, r_val, corr_l, corr_r) = if ts == 1_267 {
                (false, true, 0.85, 0.85)
            } else if ts == 1_317 {
                (true, true, 0.90, 0.00)
            } else {
                (true, true, frac, frac)
            };
            live_samples.push(make_plr_sample(
                ts,
                [rho0_l * (1.0 - corr_l), rho0_r * (1.0 - corr_r)],
                [7.0, 7.0],
                [140.0, 142.0],
                [0.30, 0.30],
                [l_val, r_val],
            ));
        }
        let live_rep = analyzer.analyze(onset, Some(40.0), &live_samples);
        assert_eq!(live_rep.outcome, PlrOutcome::LiveReflexConsistent);
        assert!(live_rep.bilateral_corr >= 0.90);
        let lat = live_rep.onset_latency_ms.expect("onset latency present");
        assert!((PLR_ONSET_MIN_MS..=PLR_ONSET_MAX_MS).contains(&lat));
        let pk = live_rep.peak_time_ms.expect("peak time present");
        assert!((PLR_PEAK_MIN_MS..=PLR_PEAK_MAX_MS).contains(&pk));

        // Single-frame interior post-onset impulse (> 0.35) is filtered out cleanly.
        let mut with_impulse = live_samples.clone();
        with_impulse[7].left_pupil_area_ratio = rho0_l * 0.10; // spike c_l = 0.90 (> 0.35 off neighbors)
        assert_eq!(
            analyzer.analyze(onset, None, &with_impulse).outcome,
            PlrOutcome::LiveReflexConsistent
        );

        // 2. Hard guards.
        assert_eq!(
            analyzer.analyze(onset, Some(150.0), &live_samples).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient)
        );
        assert_eq!(
            analyzer
                .analyze(onset, Some(f64::NAN), &live_samples)
                .outcome,
            PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient)
        );
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &[]).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples)
        );
        let truncated: Vec<PlrSample> = live_samples
            .iter()
            .copied()
            .filter(|s| s.timestamp_ms <= onset + 800)
            .collect();
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &truncated).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples)
        );

        let mut non_mono = live_samples.clone();
        non_mono[3].timestamp_ms = non_mono[2].timestamp_ms;
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &non_mono).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::NonMonotonicTimestamps)
        );

        // Small baseline pupil (d0 = 4.0 px < 4.5 px).
        let small_samples: Vec<PlrSample> = live_samples
            .iter()
            .map(|&s| PlrSample {
                left_pupil_eff_px: 4.0,
                right_pupil_eff_px: 4.0,
                ..s
            })
            .collect();
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &small_samples).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::SmallBaselinePupilOrMiosis)
        );

        // Dazzle squint (EAR 0.30 -> 0.21, still >= 0.20 open gate, drift 0.09 > 0.04).
        let squint_samples: Vec<PlrSample> = live_samples
            .iter()
            .map(|&s| {
                if s.timestamp_ms > onset + 200 {
                    PlrSample {
                        left_ear: 0.21,
                        right_ear: 0.21,
                        ..s
                    }
                } else {
                    s
                }
            })
            .collect();
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &squint_samples).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::DazzleSquintOrLidDrift)
        );

        // 12% iris radius drift -> IrisRadiusDrift.
        let rdrift_samples: Vec<PlrSample> = live_samples
            .iter()
            .map(|&s| {
                if s.timestamp_ms > onset + 400 {
                    PlrSample {
                        left_iris_radius_px: 7.0 * 1.12,
                        right_iris_radius_px: 7.0 * 1.12,
                        ..s
                    }
                } else {
                    s
                }
            })
            .collect();
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &rdrift_samples).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::IrisRadiusDrift)
        );

        // 12% camera NIR AE drift -> CameraAeDrift.
        let ae_samples: Vec<PlrSample> = live_samples
            .iter()
            .map(|&s| {
                if s.timestamp_ms > onset + 400 {
                    PlrSample {
                        left_iris_reflectance: 140.0 * 0.88,
                        right_iris_reflectance: 142.0 * 0.88,
                        ..s
                    }
                } else {
                    s
                }
            })
            .collect();
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &ae_samples).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::CameraAeDrift)
        );

        // Unstable baseline (|c_e| = 0.14 in baseline t <= onset + 150).
        let mut unstable_base = Vec::new();
        for &(ts, c_val) in &[
            (867u64, -0.14f64),
            (950, 0.0),
            (1_050, 0.14),
            (1_200, 0.0),
            (1_350, 0.01),
            (1_500, 0.01),
            (1_650, 0.01),
            (1_800, 0.01),
            (1_950, 0.01),
            (2_100, 0.01),
        ] {
            unstable_base.push(make_plr_sample(
                ts,
                [rho0_l * (1.0 - c_val), rho0_r * (1.0 - c_val)],
                [7.0, 7.0],
                [140.0, 140.0],
                [0.30, 0.30],
                [true, true],
            ));
        }
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &unstable_base).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::UnstableBaseline)
        );

        // Premature non-physiological step (c = 0.25 at t = onset + 80 with peak A = 0.30),
        // verified for BOTH 3-sample and 2-sample baselines.
        for base_ts in [vec![850u64, 950, 1_080], vec![950u64, 1_080]] {
            let mut premature = Vec::new();
            for ts in base_ts {
                let c_val = if ts == 1_080 { 0.25 } else { 0.0 };
                premature.push(make_plr_sample(
                    ts,
                    [rho0_l * (1.0 - c_val), rho0_r * (1.0 - c_val)],
                    [7.0, 7.0],
                    [140.0, 140.0],
                    [0.30, 0.30],
                    [true, true],
                ));
            }
            for &(ts, c_val) in &[
                (1_200u64, 0.28f64),
                (1_350, 0.29),
                (1_500, 0.30),
                (1_650, 0.30),
                (1_800, 0.30),
                (1_950, 0.30),
                (2_100, 0.30),
            ] {
                premature.push(make_plr_sample(
                    ts,
                    [rho0_l * (1.0 - c_val), rho0_r * (1.0 - c_val)],
                    [7.0, 7.0],
                    [140.0, 140.0],
                    [0.30, 0.30],
                    [true, true],
                ));
            }
            assert_eq!(
                analyzer.analyze(onset, Some(40.0), &premature).outcome,
                PlrOutcome::Abstain(PlrAbstainReason::PrematureNonPhysiologicalStep)
            );
        }

        // Weak / ambiguous constriction (A = 0.08 in [0.05, 0.12)) -> AmbiguousOrLowSnr.
        let mut ambiguous = Vec::new();
        for &(ts, c_val) in &[
            (900u64, 0.0f64),
            (1_050, 0.0),
            (1_250, 0.03),
            (1_400, 0.06),
            (1_600, 0.08),
            (1_800, 0.08),
            (2_000, 0.08),
        ] {
            ambiguous.push(make_plr_sample(
                ts,
                [rho0_l * (1.0 - c_val), rho0_r * (1.0 - c_val)],
                [7.0, 7.0],
                [140.0, 140.0],
                [0.30, 0.30],
                [true, true],
            ));
        }
        assert_eq!(
            analyzer.analyze(onset, Some(40.0), &ambiguous).outcome,
            PlrOutcome::Abstain(PlrAbstainReason::AmbiguousOrLowSnr)
        );

        // Sub-guard 8% AE + radius drift on an invariant static pupil stays StaticNoReflex.
        let sub_guard_static: Vec<PlrSample> = [
            867u64, 1_000, 1_133, 1_267, 1_400, 1_533, 1_667, 1_800, 1_933, 2_067, 2_200,
        ]
        .iter()
        .map(|&ts| {
            let scale = if ts > onset + 300 { 0.92 } else { 1.0 };
            make_plr_sample(
                ts,
                [0.18, 0.18],
                [7.0 * scale, 7.0 * scale],
                [140.0 * scale, 140.0 * scale],
                [0.30, 0.30],
                [true, true],
            )
        })
        .collect();
        assert_eq!(
            analyzer
                .analyze(onset, Some(40.0), &sub_guard_static)
                .outcome,
            PlrOutcome::StaticNoReflex
        );

        // 3. 200 deterministic SplitMix64 noisy static spoof trials (A_true = 0):
        // verify both relative sigma_rho = 0.008 (0.8% on rho_pi^2) and realistic 480p
        // 1.5% relative noise (sigma_rho_rel = 0.015) yield >= 95% StaticNoReflex,
        // 0 PrematureNonPhysiologicalStep, and 0 LiveReflexConsistent.
        let static_ts = [
            867u64, 1_000, 1_133, 1_267, 1_400, 1_533, 1_667, 1_800, 1_933, 2_067, 2_200,
        ];
        for (seed, sigma_rel) in [
            (0x5A01_2026_1228_0001u64, 0.008f64),
            (0x5A01_2026_1228_0002u64, 0.015f64),
        ] {
            let mut rng = SplitMix64::new(seed);
            let mut static_count = 0usize;
            let mut premature_count = 0usize;
            let mut live_count = 0usize;
            for _ in 0..200 {
                let mut trace = Vec::with_capacity(static_ts.len());
                for &ts in &static_ts {
                    let rl = (0.18 * (1.0 + sigma_rel * rng.next_standard_normal())).max(0.05);
                    let rr = (0.18 * (1.0 + sigma_rel * rng.next_standard_normal())).max(0.05);
                    trace.push(make_plr_sample(
                        ts,
                        [rl, rr],
                        [7.0, 7.0],
                        [140.0, 140.0],
                        [0.30, 0.30],
                        [true, true],
                    ));
                }
                match analyzer.analyze(onset, Some(40.0), &trace).outcome {
                    PlrOutcome::StaticNoReflex => static_count += 1,
                    PlrOutcome::Abstain(PlrAbstainReason::PrematureNonPhysiologicalStep) => {
                        premature_count += 1;
                    }
                    PlrOutcome::LiveReflexConsistent => live_count += 1,
                    PlrOutcome::Abstain(_) => {}
                }
            }
            assert!(
                static_count >= 190,
                "sigma_rel={sigma_rel}: expected >= 95% StaticNoReflex, got {static_count}/200"
            );
            assert_eq!(
                premature_count, 0,
                "sigma_rel={sigma_rel}: 0 premature abstentions on static spoofs"
            );
            assert_eq!(
                live_count, 0,
                "sigma_rel={sigma_rel}: 0 false LiveReflexConsistent on static spoofs"
            );
        }
    }

    #[test]
    fn combine_tier2_evidence_exhaustive_truth_table_and_adr0008_log_tags() {
        let clr_variants = [
            CueVerdict::LiveConsistent,
            CueVerdict::DetectedSpoof(Tier2SpoofReason::PlanarOrCylinderClr),
            CueVerdict::DetectedSpoof(Tier2SpoofReason::GlossyMirrorStepClr),
            CueVerdict::Abstain(Tier2AbstainReason::LowSnrOrDarkSkin),
            CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable),
        ];
        let sd_variants = [
            CueVerdict::LiveConsistent,
            CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse),
            CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness),
            CueVerdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported),
            CueVerdict::Abstain(Tier2AbstainReason::SpectacleGlareOnly),
        ];
        let plr_variants = [
            PlrOutcome::LiveReflexConsistent,
            PlrOutcome::StaticNoReflex,
            PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient),
            PlrOutcome::Abstain(PlrAbstainReason::SmallBaselinePupilOrMiosis),
        ];

        for &clr in &clr_variants {
            for &sd in &sd_variants {
                for &plr in &plr_variants {
                    let dec = combine_tier2_evidence(clr, sd, plr);
                    assert_eq!(dec.clr_verdict, clr);
                    assert_eq!(dec.specdiff_verdict, sd);
                    assert_eq!(dec.plr_outcome, plr);

                    let expected_verdict = match (clr, sd) {
                        (CueVerdict::DetectedSpoof(r), _) => Tier2Verdict::DetectedSpoof(r),
                        (
                            CueVerdict::LiveConsistent,
                            CueVerdict::DetectedSpoof(
                                Tier2SpoofReason::SpecDiffNoCornealCompactness,
                            ),
                        ) => Tier2Verdict::DetectedSpoof(
                            Tier2SpoofReason::SpecDiffNoCornealCompactness,
                        ),
                        (CueVerdict::LiveConsistent, _) => Tier2Verdict::LiveConsistent,
                        (CueVerdict::Abstain(_), CueVerdict::DetectedSpoof(r)) => {
                            Tier2Verdict::DetectedSpoof(r)
                        }
                        (CueVerdict::Abstain(_), CueVerdict::LiveConsistent) => {
                            Tier2Verdict::LiveConsistent
                        }
                        (CueVerdict::Abstain(r_clr), CueVerdict::Abstain(r_spec)) => {
                            if r_clr == Tier2AbstainReason::CueUnavailable {
                                Tier2Verdict::Abstain(r_spec)
                            } else {
                                Tier2Verdict::Abstain(r_clr)
                            }
                        }
                    };
                    let expected_cor = matches!(expected_verdict, Tier2Verdict::LiveConsistent)
                        && matches!(plr, PlrOutcome::LiveReflexConsistent);

                    assert_eq!(
                        dec.verdict, expected_verdict,
                        "mismatch for clr={clr:?}, sd={sd:?}, plr={plr:?}"
                    );
                    assert_eq!(dec.plr_corroborated, expected_cor);
                }
            }
        }

        // Explicit pinned assertions on key physical-consistency rules.
        assert_eq!(
            combine_tier2_evidence(
                CueVerdict::LiveConsistent,
                CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse),
                PlrOutcome::StaticNoReflex,
            )
            .verdict,
            Tier2Verdict::LiveConsistent
        );
        assert_eq!(
            combine_tier2_evidence(
                CueVerdict::LiveConsistent,
                CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness),
                PlrOutcome::LiveReflexConsistent,
            )
            .verdict,
            Tier2Verdict::DetectedSpoof(Tier2SpoofReason::SpecDiffNoCornealCompactness)
        );
        assert_eq!(
            combine_tier2_evidence(
                CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable),
                CueVerdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse),
                PlrOutcome::LiveReflexConsistent,
            )
            .verdict,
            Tier2Verdict::DetectedSpoof(Tier2SpoofReason::SpecDiffFlatDiffuse)
        );
        let abstain_both = combine_tier2_evidence(
            CueVerdict::Abstain(Tier2AbstainReason::AmbientTooBright),
            CueVerdict::Abstain(Tier2AbstainReason::BackgroundUnavailable),
            PlrOutcome::LiveReflexConsistent,
        );
        assert_eq!(
            abstain_both.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::AmbientTooBright)
        );
        assert!(!abstain_both.plr_corroborated);

        // Exhaustive ADR-0008 log_tag hygiene check across EVERY variant of all 10 enums.
        let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
        let mut all_tags: Vec<&'static str> = Vec::new();

        for v in [SplitPolarity::PosXFirst, SplitPolarity::NegXFirst] {
            all_tags.push(v.log_tag());
        }
        for v in [
            Tier2ChallengeMode::SplitScreenClr,
            Tier2ChallengeMode::SpecDiffWhite,
            Tier2ChallengeMode::UnifiedClrAndSpecDiff,
            Tier2ChallengeMode::OpportunisticPlrStep,
        ] {
            all_tags.push(v.log_tag());
        }
        let all_safety = [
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
        for v in all_safety {
            all_tags.push(v.log_tag());
        }
        let mut all_aborts = vec![
            Tier2AbortReason::NonMonotonicTimestamp,
            Tier2AbortReason::FrameDropoutTimeout,
            Tier2AbortReason::RollingShutterTear,
            Tier2AbortReason::InsufficientSteadyFrames,
            Tier2AbortReason::CallerAborted,
        ];
        for r in all_safety {
            all_aborts.push(Tier2AbortReason::SafetyBlocked(r));
        }
        for &v in &all_aborts {
            all_tags.push(v.log_tag());
        }
        let all_plr_abstain = [
            PlrAbstainReason::BrightAmbient,
            PlrAbstainReason::SmallBaselinePupilOrMiosis,
            PlrAbstainReason::InsufficientCleanSamples,
            PlrAbstainReason::DazzleSquintOrLidDrift,
            PlrAbstainReason::IrisRadiusDrift,
            PlrAbstainReason::CameraAeDrift,
            PlrAbstainReason::UnstableBaseline,
            PlrAbstainReason::PrematureNonPhysiologicalStep,
            PlrAbstainReason::AmbiguousOrLowSnr,
            PlrAbstainReason::NonMonotonicTimestamps,
        ];
        for v in all_plr_abstain {
            all_tags.push(v.log_tag());
            all_tags.push(PlrOutcome::Abstain(v).log_tag());
        }
        all_tags.push(PlrOutcome::LiveReflexConsistent.log_tag());
        all_tags.push(PlrOutcome::StaticNoReflex.log_tag());

        let all_spoof = [
            Tier2SpoofReason::PlanarOrCylinderClr,
            Tier2SpoofReason::GlossyMirrorStepClr,
            Tier2SpoofReason::SpecDiffFlatDiffuse,
            Tier2SpoofReason::SpecDiffNoCornealCompactness,
        ];
        for v in all_spoof {
            all_tags.push(v.log_tag());
            all_tags.push(CueVerdict::DetectedSpoof(v).log_tag());
            all_tags.push(Tier2Verdict::DetectedSpoof(v).log_tag());
        }

        let mut all_abstain = vec![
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
        for r in all_safety {
            all_abstain.push(Tier2AbstainReason::SafetyDisabledOrBlocked(r));
        }
        for &a in &all_aborts {
            all_abstain.push(Tier2AbstainReason::TimelineAborted(a));
        }
        for &v in &all_abstain {
            all_tags.push(v.log_tag());
            all_tags.push(CueVerdict::Abstain(v).log_tag());
            all_tags.push(Tier2Verdict::Abstain(v).log_tag());
        }
        all_tags.push(CueVerdict::LiveConsistent.log_tag());
        all_tags.push(Tier2Verdict::LiveConsistent.log_tag());

        assert!(!all_tags.is_empty());
        for tag in all_tags {
            assert!(!tag.is_empty(), "empty log_tag encountered");
            assert!(tag.is_ascii(), "non-ASCII log_tag: {tag}");
            assert!(
                !tag.bytes().any(|b| b.is_ascii_whitespace()),
                "whitespace in log_tag: {tag}"
            );
            let lower = tag.to_ascii_lowercase();
            for bad in forbidden {
                assert!(
                    !lower.contains(bad),
                    "ADR-0008 forbidden substring '{bad}' found in log_tag '{tag}'"
                );
            }
        }
    }

    #[test]
    fn default_holds_fit_at_least_two_30fps_frames_across_all_phase_offsets() {
        let pol = enabled_policy();
        for mode in [
            Tier2ChallengeMode::SplitScreenClr,
            Tier2ChallengeMode::SpecDiffWhite,
            Tier2ChallengeMode::UnifiedClrAndSpecDiff,
        ] {
            let timing = StimulusTimingConfig::default_for_mode(mode);
            for start_offset in 0u64..=33 {
                let mut sched =
                    Tier2StimulusScheduler::new(pol, mode, timing).expect("valid scheduler");
                // Keep run_start fixed at 0 and vary only the camera capture phase
                // (`start_offset + floor(i * 1000 / 30)`).
                sched
                    .begin_run(0, SplitPolarity::PosXFirst, 66)
                    .expect("begin run");
                let mut base = 0usize;
                let mut white = 0usize;
                let mut stim_a = 0usize;
                let mut stim_b = 0usize;
                for i in 0u64..45 {
                    let ts = start_offset + (i * 1_000) / 30;
                    match sched.observe_frame(ts, 0.25, 0.25, 0.25) {
                        FramePhaseDisposition::AcceptBaselinePre => base += 1,
                        FramePhaseDisposition::AcceptSteadyWhite => white += 1,
                        FramePhaseDisposition::AcceptSteadyStimulusA => stim_a += 1,
                        FramePhaseDisposition::AcceptSteadyStimulusB => stim_b += 1,
                        FramePhaseDisposition::DiscardTransition
                        | FramePhaseDisposition::AcceptBaselinePost => {}
                        other => {
                            panic!("unexpected disposition {other:?} at offset {start_offset}")
                        }
                    }
                }
                assert!(
                    base >= 1,
                    "mode={mode:?} offset={start_offset}: base={base}"
                );
                match mode {
                    Tier2ChallengeMode::SplitScreenClr => {
                        assert!(
                            stim_a >= 2 && stim_b >= 2,
                            "mode={mode:?} offset={start_offset}: a={stim_a}, b={stim_b}"
                        );
                    }
                    Tier2ChallengeMode::SpecDiffWhite => {
                        assert!(
                            white >= 2,
                            "mode={mode:?} offset={start_offset}: white={white}"
                        );
                    }
                    Tier2ChallengeMode::UnifiedClrAndSpecDiff => {
                        assert!(
                            white >= 2 && stim_a >= 2 && stim_b >= 2,
                            "mode={mode:?} offset={start_offset}: w={white}, a={stim_a}, b={stim_b}"
                        );
                    }
                    Tier2ChallengeMode::OpportunisticPlrStep => unreachable!(),
                }
            }
        }
    }

    #[test]
    fn scheduler_enforces_spatial_pair_limit_policy_updates_and_aborted_finalization() {
        // 1. spatial_light_dark_pairs == 0 rejects split-screen modes while allowing uniform white.
        let mut zero_pairs = enabled_policy();
        zero_pairs.spatial_light_dark_pairs = 0;
        assert_eq!(zero_pairs.validate(), Ok(()));
        for mode in [
            Tier2ChallengeMode::SplitScreenClr,
            Tier2ChallengeMode::UnifiedClrAndSpecDiff,
        ] {
            let timing = StimulusTimingConfig::default_for_mode(mode);
            assert_eq!(
                Tier2StimulusScheduler::new(zero_pairs, mode, timing),
                Err(SafetyRejection::PatternStripeViolation)
            );
        }
        for mode in [
            Tier2ChallengeMode::SpecDiffWhite,
            Tier2ChallengeMode::OpportunisticPlrStep,
        ] {
            let timing = StimulusTimingConfig::default_for_mode(mode);
            assert!(Tier2StimulusScheduler::new(zero_pairs, mode, timing).is_ok());
        }

        // 2. update_policy applies tightened cooldown & retry cap while preserving history.
        let pol = enabled_policy();
        let timing = StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
        let mut sched = Tier2StimulusScheduler::new(pol, Tier2ChallengeMode::SpecDiffWhite, timing)
            .expect("scheduler");
        sched
            .begin_run(1_000, SplitPolarity::PosXFirst, 66)
            .expect("run 1");
        assert_eq!(
            sched.update_policy(pol),
            Err(SafetyRejection::RunAlreadyActive)
        );
        sched.abort(1_400, Tier2AbortReason::CallerAborted);

        let mut tighter_cd = pol;
        tighter_cd.min_cooldown_ms = 10_000;
        sched.update_policy(tighter_cd).expect("update cooldown");
        assert_eq!(
            sched.begin_run(4_500, SplitPolarity::PosXFirst, 66),
            Err(SafetyRejection::CooldownActive)
        );

        let mut zero_retries = pol;
        zero_retries.max_retries_per_session = 0;
        sched.update_policy(zero_retries).expect("update retries");
        assert_eq!(
            sched.begin_run(20_000, SplitPolarity::PosXFirst, 66),
            Err(SafetyRejection::SessionRetryCapReached)
        );

        // 3. finalize_aborted_through charges remaining active exposure and updates cooldown anchor.
        let plr_timing =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::OpportunisticPlrStep);
        let mut plr_sched =
            Tier2StimulusScheduler::new(pol, Tier2ChallengeMode::OpportunisticPlrStep, plr_timing)
                .expect("plr scheduler");
        plr_sched
            .begin_run(1_000, SplitPolarity::PosXFirst, 100)
            .expect("plr begin");
        let _ = plr_sched.observe_frame(1_000, 0.25, 0.25, 0.25);
        assert_eq!(
            plr_sched.observe_frame(1_500, 0.25, 0.25, 0.25),
            FramePhaseDisposition::Aborted(Tier2AbortReason::FrameDropoutTimeout)
        );
        assert_eq!(plr_sched.cumulative_active_ms(), 400);
        plr_sched.finalize_aborted_through(2_297);
        assert_eq!(plr_sched.cumulative_active_ms(), 1_197);
        assert_eq!(
            plr_sched.begin_run(4_600, SplitPolarity::PosXFirst, 100),
            Err(SafetyRejection::CooldownActive)
        );
        assert!(plr_sched
            .begin_run(5_300, SplitPolarity::PosXFirst, 100)
            .is_ok());

        // 4. Updating policy ramp_ms between abort and finalize_aborted_through must
        // preserve the aborted run's original ramp_ms for exposure and flash accounting.
        let mut pol_r50 = pol;
        pol_r50.ramp_ms = 50;
        let sd_timing = StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
        let mut sched_updated =
            Tier2StimulusScheduler::new(pol_r50, Tier2ChallengeMode::SpecDiffWhite, sd_timing)
                .expect("sd updated");
        let mut sched_control =
            Tier2StimulusScheduler::new(pol_r50, Tier2ChallengeMode::SpecDiffWhite, sd_timing)
                .expect("sd control");
        sched_updated
            .begin_run(1_000, SplitPolarity::PosXFirst, 66)
            .expect("begin updated");
        sched_control
            .begin_run(1_000, SplitPolarity::PosXFirst, 66)
            .expect("begin control");
        sched_updated.abort(1_200, Tier2AbortReason::CallerAborted);
        sched_control.abort(1_200, Tier2AbortReason::CallerAborted);
        let mut pol_r33 = pol_r50;
        pol_r33.ramp_ms = 33;
        assert_eq!(sched_updated.update_policy(pol_r33), Ok(()));
        sched_updated.finalize_aborted_through(1_400);
        sched_control.finalize_aborted_through(1_400);
        assert_eq!(
            sched_updated.cumulative_active_ms(),
            sched_control.cumulative_active_ms()
        );
        assert_eq!(sched_updated.cumulative_active_ms(), 285);
        assert_eq!(sched_updated.timing(), sd_timing);
    }

    #[test]
    fn plr_analyzer_enforces_baseline_floor_full_blink_radius_and_true_peak_timing() {
        // 1. min_baseline_pupil_px below 4.5 px must be rejected at construction.
        let mut too_small_cfg = PlrTraceConfig {
            min_baseline_pupil_px: 1.0,
            ..PlrTraceConfig::default()
        };
        assert!(PlrTraceAnalyzer::new(too_small_cfg).is_none());
        too_small_cfg.min_baseline_pupil_px = 4.49;
        assert!(PlrTraceAnalyzer::new(too_small_cfg).is_none());
        too_small_cfg.min_baseline_pupil_px = PLR_MIN_BASELINE_PUPIL_PX;
        assert!(PlrTraceAnalyzer::new(too_small_cfg).is_some());

        let analyzer = PlrTraceAnalyzer::new(PlrTraceConfig::default()).expect("default analyzer");
        let onset = 1_000u64;
        let mk = |ts: u64, c: f64, valid: bool| -> PlrSample {
            let rho = 0.20 * (1.0 - c);
            PlrSample {
                timestamp_ms: ts,
                left_pupil_area_ratio: rho,
                right_pupil_area_ratio: rho,
                left_iris_radius_px: 12.0,
                right_iris_radius_px: 12.0,
                left_iris_reflectance: 100.0,
                right_iris_reflectance: 100.0,
                left_pupil_eff_px: 6.0,
                right_pupil_eff_px: 6.0,
                left_ear: if valid { 0.30 } else { 0.05 },
                right_ear: if valid { 0.30 } else { 0.05 },
                left_valid: valid,
                right_valid: valid,
            }
        };

        // 2. Early out-of-window peak at 300 ms / 400 ms declining to 0.25 / 0.20 at 600-667 ms
        // must report the true peak (not 600/667 ms) and abstain AmbiguousOrLowSnr.
        let early_peak_300 = vec![
            mk(900, 0.0, true),
            mk(950, 0.0, true),
            mk(1_000, 0.0, true),
            mk(1_200, 0.15, true),
            mk(1_300, 0.40, true),
            mk(1_450, 0.32, true),
            mk(1_600, 0.25, true),
            mk(1_800, 0.20, true),
            mk(2_000, 0.15, true),
            mk(2_200, 0.10, true),
        ];
        let expected_c = |c: f64| (0.20 * c) / (0.20 + PLR_CONSTRICTION_EPS);
        let rep300 = analyzer.analyze(onset, Some(50.0), &early_peak_300);
        assert_eq!(
            rep300.outcome,
            PlrOutcome::Abstain(PlrAbstainReason::AmbiguousOrLowSnr)
        );
        assert_eq!(rep300.peak_time_ms, Some(300));
        assert!((rep300.peak_drop_left - expected_c(0.40)).abs() < 1e-9);

        let early_peak_400 = vec![
            mk(900, 0.0, true),
            mk(950, 0.0, true),
            mk(1_000, 0.0, true),
            mk(1_267, 0.20, true),
            mk(1_400, 0.40, true),
            mk(1_533, 0.35, true),
            mk(1_667, 0.20, true),
            mk(1_800, 0.18, true),
            mk(1_933, 0.16, true),
            mk(2_067, 0.14, true),
            mk(2_200, 0.12, true),
        ];
        let rep400 = analyzer.analyze(onset, Some(50.0), &early_peak_400);
        assert_eq!(
            rep400.outcome,
            PlrOutcome::Abstain(PlrAbstainReason::AmbiguousOrLowSnr)
        );
        assert_eq!(rep400.peak_time_ms, Some(400));

        // 3. Multi-frame blink exclusion radius (70 ms): invalid at 1600 ms must exclude
        // BOTH 1633 ms (+33 ms) AND 1666 ms (+66 ms <= 70 ms), retaining 1700 ms (+100 ms).
        let blink_trace = vec![
            mk(900, 0.0, true),
            mk(950, 0.0, true),
            mk(1_000, 0.0, true),
            mk(1_300, 0.12, true),
            mk(1_500, 0.18, true),
            mk(1_600, 0.0, false), // blink
            mk(1_633, 0.50, true), // +33 ms -> excluded
            mk(1_666, 0.48, true), // +66 ms <= 70 ms -> excluded too!
            mk(1_700, 0.22, true), // +100 ms -> kept
            mk(1_800, 0.26, true), // +200 ms -> true clean peak
            mk(2_000, 0.20, true),
            mk(2_200, 0.15, true),
        ];
        let rep_blink = analyzer.analyze(onset, Some(50.0), &blink_trace);
        assert_eq!(rep_blink.outcome, PlrOutcome::LiveReflexConsistent);
        assert_eq!(rep_blink.peak_time_ms, Some(800));
        assert!(
            (rep_blink.peak_drop_left - expected_c(0.26)).abs() < 1e-9,
            "1666 ms blink-adjacent spike must be excluded, got {}",
            rep_blink.peak_drop_left
        );
    }

    #[test]
    fn phase5b_scheduler_relative_tb_anchor_presentation_offset_and_complete_early() {
        let pol = enabled_policy();

        // 1. Relative delta_tb tolerates dark-chin small bot_luma_lin (tb_ratio >> 1.0)
        // while cumulative hold_anchor_luma rejects slow monotonic AE ramp past 3x drift.
        let mut spec_timing =
            StimulusTimingConfig::default_for_mode(Tier2ChallengeMode::SpecDiffWhite);
        spec_timing.hold_steady_ms = 240;
        let mut sched =
            Tier2StimulusScheduler::new(pol, Tier2ChallengeMode::SpecDiffWhite, spec_timing)
                .expect("valid scheduler");
        assert_eq!(
            sched.begin_run(1_000, SplitPolarity::PosXFirst, 66),
            Ok(StimulusPhase::BaselinePre)
        );
        assert_eq!(
            sched.observe_frame(1_010, 0.20, 0.20, 0.20),
            FramePhaseDisposition::AcceptBaselinePre
        );
        // Dark chin: bot = 0.01, top = 0.50 -> tb = 50.0, then top = 0.52 -> tb = 52.0.
        // Absolute |52 - 50| = 2.0 would falsely reject, relative 2 / 52 = 0.0385 <= 0.06 accepts.
        assert_eq!(
            sched.observe_frame(1_225, 0.50, 0.50, 0.01),
            FramePhaseDisposition::AcceptSteadyWhite
        );
        assert_eq!(
            sched.observe_frame(1_255, 0.50, 0.52, 0.01),
            FramePhaseDisposition::AcceptSteadyWhite
        );
        // Slow AE drift on a fresh scheduler with constant tb_ratio = 1.0: 3% per step passes
        // neighbor check (1 - 1/1.03 = 0.0291 <= 0.04) and steps 1..=4 stay within 3 * 0.04 = 0.12
        // of anchor 0.50 (1 - 1/1.03^4 = 0.1115), then step 5 (0.1374 > 0.12) rejects.
        let mut ae_sched =
            Tier2StimulusScheduler::new(pol, Tier2ChallengeMode::SpecDiffWhite, spec_timing)
                .expect("valid ae drift scheduler");
        assert_eq!(
            ae_sched.begin_run(1_000, SplitPolarity::PosXFirst, 66),
            Ok(StimulusPhase::BaselinePre)
        );
        assert_eq!(
            ae_sched.observe_frame(1_010, 0.20, 0.20, 0.20),
            FramePhaseDisposition::AcceptBaselinePre
        );
        assert_eq!(
            ae_sched.observe_frame(1_225, 0.50, 0.50, 0.50),
            FramePhaseDisposition::AcceptSteadyWhite
        );
        let mut face = 0.50_f64;
        for i in 1..=4u64 {
            face *= 1.03;
            assert_eq!(
                ae_sched.observe_frame(1_225 + i * 30, face, face, face),
                FramePhaseDisposition::AcceptSteadyWhite,
                "step {i} must stay below cumulative 3x anchor drift"
            );
        }
        face *= 1.03;
        assert_eq!(
            ae_sched.observe_frame(1_225 + 5 * 30, face, face, face),
            FramePhaseDisposition::RejectRollingShutterTear,
            "step 5 cumulative hold-anchor AE drift > 3x max_steady_luma_drift must reject"
        );
        // complete_early must fail during active hold.
        assert!(!sched.complete_early(1_400));
        assert!(matches!(sched.phase(), StimulusPhase::HoldWhite));

        // 2. UnifiedClrAndSpecDiff records second flash at TransitionToB (b0 + 2*r + 2*hold + r/2)
        // and complete_early succeeds only in RampDown / BaselinePost.
        let uni_mode = Tier2ChallengeMode::UnifiedClrAndSpecDiff;
        let uni_timing = StimulusTimingConfig::default_for_mode(uni_mode);
        let mut uni =
            Tier2StimulusScheduler::new(pol, uni_mode, uni_timing).expect("valid unified");
        let b0 = 66u64;
        let r = pol.ramp_ms;
        let hold = uni_timing.settle_ms + uni_timing.hold_steady_ms;
        let f1_ts = 1_000 + b0 + r / 2;
        let f2_ts = 1_000 + b0 + 2 * r + 2 * hold + r / 2;
        assert!(!uni.complete_early(1_000));
        uni.begin_run(1_000, SplitPolarity::PosXFirst, b0)
            .expect("begin unified");
        assert!(!uni.complete_early(1_010));
        let mut t = 1_000u64;
        while t < f2_ts {
            let _ = uni.observe_frame(t, 0.30, 0.30, 0.30);
            t += 20;
        }
        assert_eq!(uni.flashes_in_rolling_second(f2_ts - 1), 1);
        assert!(f1_ts < f2_ts);
        // Advance into TransitionToB flash midpoint and then RampDown.
        let _ = uni.observe_frame(f2_ts, 0.30, 0.30, 0.30);
        assert_eq!(uni.flashes_in_rolling_second(f2_ts), 2);
        let ramp_down_ts = 1_000 + b0 + 3 * r + 3 * hold + 5;
        let mut rt = f2_ts + 20;
        while rt < ramp_down_ts {
            let _ = uni.observe_frame(rt, 0.30, 0.30, 0.30);
            rt += 20;
        }
        let _ = uni.observe_frame(ramp_down_ts, 0.30, 0.30, 0.30);
        assert_eq!(uni.phase(), StimulusPhase::RampDown);
        assert!(uni.complete_early(ramp_down_ts + 5));
        assert_eq!(uni.phase(), StimulusPhase::Complete);
        assert!(!uni.complete_early(ramp_down_ts + 10));

        // 3. Presentation-feedback delay offset: excessive delay aborts, jitter reversal aborts,
        // and cooldown anchor uses raw timestamp.
        let mut p_sched =
            Tier2StimulusScheduler::new(pol, Tier2ChallengeMode::SpecDiffWhite, spec_timing)
                .expect("valid scheduler");
        p_sched
            .begin_run(2_000, SplitPolarity::PosXFirst, 66)
            .expect("begin run");
        assert_eq!(
            p_sched.observe_frame_with_presentation_offset(2_040, 10, 0.20, 0.20, 0.20),
            FramePhaseDisposition::AcceptBaselinePre
        );
        // Raw ts advances to 2060 (+20), but delay jumps to 40 -> effective_dt drops 30 -> 20.
        assert_eq!(
            p_sched.observe_frame_with_presentation_offset(2_060, 40, 0.20, 0.20, 0.20),
            FramePhaseDisposition::Aborted(Tier2AbortReason::NonMonotonicTimestamp)
        );
        // Cooldown anchored at raw 2060, not effective 2020.
        assert_eq!(
            p_sched.begin_run(
                2_060 + pol.min_cooldown_ms - 1,
                SplitPolarity::PosXFirst,
                66
            ),
            Err(SafetyRejection::CooldownActive)
        );

        let mut d_sched =
            Tier2StimulusScheduler::new(pol, Tier2ChallengeMode::SpecDiffWhite, spec_timing)
                .expect("valid scheduler");
        d_sched
            .begin_run(3_000, SplitPolarity::PosXFirst, 66)
            .expect("begin run");
        assert_eq!(
            d_sched.observe_frame_with_presentation_offset(
                3_040,
                TIER2_MAX_PRESENTATION_DELAY_MS + 1,
                0.20,
                0.20,
                0.20
            ),
            FramePhaseDisposition::Aborted(Tier2AbortReason::FrameDropoutTimeout)
        );
    }

    #[test]
    fn phase5b_plr_baseline_min2_lux_known_two_pass_filter_and_combine_abstain() {
        let analyzer = PlrTraceAnalyzer::new(PlrTraceConfig::default()).expect("default analyzer");
        let onset = 1_000u64;
        let mk = |ts: u64, c: f64| -> PlrSample {
            let rho = 0.20 * (1.0 - c);
            PlrSample {
                timestamp_ms: ts,
                left_pupil_area_ratio: rho,
                right_pupil_area_ratio: rho,
                left_iris_radius_px: 12.0,
                right_iris_radius_px: 12.0,
                left_iris_reflectance: 100.0,
                right_iris_reflectance: 100.0,
                left_pupil_eff_px: 6.0,
                right_pupil_eff_px: 6.0,
                left_ear: 0.30,
                right_ear: 0.30,
                left_valid: true,
                right_valid: true,
            }
        };

        // 1. ambient_lux_known populated accurately on all early returns.
        let r_bright = analyzer.analyze(onset, Some(250.0), &[]);
        assert_eq!(
            r_bright.outcome,
            PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient)
        );
        assert!(r_bright.ambient_lux_known);
        let r_empty = analyzer.analyze(onset, None, &[]);
        assert!(!r_empty.ambient_lux_known);
        let r_nonmono = analyzer.analyze(onset, Some(40.0), &[mk(1_000, 0.0), mk(999, 0.0)]);
        assert_eq!(
            r_nonmono.outcome,
            PlrOutcome::Abstain(PlrAbstainReason::NonMonotonicTimestamps)
        );
        assert!(r_nonmono.ambient_lux_known);

        // 2. Single-frame baseline rejected (baseline.len() < 2).
        let one_base = vec![
            mk(1_000, 0.0),
            mk(1_250, 0.12),
            mk(1_500, 0.20),
            mk(1_800, 0.28),
            mk(2_000, 0.22),
            mk(2_150, 0.18),
        ];
        let r_one_base = analyzer.analyze(onset, None, &one_base);
        assert_eq!(
            r_one_base.outcome,
            PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples)
        );
        assert!(!r_one_base.ambient_lux_known);

        // 3. Pass 1 drops endpoint spike at k=0 and k=last; post-filter coverage re-check rejects
        // when dropping k=0 leaves first_post_t > onset_max (1450 ms).
        let endpoint_cov_break = vec![
            mk(900, 0.0),
            mk(1_000, 0.0),
            mk(1_250, 0.85), // endpoint spike k=0 -> dropped, leaving 1500 > 1450!
            mk(1_500, 0.18),
            mk(1_800, 0.26),
            mk(2_000, 0.20),
            mk(2_200, 0.15),
        ];
        let r_ep_cov = analyzer.analyze(onset, Some(40.0), &endpoint_cov_break);
        assert_eq!(
            r_ep_cov.outcome,
            PlrOutcome::Abstain(PlrAbstainReason::InsufficientCleanSamples)
        );
        assert!(r_ep_cov.ambient_lux_known);

        // Endpoint spike at k=last dropped cleanly without poisoning k=last-1.
        let endpoint_last_spike = vec![
            mk(900, 0.0),
            mk(1_000, 0.0),
            mk(1_250, 0.10),
            mk(1_500, 0.20),
            mk(1_800, 0.26),
            mk(2_000, 0.20),
            mk(2_100, 0.16),
            mk(2_200, 0.90), // endpoint spike k=last -> dropped
        ];
        let r_ep_last = analyzer.analyze(onset, Some(40.0), &endpoint_last_spike);
        assert_eq!(r_ep_last.outcome, PlrOutcome::LiveReflexConsistent);
        assert!(r_ep_last.ambient_lux_known);
        assert_eq!(r_ep_last.peak_time_ms, Some(800));

        // 4. Large interior spike at k=1 (c=0.90) MUST drop k=1 without dropping clean k=0
        // (Pass 1) or contaminating clean neighbor k=2 (Pass 2 median3); dropping k=2 would
        // leave only 4 < 5 clean post-onset frames and spuriously abstain.
        let interior_k1_spike = vec![
            mk(900, 0.0),
            mk(1_000, 0.0),
            mk(1_250, 0.10), // clean k=0, must survive (onset = 250 ms)
            mk(1_380, 0.90), // large interior spike k=1 -> dropped in Pass 2
            mk(1_500, 0.20), // clean k=2, must survive median3 (5 clean post samples total)
            mk(1_800, 0.26),
            mk(2_000, 0.20),
            mk(2_150, 0.16),
        ];
        let r_k1 = analyzer.analyze(onset, Some(40.0), &interior_k1_spike);
        assert_eq!(r_k1.outcome, PlrOutcome::LiveReflexConsistent);
        assert_eq!(r_k1.onset_latency_ms, Some(250));
        assert_eq!(r_k1.peak_time_ms, Some(800));

        // 5. combine_tier2_evidence propagates SpecDiff abstain reason when C_LR is CueUnavailable.
        let propagated = combine_tier2_evidence(
            CueVerdict::Abstain(Tier2AbstainReason::CueUnavailable),
            CueVerdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported),
            PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient),
        );
        assert_eq!(
            propagated.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported)
        );
        let preserved = combine_tier2_evidence(
            CueVerdict::Abstain(Tier2AbstainReason::AmbientTooBright),
            CueVerdict::Abstain(Tier2AbstainReason::DirectionalAmbientUnsupported),
            PlrOutcome::Abstain(PlrAbstainReason::BrightAmbient),
        );
        assert_eq!(
            preserved.verdict,
            Tier2Verdict::Abstain(Tier2AbstainReason::AmbientTooBright)
        );
    }
}

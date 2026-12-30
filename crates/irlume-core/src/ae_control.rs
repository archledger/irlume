// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Deterministic log-exposure Smith-predictor auto-exposure controller and
//! Hasinoff noise-optimal `(exposure, gain)` split (`Module 4A-4`).
//!
//! Pure deterministic `f64` math with zero `unsafe`, zero third-party crates,
//! zero RNG, and zero `subtle` coupling (`ADR-0049`).
//!
//! Provides:
//! - [`LogExposureSmithAe`]: damped discrete Smith predictor
//!   (`lambda in [0.45, 0.65]`, Schur-stable under `+-1`-frame UVC lag
//!   mismatch) operating over post-quantization actual log-exposure
//!   `v_act = ln(t_act * g_act)`, with exact in-flight censored
//!   saturation/dark-crush recovery, active-actuator quantization deadband,
//!   flip-damped [`AeStatus::ConvergedQuantized`] latch and scene-change
//!   unlock, Hasinoff noise-optimal `(t, g)` split with motion-blur cap and
//!   bright-scene-safe 50/60 Hz anti-banding, and 2-step cumulative-`dv`
//!   [`AeStatus::ManualExposureIgnored`] detection.

/// Maximum UVC pipeline dead time tracked by the Smith ring buffer (frames).
pub const AE_MAX_DEAD_TIME_FRAMES: usize = 4;

/// Radiance floor added before taking natural logarithms (`y = ln(L + 1e-4)`).
const LUMA_LOG_EPS: f64 = 1e-4;

/// Minimum log-exposure step (Nepers, ~0.5 EV) required to arm an optical
/// exposure-response probe for [`AeStatus::ManualExposureIgnored`].
const PROBE_MIN_STEP_NP: f64 = 0.35;

/// Minimum observed brightness change (Nepers) over `AE_MAX_DEAD_TIME_FRAMES`
/// frames expected from a responsive sensor after a probe step.
const PROBE_MIN_DY_NP: f64 = 0.03;

/// Minimum empirical plant gain `dy_obs / dv_cum` for a responsive sensor.
const PROBE_MIN_KP: f64 = 0.05;

/// Minimum exposure floor (seconds) for the motion-blur ceiling clamp.
const MOTION_BLUR_FLOOR_SEC: f64 = 0.002;

/// Schur-stable lower bound on damped Smith gain `lambda` and sign-flip damped gain.
const LAMBDA_MIN: f64 = 0.45;

/// Schur-stable upper bound on effective damped Smith gain `lambda_eff`
/// under `+-1`-frame dead-time mismatch (strictly below the `0.70` instability
/// boundary).
const LAMBDA_MAX: f64 = 0.65;

/// Panic-free scalar clamp returning `val` bounded into `[lo, hi]`.
#[inline]
fn clamp_safe(val: f64, lo: f64, hi: f64) -> f64 {
    let low = lo.min(hi);
    let high = lo.max(hi);
    val.max(low).min(high)
}

/// Largest hardware tick `lo + k * step <= val` clamped to `[lo, hi]`.
#[inline]
fn floor_tick(val: f64, lo: f64, hi: f64, step: f64) -> f64 {
    let v = clamp_safe(val, lo, hi);
    let k = ((v - lo) / step + 1e-12).floor().max(0.0);
    clamp_safe(lo + k * step, lo, hi)
}

/// Smallest hardware tick `lo + k * step >= val` within `[lo, hi]`, falling
/// back to the largest valid tick `<= hi` if `ceil` exceeds `hi`.
#[inline]
fn ceil_tick(val: f64, lo: f64, hi: f64, step: f64) -> f64 {
    let v = clamp_safe(val, lo, hi);
    let k = ((v - lo) / step - 1e-12).ceil().max(0.0);
    let cand = lo + k * step;
    if cand <= hi + 1e-12 {
        clamp_safe(cand, lo, hi)
    } else {
        floor_tick(hi, lo, hi, step)
    }
}

/// Nearest hardware tick `lo + k * step` within `[lo, hi]`, falling back to
/// the largest valid tick `<= hi` when rounding crosses `hi`.
#[inline]
fn quantize_nearest(val: f64, lo: f64, hi: f64, step: f64) -> f64 {
    let v = clamp_safe(val, lo, hi);
    let k = ((v - lo) / step).round().max(0.0);
    let cand = lo + k * step;
    if cand <= hi + 1e-12 {
        clamp_safe(cand, lo, hi)
    } else {
        floor_tick(hi, lo, hi, step)
    }
}

/// Mains flicker anti-banding mode for visible-light RGB streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AntiBanding {
    /// Disabled (mandatory for narrowband 850 nm IR streams).
    Off,
    /// 50 Hz mains -> 100 Hz flicker period (`10.0 ms`).
    Hz50,
    /// 60 Hz mains -> 120 Hz flicker period (`8.333... ms`).
    Hz60,
}

/// Hardware exposure and linear analog gain limits for a sensor stream.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SensorExposureLimits {
    /// Minimum exposure time in seconds (`> 0.0`).
    pub t_min_sec: f64,
    /// Maximum exposure time in seconds (`>= t_min_sec`).
    pub t_max_sec: f64,
    /// Exposure quantization step in seconds (`> 0.0`).
    pub t_step_sec: f64,
    /// Frame period ceiling in seconds (`>= t_min_sec`).
    pub t_frame_sec: f64,
    /// Minimum linear analog gain (`>= 1.0`).
    pub g_min_linear: f64,
    /// Maximum linear analog gain (`>= g_min_linear`).
    pub g_max_linear: f64,
    /// Linear analog gain quantization step (`> 0.0`).
    pub g_step_linear: f64,
    /// Anti-banding snap mode (`Off` for narrowband 850 nm IR).
    pub anti_banding: AntiBanding,
}

impl SensorExposureLimits {
    /// Returns `true` when all hardware bounds and steps are finite and well-ordered.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.t_min_sec.is_finite()
            && self.t_max_sec.is_finite()
            && self.t_step_sec.is_finite()
            && self.t_frame_sec.is_finite()
            && self.g_min_linear.is_finite()
            && self.g_max_linear.is_finite()
            && self.g_step_linear.is_finite()
            && self.t_min_sec > 0.0
            && self.t_max_sec >= self.t_min_sec
            && self.t_step_sec > 0.0
            && self.t_frame_sec >= self.t_min_sec
            && self.g_min_linear >= 1.0
            && self.g_max_linear >= self.g_min_linear
            && self.g_step_linear > 0.0
    }
}

/// Configuration for [`LogExposureSmithAe`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AeControllerConfig {
    /// Target linearized ROI median radiance `L*` in `(0.01, 0.90)`.
    pub target_linear_luma: f64,
    /// Damped Smith-predictor gain `lambda in [0.45, 0.65]` (Schur-stable for `+-1` lag mismatch).
    pub lambda: f64,
    /// Modeled pipeline dead time `d_hat in 1..=3` frames.
    pub modeled_lag_frames: usize,
    /// Log-exposure deadband in Nepers (`>= 0.0`, default `0.08`).
    pub deadband_np: f64,
    /// Maximum single-step log-exposure change in Nepers (`> 0.0`, default `1.4`).
    pub max_step_np: f64,
    /// Surprise-ratio boost factor (`>= 1.0`, default `1.3`, capped at `lambda_eff <= 0.65`).
    pub surprise_boost: f64,
    /// Maximum tolerated motion blur in pixels (`> 0.0`, default `1.5`).
    pub max_blur_px: f64,
    /// Hardware actuator limits and anti-banding configuration.
    pub limits: SensorExposureLimits,
}

impl AeControllerConfig {
    /// Returns `true` when all parameters lie inside the Schur-stable and physical envelope.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.target_linear_luma.is_finite()
            && self.target_linear_luma > 0.01
            && self.target_linear_luma < 0.90
            && self.lambda.is_finite()
            && (LAMBDA_MIN..=LAMBDA_MAX).contains(&self.lambda)
            && (1..=3).contains(&self.modeled_lag_frames)
            && self.modeled_lag_frames < AE_MAX_DEAD_TIME_FRAMES
            && self.deadband_np.is_finite()
            && self.deadband_np >= 0.0
            && self.max_step_np.is_finite()
            && self.max_step_np > 0.0
            && self.surprise_boost.is_finite()
            && self.surprise_boost >= 1.0
            && self.max_blur_px.is_finite()
            && self.max_blur_px > 0.0
            && self.limits.is_valid()
    }
}

/// Operating status reported on every [`LogExposureSmithAe::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeStatus {
    /// Settled inside the configured `deadband_np` with zero in-flight command delta.
    SettledDeadband,
    /// Settled on the nearest hardware quantization tick or actuator rail.
    ConvergedQuantized,
    /// Actively converging toward target radiance.
    Tracking,
    /// Backing off exposure from censored high-side saturation (`saturated_frac > 0.15`).
    CensoredSaturationBackoff,
    /// Boosting exposure out of censored black-pedestal crush (`dark_crushed_frac > 0.50`).
    CensoredDarkBoost,
    /// Latched fallback after two consecutive commanded steps had no optical effect.
    ManualExposureIgnored,
    /// Rejected non-finite or out-of-range measurement without mutating state.
    InvalidMeasurement,
}

impl AeStatus {
    /// Compact `ADR-0008`-clean telemetry tag for shadow logging.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::SettledDeadband => "settled",
            Self::ConvergedQuantized => "q_conv",
            Self::Tracking => "track",
            Self::CensoredSaturationBackoff => "sat_back",
            Self::CensoredDarkBoost => "dark_up",
            Self::ManualExposureIgnored => "hw_ign",
            Self::InvalidMeasurement => "invalid",
        }
    }
}

/// Per-frame radiometric observation fed into [`LogExposureSmithAe::step`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AeMeasurement {
    /// Linearized face-ROI median radiance in `[0.0, 1.0]`.
    pub roi_linear_median: f64,
    /// Fraction of face-ROI pixels at sensor saturation ceiling in `[0.0, 1.0]`.
    pub saturated_frac: f64,
    /// Fraction of face-ROI pixels at black pedestal in `[0.0, 1.0]`.
    pub dark_crushed_frac: f64,
    /// Optional face speed in pixels/sec from [`crate::tracking::KalmanStrobeTracker`].
    pub face_speed_px_per_sec: Option<f64>,
}

/// Post-quantization command and diagnostics emitted by [`LogExposureSmithAe::step`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AeCommand {
    /// Quantized exposure time in seconds.
    pub exposure_sec: f64,
    /// Quantized linear analog gain.
    pub gain_linear: f64,
    /// Realized log-exposure `ln(exposure_sec * gain_linear)`.
    pub log_exposure_actual: f64,
    /// Smith-predicted log-exposure error in Nepers.
    pub predicted_error_np: f64,
    /// Empirical plant gain estimate `K_p` in `[0.25, 4.0]` when verified on a probe step.
    pub empirical_kp_est: Option<f64>,
    /// Controller status for this frame.
    pub status: AeStatus,
}

/// Active optical exposure-response probe watch state.
#[derive(Clone, Copy, Debug, PartialEq)]
struct PendingAeProbe {
    y_start: f64,
    v_delayed_start: f64,
    frames_elapsed: usize,
    max_abs_dy: f64,
    rb_t_start: Option<f64>,
    rb_exposure_moved: bool,
}

/// Deterministic damped log-exposure Smith-predictor AE controller.
///
/// Tracks post-quantization actual log-exposure `v_act = ln(t_act * g_act)` in
/// a fixed ring buffer of depth [`AE_MAX_DEAD_TIME_FRAMES`] + 1, performs
/// Hasinoff noise-optimal `(t, g)` allocation with bracketing tick selection,
/// suppresses quantization 2-cycles via active-actuator deadband and
/// flip-damped latch/unlock, and latches [`AeStatus::ManualExposureIgnored`]
/// when two consecutive probe steps produce no optical brightness response.
#[derive(Clone, Debug, PartialEq)]
pub struct LogExposureSmithAe {
    cfg: AeControllerConfig,
    /// Most-recent-first ring buffer: index `0` holds `v_{k-1}^act`,
    /// index `d_hat - 1` holds `v_{k - d_hat}^act`.
    v_act_ring: [f64; AE_MAX_DEAD_TIME_FRAMES + 1],
    last_t_act: f64,
    last_g_act: f64,
    ema_abs_err: f64,
    surprise_cooldown: usize,
    last_nonzero_dv: f64,
    flip_count: u8,
    locked_quant: bool,
    pending_probe: Option<PendingAeProbe>,
    last_readback_t: Option<f64>,
    consecutive_ignored_steps: u8,
    manual_ignored_latched: bool,
    last_kp_est: Option<f64>,
}

impl LogExposureSmithAe {
    /// Validates `cfg` (`lambda in [0.45, 0.65]`, `modeled_lag_frames in 1..=3`,
    /// `target_linear_luma in (0.01, 0.90)`, `deadband_np >= 0.0`,
    /// `max_step_np > 0.0`, `surprise_boost >= 1.0`, `max_blur_px > 0.0`,
    /// `g_min_linear >= 1.0`, finite positive sensor bounds/steps) and initial
    /// `(init_t_sec, init_g_linear)`.
    ///
    /// Returns `None` if any configuration parameter or initial actuator value
    /// is non-finite or outside its valid envelope.
    #[must_use]
    pub fn new(cfg: AeControllerConfig, init_t_sec: f64, init_g_linear: f64) -> Option<Self> {
        if !cfg.is_valid() {
            return None;
        }
        let (t0, g0, v0) = Self::validate_initial(cfg.limits, init_t_sec, init_g_linear)?;
        Some(Self {
            cfg,
            v_act_ring: [v0; AE_MAX_DEAD_TIME_FRAMES + 1],
            last_t_act: t0,
            last_g_act: g0,
            ema_abs_err: 0.0,
            surprise_cooldown: 0,
            last_nonzero_dv: 0.0,
            flip_count: 0,
            locked_quant: false,
            pending_probe: None,
            last_readback_t: None,
            consecutive_ignored_steps: 0,
            manual_ignored_latched: false,
            last_kp_est: None,
        })
    }

    /// Resets controller state and Smith ring buffer to `(init_t_sec, init_g_linear)`.
    ///
    /// Returns `false` without mutating state if `(init_t_sec, init_g_linear)`
    /// is non-finite or outside positive physical bounds (`init_t_sec <= 0.0` or
    /// `init_g_linear < g_min_linear`).
    pub fn reset(&mut self, init_t_sec: f64, init_g_linear: f64) -> bool {
        let Some((t0, g0, v0)) = Self::validate_initial(self.cfg.limits, init_t_sec, init_g_linear)
        else {
            return false;
        };
        self.v_act_ring = [v0; AE_MAX_DEAD_TIME_FRAMES + 1];
        self.last_t_act = t0;
        self.last_g_act = g0;
        self.ema_abs_err = 0.0;
        self.surprise_cooldown = 0;
        self.last_nonzero_dv = 0.0;
        self.flip_count = 0;
        self.locked_quant = false;
        self.pending_probe = None;
        self.last_readback_t = None;
        self.consecutive_ignored_steps = 0;
        self.manual_ignored_latched = false;
        self.last_kp_est = None;
        true
    }

    /// Validates and clamps initial `(t, g)` into hardware bounds, returning
    /// `(t0, g0, ln(t0 * g0))`.
    fn validate_initial(
        limits: SensorExposureLimits,
        init_t_sec: f64,
        init_g_linear: f64,
    ) -> Option<(f64, f64, f64)> {
        if !init_t_sec.is_finite()
            || init_t_sec <= 0.0
            || !init_g_linear.is_finite()
            || init_g_linear < limits.g_min_linear
        {
            return None;
        }
        let t_hi = limits.t_max_sec.min(limits.t_frame_sec);
        let t0 = clamp_safe(init_t_sec, limits.t_min_sec, t_hi);
        let g0 = clamp_safe(init_g_linear, limits.g_min_linear, limits.g_max_linear);
        let v0 = (t0 * g0).ln();
        if !v0.is_finite() {
            return None;
        }
        Some((t0, g0, v0))
    }

    /// Re-splits the held `(last_t_act, last_g_act)` only when the current
    /// motion cap forces a shorter exposure (`last_t_act > t_cap`) or when a
    /// relaxed cap permits trading elevated gain (`last_g_act > g_min_linear`)
    /// for a strictly longer exposure. Preserving an already valid actuator
    /// pair keeps deadband and latch holds idempotent under quantized
    /// anti-banding ticks.
    fn resplit_held_actuator(
        &self,
        v_prev: f64,
        t_cap: f64,
        limits: SensorExposureLimits,
    ) -> (f64, f64, f64) {
        if self.last_t_act > t_cap + 1e-12 {
            Self::split_and_quantize(v_prev, t_cap, limits)
        } else if self.last_g_act > limits.g_min_linear + 1e-12 {
            let cand = Self::split_and_quantize(v_prev, t_cap, limits);
            if cand.0 > self.last_t_act + 1e-12 {
                cand
            } else {
                (self.last_t_act, self.last_g_act, v_prev)
            }
        } else {
            (self.last_t_act, self.last_g_act, v_prev)
        }
    }

    /// Pushes the post-quantization realized `v_act` into the most-recent-first ring.
    #[inline]
    fn push_ring(&mut self, v_act: f64) {
        self.v_act_ring.copy_within(0..AE_MAX_DEAD_TIME_FRAMES, 1);
        self.v_act_ring[0] = v_act;
    }

    /// Performs Hasinoff noise-optimal `(t, g)` split with bright-scene-safe
    /// anti-banding and bracketing `floor_tick` / `ceil_tick` quantization.
    fn split_and_quantize(v_req: f64, t_cap: f64, limits: SensorExposureLimits) -> (f64, f64, f64) {
        let e_min = limits.t_min_sec * limits.g_min_linear;
        let e_max = t_cap * limits.g_max_linear;
        let e_star = clamp_safe(v_req.exp(), e_min, e_max);

        let t_ideal = clamp_safe(e_star / limits.g_min_linear, limits.t_min_sec, t_cap);

        let band_period = match limits.anti_banding {
            AntiBanding::Off => None,
            AntiBanding::Hz50 => Some(1.0 / 100.0),
            AntiBanding::Hz60 => Some(1.0 / 120.0),
        };

        let (t_snapped, antibanding_applied) = match band_period {
            Some(t_band) if t_ideal >= t_band => {
                let n = (t_ideal / t_band + 1e-12).floor().max(1.0);
                let t_b = (n * t_band).min(t_cap);
                if t_b >= limits.t_min_sec && t_b <= t_cap {
                    (t_b, true)
                } else {
                    (t_ideal, false)
                }
            }
            _ => (t_ideal, false),
        };

        let eval_candidate = |t_c: f64| -> (f64, f64, f64, f64) {
            let g_raw = clamp_safe(e_star / t_c, limits.g_min_linear, limits.g_max_linear);
            let g_c = quantize_nearest(
                g_raw,
                limits.g_min_linear,
                limits.g_max_linear,
                limits.g_step_linear,
            );
            let v_c = (t_c * g_c).ln();
            let err_c = (v_c - v_req).abs();
            (t_c, g_c, v_c, err_c)
        };

        if antibanding_applied {
            let t_c = quantize_nearest(t_snapped, limits.t_min_sec, t_cap, limits.t_step_sec);
            let (t_act, g_act, v_act, _) = eval_candidate(t_c);
            return (t_act, g_act, v_act);
        }

        let t_lo = floor_tick(t_snapped, limits.t_min_sec, t_cap, limits.t_step_sec);
        let t_hi = ceil_tick(t_snapped, limits.t_min_sec, t_cap, limits.t_step_sec);

        let cand_lo = eval_candidate(t_lo);
        let cand_hi = eval_candidate(t_hi);

        // Minimize |ln(t_c * g(t_c)) - v_req|; break ties within 1e-6 toward
        // larger exposure time `t_hi` per Hasinoff noise optimality.
        if cand_hi.3 <= cand_lo.3 + 1e-6 {
            (cand_hi.0, cand_hi.1, cand_hi.2)
        } else {
            (cand_lo.0, cand_lo.1, cand_lo.2)
        }
    }

    /// Returns the current exponential moving average of `|e_k|` (Nepers).
    #[must_use]
    pub fn ema_abs_err(&self) -> f64 {
        self.ema_abs_err
    }

    /// Updates the cumulative-`dv` optical response probe for
    /// [`AeStatus::ManualExposureIgnored`].
    fn update_probe(
        &mut self,
        y_k: f64,
        v_delayed: f64,
        is_censored: bool,
        applied_readback_t: Option<f64>,
    ) {
        if is_censored {
            self.pending_probe = None;
            return;
        }
        let Some(mut probe) = self.pending_probe else {
            return;
        };

        probe.frames_elapsed = probe.frames_elapsed.saturating_add(1);
        let dy_obs = y_k - probe.y_start;
        probe.max_abs_dy = probe.max_abs_dy.max(dy_obs.abs());
        let dv_cum = v_delayed - probe.v_delayed_start;
        if let Some(t_rb) = applied_readback_t {
            match probe.rb_t_start {
                Some(t0) if (t_rb / t0).ln().abs() >= 0.05 => probe.rb_exposure_moved = true,
                None => probe.rb_t_start = Some(t_rb),
                _ => {}
            }
        }

        if dv_cum.abs() >= PROBE_MIN_STEP_NP {
            let kp = dy_obs / dv_cum;
            if kp.is_finite() && kp >= PROBE_MIN_KP && probe.max_abs_dy >= PROBE_MIN_DY_NP {
                self.last_kp_est = Some(clamp_safe(kp, 0.25, 4.0));
                self.consecutive_ignored_steps = 0;
                self.pending_probe = None;
                return;
            }
            if probe.frames_elapsed >= AE_MAX_DEAD_TIME_FRAMES {
                if probe.rb_exposure_moved {
                    self.consecutive_ignored_steps = 0;
                    self.pending_probe = None;
                    return;
                }
                self.consecutive_ignored_steps = self.consecutive_ignored_steps.saturating_add(1);
                self.pending_probe = None;
                if self.consecutive_ignored_steps >= 2 {
                    self.manual_ignored_latched = true;
                }
                return;
            }
            self.pending_probe = Some(probe);
            return;
        }

        if probe.frames_elapsed >= AE_MAX_DEAD_TIME_FRAMES {
            // Subsequent command reversal cancelled the net step below PROBE_MIN_STEP_NP;
            // do not charge it as an ignored exposure step.
            self.pending_probe = None;
        } else {
            self.pending_probe = Some(probe);
        }
    }

    /// Executes one deterministic control step, returning the post-quantization
    /// `(exposure_sec, gain_linear)` command and updating internal Smith ring
    /// and [`AeStatus::ManualExposureIgnored`] probe state.
    ///
    /// Invalid or non-finite measurements return [`AeStatus::InvalidMeasurement`]
    /// while leaving internal controller state untouched.
    #[must_use]
    pub fn step(&mut self, meas: AeMeasurement) -> AeCommand {
        self.step_with_readback(meas, None)
    }

    /// Executes one deterministic control step with an optional hardware
    /// `(exposure_sec, gain_linear)` readback observed on the current frame.
    ///
    /// When `applied_readback` confirms exposure moved by at least `0.05`
    /// Nepers relative to the pre-probe command (even if gain did not move or
    /// the scene shifted concurrently), [`AeStatus::ManualExposureIgnored`] is
    /// not falsely latched. Invalid or non-finite measurements return
    /// [`AeStatus::InvalidMeasurement`] while leaving controller state
    /// untouched.
    #[must_use]
    pub fn step_with_readback(
        &mut self,
        meas: AeMeasurement,
        applied_readback: Option<(f64, f64)>,
    ) -> AeCommand {
        let speed_valid = match meas.face_speed_px_per_sec {
            Some(v) => v.is_finite() && v >= 0.0,
            None => true,
        };
        if !meas.roi_linear_median.is_finite()
            || !(0.0..=1.0).contains(&meas.roi_linear_median)
            || !meas.saturated_frac.is_finite()
            || !(0.0..=1.0).contains(&meas.saturated_frac)
            || !meas.dark_crushed_frac.is_finite()
            || !(0.0..=1.0).contains(&meas.dark_crushed_frac)
            || !speed_valid
        {
            return AeCommand {
                exposure_sec: self.last_t_act,
                gain_linear: self.last_g_act,
                log_exposure_actual: self.v_act_ring[0],
                predicted_error_np: 0.0,
                empirical_kp_est: self.last_kp_est,
                status: AeStatus::InvalidMeasurement,
            };
        }

        let y_star = (self.cfg.target_linear_luma + LUMA_LOG_EPS).ln();
        let y_k = (meas.roi_linear_median + LUMA_LOG_EPS).ln();
        let v_prev = self.v_act_ring[0];
        let v_delayed = self.v_act_ring[self.cfg.modeled_lag_frames - 1];
        let delta_flight = v_prev - v_delayed;
        let e_raw = y_star - y_k;
        let e_k = y_star - (y_k + delta_flight);

        if self.manual_ignored_latched {
            self.push_ring(v_prev);
            return AeCommand {
                exposure_sec: self.last_t_act,
                gain_linear: self.last_g_act,
                log_exposure_actual: v_prev,
                predicted_error_np: e_k,
                empirical_kp_est: self.last_kp_est,
                status: AeStatus::ManualExposureIgnored,
            };
        }

        let is_saturated = meas.saturated_frac > 0.15;
        let is_dark_crushed = !is_saturated && meas.dark_crushed_frac > 0.50;
        let is_censored = is_saturated || is_dark_crushed;

        let applied_readback_t = applied_readback
            .and_then(|(t_rb, _g_rb)| (t_rb.is_finite() && t_rb > 0.0).then_some(t_rb));
        self.update_probe(y_k, v_delayed, is_censored, applied_readback_t);
        if let Some(t_rb) = applied_readback_t {
            self.last_readback_t = Some(t_rb);
        }
        if self.manual_ignored_latched {
            self.push_ring(v_prev);
            return AeCommand {
                exposure_sec: self.last_t_act,
                gain_linear: self.last_g_act,
                log_exposure_actual: v_prev,
                predicted_error_np: e_k,
                empirical_kp_est: self.last_kp_est,
                status: AeStatus::ManualExposureIgnored,
            };
        }

        let limits = self.cfg.limits;
        let t_floor = limits
            .t_min_sec
            .max(MOTION_BLUR_FLOOR_SEC)
            .min(limits.t_frame_sec);
        let t_blur = match meas.face_speed_px_per_sec {
            Some(v) => clamp_safe(
                self.cfg.max_blur_px / v.max(1e-3),
                t_floor,
                limits.t_frame_sec,
            ),
            None => limits.t_frame_sec,
        };
        let t_cap = limits.t_max_sec.min(t_blur).min(limits.t_frame_sec);

        // Active-actuator quantization step (NEVER min(q_t, q_g)).
        let q_t = (1.0 + limits.t_step_sec / self.last_t_act.max(limits.t_min_sec)).ln();
        let q_g = (1.0 + limits.g_step_linear / self.last_g_act.max(limits.g_min_linear)).ln();
        let gain_fixed = limits.g_max_linear <= limits.g_min_linear + 1e-12;
        let q_act = if (self.last_g_act <= limits.g_min_linear + 1e-12
            && self.last_t_act < t_cap - 1e-12)
            || gain_fixed
        {
            q_t
        } else {
            q_g
        };
        let deadband_eff = self.cfg.deadband_np.max(0.6 * q_act);

        // Censored high-side saturation backoff or low-side dark-crush boost.
        if is_censored {
            self.locked_quant = false;
            self.flip_count = 0;
            self.surprise_cooldown = self.surprise_cooldown.saturating_sub(1);
            let min_cens = 0.693_f64.min(self.cfg.max_step_np);
            let (dv_cmd, status) = if is_saturated {
                let mag = clamp_safe(
                    0.693 + 1.4 * (meas.saturated_frac - 0.15) / 0.85,
                    min_cens,
                    self.cfg.max_step_np,
                );
                let dv_cens = -mag;
                (
                    clamp_safe(dv_cens - delta_flight, -self.cfg.max_step_np, 0.0),
                    AeStatus::CensoredSaturationBackoff,
                )
            } else {
                let dv_cens = clamp_safe(
                    0.693 + 1.4 * (meas.dark_crushed_frac - 0.50) / 0.50,
                    min_cens,
                    self.cfg.max_step_np,
                );
                (
                    clamp_safe(dv_cens - delta_flight, 0.0, self.cfg.max_step_np),
                    AeStatus::CensoredDarkBoost,
                )
            };

            let (t_act, g_act, v_act) = Self::split_and_quantize(v_prev + dv_cmd, t_cap, limits);
            let step_dv = v_act - v_prev;
            if step_dv.abs() >= 1e-12 {
                self.last_nonzero_dv = step_dv;
            }
            self.last_t_act = t_act;
            self.last_g_act = g_act;
            self.push_ring(v_act);
            self.ema_abs_err = 0.7 * self.ema_abs_err + 0.3 * e_k.abs();
            return AeCommand {
                exposure_sec: t_act,
                gain_linear: g_act,
                log_exposure_actual: v_act,
                predicted_error_np: e_k,
                empirical_kp_est: self.last_kp_est,
                status,
            };
        }

        // Re-split the held total log-exposure only when the motion cap
        // requires tightening or permits trading elevated gain for longer exposure.
        let (t_hold, g_hold, v_hold) = self.resplit_held_actuator(v_prev, t_cap, limits);
        let hold_actuator_changed =
            (t_hold - self.last_t_act).abs() > 1e-12 || (g_hold - self.last_g_act).abs() > 1e-12;
        let hold_v_changed = (v_hold - v_prev).abs() > 1e-12;

        // Quantization-latch hold / scene-change unlock.
        if self.locked_quant {
            let unlock_thresh = self.cfg.deadband_np.max(1.15 * q_act);
            if e_raw.abs() <= unlock_thresh {
                if hold_actuator_changed {
                    self.last_t_act = t_hold;
                    self.last_g_act = g_hold;
                }
                if hold_v_changed {
                    self.locked_quant = false;
                    self.flip_count = 0;
                    self.last_nonzero_dv = v_hold - v_prev;
                }
                self.push_ring(v_hold);
                self.ema_abs_err = 0.7 * self.ema_abs_err + 0.3 * e_k.abs();
                self.surprise_cooldown = self.surprise_cooldown.saturating_sub(1);
                let status = if hold_v_changed {
                    AeStatus::Tracking
                } else {
                    AeStatus::ConvergedQuantized
                };
                return AeCommand {
                    exposure_sec: self.last_t_act,
                    gain_linear: self.last_g_act,
                    log_exposure_actual: v_hold,
                    predicted_error_np: e_k,
                    empirical_kp_est: self.last_kp_est,
                    status,
                };
            }
            self.locked_quant = false;
            self.flip_count = 0;
        }

        // Active deadband hold.
        if e_k.abs() <= deadband_eff {
            if hold_actuator_changed {
                self.last_t_act = t_hold;
                self.last_g_act = g_hold;
            }
            if hold_v_changed {
                self.last_nonzero_dv = v_hold - v_prev;
            }
            self.push_ring(v_hold);
            self.ema_abs_err = 0.7 * self.ema_abs_err + 0.3 * e_k.abs();
            self.surprise_cooldown = self.surprise_cooldown.saturating_sub(1);
            let status = if hold_v_changed || delta_flight.abs() >= 1e-9 {
                AeStatus::Tracking
            } else if e_k.abs() <= self.cfg.deadband_np {
                AeStatus::SettledDeadband
            } else {
                AeStatus::ConvergedQuantized
            };
            return AeCommand {
                exposure_sec: self.last_t_act,
                gain_linear: self.last_g_act,
                log_exposure_actual: v_hold,
                predicted_error_np: e_k,
                empirical_kp_est: self.last_kp_est,
                status,
            };
        }

        // Stability-capped surprise acceleration and sign-flip damping.
        let surprise_ratio = e_k.abs() / self.ema_abs_err.max(0.15);
        let lambda_eff = if self.flip_count >= 1 {
            self.surprise_cooldown = self.surprise_cooldown.saturating_sub(1);
            self.cfg.lambda.min(LAMBDA_MIN)
        } else if surprise_ratio > 1.1 && self.surprise_cooldown == 0 {
            self.surprise_cooldown = 2 * self.cfg.modeled_lag_frames + 2;
            (self.cfg.lambda * self.cfg.surprise_boost).min(LAMBDA_MAX)
        } else {
            self.surprise_cooldown = self.surprise_cooldown.saturating_sub(1);
            self.cfg.lambda
        };

        let dv_req = clamp_safe(
            lambda_eff * e_k,
            -self.cfg.max_step_np,
            self.cfg.max_step_np,
        );
        let v_req = v_prev + dv_req;
        let (t_cand, g_cand, v_cand) = Self::split_and_quantize(v_req, t_cap, limits);
        let step_dv = v_cand - v_prev;
        let cand_actuator_changed =
            (t_cand - self.last_t_act).abs() > 1e-12 || (g_cand - self.last_g_act).abs() > 1e-12;

        // Hardware quantized to the same tick/actuator pair or rail.
        if step_dv.abs() < 1e-12 {
            if cand_actuator_changed {
                self.last_t_act = t_cand;
                self.last_g_act = g_cand;
            }
            self.push_ring(v_cand);
            self.ema_abs_err = 0.7 * self.ema_abs_err + 0.3 * e_k.abs();
            let status = if delta_flight.abs() < 1e-9 {
                AeStatus::ConvergedQuantized
            } else {
                AeStatus::Tracking
            };
            return AeCommand {
                exposure_sec: self.last_t_act,
                gain_linear: self.last_g_act,
                log_exposure_actual: v_cand,
                predicted_error_np: e_k,
                empirical_kp_est: self.last_kp_est,
                status,
            };
        }

        // Flip-damped quantization convergence clamp (eliminates 2-cycle limit cycles).
        if self.last_nonzero_dv * step_dv < 0.0 {
            self.flip_count = self.flip_count.saturating_add(1);
        } else {
            self.flip_count = 0;
        }
        let conv_raw_thresh = self.cfg.deadband_np.max(0.85 * q_act);
        if self.flip_count >= 2 && step_dv.abs() <= 2.05 * q_act && e_raw.abs() <= conv_raw_thresh {
            if hold_actuator_changed {
                self.last_t_act = t_hold;
                self.last_g_act = g_hold;
            }
            self.locked_quant = !hold_v_changed;
            self.push_ring(v_hold);
            self.ema_abs_err = 0.7 * self.ema_abs_err + 0.3 * e_k.abs();
            let status = if hold_v_changed {
                AeStatus::Tracking
            } else {
                AeStatus::ConvergedQuantized
            };
            return AeCommand {
                exposure_sec: self.last_t_act,
                gain_linear: self.last_g_act,
                log_exposure_actual: v_hold,
                predicted_error_np: e_k,
                empirical_kp_est: self.last_kp_est,
                status,
            };
        }

        // Apply new post-quantization command and arm optical probe on large steps.
        self.last_t_act = t_cand;
        self.last_g_act = g_cand;
        self.last_nonzero_dv = step_dv;
        if self.pending_probe.is_none() && step_dv.abs() >= PROBE_MIN_STEP_NP {
            self.pending_probe = Some(PendingAeProbe {
                y_start: y_k,
                v_delayed_start: v_delayed,
                frames_elapsed: 0,
                max_abs_dy: 0.0,
                rb_t_start: applied_readback_t.or(self.last_readback_t),
                rb_exposure_moved: false,
            });
        }
        self.push_ring(v_cand);
        self.ema_abs_err = 0.7 * self.ema_abs_err + 0.3 * e_k.abs();

        AeCommand {
            exposure_sec: t_cand,
            gain_linear: g_cand,
            log_exposure_actual: v_cand,
            predicted_error_np: e_k,
            empirical_kp_est: self.last_kp_est,
            status: AeStatus::Tracking,
        }
    }

    /// Executes one strictly non-actuating shadow-telemetry step.
    ///
    /// Evaluates what exposure/gain adjustment the controller would recommend
    /// for `meas` relative to the unactuated baseline without pretending that
    /// discarded recommendations were written to the sensor, without advancing
    /// the Smith predictor ring with unissued commands, and without arming the
    /// [`AeStatus::ManualExposureIgnored`] hardware-response probe.
    #[must_use]
    pub fn step_shadow(&mut self, meas: AeMeasurement) -> AeCommand {
        let speed_valid = match meas.face_speed_px_per_sec {
            Some(v) => v.is_finite() && v >= 0.0,
            None => true,
        };
        if !meas.roi_linear_median.is_finite()
            || !(0.0..=1.0).contains(&meas.roi_linear_median)
            || !meas.saturated_frac.is_finite()
            || !(0.0..=1.0).contains(&meas.saturated_frac)
            || !meas.dark_crushed_frac.is_finite()
            || !(0.0..=1.0).contains(&meas.dark_crushed_frac)
            || !speed_valid
        {
            return AeCommand {
                exposure_sec: self.last_t_act,
                gain_linear: self.last_g_act,
                log_exposure_actual: self.v_act_ring[0],
                predicted_error_np: 0.0,
                empirical_kp_est: None,
                status: AeStatus::InvalidMeasurement,
            };
        }

        let y_star = (self.cfg.target_linear_luma + LUMA_LOG_EPS).ln();
        let y_k = (meas.roi_linear_median + LUMA_LOG_EPS).ln();
        let v_prev = self.v_act_ring[0];
        let e_raw = y_star - y_k;

        let limits = self.cfg.limits;
        let t_floor = limits
            .t_min_sec
            .max(MOTION_BLUR_FLOOR_SEC)
            .min(limits.t_frame_sec);
        let t_blur = match meas.face_speed_px_per_sec {
            Some(v) => clamp_safe(
                self.cfg.max_blur_px / v.max(1e-3),
                t_floor,
                limits.t_frame_sec,
            ),
            None => limits.t_frame_sec,
        };
        let t_cap = limits.t_max_sec.min(t_blur).min(limits.t_frame_sec);

        let q_t = (1.0 + limits.t_step_sec / self.last_t_act.max(limits.t_min_sec)).ln();
        let q_g = (1.0 + limits.g_step_linear / self.last_g_act.max(limits.g_min_linear)).ln();
        let gain_fixed = limits.g_max_linear <= limits.g_min_linear + 1e-12;
        let q_act = if (self.last_g_act <= limits.g_min_linear + 1e-12
            && self.last_t_act < t_cap - 1e-12)
            || gain_fixed
        {
            q_t
        } else {
            q_g
        };
        let deadband_eff = self.cfg.deadband_np.max(0.6 * q_act);
        self.ema_abs_err = 0.7 * self.ema_abs_err + 0.3 * e_raw.abs();

        let is_saturated = meas.saturated_frac > 0.15;
        let is_dark_crushed = !is_saturated && meas.dark_crushed_frac > 0.50;
        if is_saturated || is_dark_crushed {
            let min_cens = 0.693_f64.min(self.cfg.max_step_np);
            let (dv_cmd, status) = if is_saturated {
                let mag = clamp_safe(
                    0.693 + 1.4 * (meas.saturated_frac - 0.15) / 0.85,
                    min_cens,
                    self.cfg.max_step_np,
                );
                (-mag, AeStatus::CensoredSaturationBackoff)
            } else {
                let mag = clamp_safe(
                    0.693 + 1.4 * (meas.dark_crushed_frac - 0.50) / 0.50,
                    min_cens,
                    self.cfg.max_step_np,
                );
                (mag, AeStatus::CensoredDarkBoost)
            };
            let (t_cand, g_cand, v_cand) = Self::split_and_quantize(v_prev + dv_cmd, t_cap, limits);
            return AeCommand {
                exposure_sec: t_cand,
                gain_linear: g_cand,
                log_exposure_actual: v_cand,
                predicted_error_np: e_raw,
                empirical_kp_est: None,
                status,
            };
        }

        let (t_hold, g_hold, v_hold) = self.resplit_held_actuator(v_prev, t_cap, limits);
        if e_raw.abs() <= deadband_eff {
            let status = if (v_hold - v_prev).abs() > 1e-12 {
                AeStatus::Tracking
            } else if e_raw.abs() <= self.cfg.deadband_np {
                AeStatus::SettledDeadband
            } else {
                AeStatus::ConvergedQuantized
            };
            return AeCommand {
                exposure_sec: t_hold,
                gain_linear: g_hold,
                log_exposure_actual: v_hold,
                predicted_error_np: e_raw,
                empirical_kp_est: None,
                status,
            };
        }

        let dv_req = clamp_safe(
            self.cfg.lambda * e_raw,
            -self.cfg.max_step_np,
            self.cfg.max_step_np,
        );
        let (t_cand, g_cand, v_cand) = Self::split_and_quantize(v_prev + dv_req, t_cap, limits);
        let status = if (v_cand - v_prev).abs() < 1e-12 {
            AeStatus::ConvergedQuantized
        } else {
            AeStatus::Tracking
        };
        AeCommand {
            exposure_sec: t_cand,
            gain_linear: g_cand,
            log_exposure_actual: v_cand,
            predicted_error_np: e_raw,
            empirical_kp_est: None,
            status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_limits() -> SensorExposureLimits {
        SensorExposureLimits {
            t_min_sec: 0.0001,
            t_max_sec: 0.0333,
            t_step_sec: 0.0001,
            t_frame_sec: 1.0 / 30.0,
            g_min_linear: 1.0,
            g_max_linear: 16.0,
            g_step_linear: 0.05,
            anti_banding: AntiBanding::Off,
        }
    }

    fn default_cfg() -> AeControllerConfig {
        AeControllerConfig {
            target_linear_luma: 0.25,
            lambda: 0.55,
            modeled_lag_frames: 2,
            deadband_np: 0.08,
            max_step_np: 1.4,
            surprise_boost: 1.3,
            max_blur_px: 1.5,
            limits: default_limits(),
        }
    }

    #[test]
    fn ae_config_validation_rejects_out_of_envelope_parameters() {
        let base = default_cfg();
        assert!(LogExposureSmithAe::new(base, 0.005, 1.0).is_some());

        // Exact boundary values inside envelope must succeed.
        for lam in [0.45, 0.65] {
            let mut c = base;
            c.lambda = lam;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_some());
        }
        for lag in [1, 2, 3] {
            let mut c = base;
            c.modeled_lag_frames = lag;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_some());
        }
        {
            let mut c = base;
            c.deadband_np = 0.0;
            c.surprise_boost = 1.0;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_some());
        }

        // Out-of-envelope lambda (including 0.70 Schur boundary and 1.0 deadbeat).
        for bad_lam in [0.44, 0.66, 0.70, 1.0, 0.0, -0.5, f64::NAN, f64::INFINITY] {
            let mut c = base;
            c.lambda = bad_lam;
            assert!(
                LogExposureSmithAe::new(c, 0.005, 1.0).is_none(),
                "expected lambda={bad_lam} rejected"
            );
        }

        // Invalid modeled_lag_frames.
        for bad_lag in [0, 4, 5, 99] {
            let mut c = base;
            c.modeled_lag_frames = bad_lag;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }

        // Invalid target_linear_luma outside (0.01, 0.90).
        for bad_target in [0.01, 0.0, -0.1, 0.90, 0.95, 1.0, f64::NAN, f64::INFINITY] {
            let mut c = base;
            c.target_linear_luma = bad_target;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }

        // Invalid deadband, max_step, surprise_boost, max_blur.
        {
            let mut c = base;
            c.deadband_np = -0.01;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
            c.deadband_np = f64::NAN;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        for bad_step in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            let mut c = base;
            c.max_step_np = bad_step;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        for bad_boost in [0.99, 0.5, 0.0, -1.0, f64::NAN, f64::INFINITY] {
            let mut c = base;
            c.surprise_boost = bad_boost;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        for bad_blur in [0.0, -0.5, f64::NAN, f64::INFINITY] {
            let mut c = base;
            c.max_blur_px = bad_blur;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }

        // Invalid sensor limits.
        {
            let mut c = base;
            c.limits.g_min_linear = 0.99;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        {
            let mut c = base;
            c.limits.g_min_linear = 2.0;
            c.limits.g_max_linear = 1.5;
            assert!(LogExposureSmithAe::new(c, 0.005, 2.0).is_none());
        }
        {
            let mut c = base;
            c.limits.g_step_linear = 0.0;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        {
            let mut c = base;
            c.limits.t_min_sec = 0.0;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        {
            let mut c = base;
            c.limits.t_min_sec = 0.02;
            c.limits.t_max_sec = 0.01;
            assert!(LogExposureSmithAe::new(c, 0.015, 1.0).is_none());
        }
        {
            let mut c = base;
            c.limits.t_step_sec = 0.0;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        {
            let mut c = base;
            c.limits.t_frame_sec = 0.00005;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }
        {
            let mut c = base;
            c.limits.t_max_sec = f64::INFINITY;
            assert!(LogExposureSmithAe::new(c, 0.005, 1.0).is_none());
        }

        // Invalid initial (t, g) in new() and reset().
        for (t0, g0) in [
            (0.0, 1.0),
            (-0.005, 1.0),
            (f64::NAN, 1.0),
            (f64::INFINITY, 1.0),
            (0.005, 0.0),
            (0.005, 0.99),
            (0.005, f64::NAN),
            (0.005, f64::INFINITY),
        ] {
            assert!(LogExposureSmithAe::new(base, t0, g0).is_none());
            let mut ae = LogExposureSmithAe::new(base, 0.005, 1.0).expect("valid ae");
            let before = ae.clone();
            assert!(!ae.reset(t0, g0));
            assert_eq!(ae, before);
        }

        // Surprise boost strictly capped at lambda_eff <= 0.65 even with large boost factor.
        let mut c_cap = base;
        c_cap.lambda = 0.65;
        c_cap.surprise_boost = 3.0;
        let mut ae_cap = LogExposureSmithAe::new(c_cap, 0.010, 1.0).expect("valid ae");
        let y_star = (c_cap.target_linear_luma + LUMA_LOG_EPS).ln();
        let e0_target = 0.50;
        let l0 = (y_star - e0_target).exp() - LUMA_LOG_EPS;
        let cmd_cap = ae_cap.step(AeMeasurement {
            roi_linear_median: l0,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        let dv_actual = cmd_cap.log_exposure_actual - (0.010_f64).ln();
        assert!(
            dv_actual <= 0.65 * e0_target + 0.02,
            "surprise boost breached 0.65 Schur cap: dv={dv_actual:.4}, max={:.4}",
            0.65 * e0_target
        );
    }

    #[test]
    fn smith_ae_converges_without_limit_cycles_across_378_lag_mismatch_and_coarse_tick_scenarios() {
        // Core 240 matrix: 8 unique (d_hat, d_true) with |d - d_hat| <= 1,
        // 3 lambda in {0.45, 0.55, 0.65}, 5 scenes in {2, 15, 100, 400, 900},
        // 2 g_max in {16.0, 1.0} = 240 scenarios.
        // Expanded to 9 scenes (432 scenarios total, strictly covering both 240 and 378).
        let lag_pairs: [(usize, usize); 8] = [
            (1, 1),
            (1, 2),
            (2, 1),
            (2, 2),
            (2, 3),
            (3, 2),
            (3, 3),
            (3, 4),
        ];
        let lambdas = [0.45, 0.55, 0.65];
        let scenes = [2.0, 8.0, 15.0, 50.0, 100.0, 400.0, 555.0, 900.0, 1000.0];
        let g_maxes = [16.0, 1.0];

        let mut total_scenarios = 0usize;
        let mut failures: Vec<String> = Vec::new();

        for &(d_hat, d_true) in &lag_pairs {
            for &lambda in &lambdas {
                for &scene in &scenes {
                    for &g_max in &g_maxes {
                        total_scenarios += 1;
                        let mut cfg = default_cfg();
                        cfg.lambda = lambda;
                        cfg.modeled_lag_frames = d_hat;
                        cfg.limits.g_max_linear = g_max;
                        let init_t = 0.005_f64;
                        let init_g = 1.0_f64;
                        let mut ae =
                            LogExposureSmithAe::new(cfg, init_t, init_g).expect("valid config");

                        let mut pipe = vec![(init_t, init_g); d_true];
                        let mut settled_at: Option<usize> = None;
                        let mut tail_exposures = Vec::new();

                        for frame in 0..55 {
                            let (t_eff, g_eff) = pipe[0];
                            let luma = (scene * t_eff * g_eff).clamp(0.0, 1.0);
                            let sat = if luma >= 0.999 { 0.80 } else { 0.0 };
                            let dark = if luma <= 0.001 { 0.80 } else { 0.0 };
                            let cmd = ae.step(AeMeasurement {
                                roi_linear_median: luma,
                                saturated_frac: sat,
                                dark_crushed_frac: dark,
                                face_speed_px_per_sec: None,
                            });
                            pipe.remove(0);
                            pipe.push((cmd.exposure_sec, cmd.gain_linear));

                            if matches!(
                                cmd.status,
                                AeStatus::SettledDeadband | AeStatus::ConvergedQuantized
                            ) && settled_at.is_none()
                            {
                                settled_at = Some(frame);
                            }
                            if frame >= 35 {
                                tail_exposures.push((
                                    cmd.exposure_sec,
                                    cmd.gain_linear,
                                    cmd.status,
                                ));
                            }
                        }

                        let settled_ok = settled_at.is_some_and(|k| k <= 35);
                        let first_tail = tail_exposures[0];
                        let tail_constant = tail_exposures.iter().all(|&(t, g, st)| {
                            (t - first_tail.0).abs() <= 1e-12
                                && (g - first_tail.1).abs() <= 1e-12
                                && matches!(
                                    st,
                                    AeStatus::SettledDeadband | AeStatus::ConvergedQuantized
                                )
                        });

                        if !settled_ok || !tail_constant {
                            failures.push(format!(
                                "d_hat={d_hat} d_true={d_true} lambda={lambda} scene={scene} \
                                 g_max={g_max}: settled_at={settled_at:?}, \
                                 first_tail={first_tail:?}, last_tail={:?}",
                                tail_exposures.last()
                            ));
                        }
                    }
                }
            }
        }
        assert!(total_scenarios >= 378);
        assert!(
            failures.is_empty(),
            "{}/{total_scenarios} scenarios failed:\n{}",
            failures.len(),
            failures.join("\n")
        );

        // Verify quantization-latch hold AND immediate post-latch scene-change unlock
        // (scene = 400.0 -> 15.0 settles to SettledDeadband with |e_raw| <= deadband_np).
        // With standard UVC 0.1 ms ticks, deadband_np = 0.02, g_max = 1.0, scene = 400.0
        // lands at t = 0.0006 s (L = 0.24, |e_raw| = 0.041 > 0.02, <= 0.6 * q_t = 0.0925),
        // settling into ConvergedQuantized where |e_raw| <= 1.15 * q_t keeps locked_quant held.
        let mut cfg = default_cfg();
        cfg.deadband_np = 0.02;
        cfg.limits.g_max_linear = 1.0;
        let mut ae = LogExposureSmithAe::new(cfg, 0.005, 1.0).expect("valid cfg");
        let mut pipe = vec![(0.005_f64, 1.0_f64); 2];
        let mut saw_quant_conv = false;
        for _ in 0..30 {
            let (t_eff, g_eff) = pipe[0];
            let luma = (400.0_f64 * t_eff * g_eff).clamp(0.0, 1.0);
            let cmd = ae.step(AeMeasurement {
                roi_linear_median: luma,
                saturated_frac: if luma >= 0.999 { 0.80 } else { 0.0 },
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            pipe.remove(0);
            pipe.push((cmd.exposure_sec, cmd.gain_linear));
            if cmd.status == AeStatus::ConvergedQuantized {
                saw_quant_conv = true;
            }
        }
        assert!(
            saw_quant_conv,
            "coarse-tick bright scene 400.0 should settle to ConvergedQuantized"
        );

        // Verify locked_quant holds while scene stays at 400.0 and unlocks immediately on 400 -> 15.
        let mut ae_latch = ae.clone();
        ae_latch.locked_quant = true;
        let hold_cmd = ae_latch.step(AeMeasurement {
            roi_linear_median: (400.0_f64 * pipe[0].0 * pipe[0].1).clamp(0.0, 1.0),
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert_eq!(hold_cmd.status, AeStatus::ConvergedQuantized);
        assert!(ae_latch.locked_quant);

        let mut unlocked_first_frame = false;
        let mut final_cmd = None;
        let mut final_luma = 0.0;
        for step_idx in 0..35 {
            let (t_eff, g_eff) = pipe[0];
            let luma = (15.0_f64 * t_eff * g_eff).clamp(0.0, 1.0);
            let cmd = ae_latch.step(AeMeasurement {
                roi_linear_median: luma,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            if step_idx == 0 {
                unlocked_first_frame =
                    cmd.status != AeStatus::ConvergedQuantized && !ae_latch.locked_quant;
            }
            pipe.remove(0);
            pipe.push((cmd.exposure_sec, cmd.gain_linear));
            final_cmd = Some(cmd);
            final_luma = luma;
        }
        assert!(
            unlocked_first_frame,
            "scene step 400 -> 15 must unlock locked_quant immediately on the first frame"
        );
        let final_cmd = final_cmd.expect("at least one step");
        assert_eq!(final_cmd.status, AeStatus::SettledDeadband);
        let y_star = (cfg.target_linear_luma + LUMA_LOG_EPS).ln();
        let e_raw = (y_star - (final_luma + LUMA_LOG_EPS).ln()).abs();
        assert!(
            e_raw <= cfg.deadband_np,
            "post-unlock raw error {e_raw} exceeded deadband {}",
            cfg.deadband_np
        );
    }

    #[test]
    fn smith_ae_censored_backoff_and_dark_boost_subtract_in_flight_steps() {
        let cfg = default_cfg();

        // +6 EV washout through d = 2 dead-time plant.
        let mut ae_sat = LogExposureSmithAe::new(cfg, 0.020, 4.0).expect("valid ae");
        let scene_bright = 200.0_f64;
        let mut pipe = vec![(0.020_f64, 4.0_f64); 2];

        let cmd0 = ae_sat.step(AeMeasurement {
            roi_linear_median: 1.0,
            saturated_frac: 0.95,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert_eq!(cmd0.status, AeStatus::CensoredSaturationBackoff);
        assert!(cmd0.log_exposure_actual < (0.020 * 4.0_f64).ln() - 0.5);
        pipe.remove(0);
        pipe.push((cmd0.exposure_sec, cmd0.gain_linear));

        // Frame 1: still saturated because d=2, must subtract in-flight step and NOT double-fire.
        let cmd1 = ae_sat.step(AeMeasurement {
            roi_linear_median: 1.0,
            saturated_frac: 0.95,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert_eq!(cmd1.status, AeStatus::CensoredSaturationBackoff);
        assert!(
            (cmd1.log_exposure_actual - cmd0.log_exposure_actual).abs() <= 1e-9,
            "censored backoff double-fired while command was in flight: {} vs {}",
            cmd1.log_exposure_actual,
            cmd0.log_exposure_actual
        );
        pipe.remove(0);
        pipe.push((cmd1.exposure_sec, cmd1.gain_linear));

        let mut converged_sat = false;
        for _ in 0..35 {
            let (t_eff, g_eff) = pipe[0];
            let raw_l = scene_bright * t_eff * g_eff;
            let luma = raw_l.clamp(0.0, 1.0);
            let sat_frac = if raw_l > 1.0 { 0.95 } else { 0.0 };
            let cmd = ae_sat.step(AeMeasurement {
                roi_linear_median: luma,
                saturated_frac: sat_frac,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            pipe.remove(0);
            pipe.push((cmd.exposure_sec, cmd.gain_linear));
            if cmd.status == AeStatus::SettledDeadband {
                converged_sat = true;
            }
        }
        assert!(
            converged_sat,
            "+6 EV washout should settle to SettledDeadband"
        );

        // -6 EV black crush through d = 2 dead-time plant.
        let mut ae_dark = LogExposureSmithAe::new(cfg, 0.0005, 1.0).expect("valid ae");
        let scene_dim = 8.0_f64;
        let mut pipe_d = vec![(0.0005_f64, 1.0_f64); 2];

        let d0 = ae_dark.step(AeMeasurement {
            roi_linear_median: 0.0,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.90,
            face_speed_px_per_sec: None,
        });
        assert_eq!(d0.status, AeStatus::CensoredDarkBoost);
        assert!(d0.log_exposure_actual > (0.0005_f64).ln() + 0.5);
        pipe_d.remove(0);
        pipe_d.push((d0.exposure_sec, d0.gain_linear));

        let d1 = ae_dark.step(AeMeasurement {
            roi_linear_median: 0.0,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.90,
            face_speed_px_per_sec: None,
        });
        assert_eq!(d1.status, AeStatus::CensoredDarkBoost);
        assert!(
            (d1.log_exposure_actual - d0.log_exposure_actual).abs() <= 1e-9,
            "censored dark boost double-fired while command was in flight: {} vs {}",
            d1.log_exposure_actual,
            d0.log_exposure_actual
        );
        pipe_d.remove(0);
        pipe_d.push((d1.exposure_sec, d1.gain_linear));

        let mut converged_dark = false;
        for _ in 0..35 {
            let (t_eff, g_eff) = pipe_d[0];
            let raw_l = scene_dim * t_eff * g_eff;
            let luma = raw_l.clamp(0.0, 1.0);
            let dark_frac = if raw_l < 0.006 { 0.90 } else { 0.0 };
            let cmd = ae_dark.step(AeMeasurement {
                roi_linear_median: luma,
                saturated_frac: 0.0,
                dark_crushed_frac: dark_frac,
                face_speed_px_per_sec: None,
            });
            pipe_d.remove(0);
            pipe_d.push((cmd.exposure_sec, cmd.gain_linear));
            if cmd.status == AeStatus::SettledDeadband {
                converged_dark = true;
            }
        }
        assert!(
            converged_dark,
            "-6 EV dark crush should settle to SettledDeadband"
        );
    }

    #[test]
    fn hasinoff_split_maximizes_exposure_respects_blur_cap_and_bright_scene_safe_antibanding() {
        // 1. Exposure-priority: raise t up to t_cap before raising g > g_min.
        let cfg = default_cfg();
        let mut ae = LogExposureSmithAe::new(cfg, 0.005, 1.0).expect("valid ae");
        let cmd_mid = ae.step(AeMeasurement {
            roi_linear_median: 0.08,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert!(cmd_mid.exposure_sec > 0.005);
        assert!(
            (cmd_mid.gain_linear - 1.0).abs() <= 1e-12,
            "exposure-priority must keep gain at 1.0 while t < t_cap, got g={}",
            cmd_mid.gain_linear
        );

        // 2. Bracketing floor_tick / ceil_tick eliminates round-up exposure cliffs into g_min.
        let mut cfg_cliff = default_cfg();
        cfg_cliff.surprise_boost = 1.0;
        cfg_cliff.lambda = 0.50;
        cfg_cliff.deadband_np = 0.01;
        let mut ae_cliff = LogExposureSmithAe::new(cfg_cliff, 0.0004, 1.0).expect("valid ae");
        let y_star = (cfg_cliff.target_linear_luma + LUMA_LOG_EPS).ln();
        let dv_target = (0.00046_f64 / 0.0004).ln();
        let luma_cliff = (y_star - dv_target / 0.50).exp() - LUMA_LOG_EPS;
        let cmd_cliff = ae_cliff.step(AeMeasurement {
            roi_linear_median: luma_cliff,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert!(
            (cmd_cliff.exposure_sec - 0.0004).abs() <= 1e-12
                && (cmd_cliff.gain_linear - 1.15).abs() <= 1e-12,
            "bracketing split must pick (0.0004, 1.15) to avoid +8.7% round-up cliff, got ({}, {})",
            cmd_cliff.exposure_sec,
            cmd_cliff.gain_linear
        );

        // 3. Motion-blur ceiling tightens t_cap = min(t_max, max_blur_px / v) and spills to gain.
        let mut ae_blur = LogExposureSmithAe::new(cfg, 0.004, 1.0).expect("valid ae");
        let cmd_blur = ae_blur.step(AeMeasurement {
            roi_linear_median: 0.04,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(300.0),
        });
        assert!(
            cmd_blur.exposure_sec <= 0.005 + 1e-12,
            "motion-blur cap violated: t={} > 0.005",
            cmd_blur.exposure_sec
        );
        assert!(
            cmd_blur.gain_linear > 1.0,
            "residual exposure above blur cap must spill into gain, got g={}",
            cmd_blur.gain_linear
        );

        // 4. Anti-banding Hz50 (10 ms) & Hz60 (8.333 ms): snaps down when t_ideal >= T_band,
        // SKIPS snapping when t_ideal < T_band (bright sunlight), and Off never snaps.
        for (mode, expected_snap) in [(AntiBanding::Hz50, 0.010), (AntiBanding::Hz60, 0.0083)] {
            let mut c = default_cfg();
            c.limits.anti_banding = mode;
            c.surprise_boost = 1.0;
            c.lambda = 0.50;
            let mut ae_ab = LogExposureSmithAe::new(c, 0.010, 1.0).expect("valid ae");
            let dv_up = (0.015_f64 / 0.010).ln();
            let l_indoor = (y_star - dv_up / 0.50).exp() - LUMA_LOG_EPS;
            let cmd_in = ae_ab.step(AeMeasurement {
                roi_linear_median: l_indoor,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            assert!(
                (cmd_in.exposure_sec - expected_snap).abs() <= 0.00011,
                "{mode:?} indoor snap failed: got t={}, expected ~{expected_snap}",
                cmd_in.exposure_sec
            );
            assert!(cmd_in.gain_linear > 1.0);

            // Bright scene: t_ideal ~ 0.002 s (< T_band) must NOT snap upward to T_band.
            let mut ae_sun = LogExposureSmithAe::new(c, 0.0025, 1.0).expect("valid ae");
            let dv_down = (0.0020_f64 / 0.0025).ln();
            let l_sun = (y_star - dv_down / 0.50).exp() - LUMA_LOG_EPS;
            let cmd_sun = ae_sun.step(AeMeasurement {
                roi_linear_median: l_sun,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            assert!(
                cmd_sun.exposure_sec < 0.005,
                "{mode:?} wrongly snapped bright scene upward: t={}",
                cmd_sun.exposure_sec
            );
        }

        // AntiBanding::Off (narrowband 850 nm IR) never snaps at 15 ms.
        let mut c_ir = default_cfg();
        c_ir.limits.anti_banding = AntiBanding::Off;
        c_ir.surprise_boost = 1.0;
        c_ir.lambda = 0.50;
        let mut ae_ir = LogExposureSmithAe::new(c_ir, 0.010, 1.0).expect("valid ae");
        let dv_up = (0.015_f64 / 0.010).ln();
        let l_indoor = (y_star - dv_up / 0.50).exp() - LUMA_LOG_EPS;
        let cmd_ir = ae_ir.step(AeMeasurement {
            roi_linear_median: l_indoor,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert!((cmd_ir.exposure_sec - 0.015).abs() <= 0.0002);
        assert!((cmd_ir.gain_linear - 1.0).abs() <= 1e-12);
    }

    #[test]
    fn manual_exposure_ignored_latches_on_two_frozen_probes_and_handles_invalid_measurements() {
        let cfg = default_cfg();

        // 1. Frozen V4L2 firmware returning constant L=0.04 -> latches within <= 8 frames.
        let mut ae_frozen = LogExposureSmithAe::new(cfg, 0.002, 1.0).expect("valid ae");
        let mut latched_at = None;
        for frame in 0..=10 {
            let cmd = ae_frozen.step(AeMeasurement {
                roi_linear_median: 0.04,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            });
            if cmd.status == AeStatus::ManualExposureIgnored && latched_at.is_none() {
                latched_at = Some(frame);
            }
        }
        assert!(
            latched_at.is_some_and(|f| f <= 8),
            "ManualExposureIgnored failed to latch within 8 frames: {latched_at:?}"
        );
        // Remains latched on subsequent steps until reset().
        let after = ae_frozen.step(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert_eq!(after.status, AeStatus::ManualExposureIgnored);
        assert!(ae_frozen.reset(0.005, 1.0));
        let post_reset = ae_frozen.step(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert_eq!(post_reset.status, AeStatus::SettledDeadband);

        // 2. Responsive hardware across multi-step transitions (d_true in {1, 2, 3}, d_hat = 2):
        // zero false ManualExposureIgnored and accurate empirical_kp_est ~ 1.0.
        for d_true in [1usize, 2, 3] {
            let mut ae_ok = LogExposureSmithAe::new(cfg, 0.002, 1.0).expect("valid ae");
            let mut pipe = vec![(0.002_f64, 1.0_f64); d_true];
            let mut last_kp = None;
            for frame in 0..40 {
                let scene: f64 = if frame < 20 { 8.0 } else { 120.0 };
                let (t_eff, g_eff) = pipe[0];
                let luma = (scene * t_eff * g_eff).clamp(0.0, 1.0);
                let cmd = ae_ok.step(AeMeasurement {
                    roi_linear_median: luma,
                    saturated_frac: if luma >= 0.999 { 0.80 } else { 0.0 },
                    dark_crushed_frac: 0.0,
                    face_speed_px_per_sec: None,
                });
                assert_ne!(
                    cmd.status,
                    AeStatus::ManualExposureIgnored,
                    "false ManualExposureIgnored on responsive d_true={d_true} frame={frame}"
                );
                if cmd.empirical_kp_est.is_some() {
                    last_kp = cmd.empirical_kp_est;
                }
                pipe.remove(0);
                pipe.push((cmd.exposure_sec, cmd.gain_linear));
            }
            let kp = last_kp.expect("expected empirical K_p estimate on responsive transition");
            assert!(
                (0.5..=1.8).contains(&kp),
                "unexpected empirical K_p={kp} for d_true={d_true}"
            );
        }

        // 2b. Non-linear 2x hardware unit scaling: empirical_kp_est tracks ~2.0 inside [0.25, 4.0].
        {
            let mut ae_2x = LogExposureSmithAe::new(cfg, 0.005, 1.0).expect("valid ae");
            let v0 = (0.005_f64).ln();
            let mut pipe_v = vec![v0; 2];
            let mut measured_kp = None;
            for _ in 0..10 {
                let v_eff = pipe_v[0];
                // Plant with K_p = 2.0: y_k = y_base + 2.0 * (v_eff - v0).
                let luma = (0.04 * (2.0 * (v_eff - v0)).exp()).clamp(0.0, 1.0);
                let cmd = ae_2x.step(AeMeasurement {
                    roi_linear_median: luma,
                    saturated_frac: if luma >= 0.999 { 0.80 } else { 0.0 },
                    dark_crushed_frac: 0.0,
                    face_speed_px_per_sec: None,
                });
                if cmd.empirical_kp_est.is_some() {
                    measured_kp = cmd.empirical_kp_est;
                    break;
                }
                pipe_v.remove(0);
                pipe_v.push(cmd.log_exposure_actual);
            }
            let kp2 = measured_kp.expect("expected K_p estimate on 2x-scaled plant");
            assert!(
                (1.7..=2.3).contains(&kp2),
                "expected empirical K_p near 2.0 on 2x plant, got {kp2}"
            );
        }

        // 3. Invalid measurements return InvalidMeasurement without mutating internal ring state.
        let mut ae_a = LogExposureSmithAe::new(cfg, 0.005, 1.0).expect("valid ae");
        let _ = ae_a.step(AeMeasurement {
            roi_linear_median: 0.12,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        let mut ae_b = ae_a.clone();

        for bad in [
            AeMeasurement {
                roi_linear_median: f64::NAN,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            },
            AeMeasurement {
                roi_linear_median: -0.01,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            },
            AeMeasurement {
                roi_linear_median: 1.01,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            },
            AeMeasurement {
                roi_linear_median: 0.2,
                saturated_frac: f64::INFINITY,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            },
            AeMeasurement {
                roi_linear_median: 0.2,
                saturated_frac: 0.0,
                dark_crushed_frac: -0.1,
                face_speed_px_per_sec: None,
            },
            AeMeasurement {
                roi_linear_median: 0.2,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: Some(-5.0),
            },
            AeMeasurement {
                roi_linear_median: 0.2,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: Some(f64::NAN),
            },
        ] {
            let cmd = ae_a.step(bad);
            assert_eq!(cmd.status, AeStatus::InvalidMeasurement);
            assert_eq!(ae_a, ae_b);
        }
        let next_meas = AeMeasurement {
            roi_linear_median: 0.18,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        };
        assert_eq!(ae_a.step(next_meas), ae_b.step(next_meas));

        // 4. ADR-0008 log_tag cleanliness across all 7 variants.
        let statuses = [
            AeStatus::SettledDeadband,
            AeStatus::ConvergedQuantized,
            AeStatus::Tracking,
            AeStatus::CensoredSaturationBackoff,
            AeStatus::CensoredDarkBoost,
            AeStatus::ManualExposureIgnored,
            AeStatus::InvalidMeasurement,
        ];
        let forbidden = ["embedding", "similarity", "cosine", "match", "score"];
        let mut seen = Vec::new();
        for st in statuses {
            let tag = st.log_tag();
            assert!(!tag.is_empty() && tag.is_ascii());
            let low = tag.to_ascii_lowercase();
            for word in forbidden {
                assert!(!low.contains(word), "ADR-0008 violation in tag {tag}");
            }
            assert!(!seen.contains(&tag), "duplicate AeStatus log_tag {tag}");
            seen.push(tag);
        }
    }

    #[test]
    fn motion_cap_reapplies_in_deadband_quant_latch_and_iso_exposure_paths() {
        let limits = default_limits();
        let cfg = AeControllerConfig {
            target_linear_luma: 0.22,
            max_blur_px: 1.5,
            ..default_cfg()
        };

        // 1. Deadband hold at 30 ms, luma = 0.22 -> speed rises to 400 px/s (t_cap = 3.75 ms).
        let mut ae = LogExposureSmithAe::new(cfg, 0.030, 1.0).expect("valid controller");
        let cmd_still = ae.step(AeMeasurement {
            roi_linear_median: 0.22,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(0.0),
        });
        assert_eq!(cmd_still.status, AeStatus::SettledDeadband);
        assert!((cmd_still.exposure_sec - 0.030).abs() <= 1e-4);

        let cmd_fast = ae.step(AeMeasurement {
            roi_linear_median: 0.22,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(400.0),
        });
        let expected_cap = 1.5 / 400.0;
        assert!(
            cmd_fast.exposure_sec <= expected_cap + 1e-9,
            "deadband hold must enforce motion cap {expected_cap}, got {}",
            cmd_fast.exposure_sec
        );

        // 2. 10 ms / g=1.0 -> speed 300 px/s (t_cap = 5 ms), both deadband hold (luma=0.235)
        // and iso-exposure resplit (step_dv == 0 -> 5 ms, g=2.0).
        let cfg2 = AeControllerConfig {
            target_linear_luma: 0.25,
            max_blur_px: 1.5,
            ..default_cfg()
        };
        let mut ae_db = LogExposureSmithAe::new(cfg2, 0.010, 1.0).expect("valid");
        let cmd_db = ae_db.step(AeMeasurement {
            roi_linear_median: 0.235,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(300.0),
        });
        assert!(
            cmd_db.exposure_sec <= 0.005 + 1e-9,
            "deadband hold must enforce 5 ms cap, got {}",
            cmd_db.exposure_sec
        );
        assert!(
            (cmd_db.gain_linear - 2.0).abs() <= 0.1,
            "iso-exposure resplit should compensate with ~2x gain, got {}",
            cmd_db.gain_linear
        );

        // 3. Quantization-latch hold must likewise enforce tightened motion cap.
        let mut ae_latch = LogExposureSmithAe::new(cfg2, 0.010, 1.0).expect("valid");
        ae_latch.locked_quant = true;
        let cmd_latch = ae_latch.step(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(300.0),
        });
        assert!(
            cmd_latch.exposure_sec <= 0.005 + 1e-9,
            "quantization-latch hold must enforce 5 ms cap, got {}",
            cmd_latch.exposure_sec
        );

        // 4. Outside-deadband iso-exposure quantization (step_dv == 0) must commit new (t, g).
        // With g_step=1.0, q_act=ln(2)=0.693 -> d_eff=0.520. At luma=0.433 (target=0.25),
        // e_k=-0.549 exceeds d_eff, lambda=0.45 yields dv=-0.247 -> g_raw=1.562 rounds to 2.0
        // at t_cap=5 ms, giving v_act==v_prev (step_dv==0) with new actuator split (5 ms, 2x).
        let mut ae_iso = LogExposureSmithAe::new(
            AeControllerConfig {
                target_linear_luma: 0.25,
                deadband_np: 0.01,
                lambda: 0.45,
                surprise_boost: 1.0,
                max_blur_px: 1.5,
                limits: SensorExposureLimits {
                    g_step_linear: 1.0,
                    t_step_sec: 0.005,
                    t_min_sec: 0.005,
                    ..limits
                },
                ..default_cfg()
            },
            0.010,
            1.0,
        )
        .expect("valid");
        let cmd_iso = ae_iso.step(AeMeasurement {
            roi_linear_median: 0.433,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(300.0),
        });
        assert!(
            cmd_iso.exposure_sec <= 0.005 + 1e-9 && (cmd_iso.gain_linear - 2.0).abs() <= 1e-9,
            "iso-exposure zero-dv step must commit (5 ms, 2x), got {cmd_iso:?}"
        );

        // 5. Unchanged motion cap with quantized Hz60 anti-banding tick (16.6 ms,
        // slightly below 2/120 s = 16.667 ms) must preserve 16.6 ms idempotently
        // in SettledDeadband (never halving to 8.2 ms) in both step() and step_shadow().
        let ab_cfg = AeControllerConfig {
            target_linear_luma: 0.25,
            max_blur_px: 1.5,
            limits: SensorExposureLimits {
                t_min_sec: 0.0001,
                t_max_sec: 0.0333,
                t_step_sec: 0.0003,
                g_min_linear: 1.0,
                g_max_linear: 1.0,
                g_step_linear: 0.1,
                t_frame_sec: 0.0333,
                anti_banding: AntiBanding::Hz60,
            },
            ..default_cfg()
        };
        let mut ae_ab = LogExposureSmithAe::new(ab_cfg, 0.0166, 1.0).expect("valid Hz60 cfg");
        let cmd_ab = ae_ab.step(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(0.0),
        });
        assert_eq!(cmd_ab.status, AeStatus::SettledDeadband);
        assert!(
            (cmd_ab.exposure_sec - 0.0166).abs() <= 1e-12,
            "unchanged-cap Hz60 deadband hold must preserve 0.0166 s, got {}",
            cmd_ab.exposure_sec
        );
        let cmd_ab_shadow = ae_ab.step_shadow(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(0.0),
        });
        assert_eq!(cmd_ab_shadow.status, AeStatus::SettledDeadband);
        assert!(
            (cmd_ab_shadow.exposure_sec - 0.0166).abs() <= 1e-12,
            "unchanged-cap Hz60 shadow hold must preserve 0.0166 s, got {}",
            cmd_ab_shadow.exposure_sec
        );
        // Tightening speed afterward must still enforce the shorter motion cap.
        let cmd_ab_fast = ae_ab.step(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(300.0),
        });
        assert!(
            cmd_ab_fast.exposure_sec <= 0.005 + 1e-9,
            "tightened cap must still enforce <= 5 ms, got {}",
            cmd_ab_fast.exposure_sec
        );
    }

    #[test]
    fn step_shadow_never_latches_manual_exposure_ignored_on_sustained_dim_scene() {
        let mut ae = LogExposureSmithAe::new(default_cfg(), 0.010, 1.0).expect("valid");
        for _ in 0..12 {
            let cmd = ae.step_shadow(AeMeasurement {
                roi_linear_median: 0.04,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: Some(10.0),
            });
            assert_ne!(
                cmd.status,
                AeStatus::ManualExposureIgnored,
                "shadow AE must never infer ManualExposureIgnored from unissued commands"
            );
            assert_eq!(cmd.status, AeStatus::Tracking);
        }
        let settled = ae.step_shadow(AeMeasurement {
            roi_linear_median: 0.25,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: Some(0.0),
        });
        assert_eq!(settled.status, AeStatus::SettledDeadband);
        let bad = ae.step_shadow(AeMeasurement {
            roi_linear_median: f64::NAN,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        assert_eq!(bad.status, AeStatus::InvalidMeasurement);
        assert!(ae.ema_abs_err().is_finite() && ae.ema_abs_err() > 0.0);
    }

    #[test]
    fn step_with_readback_prevents_false_latch_and_reversal_cancels_probe() {
        let cfg = default_cfg();

        // 1. Hardware reports exposure moved (0.002 -> 0.004) while gain stayed 1.0 and
        //    scene stayed dim (concurrent darkening): must NOT latch ManualExposureIgnored.
        let mut ae_moved = LogExposureSmithAe::new(cfg, 0.002, 1.0).expect("valid ae");
        let cmd0 = ae_moved.step_with_readback(
            AeMeasurement {
                roi_linear_median: 0.04,
                saturated_frac: 0.0,
                dark_crushed_frac: 0.0,
                face_speed_px_per_sec: None,
            },
            Some((0.002, 1.0)),
        );
        assert!(cmd0.exposure_sec > 0.0025);
        let mut last_t = cmd0.exposure_sec;
        for _ in 0..10 {
            let cmd = ae_moved.step_with_readback(
                AeMeasurement {
                    roi_linear_median: 0.04,
                    saturated_frac: 0.0,
                    dark_crushed_frac: 0.0,
                    face_speed_px_per_sec: None,
                },
                Some((last_t, 1.0)),
            );
            assert_ne!(cmd.status, AeStatus::ManualExposureIgnored);
            last_t = cmd.exposure_sec;
        }

        // 2. Frozen readback (0.002 throughout) with frozen luma still latches.
        let mut ae_frozen = LogExposureSmithAe::new(cfg, 0.002, 1.0).expect("valid ae");
        let mut latched = false;
        for _ in 0..=10 {
            let cmd = ae_frozen.step_with_readback(
                AeMeasurement {
                    roi_linear_median: 0.04,
                    saturated_frac: 0.0,
                    dark_crushed_frac: 0.0,
                    face_speed_px_per_sec: None,
                },
                Some((0.002, 1.0)),
            );
            if cmd.status == AeStatus::ManualExposureIgnored {
                latched = true;
                break;
            }
        }
        assert!(latched, "frozen exposure readback must still latch");

        // 3. Reversal bringing dv_cum back below PROBE_MIN_STEP_NP clears pending_probe
        //    without incrementing consecutive_ignored_steps.
        let mut ae_rev = LogExposureSmithAe::new(cfg, 0.005, 1.0).expect("valid ae");
        let _ = ae_rev.step(AeMeasurement {
            roi_linear_median: 0.08,
            saturated_frac: 0.0,
            dark_crushed_frac: 0.0,
            face_speed_px_per_sec: None,
        });
        let probe = ae_rev
            .pending_probe
            .expect("initial step must arm pending_probe");
        for _ in 0..AE_MAX_DEAD_TIME_FRAMES {
            // Reversal keeps net |dv_cum| = 0.10 < PROBE_MIN_STEP_NP (0.35) through
            // AE_MAX_DEAD_TIME_FRAMES, exercising the cancellation branch directly.
            ae_rev.update_probe(probe.y_start, probe.v_delayed_start + 0.10, false, None);
        }
        assert!(
            ae_rev.pending_probe.is_none(),
            "expired reversal probe must clear pending_probe"
        );
        assert_eq!(ae_rev.consecutive_ignored_steps, 0);
        assert!(!ae_rev.manual_ignored_latched);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Scale-normalized 1-Euro landmark filter and 6-state `ln(s)` Joseph-form
//! constant-velocity Kalman strobe predictor (`Module 4A-5`).
//!
//! Pure deterministic `f64` math with zero `unsafe`, zero third-party crates,
//! zero RNG, and zero `subtle` coupling (`ADR-0049`).
//!
//! Provides:
//! - [`OneEuroLandmarkSet`]: IOD-scale-normalized 5-point landmark filter
//!   (Casiez et al. 2012; MediaPipe `value_scale = 1 / iod_px`) with zero/tiny
//!   `dt`, dropout/epoch reset guards, and a hard `0.04 * IOD` radial residual
//!   safety clamp with mandatory state write-back into [`OneEuroFilter1D`].
//! - [`KalmanStrobeTracker`]: 6-state `[cx, cy, ln(s), vx, vy, v_ln_s]`
//!   variable-`dt` CWNA Joseph-form Kalman filter guaranteeing unconditional
//!   positive scale (`exp(ln_s) > 0`), exact symmetric SPD covariance over
//!   long horizons, 3-regime `chi^2_3` Mahalanobis innovation gating,
//!   motion-aware 2-frame [`KalmanGateStatus::TrackSwapReset`], and
//!   strobe-ahead `3 sigma` ROI padding.

/// Maximum frame interval before forcing a dropout reset (seconds).
pub const ONE_EURO_MAX_DT_SEC: f64 = 0.25;

/// Minimum strictly positive frame interval guarded against divide-by-zero (seconds).
pub const ONE_EURO_MIN_DT_SEC: f64 = 1e-6;

/// Maximum tolerated per-landmark alignment residual as a fraction of inter-ocular distance.
pub const ONE_EURO_MAX_IOD_LAG_FRAC: f64 = 0.04;

/// 99th-percentile chi-squared threshold (3 DoF) for soft innovation inflation.
pub const KALMAN_CHI2_SOFT_99: f64 = 11.345;

/// 99.9th-percentile chi-squared threshold (3 DoF) for hard innovation spike gating.
pub const KALMAN_CHI2_HARD_999: f64 = 16.266;

/// Maximum strobe-ahead prediction horizon (seconds).
pub const KALMAN_MAX_AHEAD_SEC: f64 = 0.050;

/// Minimum clamped face scale in pixels (`ln(8.0)` floor).
const MIN_FACE_SCALE_PX: f64 = 8.0;

/// Maximum clamped face scale in pixels (`ln(16384.0)` ceiling).
const MAX_FACE_SCALE_PX: f64 = 16_384.0;

/// Minimum diagonal variance and Cholesky pivot floor.
const SPD_FLOOR: f64 = 1e-12;

/// Maximum relative translational velocity (face-widths/sec) used in widened
/// 2-frame `TrackSwapReset` coherence covariance `S_coh`.
const SWAP_COH_V_MAX_REL: f64 = 3.0;

/// Maximum log-scale rate (`s^-1`) used in widened 2-frame coherence covariance `S_coh`.
const SWAP_COH_V_LN_S_MAX: f64 = 2.0;

/// Panic-free scalar clamp into `[lo, hi]`.
#[inline]
fn clamp_safe(val: f64, lo: f64, hi: f64) -> f64 {
    let low = lo.min(hi);
    let high = lo.max(hi);
    val.max(low).min(high)
}

/// Exact division-safe 1-Euro smoothing factor `alpha(f_c, dt) = (2*pi*f_c*dt) / (1 + 2*pi*f_c*dt)`.
#[inline]
fn one_euro_alpha(cutoff_hz: f64, dt_sec: f64) -> f64 {
    let x = 2.0 * std::f64::consts::PI * cutoff_hz * dt_sec;
    x / (1.0 + x)
}

/// Configuration for [`OneEuroLandmarkSet`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OneEuroConfig {
    /// Minimum cutoff frequency in Hz (`> 0.0`, default `1.0`).
    pub min_cutoff_hz: f64,
    /// Speed slope in IOD-normalized units (`>= 0.0`, default `10.0`).
    pub beta_iod_norm: f64,
    /// Derivative low-pass cutoff frequency in Hz (`> 0.0`, default `1.0`).
    pub d_cutoff_hz: f64,
    /// Maximum elapsed interval before dropout reset in seconds (default `0.25`).
    pub max_dt_sec: f64,
    /// Hard radial residual clamp as a fraction of IOD (default `0.04`).
    pub max_iod_residual_frac: f64,
}

impl Default for OneEuroConfig {
    fn default() -> Self {
        Self {
            min_cutoff_hz: 1.0,
            beta_iod_norm: 10.0,
            d_cutoff_hz: 1.0,
            max_dt_sec: ONE_EURO_MAX_DT_SEC,
            max_iod_residual_frac: ONE_EURO_MAX_IOD_LAG_FRAC,
        }
    }
}

impl OneEuroConfig {
    /// Returns `true` when all parameters are finite and strictly valid.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.min_cutoff_hz.is_finite()
            && self.min_cutoff_hz > 0.0
            && self.beta_iod_norm.is_finite()
            && self.beta_iod_norm >= 0.0
            && self.d_cutoff_hz.is_finite()
            && self.d_cutoff_hz > 0.0
            && self.max_dt_sec.is_finite()
            && self.max_dt_sec > ONE_EURO_MIN_DT_SEC
            && self.max_iod_residual_frac.is_finite()
            && self.max_iod_residual_frac > 0.0
    }
}

/// Scalar 1-D state for a single 1-Euro landmark coordinate axis.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OneEuroFilter1D {
    x_hat: f64,
    dx_hat: f64,
    initialized: bool,
}

impl Default for OneEuroFilter1D {
    fn default() -> Self {
        Self {
            x_hat: 0.0,
            dx_hat: 0.0,
            initialized: false,
        }
    }
}

impl OneEuroFilter1D {
    /// Resets the scalar filter to an uninitialized state.
    fn reset(&mut self) {
        self.x_hat = 0.0;
        self.dx_hat = 0.0;
        self.initialized = false;
    }

    /// Initializes the scalar filter directly to raw coordinate `x` with zero velocity.
    #[inline]
    fn set_raw(&mut self, x: f64) {
        self.x_hat = x;
        self.dx_hat = 0.0;
        self.initialized = true;
    }

    /// Computes candidate filtered `(x_hat, dx_hat)` without mutating state yet.
    #[inline]
    fn eval_step(&self, x: f64, dt_sec: f64, value_scale: f64, cfg: &OneEuroConfig) -> (f64, f64) {
        if !self.initialized {
            return (x, 0.0);
        }
        let dx = (x - self.x_hat) / dt_sec;
        let a_d = one_euro_alpha(cfg.d_cutoff_hz, dt_sec);
        let dx_hat = a_d * dx + (1.0 - a_d) * self.dx_hat;
        let cutoff = cfg.min_cutoff_hz + cfg.beta_iod_norm * (dx_hat.abs() * value_scale);
        let a_x = one_euro_alpha(cutoff, dt_sec);
        let x_hat = a_x * x + (1.0 - a_x) * self.x_hat;
        (x_hat, dx_hat)
    }
}

/// Scale-normalized 5-point landmark 1-Euro filter with AuraFace residual safety clamp.
///
/// Consumes monotonic capture timestamps in seconds (e.g.
/// `TimestampObservation::micros() as f64 * 1e-6` or `CaptureWindow` deltas),
/// normalizes adaptive cutoff velocity by `1 / iod_px.max(8.0)`, and bounds
/// per-landmark alignment lag strictly within `max_iod_residual_frac * iod_px`
/// while writing clamped positions back into [`OneEuroFilter1D`] to prevent
/// derivative overshoot on the subsequent frame.
#[derive(Clone, Debug, PartialEq)]
pub struct OneEuroLandmarkSet {
    cfg: OneEuroConfig,
    filters: [(OneEuroFilter1D, OneEuroFilter1D); 5],
    last_ts_sec: Option<f64>,
    last_stream_epoch: Option<u64>,
}

impl OneEuroLandmarkSet {
    /// Constructs a validated 5-point 1-Euro landmark filter.
    ///
    /// Returns `None` if any configuration parameter is non-finite or out of bounds.
    #[must_use]
    pub fn new(cfg: OneEuroConfig) -> Option<Self> {
        if !cfg.is_valid() {
            return None;
        }
        Some(Self {
            cfg,
            filters: [(OneEuroFilter1D::default(), OneEuroFilter1D::default()); 5],
            last_ts_sec: None,
            last_stream_epoch: None,
        })
    }

    /// Resets all 5 landmark filters and timestamp/epoch history.
    pub fn reset(&mut self) {
        for pair in &mut self.filters {
            pair.0.reset();
            pair.1.reset();
        }
        self.last_ts_sec = None;
        self.last_stream_epoch = None;
    }

    /// Filters 5 face landmarks (left eye, right eye, nose tip, left mouth,
    /// right mouth) at monotonic timestamp `ts_sec`.
    ///
    /// Returns `None` without mutating internal state if any coordinate or
    /// `ts_sec` is non-finite, or if inter-ocular distance `iod_px <= 0.0`.
    /// Resets cleanly to raw landmarks on first frame, `discontinuity == true`,
    /// `stream_epoch` change, or `dt_sec > cfg.max_dt_sec`. Holds previous
    /// filtered landmarks unchanged when `dt_sec <= ONE_EURO_MIN_DT_SEC`.
    #[must_use]
    pub fn update(
        &mut self,
        landmarks: [(f32, f32); 5],
        ts_sec: f64,
        stream_epoch: u64,
        discontinuity: bool,
    ) -> Option<[(f32, f32); 5]> {
        if !ts_sec.is_finite() {
            return None;
        }
        for &(x, y) in &landmarks {
            if !x.is_finite() || !y.is_finite() {
                return None;
            }
        }
        let iod_px = (f64::from(landmarks[1].0) - f64::from(landmarks[0].0))
            .hypot(f64::from(landmarks[1].1) - f64::from(landmarks[0].1));
        if !iod_px.is_finite() || iod_px <= 0.0 {
            return None;
        }

        let needs_reset = match (self.last_ts_sec, self.last_stream_epoch) {
            (None, _) | (_, None) => true,
            (Some(_), Some(prev_epoch)) if discontinuity || prev_epoch != stream_epoch => true,
            (Some(prev_ts), Some(_)) => {
                let dt_sec = ts_sec - prev_ts;
                if !dt_sec.is_finite() || dt_sec < 0.0 {
                    return None;
                }
                if dt_sec <= ONE_EURO_MIN_DT_SEC {
                    let mut held = [(0.0_f32, 0.0_f32); 5];
                    for (dst, pair) in held.iter_mut().zip(self.filters.iter()) {
                        *dst = (pair.0.x_hat as f32, pair.1.x_hat as f32);
                    }
                    return Some(held);
                }
                dt_sec > self.cfg.max_dt_sec
            }
        };

        if needs_reset {
            for (pair, &(x, y)) in self.filters.iter_mut().zip(landmarks.iter()) {
                pair.0.set_raw(f64::from(x));
                pair.1.set_raw(f64::from(y));
            }
            self.last_ts_sec = Some(ts_sec);
            self.last_stream_epoch = Some(stream_epoch);
            return Some(landmarks);
        }

        let prev_ts = self.last_ts_sec?;
        let dt_sec = ts_sec - prev_ts;
        let value_scale = 1.0 / iod_px.max(MIN_FACE_SCALE_PX);
        let r_max = self.cfg.max_iod_residual_frac * iod_px;

        let mut next_filters = self.filters;
        let mut out = [(0.0_f32, 0.0_f32); 5];

        for i in 0..5 {
            let rx = f64::from(landmarks[i].0);
            let ry = f64::from(landmarks[i].1);
            let (mut x_hat, dx_hat) =
                next_filters[i]
                    .0
                    .eval_step(rx, dt_sec, value_scale, &self.cfg);
            let (mut y_hat, dy_hat) =
                next_filters[i]
                    .1
                    .eval_step(ry, dt_sec, value_scale, &self.cfg);

            if !x_hat.is_finite()
                || !dx_hat.is_finite()
                || !y_hat.is_finite()
                || !dy_hat.is_finite()
            {
                return None;
            }

            // Hard radial projection clamp with mandatory state write-back into x_hat.
            let res_x = x_hat - rx;
            let res_y = y_hat - ry;
            let dist = res_x.hypot(res_y);
            if dist > r_max && dist > 0.0 {
                let scale = r_max / dist;
                x_hat = rx + scale * res_x;
                y_hat = ry + scale * res_y;
            }

            let mut out_x = x_hat as f32;
            let mut out_y = y_hat as f32;
            // If f64 -> f32 rounding nudged a clamped landmark half an ULP outward
            // past `r_max`, step 1 ULP inward toward the raw landmark so the emitted
            // f32 coordinates strictly satisfy `||lm_hat - lm||_2 <= r_max`.
            if f64::from(out_x - landmarks[i].0).hypot(f64::from(out_y - landmarks[i].1)) > r_max {
                if out_x > landmarks[i].0 {
                    out_x = out_x.next_down();
                } else if out_x < landmarks[i].0 {
                    out_x = out_x.next_up();
                }
                if f64::from(out_x - landmarks[i].0).hypot(f64::from(out_y - landmarks[i].1))
                    > r_max
                {
                    if out_y > landmarks[i].1 {
                        out_y = out_y.next_down();
                    } else if out_y < landmarks[i].1 {
                        out_y = out_y.next_up();
                    }
                }
                x_hat = f64::from(out_x);
                y_hat = f64::from(out_y);
            }

            next_filters[i].0.x_hat = x_hat;
            next_filters[i].0.dx_hat = dx_hat;
            next_filters[i].0.initialized = true;
            next_filters[i].1.x_hat = y_hat;
            next_filters[i].1.dx_hat = dy_hat;
            next_filters[i].1.initialized = true;

            out[i] = (out_x, out_y);
        }

        self.filters = next_filters;
        self.last_ts_sec = Some(ts_sec);
        self.last_stream_epoch = Some(stream_epoch);
        Some(out)
    }
}

/// Innovation-gate outcome emitted on every [`KalmanStrobeTracker::update_and_predict`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KalmanGateStatus {
    /// First valid measurement initialized the track with prior covariance `P_0`.
    Initialized,
    /// Track hard-reset after a dropout (`dt > max_dt_sec`), discontinuity, or epoch break.
    DropoutReset,
    /// Measurement accepted inside the 99% chi-squared gate (`d_M^2 <= 11.345`).
    Nominal,
    /// Measurement accepted with Huber-like soft `R` inflation (`11.345 < d_M^2 <= 16.266`).
    SoftInflated,
    /// Hard single-frame innovation spike (`d_M^2 > 16.266`); predicted state persisted.
    TrackerInnovationSpike,
    /// Two consecutive mutually coherent spikes triggered a clean re-initialization.
    TrackSwapReset,
}

impl KalmanGateStatus {
    /// Compact `ADR-0008`-clean telemetry tag for shadow logging.
    #[must_use]
    pub const fn log_tag(self) -> &'static str {
        match self {
            Self::Initialized => "init",
            Self::DropoutReset => "reset",
            Self::Nominal => "nom",
            Self::SoftInflated => "soft",
            Self::TrackerInnovationSpike => "spike",
            Self::TrackSwapReset => "swap_rst",
        }
    }
}

/// Forward-predicted strobe ROI center, positive scale, `3 sigma` bounds, and gating status.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StrobeRoiPrediction {
    /// Predicted horizontal box center in pixels.
    pub cx: f64,
    /// Predicted vertical box center in pixels.
    pub cy: f64,
    /// Predicted strictly positive face scale `exp(ln_s)` in pixels.
    pub scale_px: f64,
    /// Horizontal `3 sigma` prediction padding in pixels.
    pub pad_3sigma_x_px: f64,
    /// Vertical `3 sigma` prediction padding in pixels.
    pub pad_3sigma_y_px: f64,
    /// Conservative upper `3 sigma` multiplicative scale factor `exp(3 * sqrt(P_ll))`.
    pub scale_3sigma_mult: f64,
    /// Estimated translational face speed `hypot(vx, vy)` in pixels/sec.
    pub speed_px_per_sec: f64,
    /// Pre-update innovation Mahalanobis squared distance `d_M^2 >= 0.0`.
    pub mahalanobis_sq: f64,
    /// Innovation gating classification for this frame.
    pub gate_status: KalmanGateStatus,
}

/// Configuration for [`KalmanStrobeTracker`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KalmanTrackerConfig {
    /// Scale-normalized positional CWNA acceleration PSD (`s^-3/2`, default `2.5`).
    pub q_pos_rel: f64,
    /// Log-scale CWNA acceleration PSD (`s^-3/2`, default `1.5`).
    pub q_scale: f64,
    /// Scale-proportional positional measurement std fraction (default `0.015`).
    pub r_pos_rel: f64,
    /// Log-scale measurement std (default `0.025`).
    pub r_scale: f64,
    /// Maximum elapsed interval before dropout reset in seconds (default `0.25`).
    pub max_dt_sec: f64,
}

impl Default for KalmanTrackerConfig {
    fn default() -> Self {
        Self {
            q_pos_rel: 2.5,
            q_scale: 1.5,
            r_pos_rel: 0.015,
            r_scale: 0.025,
            max_dt_sec: ONE_EURO_MAX_DT_SEC,
        }
    }
}

impl KalmanTrackerConfig {
    /// Returns `true` when all process/measurement noise and timing bounds are valid.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.q_pos_rel.is_finite()
            && self.q_pos_rel > 0.0
            && self.q_scale.is_finite()
            && self.q_scale > 0.0
            && self.r_pos_rel.is_finite()
            && self.r_pos_rel > 0.0
            && self.r_scale.is_finite()
            && self.r_scale > 0.0
            && self.max_dt_sec.is_finite()
            && self.max_dt_sec > ONE_EURO_MIN_DT_SEC
    }
}

/// Symmetrizes a `6x6` matrix bit-identically and enforces the diagonal floor `SPD_FLOOR`.
#[inline]
fn symmetrize_and_floor_6x6(p: &mut [[f64; 6]; 6]) {
    for i in 0..6 {
        p[i][i] = p[i][i].max(SPD_FLOOR);
        for j in (i + 1)..6 {
            let avg = 0.5 * (p[i][j] + p[j][i]);
            p[i][j] = avg;
            p[j][i] = avg;
        }
    }
}

/// Exact `3x3` Cholesky factorization `S = L * L^T` with diagonal pivot floor `SPD_FLOOR`.
fn cholesky_3x3(s: [[f64; 3]; 3]) -> Option<[[f64; 3]; 3]> {
    let s00 = s[0][0];
    let s10 = 0.5 * (s[1][0] + s[0][1]);
    let s20 = 0.5 * (s[2][0] + s[0][2]);
    let s11 = s[1][1];
    let s21 = 0.5 * (s[2][1] + s[1][2]);
    let s22 = s[2][2];

    let d0 = s00.max(SPD_FLOOR);
    if !d0.is_finite() {
        return None;
    }
    let l00 = d0.sqrt();
    let l10 = s10 / l00;
    let l20 = s20 / l00;

    let d1 = (s11 - l10 * l10).max(SPD_FLOOR);
    if !d1.is_finite() {
        return None;
    }
    let l11 = d1.sqrt();
    let l21 = (s21 - l20 * l10) / l11;

    let d2 = (s22 - l20 * l20 - l21 * l21).max(SPD_FLOOR);
    if !d2.is_finite() {
        return None;
    }
    let l22 = d2.sqrt();

    let l = [[l00, 0.0, 0.0], [l10, l11, 0.0], [l20, l21, l22]];
    for row in &l {
        for &v in row {
            if !v.is_finite() {
                return None;
            }
        }
    }
    Some(l)
}

/// Computes `nu^T (L L^T)^{-1} nu = ||L^{-1} nu||_2^2 >= 0` from lower-triangular `L`.
#[inline]
fn mahalanobis_sq_from_chol(l: &[[f64; 3]; 3], nu: [f64; 3]) -> Option<f64> {
    let y0 = nu[0] / l[0][0];
    let y1 = (nu[1] - l[1][0] * y0) / l[1][1];
    let y2 = (nu[2] - l[2][0] * y0 - l[2][1] * y1) / l[2][2];
    let d2 = y0 * y0 + y1 * y1 + y2 * y2;
    if d2.is_finite() && d2 >= 0.0 {
        Some(d2)
    } else {
        None
    }
}

/// Computes symmetric inverse `(L L^T)^{-1}` from lower-triangular `3x3` Cholesky factor `L`.
fn invert_from_chol_3x3(l: &[[f64; 3]; 3]) -> Option<[[f64; 3]; 3]> {
    let mut inv = [[0.0_f64; 3]; 3];
    for col in 0..3 {
        let mut e = [0.0_f64; 3];
        e[col] = 1.0;
        // Forward solve L y = e.
        let y0 = e[0] / l[0][0];
        let y1 = (e[1] - l[1][0] * y0) / l[1][1];
        let y2 = (e[2] - l[2][0] * y0 - l[2][1] * y1) / l[2][2];
        // Backward solve L^T x = y.
        let x2 = y2 / l[2][2];
        let x1 = (y1 - l[2][1] * x2) / l[1][1];
        let x0 = (y0 - l[1][0] * x1 - l[2][0] * x2) / l[0][0];
        inv[0][col] = x0;
        inv[1][col] = x1;
        inv[2][col] = x2;
    }
    for i in 0..3 {
        for j in (i + 1)..3 {
            let avg = 0.5 * (inv[i][j] + inv[j][i]);
            inv[i][j] = avg;
            inv[j][i] = avg;
        }
    }
    for row in &inv {
        for &v in row {
            if !v.is_finite() {
                return None;
            }
        }
    }
    Some(inv)
}

/// 6-state `[cx, cy, ln(s), vx, vy, v_ln_s]` Joseph-form CWNA Kalman strobe predictor.
#[derive(Clone, Debug, PartialEq)]
pub struct KalmanStrobeTracker {
    cfg: KalmanTrackerConfig,
    x: [f64; 6],
    p: [[f64; 6]; 6],
    initialized: bool,
    last_ts_sec: Option<f64>,
    last_stream_epoch: Option<u64>,
    /// Candidate hard spike `(z_cand, ts_sec, scale_px)` awaiting 2-frame coherence check.
    pending_spike: Option<([f64; 3], f64, f64)>,
}

impl KalmanStrobeTracker {
    /// Constructs a validated 6-state Kalman strobe tracker.
    ///
    /// Returns `None` if any noise parameter or `max_dt_sec` is non-finite or invalid.
    #[must_use]
    pub fn new(cfg: KalmanTrackerConfig) -> Option<Self> {
        if !cfg.is_valid() {
            return None;
        }
        Some(Self {
            cfg,
            x: [0.0; 6],
            p: Self::prior_covariance(100.0),
            initialized: false,
            last_ts_sec: None,
            last_stream_epoch: None,
            pending_spike: None,
        })
    }

    /// Resets tracker state to uninitialized.
    pub fn reset(&mut self) {
        self.x = [0.0; 6];
        self.p = Self::prior_covariance(100.0);
        self.initialized = false;
        self.last_ts_sec = None;
        self.last_stream_epoch = None;
        self.pending_spike = None;
    }

    /// Explicit diagonal SPD prior covariance `P_0(s_0)`.
    fn prior_covariance(scale_px: f64) -> [[f64; 6]; 6] {
        let s = clamp_safe(scale_px, MIN_FACE_SCALE_PX, MAX_FACE_SCALE_PX);
        let p_pos = ((0.03 * s) * (0.03 * s)).max(SPD_FLOOR);
        let p_ln_s = (0.05 * 0.05_f64).max(SPD_FLOOR);
        let p_vel = ((0.50 * s) * (0.50 * s)).max(SPD_FLOOR);
        let p_v_ln_s = (0.50 * 0.50_f64).max(SPD_FLOOR);
        let mut p = [[0.0_f64; 6]; 6];
        p[0][0] = p_pos;
        p[1][1] = p_pos;
        p[2][2] = p_ln_s;
        p[3][3] = p_vel;
        p[4][4] = p_vel;
        p[5][5] = p_v_ln_s;
        p
    }

    /// Propagates `(x, P)` forward by `dt > 0` under constant-velocity `F(dt)`
    /// and strictly SPD CWNA process noise `Q(dt) + 1e-12 * I_6`.
    fn predict_step(
        x: [f64; 6],
        p: [[f64; 6]; 6],
        dt: f64,
        cfg: &KalmanTrackerConfig,
    ) -> ([f64; 6], [[f64; 6]; 6]) {
        let x_pred = [
            x[0] + dt * x[3],
            x[1] + dt * x[4],
            x[2] + dt * x[5],
            x[3],
            x[4],
            x[5],
        ];

        let mut p_pred = [[0.0_f64; 6]; 6];
        let dt2 = dt * dt;
        for i in 0..3 {
            for j in 0..3 {
                // Top-left: P_00 + dt * (P_10 + P_01) + dt^2 * P_11
                p_pred[i][j] = p[i][j] + dt * (p[i + 3][j] + p[i][j + 3]) + dt2 * p[i + 3][j + 3];
                // Top-right: P_01 + dt * P_11
                p_pred[i][j + 3] = p[i][j + 3] + dt * p[i + 3][j + 3];
                // Bottom-left: P_10 + dt * P_11
                p_pred[i + 3][j] = p[i + 3][j] + dt * p[i + 3][j + 3];
                // Bottom-right: P_11
                p_pred[i + 3][j + 3] = p[i + 3][j + 3];
            }
        }

        let ln_min = MIN_FACE_SCALE_PX.ln();
        let ln_max = MAX_FACE_SCALE_PX.ln();
        let s_hat = clamp_safe(x[2], ln_min, ln_max).exp();
        let q_pos = (cfg.q_pos_rel * s_hat) * (cfg.q_pos_rel * s_hat);
        let q_ln_s = cfg.q_scale * cfg.q_scale;
        let q_axes = [q_pos, q_pos, q_ln_s];
        let dt3_over_3 = (dt2 * dt) / 3.0;
        let dt2_over_2 = 0.5 * dt2;

        for (axis, &q_a) in q_axes.iter().enumerate() {
            p_pred[axis][axis] += q_a * dt3_over_3 + SPD_FLOOR;
            p_pred[axis][axis + 3] += q_a * dt2_over_2;
            p_pred[axis + 3][axis] += q_a * dt2_over_2;
            p_pred[axis + 3][axis + 3] += q_a * dt + SPD_FLOOR;
        }

        symmetrize_and_floor_6x6(&mut p_pred);
        (x_pred, p_pred)
    }

    /// Computes Joseph-form posterior `(x_{k|k}, P_{k|k})` from `(x_pred, p_pred)`,
    /// innovation `nu`, effective diagonal measurement variance `r_eff`, and `S_eff^{-1}`.
    fn joseph_update(
        x_pred: [f64; 6],
        p_pred: [[f64; 6]; 6],
        nu: [f64; 3],
        r_eff: [f64; 3],
        s_eff_inv: &[[f64; 3]; 3],
    ) -> Option<([f64; 6], [[f64; 6]; 6])> {
        // K = P_pred * H^T * S_eff^{-1}, where H = [I_3 | 0].
        let mut k_gain = [[0.0_f64; 3]; 6];
        for i in 0..6 {
            for j in 0..3 {
                k_gain[i][j] = p_pred[i][0] * s_eff_inv[0][j]
                    + p_pred[i][1] * s_eff_inv[1][j]
                    + p_pred[i][2] * s_eff_inv[2][j];
            }
        }

        let mut x_upd = [0.0_f64; 6];
        for i in 0..6 {
            x_upd[i] =
                x_pred[i] + k_gain[i][0] * nu[0] + k_gain[i][1] * nu[1] + k_gain[i][2] * nu[2];
            if !x_upd[i].is_finite() {
                return None;
            }
        }

        // A = I_6 - K * H.
        let mut a = [[0.0_f64; 6]; 6];
        for i in 0..6 {
            a[i][i] = 1.0;
            for j in 0..3 {
                a[i][j] -= k_gain[i][j];
            }
        }

        // T = A * P_pred.
        let mut t_mat = [[0.0_f64; 6]; 6];
        for (i, a_row) in a.iter().enumerate() {
            for j in 0..6 {
                let mut sum = 0.0;
                for (&a_im, p_row) in a_row.iter().zip(p_pred.iter()) {
                    sum += a_im * p_row[j];
                }
                t_mat[i][j] = sum;
            }
        }

        // P_upd = T * A^T + K * diag(r_eff) * K^T.
        let mut p_upd = [[0.0_f64; 6]; 6];
        for i in 0..6 {
            for j in 0..6 {
                let mut apa = 0.0;
                for m in 0..6 {
                    apa += t_mat[i][m] * a[j][m];
                }
                let krk = k_gain[i][0] * r_eff[0] * k_gain[j][0]
                    + k_gain[i][1] * r_eff[1] * k_gain[j][1]
                    + k_gain[i][2] * r_eff[2] * k_gain[j][2];
                let val = apa + krk;
                if !val.is_finite() {
                    return None;
                }
                p_upd[i][j] = val;
            }
        }

        symmetrize_and_floor_6x6(&mut p_upd);
        Some((x_upd, p_upd))
    }

    /// Formats the strobe-ahead ROI prediction from current `(self.x, self.p)`.
    fn build_prediction(
        &self,
        ahead_clamped: f64,
        mahalanobis_sq: f64,
        gate_status: KalmanGateStatus,
    ) -> StrobeRoiPrediction {
        let (x_ahead, p_ahead) = if ahead_clamped > 0.0 {
            Self::predict_step(self.x, self.p, ahead_clamped, &self.cfg)
        } else {
            (self.x, self.p)
        };
        let ln_min = MIN_FACE_SCALE_PX.ln();
        let ln_max = MAX_FACE_SCALE_PX.ln();
        let ln_s_clamped = clamp_safe(x_ahead[2], ln_min, ln_max);
        let scale_px = ln_s_clamped.exp();
        let pad_3sigma_x_px = 3.0 * p_ahead[0][0].max(0.0).sqrt();
        let pad_3sigma_y_px = 3.0 * p_ahead[1][1].max(0.0).sqrt();
        let scale_3sigma_mult = (3.0 * p_ahead[2][2].max(0.0).sqrt()).min(20.0).exp();
        let speed_px_per_sec = self.x[3].hypot(self.x[4]);

        StrobeRoiPrediction {
            cx: x_ahead[0],
            cy: x_ahead[1],
            scale_px,
            pad_3sigma_x_px,
            pad_3sigma_y_px,
            scale_3sigma_mult,
            speed_px_per_sec,
            mahalanobis_sq,
            gate_status,
        }
    }

    /// Updates state from measured `(cx, cy, scale_px)` at monotonic `ts_sec`
    /// and returns a strobe-ahead ROI prediction for `ahead_sec` (clamped to
    /// `[0.0, KALMAN_MAX_AHEAD_SEC]`).
    ///
    /// Returns `None` without mutating internal state if any coordinate,
    /// `ts_sec`, or `ahead_sec` is non-finite, or if `scale_px <= 0.0`.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "matches the Phase 4 Spec Section 6.4 public contract for \
                  KalmanStrobeTracker::update_and_predict"
    )]
    pub fn update_and_predict(
        &mut self,
        cx: f64,
        cy: f64,
        scale_px: f64,
        ts_sec: f64,
        stream_epoch: u64,
        discontinuity: bool,
        ahead_sec: f64,
    ) -> Option<StrobeRoiPrediction> {
        if !cx.is_finite()
            || !cy.is_finite()
            || !scale_px.is_finite()
            || scale_px <= 0.0
            || !ts_sec.is_finite()
            || !ahead_sec.is_finite()
        {
            return None;
        }

        let ln_s = scale_px.ln();
        if !ln_s.is_finite() {
            return None;
        }
        let z_k = [cx, cy, ln_s];
        let ahead_clamped = clamp_safe(ahead_sec, 0.0, KALMAN_MAX_AHEAD_SEC);

        // First initialization, discontinuity, stream epoch break, or dropout > max_dt_sec.
        if !self.initialized {
            self.x = [cx, cy, ln_s, 0.0, 0.0, 0.0];
            self.p = Self::prior_covariance(scale_px);
            self.initialized = true;
            self.last_ts_sec = Some(ts_sec);
            self.last_stream_epoch = Some(stream_epoch);
            self.pending_spike = None;
            return Some(self.build_prediction(ahead_clamped, 0.0, KalmanGateStatus::Initialized));
        }

        let prev_ts = self.last_ts_sec?;
        let epoch_changed = self.last_stream_epoch != Some(stream_epoch);
        let dt_raw = ts_sec - prev_ts;
        if !epoch_changed && !discontinuity && (!dt_raw.is_finite() || dt_raw < 0.0) {
            return None;
        }

        if discontinuity || epoch_changed || dt_raw > self.cfg.max_dt_sec {
            self.x = [cx, cy, ln_s, 0.0, 0.0, 0.0];
            self.p = Self::prior_covariance(scale_px);
            self.last_ts_sec = Some(ts_sec);
            self.last_stream_epoch = Some(stream_epoch);
            self.pending_spike = None;
            return Some(self.build_prediction(ahead_clamped, 0.0, KalmanGateStatus::DropoutReset));
        }

        // Duplicate or tiny dt <= 1e-6: skip prediction (F = I, Q = 0).
        let (x_pred, p_pred) = if dt_raw <= ONE_EURO_MIN_DT_SEC {
            (self.x, self.p)
        } else {
            Self::predict_step(self.x, self.p, dt_raw, &self.cfg)
        };
        let next_ts = prev_ts.max(ts_sec);
        let pred_scale = clamp_safe(x_pred[2].exp(), MIN_FACE_SCALE_PX, MAX_FACE_SCALE_PX);

        // Scale-proportional measurement noise R_k keyed to predicted scale so
        // an untrusted spoof bbox jump cannot inflate its own gate.
        let r_pos =
            ((self.cfg.r_pos_rel * pred_scale) * (self.cfg.r_pos_rel * pred_scale)).max(SPD_FLOOR);
        let r_ln_s = (self.cfg.r_scale * self.cfg.r_scale).max(SPD_FLOOR);
        let r_k = [r_pos, r_pos, r_ln_s];

        let nu = [z_k[0] - x_pred[0], z_k[1] - x_pred[1], z_k[2] - x_pred[2]];
        let mut s_mat = [[0.0_f64; 3]; 3];
        for i in 0..3 {
            for j in 0..3 {
                s_mat[i][j] = p_pred[i][j];
            }
            s_mat[i][i] += r_k[i];
        }

        let chol_s = cholesky_3x3(s_mat)?;
        let d_m_sq = mahalanobis_sq_from_chol(&chol_s, nu)?;

        // 3-regime chi^2_3 gating.
        if d_m_sq <= KALMAN_CHI2_SOFT_99 {
            let s_inv = invert_from_chol_3x3(&chol_s)?;
            let (x_upd, p_upd) = Self::joseph_update(x_pred, p_pred, nu, r_k, &s_inv)?;
            self.x = x_upd;
            self.p = p_upd;
            self.last_ts_sec = Some(next_ts);
            self.last_stream_epoch = Some(stream_epoch);
            self.pending_spike = None;
            return Some(self.build_prediction(ahead_clamped, d_m_sq, KalmanGateStatus::Nominal));
        }

        if d_m_sq <= KALMAN_CHI2_HARD_999 {
            let infl = d_m_sq / KALMAN_CHI2_SOFT_99;
            let r_eff = [r_k[0] * infl, r_k[1] * infl, r_k[2] * infl];
            let mut s_eff = [[0.0_f64; 3]; 3];
            for i in 0..3 {
                for j in 0..3 {
                    s_eff[i][j] = p_pred[i][j];
                }
                s_eff[i][i] += r_eff[i];
            }
            let chol_eff = cholesky_3x3(s_eff)?;
            let s_eff_inv = invert_from_chol_3x3(&chol_eff)?;
            let (x_upd, p_upd) = Self::joseph_update(x_pred, p_pred, nu, r_eff, &s_eff_inv)?;
            self.x = x_upd;
            self.p = p_upd;
            self.last_ts_sec = Some(next_ts);
            self.last_stream_epoch = Some(stream_epoch);
            self.pending_spike = None;
            return Some(self.build_prediction(
                ahead_clamped,
                d_m_sq,
                KalmanGateStatus::SoftInflated,
            ));
        }

        // Hard innovation spike (d_M^2 > 16.266).
        if let Some((z_prev, t_prev, _s_prev)) = self.pending_spike {
            let dt_sp = (ts_sec - t_prev).max(1e-3);
            let motion_pos_var = (SWAP_COH_V_MAX_REL * pred_scale * dt_sp).powi(2);
            let motion_ln_s_var = (SWAP_COH_V_LN_S_MAX * dt_sp).powi(2);
            let s_coh_diag = [
                (2.0 * r_k[0] + motion_pos_var).max(SPD_FLOOR),
                (2.0 * r_k[1] + motion_pos_var).max(SPD_FLOOR),
                (2.0 * r_k[2] + motion_ln_s_var).max(SPD_FLOOR),
            ];
            let dz = [z_k[0] - z_prev[0], z_k[1] - z_prev[1], z_k[2] - z_prev[2]];
            let coh_d2 = (dz[0] * dz[0]) / s_coh_diag[0]
                + (dz[1] * dz[1]) / s_coh_diag[1]
                + (dz[2] * dz[2]) / s_coh_diag[2];

            if coh_d2.is_finite() && coh_d2 <= KALMAN_CHI2_SOFT_99 {
                let s_clamped = clamp_safe(scale_px, MIN_FACE_SCALE_PX, MAX_FACE_SCALE_PX);
                let v_pos_cap = SWAP_COH_V_MAX_REL * s_clamped;
                let vx = clamp_safe(dz[0] / dt_sp, -v_pos_cap, v_pos_cap);
                let vy = clamp_safe(dz[1] / dt_sp, -v_pos_cap, v_pos_cap);
                let v_ln_s = clamp_safe(dz[2] / dt_sp, -SWAP_COH_V_LN_S_MAX, SWAP_COH_V_LN_S_MAX);
                self.x = [z_k[0], z_k[1], z_k[2], vx, vy, v_ln_s];
                self.p = Self::prior_covariance(scale_px);
                self.last_ts_sec = Some(next_ts);
                self.last_stream_epoch = Some(stream_epoch);
                self.pending_spike = None;
                return Some(self.build_prediction(
                    ahead_clamped,
                    d_m_sq,
                    KalmanGateStatus::TrackSwapReset,
                ));
            }
        }

        // Single-spike hold (or non-coherent second glitch): explicitly persist
        // predicted (x_{k|k-1}, P_{k|k-1}) and store latest spike candidate.
        self.x = x_pred;
        self.p = p_pred;
        self.last_ts_sec = Some(next_ts);
        self.last_stream_epoch = Some(stream_epoch);
        self.pending_spike = Some((z_k, ts_sec, scale_px));
        Some(self.build_prediction(
            ahead_clamped,
            d_m_sq,
            KalmanGateStatus::TrackerInnovationSpike,
        ))
    }

    /// Returns the current `6x6` posterior covariance matrix `P`.
    #[must_use]
    pub fn covariance(&self) -> &[[f64; 6]; 6] {
        &self.p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_f64(&mut self) -> f64 {
            let bits = (self.next_u64() >> 11) as f64;
            bits * (1.0 / ((1u64 << 53) as f64))
        }

        fn next_gauss(&mut self) -> f64 {
            let u1 = self.next_f64().max(1e-12);
            let u2 = self.next_f64();
            (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
        }
    }

    fn base_landmarks(cx: f32, cy: f32, iod: f32) -> [(f32, f32); 5] {
        let half = 0.5 * iod;
        [
            (cx - half, cy - 0.15 * iod),
            (cx + half, cy - 0.15 * iod),
            (cx, cy + 0.20 * iod),
            (cx - 0.35 * iod, cy + 0.55 * iod),
            (cx + 0.35 * iod, cy + 0.55 * iod),
        ]
    }

    fn is_strictly_spd_6x6(p: &[[f64; 6]; 6]) -> bool {
        let mut l = [[0.0_f64; 6]; 6];
        for i in 0..6 {
            for j in 0..=i {
                let mut sum = p[i][j];
                for k in 0..j {
                    sum -= l[i][k] * l[j][k];
                }
                if i == j {
                    if !sum.is_finite() || sum <= 0.0 {
                        return false;
                    }
                    l[i][j] = sum.sqrt();
                } else {
                    l[i][j] = sum / l[j][j];
                    if !l[i][j].is_finite() {
                        return false;
                    }
                }
            }
        }
        true
    }

    #[test]
    fn one_euro_reduces_stationary_jitter_enforces_iod_clamp_with_writeback_and_resets_on_dropout()
    {
        // Config validation.
        let base_cfg = OneEuroConfig::default();
        assert!(OneEuroLandmarkSet::new(base_cfg).is_some());
        {
            let mut bad = base_cfg;
            bad.min_cutoff_hz = 0.0;
            assert!(OneEuroLandmarkSet::new(bad).is_none());
        }
        {
            let mut bad = base_cfg;
            bad.beta_iod_norm = -1.0;
            assert!(OneEuroLandmarkSet::new(bad).is_none());
        }
        {
            let mut bad = base_cfg;
            bad.d_cutoff_hz = f64::NAN;
            assert!(OneEuroLandmarkSet::new(bad).is_none());
        }
        {
            let mut bad = base_cfg;
            bad.max_dt_sec = 0.0;
            assert!(OneEuroLandmarkSet::new(bad).is_none());
        }
        {
            let mut bad = base_cfg;
            bad.max_iod_residual_frac = 0.0;
            assert!(OneEuroLandmarkSet::new(bad).is_none());
        }

        // 1. Stationary jitter RMS reduction >= 50% at 30 fps, iod_px = 80.0.
        let mut filter = OneEuroLandmarkSet::new(base_cfg).expect("valid filter");
        let true_lm = base_landmarks(240.0, 200.0, 80.0);
        let mut rng = SplitMix64(0x5a17_4a5e_1234_5678);
        let dt = 1.0 / 30.0;
        let mut raw_sq = 0.0_f64;
        let mut filt_sq = 0.0_f64;
        let mut count = 0usize;

        for k in 0..120 {
            let mut noisy = true_lm;
            for pt in &mut noisy {
                pt.0 += (0.8 * rng.next_gauss()) as f32;
                pt.1 += (0.8 * rng.next_gauss()) as f32;
            }
            let out = filter
                .update(noisy, k as f64 * dt, 1, false)
                .expect("valid update");
            if k >= 15 {
                for i in 0..5 {
                    let rx = f64::from(noisy[i].0 - true_lm[i].0);
                    let ry = f64::from(noisy[i].1 - true_lm[i].1);
                    let fx = f64::from(out[i].0 - true_lm[i].0);
                    let fy = f64::from(out[i].1 - true_lm[i].1);
                    raw_sq += rx * rx + ry * ry;
                    filt_sq += fx * fx + fy * fy;
                    count += 1;
                }
            }
        }
        let raw_rms = (raw_sq / count as f64).sqrt();
        let filt_rms = (filt_sq / count as f64).sqrt();
        assert!(
            filt_rms <= 0.50 * raw_rms,
            "expected >= 50% jitter RMS drop: raw={raw_rms:.4}, filt={filt_rms:.4}"
        );

        // 2. Sudden 1200 px/s head turn (+40 px in 1/30 s) -> <= 0.04 * IOD clamp AND write-back.
        filter.reset();
        let lm0 = base_landmarks(200.0, 200.0, 80.0);
        for k in 0..10 {
            let _ = filter
                .update(lm0, k as f64 * dt, 1, false)
                .expect("settle stationary");
        }
        let lm_jump = base_landmarks(240.0, 200.0, 80.0);
        let out_jump = filter
            .update(lm_jump, 10.0 * dt, 1, false)
            .expect("fast head turn");
        let r_max = 0.04 * 80.0;
        for i in 0..5 {
            let d = f64::from(out_jump[i].0 - lm_jump[i].0)
                .hypot(f64::from(out_jump[i].1 - lm_jump[i].1));
            assert!(
                d <= r_max + 1e-5,
                "landmark {i} exceeded 0.04 * IOD clamp: dist={d:.6} > {r_max:.6}"
            );
        }
        // Verify mandatory write-back into x_hat: immediately following frame holding at lm_jump
        // must move monotonically from out_jump toward lm_jump with zero snap-back or overshoot.
        let out_next = filter
            .update(lm_jump, 11.0 * dt, 1, false)
            .expect("frame after clamp");
        for i in 0..5 {
            assert!(
                out_next[i].0 >= out_jump[i].0 - 1e-5 && out_next[i].0 <= lm_jump[i].0 + 1e-5,
                "write-back violation on landmark {i}: jump={} next={} target={}",
                out_jump[i].0,
                out_next[i].0,
                lm_jump[i].0
            );
        }

        // 3. Zero/tiny dt holds previous filtered landmarks unchanged; negative dt returns None
        // without mutating filter state.
        let lm_other = base_landmarks(260.0, 210.0, 80.0);
        for dup_ts in [11.0 * dt, 11.0 * dt + 5e-7] {
            let held = filter
                .update(lm_other, dup_ts, 1, false)
                .expect("tiny dt holds");
            assert_eq!(held, out_next);
        }
        let snap_before_back = filter.clone();
        assert!(filter.update(lm_other, 10.5 * dt, 1, false).is_none());
        assert_eq!(filter, snap_before_back);

        // 4. Dropout (dt > 0.25), discontinuity == true, and stream_epoch change reset cleanly.
        let lm_after_drop = base_landmarks(310.0, 180.0, 80.0);
        let drop_out = filter
            .update(lm_after_drop, 11.0 * dt + 0.40, 1, false)
            .expect("dropout reset");
        assert_eq!(drop_out, lm_after_drop);

        let lm_disc = base_landmarks(150.0, 260.0, 80.0);
        let disc_out = filter
            .update(lm_disc, 11.0 * dt + 0.43, 1, true)
            .expect("discontinuity reset");
        assert_eq!(disc_out, lm_disc);

        let lm_epoch = base_landmarks(290.0, 220.0, 80.0);
        let epoch_out = filter
            .update(lm_epoch, 0.01, 2, false)
            .expect("stream epoch reset even with ts reset");
        assert_eq!(epoch_out, lm_epoch);

        // 5. Non-finite coordinates, NaN ts_sec, or iod_px <= 0.0 return None without mutation.
        let snapshot = filter.clone();
        let mut nan_lm = lm_epoch;
        nan_lm[2].0 = f32::NAN;
        assert!(filter.update(nan_lm, 0.04, 2, false).is_none());
        assert_eq!(filter, snapshot);

        let mut inf_lm = lm_epoch;
        inf_lm[4].1 = f32::INFINITY;
        assert!(filter.update(inf_lm, 0.04, 2, false).is_none());
        assert_eq!(filter, snapshot);

        assert!(filter.update(lm_epoch, f64::NAN, 2, false).is_none());
        assert_eq!(filter, snapshot);

        let mut zero_iod_lm = lm_epoch;
        zero_iod_lm[1] = zero_iod_lm[0];
        assert!(filter.update(zero_iod_lm, 0.04, 2, false).is_none());
        assert_eq!(filter, snapshot);
    }

    #[test]
    fn kalman_ln_scale_stays_positive_unconditionally_and_joseph_p_stays_spd_for_10000_steps() {
        // Config validation.
        let cfg = KalmanTrackerConfig::default();
        assert!(KalmanStrobeTracker::new(cfg).is_some());
        for bad in [
            KalmanTrackerConfig {
                q_pos_rel: 0.0,
                ..cfg
            },
            KalmanTrackerConfig {
                q_scale: -1.0,
                ..cfg
            },
            KalmanTrackerConfig {
                r_pos_rel: f64::NAN,
                ..cfg
            },
            KalmanTrackerConfig {
                r_scale: 0.0,
                ..cfg
            },
            KalmanTrackerConfig {
                max_dt_sec: 1e-7,
                ..cfg
            },
        ] {
            assert!(KalmanStrobeTracker::new(bad).is_none());
        }

        // 1. Rapid receding face scale: scale_px = exp(ln_s) > 0 unconditionally.
        let mut rec = KalmanStrobeTracker::new(cfg).expect("valid tracker");
        let dt = 1.0 / 30.0;
        for k in 0..25 {
            let s = (240.0 * (-0.12 * k as f64).exp()).max(8.5);
            let pred = rec
                .update_and_predict(320.0, 240.0, s, k as f64 * dt, 1, false, 0.050)
                .expect("valid receding step");
            assert!(
                pred.scale_px.is_finite() && pred.scale_px > 0.0,
                "scale_px must remain strictly positive, got {}",
                pred.scale_px
            );
            assert!(pred.scale_3sigma_mult.is_finite() && pred.scale_3sigma_mult >= 1.0);
        }

        // Duplicate / tiny dt <= 1e-6 skips prediction cleanly without NaN.
        let dup = rec
            .update_and_predict(320.0, 240.0, 12.0, 24.0 * dt, 1, false, 0.020)
            .expect("duplicate ts must succeed");
        assert!(dup.cx.is_finite() && dup.scale_px > 0.0);

        // Invalid input guard: must return None without mutating state.
        let snap = rec.clone();
        assert!(rec
            .update_and_predict(f64::NAN, 240.0, 100.0, 1.0, 1, false, 0.02)
            .is_none());
        assert!(rec
            .update_and_predict(320.0, 240.0, 0.0, 1.0, 1, false, 0.02)
            .is_none());
        assert!(rec
            .update_and_predict(320.0, 240.0, -50.0, 1.0, 1, false, 0.02)
            .is_none());
        assert!(rec
            .update_and_predict(320.0, 240.0, 100.0, 1.0, 1, false, f64::NAN)
            .is_none());
        assert_eq!(rec, snap);

        // 2. 10,000 variable-dt (15-60 fps) steps: exact P symmetry and 6x6 Cholesky SPD every step.
        let mut trk = KalmanStrobeTracker::new(cfg).expect("valid tracker");
        let mut rng = SplitMix64(0xc0de_cafe_8765_4321);
        let mut t = 0.0_f64;
        for step in 0..10_000 {
            let step_dt = (1.0 / 60.0) + rng.next_f64() * ((1.0 / 15.0) - (1.0 / 60.0));
            if step > 0 {
                t += step_dt;
            }
            let true_cx = 320.0 + 45.0 * (0.8 * t).sin();
            let true_cy = 240.0 + 25.0 * (0.6 * t).cos();
            let true_s = 160.0 * (1.0 + 0.15 * (0.4 * t).sin());
            let meas_cx = true_cx + 1.2 * rng.next_gauss();
            let meas_cy = true_cy + 1.2 * rng.next_gauss();
            let meas_s = (true_s * (0.01 * rng.next_gauss()).exp()).max(20.0);

            let pred = trk
                .update_and_predict(meas_cx, meas_cy, meas_s, t, 1, false, 0.025)
                .expect("valid long-horizon step");
            assert!(pred.cx.is_finite() && pred.cy.is_finite() && pred.scale_px > 0.0);
            let p = trk.covariance();
            for i in 0..6 {
                for j in 0..6 {
                    assert_eq!(
                        p[i][j], p[j][i],
                        "exact symmetry broken at step={step} ({i},{j})"
                    );
                }
            }
            assert!(
                is_strictly_spd_6x6(p),
                "covariance P lost strict SPD at step={step}"
            );
        }

        // 3. Strobe-ahead (33 ms) ROI RMSE drops >= 45% vs zero-order hold with >= 99% 3-sigma containment.
        let mut trk_ahead = KalmanStrobeTracker::new(cfg).expect("valid tracker");
        let mut rng2 = SplitMix64(0x1122_3344_5566_7788);
        let ahead = 1.0 / 30.0;
        let frame_dt = 1.0 / 30.0;
        let mut zoh_sq = 0.0_f64;
        let mut pred_sq = 0.0_f64;
        let mut contained = 0usize;
        let mut eval_n = 0usize;

        for k in 0..300 {
            let ts = k as f64 * frame_dt;
            let pos = |time: f64| -> (f64, f64, f64) {
                (
                    320.0 + 160.0 * (1.5 * time).sin(),
                    240.0 + 90.0 * (1.2 * time).cos(),
                    160.0 + 15.0 * (0.7 * time).sin(),
                )
            };
            let (cx_now, cy_now, s_now) = pos(ts);
            let (cx_fut, cy_fut, _s_fut) = pos(ts + ahead);
            let meas_cx = cx_now + 1.5 * rng2.next_gauss();
            let meas_cy = cy_now + 1.5 * rng2.next_gauss();
            let meas_s = s_now * (0.015 * rng2.next_gauss()).exp();

            let pred = trk_ahead
                .update_and_predict(meas_cx, meas_cy, meas_s, ts, 1, false, ahead)
                .expect("valid strobe prediction");
            if k >= 20 {
                let zx = meas_cx - cx_fut;
                let zy = meas_cy - cy_fut;
                let px = pred.cx - cx_fut;
                let py = pred.cy - cy_fut;
                zoh_sq += zx * zx + zy * zy;
                pred_sq += px * px + py * py;
                if px.abs() <= pred.pad_3sigma_x_px && py.abs() <= pred.pad_3sigma_y_px {
                    contained += 1;
                }
                eval_n += 1;
            }
        }
        let zoh_rmse = (zoh_sq / eval_n as f64).sqrt();
        let pred_rmse = (pred_sq / eval_n as f64).sqrt();
        let containment = (contained as f64) / (eval_n as f64);
        assert!(
            pred_rmse <= 0.55 * zoh_rmse,
            "strobe-ahead RMSE did not drop >= 45%: pred={pred_rmse:.3} vs zoh={zoh_rmse:.3}"
        );
        assert!(
            containment >= 0.99,
            "3-sigma containment below 99%: {containment:.4}"
        );
    }

    #[test]
    fn kalman_chi2_gating_rejects_glitches_and_detects_fast_400px_per_sec_2frame_swap() {
        let cfg = KalmanTrackerConfig::default();
        let mut trk = KalmanStrobeTracker::new(cfg).expect("valid tracker");
        let dt = 1.0 / 30.0;
        let mut t = 0.0_f64;

        // Warm up steady track at (320, 240, 160).
        for k in 0..20 {
            t = k as f64 * dt;
            let pred = trk
                .update_and_predict(320.0, 240.0, 160.0, t, 1, false, 0.0)
                .expect("warmup");
            if k == 0 {
                assert_eq!(pred.gate_status, KalmanGateStatus::Initialized);
            } else {
                assert_eq!(pred.gate_status, KalmanGateStatus::Nominal);
            }
        }

        // 0. Soft inflation regime (11.345 < d_M^2 <= 16.266).
        let mut trk_soft = trk.clone();
        let p_soft = trk_soft.covariance();
        let s_pred_x = (p_soft[0][0]
            + 2.0 * dt * p_soft[0][3]
            + dt * dt * p_soft[3][3]
            + (cfg.q_pos_rel * 160.0).powi(2) * dt.powi(3) / 3.0
            + SPD_FLOOR
            + (cfg.r_pos_rel * 160.0).powi(2))
        .sqrt();
        let soft_offset = 13.5_f64.sqrt() * s_pred_x;
        let soft_pred = trk_soft
            .update_and_predict(320.0 + soft_offset, 240.0, 160.0, t + dt, 1, false, 0.0)
            .expect("soft outlier");
        assert_eq!(soft_pred.gate_status, KalmanGateStatus::SoftInflated);
        assert!(
            soft_pred.mahalanobis_sq > KALMAN_CHI2_SOFT_99
                && soft_pred.mahalanobis_sq <= KALMAN_CHI2_HARD_999
        );

        // 1. Single-frame 100 px teleport glitch -> TrackerInnovationSpike, persists predicted
        // state, and next normal frame returns Nominal.
        let p_before_glitch = *trk.covariance();
        t += dt;
        let spike1 = trk
            .update_and_predict(420.0, 240.0, 160.0, t, 1, false, 0.0)
            .expect("single glitch");
        assert_eq!(spike1.gate_status, KalmanGateStatus::TrackerInnovationSpike);
        assert!(spike1.mahalanobis_sq > KALMAN_CHI2_HARD_999);
        assert!(
            (spike1.cx - 320.0).abs() < 1.0,
            "single glitch corrupted state: cx={}",
            spike1.cx
        );
        assert!(trk.covariance()[0][0] > p_before_glitch[0][0]);

        t += dt;
        let recovered = trk
            .update_and_predict(320.0, 240.0, 160.0, t, 1, false, 0.0)
            .expect("recovery frame");
        assert_eq!(recovered.gate_status, KalmanGateStatus::Nominal);

        // 2. Two non-coherent random glitches on consecutive frames -> BOTH TrackerInnovationSpike
        // (no false TrackSwapReset), pending_spike replaced by latest candidate.
        t += dt;
        let rand1 = trk
            .update_and_predict(520.0, 240.0, 160.0, t, 1, false, 0.0)
            .expect("random glitch 1");
        assert_eq!(rand1.gate_status, KalmanGateStatus::TrackerInnovationSpike);

        t += dt;
        let rand2 = trk
            .update_and_predict(120.0, 420.0, 160.0, t, 1, false, 0.0)
            .expect("random glitch 2");
        assert_eq!(rand2.gate_status, KalmanGateStatus::TrackerInnovationSpike);
        assert!(
            (rand2.cx - 320.0).abs() < 2.0,
            "non-coherent glitches corrupted state: cx={}",
            rand2.cx
        );
        // Verify pending_spike was replaced with rand2 by checking a coherent clone at (124, 420).
        let mut trk_replace = trk.clone();
        let rand3 = trk_replace
            .update_and_predict(124.0, 420.0, 160.0, t + dt, 1, false, 0.0)
            .expect("coherent with replaced candidate");
        assert_eq!(rand3.gate_status, KalmanGateStatus::TrackSwapReset);

        // Recover back to nominal before testing the coherent fast swap.
        for _ in 0..10 {
            t += dt;
            let p = trk
                .update_and_predict(320.0, 240.0, 160.0, t, 1, false, 0.0)
                .expect("re-settle");
            assert_eq!(p.gate_status, KalmanGateStatus::Nominal);
        }

        // 3. Sustained 2-frame physical swap moving at 400 px/s (+13.333 px/frame at s = 160 px):
        // Frame 1 -> TrackerInnovationSpike, Frame 2 -> passes widened S_coh -> TrackSwapReset!
        let swap_x1 = 440.0;
        let swap_x2 = swap_x1 + 400.0 * dt;
        t += dt;
        let sw1 = trk
            .update_and_predict(swap_x1, 240.0, 160.0, t, 1, false, 0.0)
            .expect("swap frame 1");
        assert_eq!(sw1.gate_status, KalmanGateStatus::TrackerInnovationSpike);

        t += dt;
        let sw2 = trk
            .update_and_predict(swap_x2, 240.0, 160.0, t, 1, false, 0.0)
            .expect("swap frame 2");
        assert_eq!(sw2.gate_status, KalmanGateStatus::TrackSwapReset);
        assert!((sw2.cx - swap_x2).abs() <= 1e-9);
        assert!(
            (sw2.speed_px_per_sec - 400.0).abs() <= 1e-6,
            "expected ~400 px/s velocity initialized on swap, got {}",
            sw2.speed_px_per_sec
        );
        // Verify P reset cleanly to P_0(160.0).
        let p_swap = trk.covariance();
        assert!((p_swap[0][0] - (0.03 * 160.0_f64).powi(2)).abs() <= 1e-12);
        assert!((p_swap[3][3] - (0.50 * 160.0_f64).powi(2)).abs() <= 1e-12);

        // 4. Dropout reset on dt > 0.25 s, discontinuity, and stream_epoch change.
        t += 0.50;
        let drop = trk
            .update_and_predict(200.0, 180.0, 140.0, t, 1, false, 0.0)
            .expect("dropout reset");
        assert_eq!(drop.gate_status, KalmanGateStatus::DropoutReset);

        t += dt;
        let disc = trk
            .update_and_predict(220.0, 190.0, 140.0, t, 1, true, 0.0)
            .expect("discontinuity reset");
        assert_eq!(disc.gate_status, KalmanGateStatus::DropoutReset);

        let ep = trk
            .update_and_predict(230.0, 195.0, 140.0, 0.01, 2, false, 0.0)
            .expect("stream epoch reset");
        assert_eq!(ep.gate_status, KalmanGateStatus::DropoutReset);

        // 4b. Negative dt within same epoch/no discontinuity returns None without mutation.
        let trk_snap = trk.clone();
        assert!(trk
            .update_and_predict(235.0, 198.0, 140.0, 0.005, 2, false, 0.0)
            .is_none());
        assert_eq!(trk, trk_snap);

        // 4c. Predicted-scale R_k/S_coh prevents a 3x spoof bbox jump from inflating its own gate
        // or its 2-frame coherence covariance, while a legitimate coherent far-to-close transition
        // still triggers TrackSwapReset.
        let mut trk_scale = KalmanStrobeTracker::new(cfg).expect("valid tracker");
        let mut ts = 0.0_f64;
        for k in 0..20 {
            ts = k as f64 * dt;
            let _ = trk_scale
                .update_and_predict(320.0, 240.0, 160.0, ts, 1, false, 0.0)
                .expect("warmup");
        }
        // Separate position contribution d2_pos = d2(dx=22, scale=480) - d2(dx=0, scale=480):
        // under pred_scale=160, r_pos = (r_pos_rel * 160)^2 so d2_pos > 20.0, whereas measured
        // scale 480 would inflate r_pos by 9x and collapse d2_pos below 10.0.
        let mut trk_scale_only = trk_scale.clone();
        let scale_only = trk_scale_only
            .update_and_predict(320.0, 240.0, 480.0, ts + dt, 1, false, 0.0)
            .expect("scale-only jump");
        let spoof_jump = trk_scale
            .update_and_predict(342.0, 240.0, 480.0, ts + dt, 1, false, 0.0)
            .expect("spoof jump");
        assert_eq!(
            spoof_jump.gate_status,
            KalmanGateStatus::TrackerInnovationSpike
        );
        let d2_pos = spoof_jump.mahalanobis_sq - scale_only.mahalanobis_sq;
        assert!(
            d2_pos > 20.0,
            "predicted-scale R_k must keep lateral d2_pos > 20.0 at 3x scale jump, got {d2_pos}"
        );

        // Incoherent second glitch (dz_x = 80 px at dt=1/30 s) must stay TrackerInnovationSpike
        // under predicted-scale S_coh (~23.1 > 11.345), whereas measured-scale 480 S_coh would
        // inflate 9x (~2.57 <= 11.345) and falsely trigger TrackSwapReset.
        let mut trk_incoh = trk_scale.clone();
        let incoherent_second = trk_incoh
            .update_and_predict(422.0, 240.0, 480.0, ts + 2.0 * dt, 1, false, 0.0)
            .expect("incoherent second glitch");
        assert_eq!(
            incoherent_second.gate_status,
            KalmanGateStatus::TrackerInnovationSpike
        );

        // Coherent second frame of a far-to-close transition (near 342, 240, 480) resets cleanly.
        let coherent_close = trk_scale
            .update_and_predict(343.0, 240.0, 482.0, ts + 2.0 * dt, 1, false, 0.0)
            .expect("coherent far-to-close");
        assert_eq!(coherent_close.gate_status, KalmanGateStatus::TrackSwapReset);

        // 5. ADR-0008 log_tag cleanliness across all 6 variants.
        let statuses = [
            KalmanGateStatus::Initialized,
            KalmanGateStatus::DropoutReset,
            KalmanGateStatus::Nominal,
            KalmanGateStatus::SoftInflated,
            KalmanGateStatus::TrackerInnovationSpike,
            KalmanGateStatus::TrackSwapReset,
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
            assert!(!seen.contains(&tag), "duplicate KalmanGateStatus tag {tag}");
            seen.push(tag);
        }
    }
}

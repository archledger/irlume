// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_common::diagnostics::DiagnosticSink;
use irlume_common::AuthGuidance;
use irlume_liveness::{Cues, Signals, Verdict};
use irlume_vision::Detection;
use std::time::{Duration, Instant};

const SHOW_DEBOUNCE: Duration = Duration::from_millis(100);
const INITIAL_SETTLE_MS: u64 = 1000;
const INITIAL_SETTLE: Duration = Duration::from_millis(INITIAL_SETTLE_MS);
const FREEZE_DISPLAY_MS: u64 = 600;
const FREEZE_DISPLAY: Duration = Duration::from_millis(FREEZE_DISPLAY_MS);
const HIGH_PRIORITY_BYPASS_MIN: u8 = CoachingReason::TooDark.priority();

const IR_CLIPPED_BRIGHT_MAX: f32 = irlume_liveness::IR_SATURATED_FRAC_MAX;
const IR_FLANK_GLARE_FACE_MAX: f32 = 250.0;
const IR_FLANK_GLARE_HEADROOM_FRAC: f32 = 0.2;
const IR_FLANK_GLARE_MIN_BAND_PX: usize = 8;
const IR_FLANK_GLARE_EXCEED_DIVISOR: usize = 10;
const RGB_BLOWOUT_MEAN_MAX: f32 = 240.0;
const RGB_BACKLIGHT_FACE_MAX: f32 = 65.0;
const RGB_BACKLIGHT_CONTRAST_MIN: f32 = 85.0;
const DARK_FRAME_MEAN_MAX: f32 = 25.0;
/// Minimum consecutive unusable or dark RGB retries required before asserting
/// `Response::BrightnessBoost { active: true }` to an opted-in client.
pub(super) const BRIGHTNESS_BOOST_STREAK_MIN: usize = 4;
const FARTHER_BBOX_FRAC_MAX: f32 = 0.78;
const CLOSER_BBOX_HEIGHT_FRAC_MIN: f32 = 0.16;
const CENTER_X_MIN: f32 = 0.18;
const CENTER_X_MAX: f32 = 0.82;
const CENTER_Y_MIN: f32 = 0.15;
const CENTER_Y_MAX: f32 = 0.85;
const EDGE_MARGIN_PX: f32 = 2.0;
const MOTION_SHIFT_FACE_WIDTH_FRAC: f32 = 0.12;

/// Legacy single-hint classification (`Absent` or `Turned`) for clients that
/// requested `guidance: true, extended_guidance: false`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Miss {
    Absent,
    Turned,
}

/// Priority-ordered detailed coaching causes (highest priority first).
/// Never derived from PAD scores, `p_spoof`, FLIR scores, or match scores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CoachingReason {
    SingleFaceOnly,
    TooBright,
    TooDark,
    MoveFarther,
    MoveCloser,
    CenterFace,
    LookTowardCamera,
    HoldStill,
}

impl CoachingReason {
    const fn priority(self) -> u8 {
        match self {
            Self::SingleFaceOnly => 8,
            Self::TooBright => 7,
            Self::TooDark => 6,
            Self::MoveFarther => 5,
            Self::MoveCloser => 4,
            Self::CenterFace => 3,
            Self::LookTowardCamera => 2,
            Self::HoldStill => 1,
        }
    }

    pub(super) const fn to_wire(self) -> AuthGuidance {
        match self {
            Self::SingleFaceOnly => AuthGuidance::SingleFaceOnly,
            Self::TooBright => AuthGuidance::TooBright,
            Self::TooDark => AuthGuidance::TooDark,
            Self::MoveFarther => AuthGuidance::MoveFarther,
            Self::MoveCloser => AuthGuidance::MoveCloser,
            Self::CenterFace => AuthGuidance::CenterFace,
            Self::LookTowardCamera => AuthGuidance::LookTowardCamera,
            Self::HoldStill => AuthGuidance::HoldStill,
        }
    }
}

/// Per-retry observation passed from `assess_pair_with_guidance` to
/// `collect_concurrent_with_retry_observer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RetryHint {
    Legacy(Miss),
    Detailed(CoachingReason),
}

/// Mutable guidance output and previous-frame face center passed into
/// `assess_pair_with_guidance` when live verification guidance is opted in.
pub(super) struct GuidanceSlot<'a> {
    pub hint: &'a mut Option<RetryHint>,
    pub prev_center: &'a mut Option<(f32, f32)>,
}

/// Frame geometry and lighting inputs for coaching classification.
/// Deliberately carries no PAD scores, `p_spoof`, FLIR scores, or match scores.
pub(super) struct GuidanceFrameContext<'a> {
    pub verdict: Verdict,
    pub cues: &'a Cues,
    pub signals: &'a Signals,
    pub counts: (u32, u32),
    pub rgb: (Option<&'a Detection>, u32, u32),
    pub ir: (Option<&'a Detection>, u32, u32),
    pub rgb_frame_mean: f32,
    pub ir_brightness: f32,
    pub ir_clipped_frac: Option<f32>,
    /// `(face_luma_mean, outer_lr_15pct_luma_mean)` when an RGB face is present.
    pub rgb_backlight_contrast: Option<(f32, f32)>,
    /// Upper flanking-band IR background glare (`> 10%` of sampled pixels above
    /// `face_luma + 0.2 * (255 - face_luma)`) measured on raw unsubtracted IR.
    pub ir_upper_flank_glare: bool,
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

pub(super) fn valid_face_box(face: &Detection, w: u32, h: u32) -> bool {
    w > 0
        && h > 0
        && irlume_vision::detection_is_finite(face)
        && (irlume_liveness::MIN_FACE_SCORE..=1.0).contains(&face.score)
        && irlume_vision::mesh_box_valid(&face.bbox, w, h).is_ok()
}

/// Detect strong upper-left or upper-right background glare on a raw
/// unsubtracted 8-bit IR frame around `face_bbox`.
///
/// Samples `[0..x1, 0..mid_y]` and `[x2..width, 0..mid_y]` at a 2x2 stride,
/// skipping any band narrower than 8 px or shallower than 8 px, and returns
/// `true` when strictly more than 10% of sampled pixels in either band exceed
/// `face_luma + 0.2 * (255.0 - face_luma)`. Strictly coaching-only: never feeds
/// PAD verdicts, liveness signals, or match scores.
pub(super) fn ir_upper_flank_glare(
    raw_ir: &[u8],
    width: u32,
    height: u32,
    face_bbox: [f32; 4],
    face_luma: f32,
) -> bool {
    let (Ok(w), Ok(h)) = (usize::try_from(width), usize::try_from(height)) else {
        return false;
    };
    if w == 0 || h == 0 {
        return false;
    }
    let Some(expected_len) = w.checked_mul(h) else {
        return false;
    };
    if raw_ir.len() < expected_len
        || !face_luma.is_finite()
        || !(0.0..IR_FLANK_GLARE_FACE_MAX).contains(&face_luma)
    {
        return false;
    }
    let [x1, y1, x2, y2] = face_bbox;
    if !x1.is_finite() || !y1.is_finite() || !x2.is_finite() || !y2.is_finite() {
        return false;
    }
    if x1 >= x2 || y1 >= y2 {
        return false;
    }
    let fw = w as f32;
    let fh = h as f32;
    let min_left = (x1.clamp(0.0, fw).floor() as usize).min(w);
    let max_right = (x2.clamp(0.0, fw).ceil() as usize).min(w);
    let mid_y = y1 * 0.5 + y2 * 0.5;
    let min_mid_y = (mid_y.clamp(0.0, fh).floor() as usize).min(h);
    if min_mid_y < IR_FLANK_GLARE_MIN_BAND_PX {
        return false;
    }
    let threshold = face_luma + IR_FLANK_GLARE_HEADROOM_FRAC * (255.0 - face_luma);
    let band_glare = |x_start: usize, x_end: usize| -> bool {
        if x_end.saturating_sub(x_start) < IR_FLANK_GLARE_MIN_BAND_PX {
            return false;
        }
        let mut total = 0usize;
        let mut exceed = 0usize;
        for y in (0..min_mid_y).step_by(2) {
            let row = y * w;
            for x in (x_start..x_end).step_by(2) {
                total += 1;
                if f32::from(raw_ir[row + x]) > threshold {
                    exceed += 1;
                }
            }
        }
        total > 0 && exceed > total / IR_FLANK_GLARE_EXCEED_DIVISOR
    };
    band_glare(0, min_left) || band_glare(max_right, w)
}

fn edge_margins(face: &Detection, is_ir: bool) -> (f32, f32) {
    if is_ir && usable(face) {
        let [left, right, ..] = face.landmarks;
        let iod = (left.0 - right.0).hypot(left.1 - right.1);
        let m = if iod.is_finite() {
            (iod / 5.0).max(EDGE_MARGIN_PX)
        } else {
            EDGE_MARGIN_PX
        };
        return (m, m);
    }
    let [x1, y1, x2, y2] = face.bbox;
    let mx = ((x2 - x1) / 15.0).max(EDGE_MARGIN_PX);
    let my = ((y2 - y1) / 15.0).max(EDGE_MARGIN_PX);
    (mx, my)
}

fn single_valid_face<'a>(
    ctx: &GuidanceFrameContext<'a>,
) -> Option<(&'a Detection, u32, u32, bool)> {
    match (ctx.counts, ctx.rgb.0, ctx.ir.0) {
        ((1, 1), Some(rgb), Some(ir))
            if valid_face_box(rgb, ctx.rgb.1, ctx.rgb.2)
                && valid_face_box(ir, ctx.ir.1, ctx.ir.2) =>
        {
            Some((rgb, ctx.rgb.1, ctx.rgb.2, false))
        }
        ((1, 0), Some(rgb), None) if valid_face_box(rgb, ctx.rgb.1, ctx.rgb.2) => {
            Some((rgb, ctx.rgb.1, ctx.rgb.2, false))
        }
        ((0, 1), None, Some(ir)) if valid_face_box(ir, ctx.ir.1, ctx.ir.2) => {
            Some((ir, ctx.ir.1, ctx.ir.2, true))
        }
        _ => None,
    }
}

/// Legacy single-hint classification, preserved unchanged for
/// `guidance: true, extended_guidance: false` clients.
pub(super) fn candidate_legacy(ctx: &GuidanceFrameContext<'_>) -> Option<Miss> {
    match (ctx.verdict, ctx.counts, ctx.rgb.0, ctx.ir.0) {
        (Verdict::Uncertain, (0, 0), None, None)
            if ctx.signals.rgb_face.is_none() && ctx.signals.ir_face.is_none() =>
        {
            Some(Miss::Absent)
        }
        (Verdict::Uncertain, (1, 1), Some(face), Some(infrared))
            if ctx.cues.face_in_rgb
                && ctx.cues.face_in_ir
                && ctx.cues.cross_spectrum_aligned
                && !ctx.cues.frontal_ok
                && ctx.signals.head_yaw_asym.is_finite()
                && ctx.signals.head_pitch_frac.is_finite()
                && irlume_vision::mesh_box_valid(&face.bbox, ctx.rgb.1, ctx.rgb.2).is_ok()
                && irlume_vision::mesh_box_valid(&infrared.bbox, ctx.ir.1, ctx.ir.2).is_ok()
                && usable(face) =>
        {
            Some(Miss::Turned)
        }
        _ => None,
    }
}

/// Normalized `(cx, cy)` center of a single valid uncertain face for adjacent
/// retry motion detection (`HoldStill`). Returns `None` on `Live` or `Spoof`.
pub(super) fn face_center(ctx: &GuidanceFrameContext<'_>) -> Option<(f32, f32)> {
    if ctx.verdict != Verdict::Uncertain {
        return None;
    }
    let (face, w, h, _) = single_valid_face(ctx)?;
    let [x1, y1, x2, y2] = face.bbox;
    let cx = (x1 + x2) * 0.5 / w as f32;
    let cy = (y1 + y2) * 0.5 / h as f32;
    (cx.is_finite() && cy.is_finite()).then_some((cx, cy))
}

/// Whether `(face_luma_mean, outer_lr_15pct_luma_mean)` indicates strong
/// backlighting: a dim face (`< RGB_BACKLIGHT_FACE_MAX`) framed against a much
/// brighter outer border (`outer - face >= RGB_BACKLIGHT_CONTRAST_MIN`).
pub(super) fn is_rgb_backlit(contrast: Option<(f32, f32)>) -> bool {
    contrast.is_some_and(|(face_mean, outer_mean)| {
        face_mean.is_finite()
            && outer_mean.is_finite()
            && face_mean < RGB_BACKLIGHT_FACE_MAX
            && (outer_mean - face_mean) >= RGB_BACKLIGHT_CONTRAST_MIN
    })
}

/// Priority-ordered detailed coaching classifier.
///
/// Always returns `None` for `Verdict::Live` and `Verdict::Spoof` so coaching
/// never becomes a PAD or match-score oracle.
pub(super) fn candidate(
    ctx: &GuidanceFrameContext<'_>,
    prev_center: Option<(f32, f32)>,
) -> Option<CoachingReason> {
    if ctx.verdict != Verdict::Uncertain {
        return None;
    }

    // 1. Multiple faces in either stream.
    if ctx.counts.0 > 1 || ctx.counts.1 > 1 {
        return Some(CoachingReason::SingleFaceOnly);
    }

    // 2. Extreme IR clipping, severe RGB blowout without a usable frontal pair,
    //    or strong backlighting.
    let ir_clipped = ctx
        .ir_clipped_frac
        .is_some_and(|frac| frac.is_finite() && frac > IR_CLIPPED_BRIGHT_MAX);
    let usable_frontal = ctx.cues.face_in_rgb
        && ctx.cues.face_in_ir
        && ctx.cues.cross_spectrum_aligned
        && ctx.cues.frontal_ok;
    let rgb_blowout = ctx.rgb_frame_mean.is_finite()
        && ctx.rgb_frame_mean > RGB_BLOWOUT_MEAN_MAX
        && !usable_frontal;
    let backlit = is_rgb_backlit(ctx.rgb_backlight_contrast);
    if ir_clipped || rgb_blowout || backlit || ctx.ir_upper_flank_glare {
        return Some(CoachingReason::TooBright);
    }

    // 3. Too dark with no usable cross-spectrum face.
    let has_usable_pair = ctx.cues.face_in_rgb && ctx.cues.face_in_ir;
    if !has_usable_pair
        && ctx.rgb_frame_mean.is_finite()
        && ctx.ir_brightness.is_finite()
        && ctx.rgb_frame_mean < DARK_FRAME_MEAN_MAX
        && ctx.ir_brightness < DARK_FRAME_MEAN_MAX
    {
        return Some(CoachingReason::TooDark);
    }

    // 4-6. Single valid face distance and centering geometry.
    if let Some((face, w, h, is_ir)) = single_valid_face(ctx) {
        let [x1, y1, x2, y2] = face.bbox;
        let (fw, fh) = (w as f32, h as f32);
        let (box_w, box_h) = (x2 - x1, y2 - y1);
        if box_h > FARTHER_BBOX_FRAC_MAX * fh || box_w > FARTHER_BBOX_FRAC_MAX * fw {
            return Some(CoachingReason::MoveFarther);
        }
        if box_h < CLOSER_BBOX_HEIGHT_FRAC_MIN * fh {
            return Some(CoachingReason::MoveCloser);
        }
        let cx = (x1 + x2) * 0.5 / fw;
        let cy = (y1 + y2) * 0.5 / fh;
        let (mx, my) = edge_margins(face, is_ir);
        let near_edge = x1 < mx || y1 < my || (fw - x2) < mx || (fh - y2) < my;
        if !(CENTER_X_MIN..=CENTER_X_MAX).contains(&cx)
            || !(CENTER_Y_MIN..=CENTER_Y_MAX).contains(&cy)
            || near_edge
        {
            return Some(CoachingReason::CenterFace);
        }
    }

    // 7. Turned away or absent (reusing the exact legacy predicate).
    if candidate_legacy(ctx).is_some() {
        return Some(CoachingReason::LookTowardCamera);
    }

    // 8. Rapid movement across adjacent uncertain retries.
    if let (Some((face, w, h, _)), Some((prev_cx, prev_cy))) = (single_valid_face(ctx), prev_center)
    {
        if prev_cx.is_finite() && prev_cy.is_finite() {
            let [x1, y1, x2, y2] = face.bbox;
            let (fw, fh) = (w as f32, h as f32);
            let cx = (x1 + x2) * 0.5 / fw;
            let cy = (y1 + y2) * 0.5 / fh;
            let shift_px = ((cx - prev_cx) * fw).hypot((cy - prev_cy) * fh);
            let face_w = x2 - x1;
            if shift_px.is_finite()
                && face_w > 0.0
                && shift_px > MOTION_SHIFT_FACE_WIDTH_FRAC * face_w
            {
                return Some(CoachingReason::HoldStill);
            }
        }
    }

    None
}

/// Legacy single-hint state machine (`Absent`/`Turned` only, 100 ms streak).
pub(super) struct LegacyGuidance<'a> {
    sink: &'a dyn DiagnosticSink,
    deadline: Instant,
    streak: Option<(Miss, Instant)>,
    visible: bool,
}

impl<'a> LegacyGuidance<'a> {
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
                if !self.visible && now.saturating_duration_since(since) >= SHOW_DEBOUNCE {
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

impl Drop for LegacyGuidance<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Prioritized, hysteresis-debounced live coaching state machine.
pub(super) struct Guidance<'a> {
    sink: &'a dyn DiagnosticSink,
    deadline: Instant,
    started_at: Instant,
    streak: Option<(CoachingReason, Instant)>,
    visible: Option<(CoachingReason, Instant)>,
}

impl<'a> Guidance<'a> {
    pub(super) fn new(
        sink: &'a dyn DiagnosticSink,
        deadline: Instant,
        started_at: Instant,
    ) -> Self {
        Self {
            sink,
            deadline,
            started_at,
            streak: None,
            visible: None,
        }
    }

    pub(super) fn retry(&mut self, reason: Option<CoachingReason>, now: Instant) {
        let Some(current) = reason else {
            self.clear();
            self.streak = None;
            return;
        };
        if now >= self.deadline {
            self.clear();
            self.streak = None;
            return;
        }
        match self.visible {
            None => {
                let since = match self.streak {
                    Some((previous, since)) if previous == current => since,
                    _ => {
                        self.streak = Some((current, now));
                        now
                    }
                };
                let settled = now.saturating_duration_since(self.started_at) >= INITIAL_SETTLE
                    || current.priority() >= HIGH_PRIORITY_BYPASS_MIN;
                if settled && now.saturating_duration_since(since) >= SHOW_DEBOUNCE {
                    self.visible = Some((current, now));
                    self.streak = None;
                    self.sink
                        .verification_guidance(Some((current.to_wire(), self.deadline)));
                }
            }
            Some((active, shown_at)) => {
                if current == active {
                    self.streak = None;
                    return;
                }
                if current.priority() > active.priority() {
                    self.visible = Some((current, now));
                    self.streak = None;
                    self.sink
                        .verification_guidance(Some((current.to_wire(), self.deadline)));
                    return;
                }
                let since = match self.streak {
                    Some((previous, since)) if previous == current => since,
                    _ => {
                        self.streak = Some((current, now));
                        now
                    }
                };
                let settled = now.saturating_duration_since(self.started_at) >= INITIAL_SETTLE
                    || current.priority() >= HIGH_PRIORITY_BYPASS_MIN;
                if settled
                    && now.saturating_duration_since(shown_at) >= FREEZE_DISPLAY
                    && now.saturating_duration_since(since) >= SHOW_DEBOUNCE
                {
                    self.visible = Some((current, now));
                    self.streak = None;
                    self.sink
                        .verification_guidance(Some((current.to_wire(), self.deadline)));
                }
            }
        }
    }

    fn clear(&mut self) {
        if self.visible.take().is_some() {
            self.sink.verification_guidance(None);
        }
    }
}

impl Drop for Guidance<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Request-scoped wrapper choosing legacy single-hint or detailed coaching.
pub(super) enum ActiveGuidance<'a> {
    Legacy(LegacyGuidance<'a>),
    Detailed(Guidance<'a>),
}

impl<'a> ActiveGuidance<'a> {
    pub(super) fn new(
        sink: &'a dyn DiagnosticSink,
        deadline: Instant,
        started_at: Instant,
    ) -> Self {
        if sink.wants_extended_verification_guidance() {
            Self::Detailed(Guidance::new(sink, deadline, started_at))
        } else {
            Self::Legacy(LegacyGuidance::new(sink, deadline))
        }
    }

    pub(super) fn retry(&mut self, hint: Option<RetryHint>, now: Instant) {
        match self {
            Self::Legacy(legacy) => {
                let miss = match hint {
                    Some(RetryHint::Legacy(m)) => Some(m),
                    _ => None,
                };
                legacy.retry(miss, now);
            }
            Self::Detailed(detailed) => {
                let reason = match hint {
                    Some(RetryHint::Detailed(r)) => Some(r),
                    _ => None,
                };
                detailed.retry(reason, now);
            }
        }
    }
}

/// Request-scoped RAII state machine for opt-in advisory display brightness
/// boost (`Response::BrightnessBoost { active }`).
///
/// Activates only after at least [`BRIGHTNESS_BOOST_STREAK_MIN`] consecutive
/// unusable or dark RGB retries (`rgb_face.is_none() || rgb_frame_mean < 25.0`)
/// with `verdict != Verdict::Spoof`, no PAD failure, and no blowout or
/// `ExposureUnmeasurable` refusal. Unconditionally clears to `active: false`
/// on recovery, `Live`, `Spoof`, PAD failure, cancellation, or drop.
///
/// The managed collector reports retries it has already committed. The
/// RGB-only paths report how an attempt ended before their retry loop
/// decides; such a dark attempt is held until [`Self::admit_retry`].
pub(super) struct BrightnessBoostGuard<'a> {
    sink: &'a dyn DiagnosticSink,
    dark_streak: usize,
    /// A dark RGB-only attempt the retry loop has not yet followed with another.
    held_dark: bool,
    active: bool,
}

impl<'a> BrightnessBoostGuard<'a> {
    pub(super) fn new(sink: &'a dyn DiagnosticSink) -> Self {
        Self {
            sink,
            dark_streak: 0,
            held_dark: false,
            active: false,
        }
    }

    /// Recovery clears immediately. A dark sample counts only when the group retries.
    pub(super) fn observe_group_sample(&mut self, a: &crate::Assessment) -> bool {
        let has_rgb = a.signals.rgb_face.is_some();
        let secure_dark = !has_rgb && (a.signals.ir_face.is_some() || a.ir_embedding.is_some());
        // DIM measures a face region; this measurement covers the whole RGB frame.
        let dark = !secure_dark
            && !crate::managed_pad::recorded_pad_execution_failure(a.rgb_pad)
            && !crate::managed_pad::recorded_pad_execution_failure(a.ir_pad)
            && !matches!(a.verdict, Verdict::Spoof | Verdict::Live)
            && a.deny_cause != irlume_liveness::DenyCause::ExposureUnmeasurable
            && a.rgb_frame_mean.is_finite()
            && a.rgb_frame_mean <= RGB_BLOWOUT_MEAN_MAX
            && (!has_rgb || a.rgb_frame_mean < DARK_FRAME_MEAN_MAX);
        if !dark {
            self.clear();
        }
        dark
    }

    pub(super) fn record_dark_retry(&mut self) {
        self.dark_streak = self.dark_streak.saturating_add(1);
        if !self.active && self.dark_streak >= BRIGHTNESS_BOOST_STREAK_MIN {
            self.active = true;
            self.sink.brightness_boost(true);
        }
    }

    pub(super) fn observe_assessment(&mut self, assessment: &crate::Assessment) {
        if self.observe_group_sample(assessment) {
            self.record_dark_retry();
        }
    }

    /// The RGB-only retry loop started another attempt: a held dark attempt
    /// becomes a dark retry now. A final attempt is never followed by this.
    pub(super) fn admit_retry(&mut self) {
        if std::mem::take(&mut self.held_dark) {
            self.record_dark_retry();
        }
    }

    /// An eager RGB-only attempt ended. Recovery clears now; a dark attempt
    /// waits for [`Self::admit_retry`].
    pub(super) fn observe_rgb_attempt(&mut self, assessment: &crate::Assessment) {
        if self.observe_group_sample(assessment) {
            self.held_dark = true;
        }
    }

    /// A grouped RGB-only batch refused. One ending dark that the loop may
    /// retry waits for [`Self::admit_retry`]; any other refusal clears.
    pub(super) fn finish_rgb_group(&mut self, last_dark: bool, retryable: bool) {
        if last_dark && retryable {
            self.held_dark = true;
        } else {
            self.clear();
        }
    }

    pub(super) fn clear(&mut self) {
        self.dark_streak = 0;
        self.held_dark = false;
        if std::mem::take(&mut self.active) {
            self.sink.brightness_boost(false);
        }
    }
}

impl Drop for BrightnessBoostGuard<'_> {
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

    fn centered_face() -> Detection {
        Detection {
            score: 0.95,
            bbox: [240., 160., 400., 320.],
            landmarks: [
                (290., 210.),
                (350., 210.),
                (320., 245.),
                (295., 280.),
                (345., 280.),
            ],
        }
    }

    fn base_ctx<'a>(
        verdict: Verdict,
        cues: &'a Cues,
        signals: &'a Signals,
        counts: (u32, u32),
        rgb: Option<&'a Detection>,
        ir: Option<&'a Detection>,
    ) -> GuidanceFrameContext<'a> {
        GuidanceFrameContext {
            verdict,
            cues,
            signals,
            counts,
            rgb: (rgb, 640, 480),
            ir: (ir, 640, 480),
            rgb_frame_mean: 120.0,
            ir_brightness: 110.0,
            ir_clipped_frac: Some(0.0),
            rgb_backlight_contrast: None,
            ir_upper_flank_glare: false,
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
            let mut ctx = base_ctx(v, &c, s, counts, rgb, s.ir_face.map(|_| &ir));
            ctx.ir.1 = 320;
            ctx.ir.2 = 340;
            candidate_legacy(&ctx)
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
            let mut ctx = base_ctx(v, &c, &s, (1, 1), Some(&face), Some(&malformed));
            ctx.ir.1 = 320;
            ctx.ir.2 = 340;
            assert_eq!(candidate_legacy(&ctx), None);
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
            let mut hints = LegacyGuidance::new(&sink, at(1000));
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

    #[test]
    fn coaching_priority_and_thresholds_classify_every_detailed_state() {
        let face = centered_face();
        let mut s = Signals::default();
        s.rgb_face = Some(FaceBox {
            cx: 0.5,
            cy: 0.5,
            score: 0.95,
        });
        s.ir_face = s.rgb_face;
        s.ir_ceiling_known = true;
        s.ir_saturated_frac = Some(0.0);
        let (_, mut cues, _) = LivenessGate::new().evaluate(&s);
        cues.face_in_rgb = true;
        cues.face_in_ir = true;
        cues.cross_spectrum_aligned = true;
        cues.frontal_ok = true;

        // 1. SingleFaceOnly beats MoveCloser and TooBright.
        let mut tiny = face.clone();
        tiny.bbox = [300., 210., 350., 260.]; // height 50 < 0.16 * 480 (76.8)
        let mut ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (2, 1),
            Some(&tiny),
            Some(&tiny),
        );
        ctx.ir_clipped_frac = Some(0.50);
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::SingleFaceOnly));

        // 2. TooBright via IR clipping, severe RGB blowout, and strong backlighting.
        let mut ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&tiny),
            Some(&tiny),
        );
        ctx.ir_clipped_frac = Some(0.30);
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::TooBright));

        let mut blowout_cues = cues.clone();
        blowout_cues.frontal_ok = false;
        let mut ctx = base_ctx(
            Verdict::Uncertain,
            &blowout_cues,
            &s,
            (1, 1),
            Some(&face),
            Some(&face),
        );
        ctx.rgb_frame_mean = 245.0;
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::TooBright));

        let mut ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&face),
            Some(&face),
        );
        ctx.rgb_backlight_contrast = Some((50.0, 145.0)); // outer - face = 95 >= 85, face < 65
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::TooBright));

        let mut ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&face),
            Some(&face),
        );
        ctx.ir_upper_flank_glare = true;
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::TooBright));

        // 3. TooDark when rgb_frame_mean < 25 and ir_brightness < 25 with no usable face.
        let empty = Signals::default();
        let (_, empty_cues, _) = LivenessGate::new().evaluate(&empty);
        let mut ctx = base_ctx(Verdict::Uncertain, &empty_cues, &empty, (0, 0), None, None);
        ctx.rgb_frame_mean = 12.0;
        ctx.ir_brightness = 10.0;
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::TooDark));

        // 4. MoveFarther when bbox height > 0.78 * 480 (374.4) or width > 0.78 * 640 (499.2).
        let mut huge = face.clone();
        huge.bbox = [120., 40., 520., 430.]; // height 390 > 374.4
        let ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&huge),
            Some(&huge),
        );
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::MoveFarther));

        // 5. MoveCloser when bbox height < 0.16 * 480 (76.8).
        let ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&tiny),
            Some(&tiny),
        );
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::MoveCloser));

        // 6. CenterFace when center outside [0.18..0.82] / [0.15..0.85] or < 2 px from edge.
        let mut off_left = face.clone();
        off_left.bbox = [20., 160., 160., 300.]; // cx = 90/640 = 0.14 < 0.18
        let ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&off_left),
            Some(&off_left),
        );
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::CenterFace));

        let mut edge = face.clone();
        edge.bbox = [240., 1.0, 400., 161.]; // y1 = 1.0 < 2.0 px from top edge
        let ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&edge),
            Some(&edge),
        );
        assert_eq!(candidate(&ctx, None), Some(CoachingReason::CenterFace));

        // 7. LookTowardCamera for Turned and Absent.
        let mut turned_s = s.clone();
        turned_s.head_yaw_asym = 0.65;
        let mut turned_cues = cues.clone();
        turned_cues.frontal_ok = false;
        let ctx = base_ctx(
            Verdict::Uncertain,
            &turned_cues,
            &turned_s,
            (1, 1),
            Some(&face),
            Some(&face),
        );
        assert_eq!(
            candidate(&ctx, None),
            Some(CoachingReason::LookTowardCamera)
        );

        let ctx = base_ctx(Verdict::Uncertain, &empty_cues, &empty, (0, 0), None, None);
        assert_eq!(
            candidate(&ctx, None),
            Some(CoachingReason::LookTowardCamera)
        );

        // 8. HoldStill when center shifted > 12% of face width (0.12 * 160 = 19.2 px).
        let ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&face),
            Some(&face),
        );
        let prev = face_center(&ctx).expect("valid center");
        let mut shifted = face.clone();
        shifted.bbox = [265., 160., 425., 320.]; // +25 px shift (> 19.2 px)
        let shifted_ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&shifted),
            Some(&shifted),
        );
        assert_eq!(
            candidate(&shifted_ctx, Some(prev)),
            Some(CoachingReason::HoldStill)
        );
        // Small 5 px jitter stays None.
        let mut steady = face.clone();
        steady.bbox = [245., 160., 405., 320.];
        let steady_ctx = base_ctx(
            Verdict::Uncertain,
            &cues,
            &s,
            (1, 1),
            Some(&steady),
            Some(&steady),
        );
        assert_eq!(candidate(&steady_ctx, Some(prev)), None);
    }

    #[test]
    fn coaching_clears_on_spoof_and_live_never_leaks_pad_oracle() {
        let face = centered_face();
        let s = Signals::default();
        let (_, cues, _) = LivenessGate::new().evaluate(&s);
        for verdict in [Verdict::Spoof, Verdict::Live] {
            let mut ctx = base_ctx(verdict, &cues, &s, (2, 2), Some(&face), Some(&face));
            ctx.ir_clipped_frac = Some(0.95);
            ctx.rgb_frame_mean = 5.0;
            ctx.ir_brightness = 5.0;
            ctx.ir_upper_flank_glare = true;
            assert_eq!(
                candidate(&ctx, Some((0.1, 0.1))),
                None,
                "{verdict:?} must never emit coaching"
            );
            assert_eq!(face_center(&ctx), None);
        }

        // Clearing during the 600 ms freeze hold happens immediately.
        let sink = Sink::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut hints = Guidance::new(&sink, at(3000), start);
        hints.retry(Some(CoachingReason::MoveCloser), at(900));
        hints.retry(Some(CoachingReason::MoveCloser), at(1000));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::MoveCloser, at(3000)))]
        );
        // Only 50 ms after show (< 600 ms freeze): None (from Live/Spoof) clears at once.
        hints.retry(None, at(1050));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::MoveCloser, at(3000))), None]
        );
    }

    #[test]
    fn coaching_hysteresis_holds_equal_or_lower_for_600ms_but_preempts_higher_priority() {
        let sink = Sink::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut hints = Guidance::new(&sink, at(5000), start);

        // Low-priority MoveCloser (priority 4 < 6) is suppressed during the
        // initial 1000 ms settle window even after its 100 ms streak matures,
        // and releases as soon as the settle window completes.
        hints.retry(Some(CoachingReason::MoveCloser), at(0));
        hints.retry(Some(CoachingReason::MoveCloser), at(100));
        hints.retry(Some(CoachingReason::MoveCloser), at(999));
        assert!(sink.0.lock().unwrap().is_empty());
        hints.retry(Some(CoachingReason::MoveCloser), at(1000));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::MoveCloser, at(5000)))]
        );

        // Lower priority CenterFace is held back for 600 ms from shown_at (1000 -> 1600).
        hints.retry(Some(CoachingReason::CenterFace), at(1150));
        hints.retry(Some(CoachingReason::CenterFace), at(1599));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::MoveCloser, at(5000)))]
        );
        hints.retry(Some(CoachingReason::CenterFace), at(1600));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [
                Some((AuthGuidance::MoveCloser, at(5000))),
                Some((AuthGuidance::CenterFace, at(5000))),
            ]
        );

        // Higher priority SingleFaceOnly preempts immediately inside the new 600 ms freeze.
        hints.retry(Some(CoachingReason::SingleFaceOnly), at(1650));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [
                Some((AuthGuidance::MoveCloser, at(5000))),
                Some((AuthGuidance::CenterFace, at(5000))),
                Some((AuthGuidance::SingleFaceOnly, at(5000))),
            ]
        );

        // Immediate clear even 20 ms after preemption.
        hints.retry(None, at(1670));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [
                Some((AuthGuidance::MoveCloser, at(5000))),
                Some((AuthGuidance::CenterFace, at(5000))),
                Some((AuthGuidance::SingleFaceOnly, at(5000))),
                None,
            ]
        );
    }

    #[test]
    fn settle_window_blocks_low_priority_replacement_of_early_high_priority_cue() {
        let sink = Sink::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut hints = Guidance::new(&sink, at(5000), start);

        // High-priority TooBright appears at 100 ms (bypasses initial settle).
        hints.retry(Some(CoachingReason::TooBright), at(0));
        hints.retry(Some(CoachingReason::TooBright), at(100));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::TooBright, at(5000)))]
        );

        // Low-priority MoveCloser arrives at 200 ms and passes both 100 ms
        // debounce and 600 ms freeze by 700 ms, yet must still wait for the
        // 1000 ms settle window before replacing TooBright.
        hints.retry(Some(CoachingReason::MoveCloser), at(200));
        hints.retry(Some(CoachingReason::MoveCloser), at(700));
        hints.retry(Some(CoachingReason::MoveCloser), at(999));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::TooBright, at(5000)))]
        );

        hints.retry(Some(CoachingReason::MoveCloser), at(1000));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [
                Some((AuthGuidance::TooBright, at(5000))),
                Some((AuthGuidance::MoveCloser, at(5000))),
            ]
        );
    }

    #[test]
    fn high_priority_coaching_bypasses_initial_settle_window_after_100ms_debounce() {
        for reason in [
            CoachingReason::SingleFaceOnly,
            CoachingReason::TooBright,
            CoachingReason::TooDark,
        ] {
            let sink = Sink::default();
            let start = Instant::now();
            let at = |ms| start + Duration::from_millis(ms);
            let mut hints = Guidance::new(&sink, at(5000), start);

            // Pending low-priority hint inside settle window is overridden cleanly.
            hints.retry(Some(CoachingReason::MoveCloser), at(0));
            hints.retry(Some(reason), at(50));
            hints.retry(Some(reason), at(149));
            assert!(
                sink.0.lock().unwrap().is_empty(),
                "{reason:?} must still respect 100 ms debounce"
            );
            hints.retry(Some(reason), at(150));
            assert_eq!(
                *sink.0.lock().unwrap(),
                [Some((reason.to_wire(), at(5000)))],
                "{reason:?} must bypass the 1000 ms settle window"
            );
            // Immediate anti-oracle clear inside settle and freeze windows.
            hints.retry(None, at(160));
            assert_eq!(
                *sink.0.lock().unwrap(),
                [Some((reason.to_wire(), at(5000))), None]
            );
        }

        // Low-priority hint starting near end of settle window still waits full 100 ms debounce.
        let sink = Sink::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut hints = Guidance::new(&sink, at(5000), start);
        hints.retry(Some(CoachingReason::LookTowardCamera), at(950));
        hints.retry(Some(CoachingReason::LookTowardCamera), at(1000));
        assert!(sink.0.lock().unwrap().is_empty());
        hints.retry(Some(CoachingReason::LookTowardCamera), at(1050));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::LookTowardCamera, at(5000)))]
        );

        // Exact boundary below HIGH_PRIORITY_BYPASS_MIN (MoveFarther, priority 5 < 6)
        // stays suppressed during the settle window and releases at 1000 ms.
        let sink = Sink::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut hints = Guidance::new(&sink, at(5000), start);
        hints.retry(Some(CoachingReason::MoveFarther), at(0));
        hints.retry(Some(CoachingReason::MoveFarther), at(999));
        assert!(sink.0.lock().unwrap().is_empty());
        hints.retry(Some(CoachingReason::MoveFarther), at(1000));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((AuthGuidance::MoveFarther, at(5000)))]
        );

        // Non-monotonic clock (now < started_at, now < since, now < shown_at) never panics.
        let sink = Sink::default();
        let start = Instant::now();
        let mut hints = Guidance::new(
            &sink,
            start + Duration::from_millis(5000),
            start + Duration::from_millis(500),
        );
        hints.retry(
            Some(CoachingReason::MoveCloser),
            start + Duration::from_millis(200),
        );
        hints.retry(Some(CoachingReason::MoveCloser), start);
        assert!(sink.0.lock().unwrap().is_empty());
        // Show TooBright at t+700, then step backward before shown_at while switching lower.
        hints.retry(
            Some(CoachingReason::TooBright),
            start + Duration::from_millis(600),
        );
        hints.retry(
            Some(CoachingReason::TooBright),
            start + Duration::from_millis(700),
        );
        hints.retry(
            Some(CoachingReason::CenterFace),
            start + Duration::from_millis(650),
        );
        assert_eq!(
            *sink.0.lock().unwrap(),
            [Some((
                AuthGuidance::TooBright,
                start + Duration::from_millis(5000)
            ))]
        );
    }

    #[test]
    fn ir_upper_flank_glare_detects_bright_upper_flanks_and_rejects_clean_or_degenerate_inputs() {
        let (w, h) = (100u32, 100u32);
        // Face centered at [30..70, 20..60]: min_left=30 (>=8), max_right=70 (right width 30>=8),
        // min_mid_y=40 (>=8). Stride-2 grid per band: 20 rows * 15 cols = 300 sampled pixels.
        // 10% of 300 = 30 -> 30 stays false, 31 triggers true.
        // With face_luma = 100.0 -> t_bg = 100.0 + 0.2 * 155.0 = 131.0 (pixel 132 > 131.0).
        let bbox = [30.0, 20.0, 70.0, 60.0];
        let mut frame = vec![100u8; (w * h) as usize];
        assert!(!ir_upper_flank_glare(&frame, w, h, bbox, 100.0));

        // Exactly 30 sampled pixels in upper-left band (10%) does NOT trigger (strict > 10%).
        for r in 0..2usize {
            for c in 0..15usize {
                frame[(r * 2) * (w as usize) + (c * 2)] = 200;
            }
        }
        assert!(!ir_upper_flank_glare(&frame, w, h, bbox, 100.0));

        // 31st sampled pixel in upper-left band (> 10%) triggers true.
        frame[4 * (w as usize)] = 200;
        assert!(ir_upper_flank_glare(&frame, w, h, bbox, 100.0));

        // Upper-right flank glare alone triggers true.
        let mut right_glare = vec![100u8; (w * h) as usize];
        for r in 0..3usize {
            for c in 0..15usize {
                right_glare[(r * 2) * (w as usize) + (70 + c * 2)] = 200;
            }
        }
        assert!(ir_upper_flank_glare(&right_glare, w, h, bbox, 100.0));

        // Glare strictly below min_mid_y (y >= 40) or strictly inside face [30..70] does NOT trigger.
        let mut lower_only = vec![100u8; (w * h) as usize];
        for y in 40..100usize {
            for x in 0..100usize {
                lower_only[y * (w as usize) + x] = 250;
            }
        }
        for y in 0..40usize {
            for x in 30..70usize {
                lower_only[y * (w as usize) + x] = 250;
            }
        }
        assert!(!ir_upper_flank_glare(&lower_only, w, h, bbox, 100.0));

        // Exact threshold boundary: face_luma = 100 -> threshold = 131.0.
        // Pixels at 131 do not exceed 131.0; pixels at 132 do.
        let at_thresh = vec![131u8; (w * h) as usize];
        assert!(!ir_upper_flank_glare(&at_thresh, w, h, bbox, 100.0));
        let above_thresh = vec![132u8; (w * h) as usize];
        assert!(ir_upper_flank_glare(&above_thresh, w, h, bbox, 100.0));

        // face_luma = 0.0 -> threshold = 51.0 (51 stays false, 52 triggers true).
        let dark_at = vec![51u8; (w * h) as usize];
        assert!(!ir_upper_flank_glare(&dark_at, w, h, bbox, 0.0));
        let dark_above = vec![52u8; (w * h) as usize];
        assert!(ir_upper_flank_glare(&dark_above, w, h, bbox, 0.0));

        // Exact 8 px minimum width / depth boundaries (7 skipped, 8 included).
        let bright = vec![255u8; (w * h) as usize];
        assert!(!ir_upper_flank_glare(
            &bright,
            w,
            h,
            [7.0, 20.0, 93.0, 60.0],
            100.0
        ));
        assert!(ir_upper_flank_glare(
            &bright,
            w,
            h,
            [8.0, 20.0, 93.0, 60.0],
            100.0
        ));
        assert!(!ir_upper_flank_glare(
            &bright,
            w,
            h,
            [30.0, 2.0, 70.0, 12.0],
            100.0
        ));
        assert!(ir_upper_flank_glare(
            &bright,
            w,
            h,
            [30.0, 2.0, 70.0, 14.0],
            100.0
        ));

        // Invalid luma (>= 250, < 0, NaN, inf), zero dims, short slice, or malformed bbox fail closed.
        assert!(!ir_upper_flank_glare(&bright, w, h, bbox, 250.0));
        assert!(!ir_upper_flank_glare(&bright, w, h, bbox, -1.0));
        assert!(!ir_upper_flank_glare(&bright, w, h, bbox, f32::NAN));
        assert!(!ir_upper_flank_glare(&bright, w, h, bbox, f32::INFINITY));
        assert!(!ir_upper_flank_glare(
            &bright,
            w,
            h,
            bbox,
            f32::NEG_INFINITY
        ));
        assert!(!ir_upper_flank_glare(&bright, 0, h, bbox, 100.0));
        assert!(!ir_upper_flank_glare(&bright[..100], w, h, bbox, 100.0));
        assert!(!ir_upper_flank_glare(
            &bright,
            w,
            h,
            [70.0, 20.0, 30.0, 60.0],
            100.0
        ));
        assert!(!ir_upper_flank_glare(
            &bright,
            w,
            h,
            [f32::NAN, 20.0, 70.0, 60.0],
            100.0
        ));
    }

    #[test]
    fn ir_edge_margin_scales_with_iod_over_five() {
        let s = Signals {
            ir_face: Some(FaceBox {
                cx: 0.25,
                cy: 0.5,
                score: 0.95,
            }),
            ir_ceiling_known: true,
            ir_saturated_frac: Some(0.0),
            ..Signals::default()
        };
        let (_, mut cues, _) = LivenessGate::new().evaluate(&s);
        cues.face_in_ir = true;

        // 340x340 IR frame, 140x140 face with IOD = 70 px -> margin = 14.0 px.
        // cx = (x1 + 70) / 340 >= 0.235 stays inside [CENTER_X_MIN..CENTER_X_MAX].
        let make_ir_face = |x1: f32| Detection {
            score: 0.95,
            bbox: [x1, 100.0, x1 + 140.0, 240.0],
            landmarks: [
                (x1 + 35.0, 145.0),
                (x1 + 105.0, 145.0),
                (x1 + 70.0, 175.0),
                (x1 + 45.0, 205.0),
                (x1 + 95.0, 205.0),
            ],
        };

        let near = make_ir_face(10.0);
        assert_eq!(edge_margins(&near, true), (14.0, 14.0));
        let mut near_ctx = base_ctx(Verdict::Uncertain, &cues, &s, (0, 1), None, Some(&near));
        near_ctx.ir = (Some(&near), 340, 340);
        assert_eq!(candidate(&near_ctx, None), Some(CoachingReason::CenterFace));

        let clear = make_ir_face(16.0);
        let mut clear_ctx = base_ctx(Verdict::Uncertain, &cues, &s, (0, 1), None, Some(&clear));
        clear_ctx.ir = (Some(&clear), 340, 340);
        assert_eq!(candidate(&clear_ctx, None), None);
    }

    #[test]
    fn rgb_edge_margin_scales_with_bbox_over_fifteen() {
        let s = Signals {
            rgb_face: Some(FaceBox {
                cx: 0.5,
                cy: 0.24,
                score: 0.95,
            }),
            ..Signals::default()
        };
        let (_, mut cues, _) = LivenessGate::new().evaluate(&s);
        cues.face_in_rgb = true;

        // 1920x1080 RGB frame, 450x450 face -> margin = 30.0 px.
        // Placed horizontally centered so only the top-edge margin decides.
        let make_rgb_face = |y1: f32| Detection {
            score: 0.95,
            bbox: [735.0, y1, 1185.0, y1 + 450.0],
            landmarks: [
                (860.0, y1 + 150.0),
                (1060.0, y1 + 150.0),
                (960.0, y1 + 240.0),
                (885.0, y1 + 330.0),
                (1035.0, y1 + 330.0),
            ],
        };

        let near = make_rgb_face(20.0);
        assert_eq!(edge_margins(&near, false), (30.0, 30.0));
        let mut near_ctx = base_ctx(Verdict::Uncertain, &cues, &s, (1, 0), Some(&near), None);
        near_ctx.rgb = (Some(&near), 1920, 1080);
        assert_eq!(candidate(&near_ctx, None), Some(CoachingReason::CenterFace));

        let clear = make_rgb_face(35.0);
        let mut clear_ctx = base_ctx(Verdict::Uncertain, &cues, &s, (1, 0), Some(&clear), None);
        clear_ctx.rgb = (Some(&clear), 1920, 1080);
        assert_eq!(candidate(&clear_ctx, None), None);
    }

    #[test]
    fn edge_margin_keeps_2px_floor_for_tiny_boxes() {
        let tiny = Detection {
            score: 0.95,
            bbox: [100.0, 100.0, 115.0, 115.0],
            landmarks: [
                (105.0, 104.0),
                (110.0, 104.0),
                (107.5, 107.5),
                (105.5, 111.0),
                (109.5, 111.0),
            ],
        };
        assert_eq!(edge_margins(&tiny, true), (EDGE_MARGIN_PX, EDGE_MARGIN_PX));
        assert_eq!(edge_margins(&tiny, false), (EDGE_MARGIN_PX, EDGE_MARGIN_PX));

        // IR face without usable eye landmarks falls back to bbox / 15.0.
        let mut unusable_ir = centered_face();
        unusable_ir.landmarks[1] = unusable_ir.landmarks[0];
        let (mx, my) = edge_margins(&unusable_ir, true);
        assert!((mx - 160.0 / 15.0).abs() < 1e-4);
        assert!((my - 160.0 / 15.0).abs() < 1e-4);
    }

    #[test]
    fn brightness_boost_guard_requires_four_consecutive_dark_retries_and_always_clears() {
        #[derive(Default)]
        struct BoostSink(Mutex<Vec<bool>>);
        impl DiagnosticSink for BoostSink {
            fn wants_brightness_boost(&self) -> bool {
                true
            }
            fn brightness_boost(&self, active: bool) {
                self.0.lock().unwrap().push(active);
            }
        }

        let make_assessment = |verdict: Verdict,
                               deny_cause: irlume_liveness::DenyCause,
                               has_rgb_face: bool,
                               rgb_frame_mean: f32,
                               rgb_pad: crate::PadEvidence| {
            crate::Assessment {
                verdict,
                reason: "test".into(),
                deny_cause,
                embedding: None,
                ir_embedding: None,
                signals: Signals {
                    rgb_face: has_rgb_face.then_some(FaceBox {
                        cx: 0.5,
                        cy: 0.5,
                        score: 0.9,
                    }),
                    ..Default::default()
                },
                ir_center_edge_ratio: 0.0,
                ir_brightness: 0.0,
                ir_ambient_share: None,
                rgb_frame_mean,
                raw_rgb_face_brightness: None,
                raw_ir_face_brightness: None,
                high_backlighting: false,
                head_yaw_signed: None,
                rgb_sharpness: None,
                rgb_contrast: None,
                shipped_ir_fake: None,
                rgb_pad,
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
            }
        };

        let grouped_sink = BoostSink::default();
        {
            let mut guard = BrightnessBoostGuard::new(&grouped_sink);
            let dark = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::NotApplicable,
            );
            let recovered = make_assessment(
                Verdict::Live,
                irlume_liveness::DenyCause::Other,
                true,
                120.0,
                crate::PadEvidence::Score(0.2),
            );
            for _ in 0..3 {
                guard.observe_assessment(&dark);
            }
            // Recovery between two dark frames interrupts the streak even if the group retries.
            for sample in [&dark, &recovered, &dark, &dark] {
                guard.observe_group_sample(sample);
            }
            guard.observe_assessment(&dark);
            assert!(grouped_sink.0.lock().unwrap().is_empty());
            for _ in 0..3 {
                guard.observe_assessment(&dark);
            }
            assert_eq!(*grouped_sink.0.lock().unwrap(), [true]);
            guard.observe_group_sample(&recovered);
            assert_eq!(*grouped_sink.0.lock().unwrap(), [true, false]);
        }

        // RGB-only attempts: a dark attempt counts once the loop starts the
        // next one; a final or non-retryable one never counts.
        let held_sink = BoostSink::default();
        {
            let mut guard = BrightnessBoostGuard::new(&held_sink);
            let dark = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::NotApplicable,
            );
            let lit = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                true,
                120.0,
                crate::PadEvidence::NotApplicable,
            );
            guard.admit_retry();
            for _ in 0..3 {
                guard.observe_rgb_attempt(&dark);
                guard.admit_retry();
            }
            guard.observe_rgb_attempt(&dark);
            assert!(held_sink.0.lock().unwrap().is_empty(), "held, not counted");
            // A refusal the loop will not retry drops the held attempt and streak.
            guard.finish_rgb_group(true, false);
            guard.admit_retry();
            for _ in 0..3 {
                guard.finish_rgb_group(true, true);
                guard.admit_retry();
            }
            guard.finish_rgb_group(true, true);
            assert!(held_sink.0.lock().unwrap().is_empty());
            guard.admit_retry();
            assert_eq!(*held_sink.0.lock().unwrap(), [true]);
            guard.observe_rgb_attempt(&lit);
            guard.admit_retry();
            assert_eq!(*held_sink.0.lock().unwrap(), [true, false]);
        }

        let sink = BoostSink::default();
        {
            let mut guard = BrightnessBoostGuard::new(&sink);
            let dark = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::NotApplicable,
            );
            // 3 consecutive dark frames (< 4) do not trigger boost.
            for _ in 0..3 {
                guard.observe_assessment(&dark);
            }
            assert!(sink.0.lock().unwrap().is_empty());

            // 4th consecutive dark frame activates boost once (deduplicated on 5th).
            guard.observe_assessment(&dark);
            guard.observe_assessment(&dark);
            assert_eq!(*sink.0.lock().unwrap(), vec![true]);

            // Recovery (usable non-dark RGB face) immediately clears boost.
            let lit = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                true,
                120.0,
                crate::PadEvidence::NotApplicable,
            );
            guard.observe_assessment(&lit);
            assert_eq!(*sink.0.lock().unwrap(), vec![true, false]);

            // Spoof, ExposureUnmeasurable, blowout, and PAD failure NEVER trigger boost
            // and reset any in-progress streak.
            for _ in 0..3 {
                guard.observe_assessment(&dark);
            }
            for excluded in [
                make_assessment(
                    Verdict::Spoof,
                    irlume_liveness::DenyCause::NoIrFace,
                    false,
                    8.0,
                    crate::PadEvidence::NotApplicable,
                ),
                make_assessment(
                    Verdict::Uncertain,
                    irlume_liveness::DenyCause::ExposureUnmeasurable,
                    false,
                    8.0,
                    crate::PadEvidence::NotApplicable,
                ),
                make_assessment(
                    Verdict::Uncertain,
                    irlume_liveness::DenyCause::Other,
                    false,
                    250.0,
                    crate::PadEvidence::NotApplicable,
                ),
                make_assessment(
                    Verdict::Uncertain,
                    irlume_liveness::DenyCause::Other,
                    false,
                    8.0,
                    crate::PadEvidence::InferenceFailed,
                ),
            ] {
                guard.observe_assessment(&excluded);
                guard.observe_assessment(&dark);
            }
            assert_eq!(*sink.0.lock().unwrap(), vec![true, false]);

            // Re-activate on 4 fresh dark frames, then Drop must unconditionally clear false.
            guard.clear();
            for _ in 0..4 {
                guard.observe_assessment(&dark);
            }
            assert_eq!(*sink.0.lock().unwrap(), vec![true, false, true]);

            // Verdict::Live immediately clears an active boost.
            let live = make_assessment(
                Verdict::Live,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::NotApplicable,
            );
            guard.observe_assessment(&live);
            assert_eq!(*sink.0.lock().unwrap(), vec![true, false, true, false]);

            // Additional excluded cases: PAD Unavailable (RGB & IR), IR InferenceFailed,
            // non-finite PadEvidence::Score(NaN), non-finite rgb_frame_mean, SecureDark
            // (rgb_face=None with ir_face=Some), and exact boundary rgb_frame_mean == 25.0
            // with visible face must NEVER activate boost.
            let pad_unavail = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::Unavailable,
            );
            let mut ir_pad_unavail = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::NotApplicable,
            );
            ir_pad_unavail.ir_pad = crate::PadEvidence::Unavailable;
            let mut ir_pad_failed = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::NotApplicable,
            );
            ir_pad_failed.ir_pad = crate::PadEvidence::InferenceFailed;
            let pad_nan = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::Score(f32::NAN),
            );
            let mean_nan = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                f32::NAN,
                crate::PadEvidence::NotApplicable,
            );
            let mut securedark = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                8.0,
                crate::PadEvidence::NotApplicable,
            );
            securedark.signals.ir_face = Some(FaceBox {
                cx: 0.5,
                cy: 0.5,
                score: 0.9,
            });
            let boundary_lit_25 = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                true,
                25.0,
                crate::PadEvidence::NotApplicable,
            );
            let boundary_blowout = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                false,
                240.1,
                crate::PadEvidence::NotApplicable,
            );
            for excluded in [
                pad_unavail,
                ir_pad_unavail,
                ir_pad_failed,
                pad_nan,
                mean_nan,
                securedark,
                boundary_lit_25,
                boundary_blowout,
            ] {
                for _ in 0..3 {
                    guard.observe_assessment(&dark);
                }
                guard.observe_assessment(&excluded);
            }
            assert_eq!(*sink.0.lock().unwrap(), vec![true, false, true, false]);

            // Visible RGB face with mean 24.9 (< 25.0) DOES count as dark RGB,
            // activates boost on 4th consecutive retry, and Drop clears it to false.
            let dim_face_24_9 = make_assessment(
                Verdict::Uncertain,
                irlume_liveness::DenyCause::Other,
                true,
                24.9,
                crate::PadEvidence::NotApplicable,
            );
            for _ in 0..4 {
                guard.observe_assessment(&dim_face_24_9);
            }
            assert_eq!(
                *sink.0.lock().unwrap(),
                vec![true, false, true, false, true]
            );
        }
        assert_eq!(
            *sink.0.lock().unwrap(),
            vec![true, false, true, false, true, false]
        );
    }

    #[test]
    fn ir_overexposure_above_liveness_ceiling_triggers_too_bright_coaching() {
        let face = centered_face();
        let mut s = Signals::default();
        s.rgb_face = Some(FaceBox {
            cx: 0.5,
            cy: 0.5,
            score: 0.95,
        });
        s.ir_face = s.rgb_face;
        s.ir_ceiling_known = true;
        s.ir_saturated_frac = Some(0.15);
        let (verdict, cues, _) = LivenessGate::new().evaluate(&s);
        assert_eq!(verdict, Verdict::Uncertain);

        // 15% clipped sits inside the former 10%..=25% dead zone (#1399) and
        // must trigger live TooBright coaching rather than staying silent.
        let mut ctx = base_ctx(verdict, &cues, &s, (1, 1), Some(&face), Some(&face));
        ctx.ir_clipped_frac = Some(0.15);
        assert_eq!(
            candidate(&ctx, None).map(CoachingReason::to_wire),
            Some(AuthGuidance::TooBright)
        );

        // Just above IR_SATURATED_FRAC_MAX (0.10) triggers TooBright.
        ctx.ir_clipped_frac = Some(0.101);
        assert_eq!(
            candidate(&ctx, None).map(CoachingReason::to_wire),
            Some(AuthGuidance::TooBright)
        );

        // Exactly at IR_SATURATED_FRAC_MAX (0.10) is still accepted by
        // irlume-liveness (<= 0.10) and must not trigger TooBright.
        ctx.ir_clipped_frac = Some(irlume_liveness::IR_SATURATED_FRAC_MAX);
        assert_ne!(
            candidate(&ctx, None).map(CoachingReason::to_wire),
            Some(AuthGuidance::TooBright)
        );
    }
}

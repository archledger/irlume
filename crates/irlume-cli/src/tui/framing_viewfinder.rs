// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Enrollment and live authentication framing viewfinder.
//!
//! Renders a 2x-vertical-resolution `Canvas` (`Marker::HalfBlock` in color
//! mode, `Marker::Braille` under `NO_COLOR=1` / `--high-contrast`, and
//! text-only under compact viewports or `IRLUME_REDUCE_MOTION=1`) backed by
//! already-streamed [`PositionReport`] / [`FramingPosition`] / [`AuthGuidance`]
//! signals. Displays strictly qualitative framing, lighting, and IR indicators;
//! never biometric match scores, similarity values, PAD spoof probabilities, or
//! numeric thresholds (ADR-0030 §5).

use super::theme::{self, ColorDepth};
use irlume_common::{AuthGuidance, FramingPosition, PositionReport};
use ratatui::{
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    symbols::Marker,
    text::{Line, Span},
    widgets::{
        canvas::{Canvas, Circle, Line as CanvasLine},
        Block, LineGauge, Paragraph, Wrap,
    },
    Frame,
};

const WIDTH: u16 = 33;
const HEIGHT: u16 = 9;
const GUIDE_GAP_ROWS: u16 = 3;

pub(super) enum Guide {
    TextOnly,
    Frame(Option<FramingPosition>),
}

pub(super) fn horizontal_offset(position: FramingPosition) -> i16 {
    5 - i16::from(position.x)
}

/// Sanitize a gauge ratio into finite `[0.0, 1.0]` so `LineGauge::ratio` never
/// panics on `NaN` or `±Inf` values from untrusted/malformed telemetry.
fn safe_ratio(r: f64) -> f64 {
    if r.is_finite() {
        r.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Sanitize a floating-point coordinate/metric, falling back to `default` when
/// non-finite (`NaN` / `±Inf`).
fn finite_f32(v: f32, default: f32) -> f32 {
    if v.is_finite() {
        v
    } else {
        default
    }
}

/// Choose the canvas marker that stays crisp in color terminals and emits zero
/// ANSI color escapes under `NO_COLOR=1` (`ColorDepth::Monochrome`) or
/// `--high-contrast`.
pub(super) fn canvas_marker() -> Marker {
    let t = theme::th();
    if t.depth == ColorDepth::Monochrome || t.high_contrast {
        Marker::Braille
    } else {
        Marker::HalfBlock
    }
}

#[cfg(test)]
pub(super) fn draw_stack(
    frame: &mut Frame<'_>,
    area: Rect,
    cue: Line<'_>,
    progress: Vec<Line<'_>>,
    details: Vec<Line<'_>>,
    guide: Guide,
) -> bool {
    draw_stack_with_telemetry(frame, area, cue, progress, details, guide, None, None)
}

/// Full enrollment panel stack with optional 2x-res `Canvas` head silhouette,
/// qualitative `LineGauge` telemetry strip, and dual-styled scan progress bar.
///
/// Preserves the exact `guide_y` vertical anchor across all enrollment phases
/// (framing, countdown, authorizing, capturing, saving, result) so the
/// viewfinder never jumps vertically between phases.
#[expect(
    clippy::too_many_arguments,
    reason = "renders one cohesive enrollment stack without intermediate wrapper boilerplate"
)]
pub(super) fn draw_stack_with_telemetry(
    frame: &mut Frame<'_>,
    area: Rect,
    cue: Line<'_>,
    progress: Vec<Line<'_>>,
    details: Vec<Line<'_>>,
    guide: Guide,
    report: Option<&PositionReport>,
    scan_counts: Option<(usize, usize)>,
) -> bool {
    let detail_slots = u16::try_from(details.len()).unwrap_or(u16::MAX);
    let panels = [
        Paragraph::new(cue),
        Paragraph::new(progress),
        Paragraph::new(details),
    ]
    .map(|panel| {
        panel
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: false })
    });
    let [Ok(cue_rows), Ok(progress_rows), Ok(detail_rows)] = panels
        .each_ref()
        .map(|panel| u16::try_from(panel.line_count(area.width)))
    else {
        return false;
    };
    let row_area = |y, height| Rect::new(area.x, y, area.width, height);
    if let Guide::Frame(marker) = guide {
        // Center the normal stack, then spend surrounding space on wrapped
        // text without changing the guide or progress rows.
        let normal_rows = (1 + HEIGHT + GUIDE_GAP_ROWS)
            .saturating_add(progress_rows)
            .saturating_add(detail_slots);
        if area.width >= WIDTH {
            if let Some(slack) = area.height.checked_sub(normal_rows) {
                let guide_y = area.y + slack / 2 + 2;
                let progress_y = guide_y + HEIGHT + 1;
                let detail_y = progress_y + progress_rows + 1;
                if let Some(cue_y) = guide_y
                    .checked_sub(cue_rows.saturating_add(1))
                    .filter(|&y| y >= area.y)
                    .filter(|_| detail_rows <= area.bottom().saturating_sub(detail_y))
                {
                    let [cue, progress, details] = panels;
                    frame.render_widget(cue, row_area(cue_y, cue_rows));
                    let guide_rect =
                        Rect::new(area.x + area.width / 2 - WIDTH / 2, guide_y, WIDTH, HEIGHT);
                    if let Some(rep) = report {
                        draw_canvas_guide(frame, guide_rect, rep, marker);
                    } else {
                        draw(frame, guide_rect, marker);
                    }
                    frame.render_widget(progress, row_area(progress_y, progress_rows));
                    frame.render_widget(details, row_area(detail_y, detail_rows));

                    // Render optional qualitative telemetry strip + segmented
                    // step dots strictly in spare rows below `details` so
                    // `guide_y` never shifts between phases. The primary
                    // `[━━━━━━───]  N of M captured` bar already occupies
                    // `progress_y`, so render only compact step dots here
                    // without duplicating the progress bar or count text.
                    let mut spare_y = detail_y.saturating_add(detail_rows).saturating_add(1);
                    if let Some(rep) = report {
                        if spare_y < area.bottom() && area.width >= 54 {
                            let strip_w = area.width.min(64);
                            let strip_x = area.x + (area.width.saturating_sub(strip_w)) / 2;
                            draw_qualitative_telemetry_strip(
                                frame,
                                Rect::new(strip_x, spare_y, strip_w, 1),
                                rep,
                            );
                            spare_y = spare_y.saturating_add(1);
                        }
                    }
                    if let Some((captured, total)) = scan_counts {
                        if total > 0 && spare_y < area.bottom() && area.width >= 36 {
                            let dots_line = enrollment_step_dots_line(captured, total, 10);
                            frame.render_widget(
                                Paragraph::new(dots_line).alignment(Alignment::Center),
                                row_area(spare_y, 1),
                            );
                        }
                    }
                    return true;
                }
            }
        }
    }
    let Some(text_slack) = [cue_rows, progress_rows, detail_rows]
        .into_iter()
        .try_fold(area.height, u16::checked_sub)
    else {
        return false;
    };
    let gap = u16::from(text_slack >= 2);
    let top = area.y + (text_slack - gap * 2) / 2;
    let [cue, progress, details] = panels;
    frame.render_widget(cue, row_area(top, cue_rows));
    let y = top + cue_rows + gap;
    frame.render_widget(progress, row_area(y, progress_rows));
    frame.render_widget(details, row_area(y + progress_rows + gap, detail_rows));
    true
}

/// Standard 33x9 framing guide box with corner reticle ticks and optional
/// coarse [`FramingPosition`] marker (zero ANSI color escapes).
pub(super) fn draw(frame: &mut Frame<'_>, area: Rect, position: Option<FramingPosition>) {
    let area = area.intersection(frame.area());
    if area.width != WIDTH || area.height != HEIGHT {
        return;
    }

    let border = Block::bordered()
        .title(" Framing guide ")
        .title_alignment(Alignment::Center);
    let inside = border.inner(area);
    frame.render_widget(border, area);
    let buffer = frame.buffer_mut();
    let style = Style::default();
    for (x, y, tick) in [(11, 1, "┌"), (21, 1, "┐"), (11, 7, "└"), (21, 7, "┘")] {
        buffer.set_string(area.x + x, area.y + y, tick, style);
    }
    if let Some(p) = position.filter(|p| p.in_bounds()) {
        draw_position_marker(buffer, inside, p, style);
    }
}

fn draw_position_marker(
    buffer: &mut ratatui::buffer::Buffer,
    inside: Rect,
    p: FramingPosition,
    style: Style,
) {
    let marker = ["o", "(o)", "((o))"][usize::from(p.size)];
    // Leave room for the largest mark at either edge and mirror like a selfie.
    let mirrored = u16::try_from(5 + horizontal_offset(p)).unwrap_or_default();
    let x = inside.x + 2 + (mirrored * (inside.width - 5) + 5) / 10;
    // Keep the first and last interior rows free for the four corner marks.
    let y = inside.y + 1 + (u16::from(p.y) * (inside.height - 3) + 5) / 10;
    buffer.set_string(x - u16::from(p.size), y, marker, style);
}

/// 2x-vertical-resolution `Canvas` framing guide consuming live
/// [`PositionReport`] geometry (`face_frac`, `yaw_asym`, `pitch_frac`,
/// `well_framed`, `face`) with `Marker::HalfBlock` (color) or `Marker::Braille`
/// (`NO_COLOR=1` / `--high-contrast`).
pub(super) fn draw_canvas_guide(
    frame: &mut Frame<'_>,
    area: Rect,
    report: &PositionReport,
    position: Option<FramingPosition>,
) {
    let area = area.intersection(frame.area());
    if area.width < 16 || area.height < 5 {
        return;
    }
    let t = theme::th();
    let mono = t.depth == ColorDepth::Monochrome;
    let marker = canvas_marker();

    let border_style = if mono {
        Style::default()
    } else if report.well_framed {
        Style::new().fg(t.ok)
    } else if report.face {
        Style::new().fg(t.accent)
    } else {
        Style::new().fg(t.muted)
    };
    let border = Block::bordered()
        .title(" Framing guide ")
        .title_alignment(Alignment::Center)
        .border_style(border_style);
    let inside = border.inner(area);
    frame.render_widget(border, area);

    let reticle_color = if mono {
        Color::Reset
    } else if report.well_framed {
        t.ok
    } else {
        t.muted
    };
    let head_color = if mono {
        Color::Reset
    } else if report.well_framed {
        t.ok
    } else if report.face {
        t.warn
    } else {
        t.muted
    };

    // Map yaw_asym (-0.5..0.5) and pitch_frac (0.0..1.0, ~0.5 frontal) into
    // normalized canvas coordinates [-100..100] x [-100..100], guarding every
    // float against NaN/Inf before clamping.
    let yaw_asym = finite_f32(report.yaw_asym, 0.0);
    let pitch_frac = finite_f32(report.pitch_frac, 0.5);
    let face_frac = finite_f32(report.face_frac, 0.25);
    let cx = if let Some(p) = position.filter(|p| p.in_bounds()) {
        f64::from(horizontal_offset(p)) * 12.0
    } else {
        f64::from((-yaw_asym).clamp(-0.6, 0.6)) * 90.0
    };
    let cy = if let Some(p) = position.filter(|p| p.in_bounds()) {
        (5.0 - f64::from(p.y)) * 12.0
    } else {
        f64::from((0.5 - pitch_frac).clamp(-0.45, 0.45)) * 110.0
    };
    let radius = if report.face {
        f64::from(face_frac.clamp(0.10, 0.55)) * 110.0
    } else {
        28.0
    }
    .clamp(16.0, 52.0);
    let show_face = report.face;

    let canvas = Canvas::default()
        .marker(marker)
        .x_bounds([-100.0, 100.0])
        .y_bounds([-100.0, 100.0])
        .paint(move |ctx| {
            // Centered target reticle brackets.
            for (x0, y0, x1, y1) in [
                (-44.0, 68.0, -24.0, 68.0),
                (-44.0, 68.0, -44.0, 44.0),
                (44.0, 68.0, 24.0, 68.0),
                (44.0, 68.0, 44.0, 44.0),
                (-44.0, -68.0, -24.0, -68.0),
                (-44.0, -68.0, -44.0, -44.0),
                (44.0, -68.0, 24.0, -68.0),
                (44.0, -68.0, 44.0, -44.0),
            ] {
                ctx.draw(&CanvasLine {
                    x1: x0,
                    y1: y0,
                    x2: x1,
                    y2: y1,
                    color: reticle_color,
                });
            }
            if show_face {
                // Head oval/circle + subtle shoulder line.
                ctx.draw(&Circle {
                    x: cx,
                    y: cy + 8.0,
                    radius,
                    color: head_color,
                });
                let sh_y = (cy - radius - 14.0).max(-88.0);
                let sh_w = (radius * 1.45).min(78.0);
                ctx.draw(&CanvasLine {
                    x1: (cx - sh_w).max(-92.0),
                    y1: sh_y,
                    x2: (cx + sh_w).min(92.0),
                    y2: sh_y,
                    color: head_color,
                });
            }
        });
    frame.render_widget(canvas, inside);

    // Overlay crisp coarse FramingPosition marker when present so mirrored
    // position semantics stay unambiguous even at 33x9.
    if let Some(p) = position.filter(|p| p.in_bounds()) {
        if area.width == WIDTH && area.height == HEIGHT {
            let marker_style = if mono {
                Style::default()
            } else {
                Style::new().fg(head_color).add_modifier(Modifier::BOLD)
            };
            draw_position_marker(frame.buffer_mut(), inside, p, marker_style);
        }
    }
}

/// Qualitative `LineGauge` telemetry strip for **Framing**, **Lighting**, and
/// **IR Sensor**. Displays strictly qualitative states and gauge fill ratios -
/// NEVER numeric match scores, similarity values, or thresholds (ADR-0030 §5).
pub(super) fn draw_qualitative_telemetry_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    report: &PositionReport,
) {
    if area.height == 0 || area.width < 36 {
        return;
    }
    let t = theme::th();
    let mono = t.depth == ColorDepth::Monochrome;
    let [framing_col, _, light_col, _, ir_col] = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(2),
        Constraint::Fill(1),
        Constraint::Length(2),
        Constraint::Fill(1),
    ])
    .areas(area);

    let (f_lbl, f_ratio, f_col) = if !report.face {
        ("Framing: No face", 0.05, t.muted)
    } else if report.well_framed {
        ("Framing: Ready", 1.0, t.ok)
    } else {
        (
            "Framing: Adjust",
            (f64::from(report.quality.min(100)) / 100.0).clamp(0.15, 0.85),
            t.warn,
        )
    };
    let (l_lbl, l_ratio, l_col) = if !report.brightness.is_finite() || report.brightness <= 1.0 {
        ("Light: Waiting", 0.10, t.muted)
    } else if report.brightness < 55.0 {
        ("Light: Dim", 0.30, t.warn)
    } else if report.brightness > 220.0 {
        ("Light: Bright", 0.92, t.warn)
    } else {
        (
            "Light: Good",
            safe_ratio(f64::from(report.brightness) / 255.0).clamp(0.45, 0.85),
            t.ok,
        )
    };
    let (ir_lbl, ir_ratio, ir_color) = if report.ir_ok {
        ("IR: Ready", 1.0, t.ok)
    } else {
        ("IR: Waiting", 0.15, t.warn)
    };

    for (rect, label, ratio, color) in [
        (framing_col, f_lbl, f_ratio, f_col),
        (light_col, l_lbl, l_ratio, l_col),
        (ir_col, ir_lbl, ir_ratio, ir_color),
    ] {
        let filled = if mono {
            Style::default()
        } else {
            Style::new().fg(color)
        };
        let unfilled = if mono {
            Style::default()
        } else {
            t.muted_style()
        };
        let gauge = LineGauge::default()
            .ratio(safe_ratio(ratio))
            .filled_symbol("━")
            .unfilled_symbol("─")
            .filled_style(filled)
            .unfilled_style(unfilled)
            .label(Span::styled(label, filled));
        frame.render_widget(gauge, rect);
    }
}

/// Segmented step dots indicator (`● ● ● ○ ○ ○ ○ ○ ○ ○`) rendered below the
/// telemetry strip without repeating `"N of M captured"`.
pub(super) fn enrollment_step_dots_line(
    captured: usize,
    total: usize,
    max_dots: usize,
) -> Line<'static> {
    let t = theme::th();
    let mono = t.depth == ColorDepth::Monochrome;
    let done = captured.min(total);
    if total == 0 || max_dots < 4 {
        return Line::raw("");
    }
    let dots = total.min(max_dots.min(12));
    let filled_dots = (done * dots + total / 2) / total;
    let done_style = if mono {
        Style::default()
    } else if done >= total {
        Style::new().fg(t.ok)
    } else {
        Style::new().fg(t.accent)
    };
    let todo_style = t.muted_style();
    let mut spans = Vec::with_capacity(dots * 2);
    for idx in 0..dots {
        if idx > 0 {
            spans.push(Span::raw(" "));
        }
        if idx < filled_dots {
            spans.push(Span::styled("●", done_style));
        } else {
            spans.push(Span::styled("○", todo_style));
        }
    }
    Line::from(spans)
}

/// Reusable live viewfinder for `AuthTestSheet` (`Request::VerifyTest`).
///
/// Reflects all 8 [`AuthGuidance`] coaching states via the 2x-res `Canvas`
/// (`HalfBlock` in color, `Braille` in `NO_COLOR`/`--high-contrast`) and falls
/// back to a clean text-only guide when `reduce_motion` is active or space is
/// tight. Displays strictly qualitative state - zero scores or thresholds.
pub(super) fn draw_auth_viewfinder(
    frame: &mut Frame<'_>,
    area: Rect,
    guidance: Option<AuthGuidance>,
    running: bool,
    reduce_motion: bool,
) {
    if area.width < 18 || area.height < 4 {
        return;
    }
    let t = theme::th();
    let mono = t.depth == ColorDepth::Monochrome;
    let (badge, status_color, cx, cy, radius, light_label, light_ratio, ir_label, ir_ratio) =
        match guidance {
            Some(AuthGuidance::HoldStill) => (
                "Hold still",
                t.ok,
                0.0,
                0.0,
                34.0,
                "Light: Good",
                0.70,
                "IR: Active",
                1.0,
            ),
            Some(AuthGuidance::Clear) => (
                "Framed",
                t.ok,
                0.0,
                0.0,
                34.0,
                "Light: Good",
                0.70,
                "IR: Active",
                1.0,
            ),
            Some(AuthGuidance::MoveCloser) => (
                "Move closer",
                t.warn,
                0.0,
                0.0,
                18.0,
                "Light: Good",
                0.65,
                "IR: Active",
                0.8,
            ),
            Some(AuthGuidance::MoveFarther) => (
                "Move slightly back",
                t.warn,
                0.0,
                0.0,
                50.0,
                "Light: Good",
                0.65,
                "IR: Active",
                0.8,
            ),
            Some(AuthGuidance::SingleFaceOnly) => (
                "One face at a time",
                t.warn,
                22.0,
                0.0,
                28.0,
                "Light: Good",
                0.65,
                "IR: Active",
                0.8,
            ),
            Some(AuthGuidance::CenterFace) => (
                "Center your face",
                t.warn,
                38.0,
                18.0,
                30.0,
                "Light: Good",
                0.65,
                "IR: Active",
                0.8,
            ),
            Some(AuthGuidance::LookTowardCamera) => (
                "Look toward the camera",
                t.warn,
                -26.0,
                6.0,
                30.0,
                "Light: Good",
                0.65,
                "IR: Active",
                0.8,
            ),
            Some(AuthGuidance::TooDark) => (
                "Too dark",
                t.warn,
                0.0,
                0.0,
                32.0,
                "Light: Dim",
                0.22,
                "IR: Assisting",
                0.6,
            ),
            Some(AuthGuidance::TooBright) => (
                "Reduce bright glare",
                t.warn,
                0.0,
                0.0,
                32.0,
                "Light: Bright",
                0.95,
                "IR: Glare",
                0.4,
            ),
            Some(AuthGuidance::Unknown) | None => (
                if running {
                    "Looking for your face…"
                } else {
                    "Ready"
                },
                t.accent,
                0.0,
                0.0,
                30.0,
                "Light: Checking",
                0.45,
                "IR: Checking",
                0.45,
            ),
        };

    // Text-only fallback under IRLUME_REDUCE_MOTION=1 or short panes.
    if reduce_motion || area.height < 8 || area.width < 34 {
        let style = if mono {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(status_color).add_modifier(Modifier::BOLD)
        };
        let lines = vec![
            Line::from(Span::styled(format!("  Coaching: {badge}"), style)),
            Line::from(Span::styled(
                format!("  {light_label} · {ir_label}"),
                t.muted_style(),
            )),
        ];
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
        return;
    }

    let [canvas_row, _, strip_row] = Layout::vertical([
        Constraint::Min(6),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);

    let box_w = canvas_row.width.min(37);
    let box_x = canvas_row.x + (canvas_row.width.saturating_sub(box_w)) / 2;
    let box_rect = Rect::new(box_x, canvas_row.y, box_w, canvas_row.height);
    let border_style = if mono {
        Style::default()
    } else {
        Style::new().fg(status_color)
    };
    let border = Block::bordered()
        .title(" Live viewfinder ")
        .title_alignment(Alignment::Center)
        .border_style(border_style);
    let inside = border.inner(box_rect);
    frame.render_widget(border, box_rect);

    let reticle_color = if mono { Color::Reset } else { t.muted };
    let head_color = if mono { Color::Reset } else { status_color };
    let marker = canvas_marker();
    let canvas = Canvas::default()
        .marker(marker)
        .x_bounds([-100.0, 100.0])
        .y_bounds([-100.0, 100.0])
        .paint(move |ctx| {
            for (x0, y0, x1, y1) in [
                (-46.0, 70.0, -24.0, 70.0),
                (-46.0, 70.0, -46.0, 44.0),
                (46.0, 70.0, 24.0, 70.0),
                (46.0, 70.0, 46.0, 44.0),
                (-46.0, -70.0, -24.0, -70.0),
                (-46.0, -70.0, -46.0, -44.0),
                (46.0, -70.0, 24.0, -70.0),
                (46.0, -70.0, 46.0, -44.0),
            ] {
                ctx.draw(&CanvasLine {
                    x1: x0,
                    y1: y0,
                    x2: x1,
                    y2: y1,
                    color: reticle_color,
                });
            }
            ctx.draw(&Circle {
                x: cx,
                y: cy + 8.0,
                radius,
                color: head_color,
            });
            let sh_y = (cy - radius - 14.0).max(-88.0);
            let sh_w = (radius * 1.4).min(78.0);
            ctx.draw(&CanvasLine {
                x1: (cx - sh_w).max(-92.0),
                y1: sh_y,
                x2: (cx + sh_w).min(92.0),
                y2: sh_y,
                color: head_color,
            });
        });
    frame.render_widget(canvas, inside);

    // Qualitative strip below canvas: Framing + Lighting + IR.
    if strip_row.width >= 36 {
        let [c1, _, c2, _, c3] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length(2),
            Constraint::Fill(1),
            Constraint::Length(2),
            Constraint::Fill(1),
        ])
        .areas(strip_row);
        let framing_ratio = match guidance {
            Some(AuthGuidance::HoldStill | AuthGuidance::Clear) => 1.0,
            Some(_) => 0.45,
            None => 0.25,
        };
        let framing_lbl = format!("Guide: {badge}");
        for (rect, label, ratio, col) in [
            (c1, framing_lbl.as_str(), framing_ratio, status_color),
            (c2, light_label, light_ratio, status_color),
            (c3, ir_label, ir_ratio, status_color),
        ] {
            let filled = if mono {
                Style::default()
            } else {
                Style::new().fg(col)
            };
            let unfilled = if mono {
                Style::default()
            } else {
                t.muted_style()
            };
            let gauge = LineGauge::default()
                .ratio(safe_ratio(ratio))
                .filled_symbol("━")
                .unfilled_symbol("─")
                .filled_style(filled)
                .unfilled_style(unfilled)
                .label(Span::styled(label, filled));
            frame.render_widget(gauge, rect);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    #[test]
    fn wrapped_detail_falls_back_only_when_it_cannot_fit_below_the_guide() {
        for (height, framed) in [(16, false), (17, true)] {
            let mut terminal = Terminal::new(TestBackend::new(68, height)).unwrap();
            let detail = format!("{} detail-end", "Waiting ".repeat(10));
            terminal
                .draw(|frame| {
                    assert!(draw_stack(
                        frame,
                        frame.area(),
                        Line::raw("Camera guide not answering"),
                        vec![Line::raw("0 of 4 captured")],
                        vec![Line::raw("Profile 'demo'"), Line::raw(detail)],
                        Guide::Frame(None),
                    ));
                })
                .unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(
                text.contains("detail-end"),
                "wrapped detail was cut at height {height}"
            );
            assert_eq!(text.contains("Framing guide"), framed, "at height {height}");
        }
    }
}

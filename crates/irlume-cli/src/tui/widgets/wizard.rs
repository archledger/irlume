// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Unified multi-step `WizardModal` progress stepper used by the guided face
//! enrollment flow (`Name -> Frame -> Capture -> Done`).
//!
//! Renders cleanly across wide and `80x24` viewports, preserves contrast under
//! `NO_COLOR=1` and `--high-contrast`, and uses static glyphs under
//! `IRLUME_REDUCE_MOTION=1`.

use super::super::*;

/// Guided face enrollment wizard steps.
pub(in crate::tui) const ENROLL_WIZARD_STEPS: &[&str] = &["Name", "Frame", "Capture", "Done"];

/// Build a single-line multi-step progress stepper:
/// `✓ 1. Name ── ● 2. Frame ── ○ 3. Capture ── ○ 4. Done`
///
/// Automatically compacts on narrow widths (`< 52` columns) to keep the active
/// step's label readable without clipping or wrapping.
pub(in crate::tui) fn stepper_line(
    steps: &[&str],
    active: usize,
    max_width: usize,
) -> Line<'static> {
    if steps.is_empty() || max_width == 0 {
        return Line::raw("");
    }
    let theme = th();
    let active = active.min(steps.len().saturating_sub(1));
    let full = build_stepper_spans(steps, active, false, theme);
    if Line::from(full.clone()).width() <= max_width {
        return Line::from(full);
    }
    let compact = build_stepper_spans(steps, active, true, theme);
    if Line::from(compact.clone()).width() <= max_width {
        return Line::from(compact);
    }
    // Ultra-narrow fallback: `● Step 2/4: Frame`
    let label = steps.get(active).copied().unwrap_or("");
    let fallback = format!("● Step {}/{}: {label}", active + 1, steps.len());
    Line::from(Span::styled(
        fit_columns(&fallback, max_width),
        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
    ))
}

fn build_stepper_spans(
    steps: &[&str],
    active: usize,
    compact_inactive: bool,
    theme: theme::Theme,
) -> Vec<Span<'static>> {
    let mono = theme.depth == theme::ColorDepth::Monochrome;
    let done_style = if mono {
        Style::default()
    } else {
        Style::new().fg(theme.ok)
    };
    let active_style = if mono {
        Style::new().add_modifier(Modifier::BOLD)
    } else {
        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
    };
    let pending_style = theme.muted_style();
    let conn_done = if mono {
        Style::default()
    } else {
        Style::new().fg(theme.ok)
    };
    let conn_pending = theme.muted_style();

    let mut spans = Vec::with_capacity(steps.len() * 2);
    for (idx, label) in steps.iter().enumerate() {
        if idx > 0 {
            let conn_str = if compact_inactive {
                " ─ "
            } else {
                " ── "
            };
            let style = if idx <= active {
                conn_done
            } else {
                conn_pending
            };
            spans.push(Span::styled(conn_str, style));
        }
        let num = idx + 1;
        let (glyph, text, style) = if idx < active {
            let t = if compact_inactive {
                format!("{num}")
            } else {
                format!("{num}. {label}")
            };
            ("✓", t, done_style)
        } else if idx == active {
            ("●", format!("{num}. {label}"), active_style)
        } else {
            let t = if compact_inactive {
                format!("{num}")
            } else {
                format!("{num}. {label}")
            };
            ("○", t, pending_style)
        };
        spans.push(Span::styled(format!("{glyph} {text}"), style));
    }
    spans
}

/// Render a reusable multi-step wizard header + separator inside `area`,
/// returning the remaining body [`Rect`] below the stepper.
pub(in crate::tui) fn render_wizard_header(
    f: &mut Frame,
    area: Rect,
    steps: &[&str],
    active: usize,
) -> Rect {
    if area.height < 2 || area.width < 12 {
        return area;
    }
    let line = stepper_line(steps, active, usize::from(area.width));
    f.render_widget(
        Paragraph::new(line),
        Rect::new(area.x, area.y, area.width, 1),
    );
    Rect::new(
        area.x,
        area.y.saturating_add(1),
        area.width,
        area.height.saturating_sub(1),
    )
}

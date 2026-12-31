// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! In-TUI elevated sheets and drawers (Wave 3).
//!
//! Every sheet clamps strictly inside [`App::modal_bounds`] reserving `2` right
//! columns and `1` bottom row for [`Block::shadow`], supports `[×]` corner
//! close on non-destructive overlays, closes cleanly on `Esc` without quitting
//! the app, and executes all blocking I/O or daemon requests off-thread with
//! explicit drop/cancellation cleanup.

use super::*;

pub(in crate::tui) mod auth_test_sheet;
pub(in crate::tui) mod camera_diag_sheet;
pub(in crate::tui) mod command_palette;
pub(in crate::tui) mod doctor_sheet;
pub(in crate::tui) mod logs_drawer;
#[cfg(test)]
pub(crate) mod support_report_sheet;
#[cfg(not(test))]
pub(in crate::tui) mod support_report_sheet;

pub(in crate::tui) use auth_test_sheet::AuthTestSheet;
pub(in crate::tui) use camera_diag_sheet::CameraDiagSheet;
pub(in crate::tui) use doctor_sheet::{DoctorFilter, DoctorSheet};
pub(in crate::tui) use logs_drawer::{LogLevelFilter, LogsDrawer};
pub(in crate::tui) use support_report_sheet::SupportReportSheet;

/// Clamp a centered elevated sheet strictly inside `bounds` while reserving
/// `2` right columns and `1` bottom row for `Block::shadow`, so neither the
/// sheet nor its shadow ever crosses into `Session activity` or the footer bar
/// even at `80x24` or `90x24`.
pub(in crate::tui) fn sheet_bounds(bounds: Rect, preferred_w: u16, preferred_h: u16) -> Rect {
    let max_w = bounds.width.saturating_sub(2).max(1);
    let max_h = bounds.height.saturating_sub(1).max(3).min(bounds.height);
    let w = preferred_w.min(max_w);
    let h = preferred_h.min(max_h);
    let max_x = bounds
        .right()
        .saturating_sub(w.saturating_add(2))
        .max(bounds.x);
    let max_y = bounds
        .bottom()
        .saturating_sub(h.saturating_add(1))
        .max(bounds.y);
    let x = bounds
        .x
        .saturating_add(max_w.saturating_sub(w) / 2)
        .clamp(bounds.x, max_x);
    let y = bounds
        .y
        .saturating_add(max_h.saturating_sub(h) / 2)
        .clamp(bounds.y, max_y);
    Rect::new(x, y, w, h)
}

/// Render an elevated sheet frame with rounded borders, `Block::shadow`, and
/// optional `[×]` top-right close button, returning its inner [`Rect`].
pub(in crate::tui) fn render_sheet_frame(
    app: &App,
    f: &mut Frame,
    rect: Rect,
    title: &str,
    close_click: Option<Click>,
) -> Rect {
    app.overlay_rect.set(Some(rect));
    dim_backdrop(f, rect);
    f.render_widget(Clear, rect);
    let theme = th();
    let max_title = usize::from(rect.width.saturating_sub(10)).max(6);
    let mut blk = Block::bordered()
        .title(format!(" {} ", clip_columns(title, max_title)))
        .border_type(BorderType::Rounded)
        .border_style(theme.active_border_style())
        .padding(ratatui::widgets::Padding::horizontal(1))
        .shadow(theme.modal_shadow());
    if theme.uses_surface_elevation() {
        blk = blk.style(theme.card_surface_style());
    }
    let inner = blk.inner(rect);
    f.render_widget(blk, rect);
    if let Some(click) = close_click {
        if let Some(close_rect) = App::corner_close_rect(rect) {
            let style = if app.is_hovered(close_rect) {
                button_hover_style()
            } else {
                theme.muted_style()
            };
            f.render_widget(Paragraph::new(" [×] ").style(style), close_rect);
            app.hit(close_rect, click);
        }
    }
    inner
}

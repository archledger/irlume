// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! In-TUI async Support Report progress and preview sheet (`SupportReportSheet`).
//!
//! Elevates Diagnostics `[s]` off-thread via `support_report::create_read_only_default()`,
//! preserving the confirmation gate before writing a file and showing the
//! saved `~/...` path, gated OSC 52 copy path action, and a scrollable
//! share-safe preview without leaving the alternate screen.

use super::super::*;
use super::camera_diag_sheet::draw_sheet_scrollbar;
use super::{render_sheet_frame, sheet_bounds};
use std::cell::Cell;
use std::sync::mpsc;

/// Bound in-memory preview reads so a very large support report never stalls UI rendering.
const MAX_PREVIEW_BYTES: usize = 32 * 1024;
const MAX_PREVIEW_LINES: usize = 400;

pub(in crate::tui) struct SupportReportOutcome {
    pub display_path: String,
    pub copy_path: String,
    pub notice: String,
    pub after_report: String,
    pub durability_warning: Option<String>,
    pub preview_lines: Vec<String>,
}

pub(in crate::tui) enum SupportReportState {
    Generating { started: Instant },
    Ready(SupportReportOutcome),
    Failed(String),
}

pub(in crate::tui) struct SupportReportSheet {
    pub state: SupportReportState,
    pub rx: Option<mpsc::Receiver<Result<SupportReportOutcome, String>>>,
    pub scroll: u16,
    pub max_scroll: Cell<u16>,
}

impl SupportReportSheet {
    pub(in crate::tui) fn spawn(now: Instant) -> Self {
        let (tx, rx) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("tui-support-report".into())
            .spawn(move || {
                let outcome = generate_read_only_report_off_thread();
                let _ = tx.send(outcome);
            });
        Self::from_in_flight(rx, now)
    }

    pub(in crate::tui) fn from_in_flight(
        rx: mpsc::Receiver<Result<SupportReportOutcome, String>>,
        started: Instant,
    ) -> Self {
        Self {
            state: SupportReportState::Generating { started },
            rx: Some(rx),
            scroll: 0,
            max_scroll: Cell::new(0),
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_outcome(outcome: SupportReportOutcome) -> Self {
        Self {
            state: SupportReportState::Ready(outcome),
            rx: None,
            scroll: 0,
            max_scroll: Cell::new(0),
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_generating(started: Instant) -> Self {
        Self {
            state: SupportReportState::Generating { started },
            rx: None,
            scroll: 0,
            max_scroll: Cell::new(0),
        }
    }

    pub(in crate::tui) fn poll(&mut self) -> Option<Result<(String, Option<String>), String>> {
        let rx = self.rx.as_ref()?;
        match rx.try_recv() {
            Ok(Ok(outcome)) => {
                let notice = outcome.notice.clone();
                let warning = outcome.durability_warning.clone();
                self.state = SupportReportState::Ready(outcome);
                self.rx = None;
                Some(Ok((notice, warning)))
            }
            Ok(Err(err)) => {
                self.state = SupportReportState::Failed(err.clone());
                self.rx = None;
                Some(Err(err))
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                let msg = "Support report worker ended unexpectedly.".to_string();
                self.state = SupportReportState::Failed(msg.clone());
                self.rx = None;
                Some(Err(msg))
            }
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }

    pub(in crate::tui) fn scroll_by(&mut self, delta: isize) {
        let max = self.max_scroll.get();
        if delta < 0 {
            let step = u16::try_from(delta.unsigned_abs()).unwrap_or(u16::MAX);
            self.scroll = self.scroll.saturating_sub(step);
        } else {
            let step = u16::try_from(delta).unwrap_or(u16::MAX);
            self.scroll = self.scroll.saturating_add(step).min(max);
        }
    }
}

/// Off-thread execution of `support_report::create_read_only_default()`,
/// building the share-safe preview directly from the committed report bytes so
/// the preview can never diverge via a pathname reopen (zero TOCTOU).
fn generate_read_only_report_off_thread() -> Result<SupportReportOutcome, String> {
    let created = crate::support_report::create_read_only_default()?;
    let path = created.path;
    let who = created.who;
    let absolute = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    let homes = crate::where_to_report::display_homes();
    let display_path = shorten_home_path(&absolute, &homes);
    let (_, logged) = support_report_created(&absolute, &homes, who);
    let after_report = crate::where_to_report::after_support_report(who);
    let preview_lines = preview_lines_from_text(&created.committed_text);
    Ok(SupportReportOutcome {
        display_path: printable(&display_path),
        copy_path: printable(&absolute.display().to_string()),
        notice: printable(&logged),
        after_report,
        durability_warning: created.durability_warning.map(|w| printable(&w)),
        preview_lines,
    })
}

fn shorten_home_path(path: &std::path::Path, homes: &[std::path::PathBuf]) -> String {
    for home in homes {
        if let Ok(rel) = path.strip_prefix(home) {
            return format!("~/{}", rel.display());
        }
    }
    path.display().to_string()
}

/// Build bounded, terminal-safe preview lines directly from the committed
/// support-report text without reopening any path on disk.
pub(in crate::tui) fn preview_lines_from_text(text: &str) -> Vec<String> {
    let mut end = text.len().min(MAX_PREVIEW_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &text[..end];
    let byte_truncated = end < text.len();
    let mut lines: Vec<String> = slice
        .lines()
        .take(MAX_PREVIEW_LINES)
        .map(printable)
        .collect();
    if byte_truncated || slice.lines().count() > MAX_PREVIEW_LINES {
        lines.push("… (preview truncated; inspect the full file before sharing)".into());
    }
    lines
}

impl App {
    pub(in crate::tui) fn start_support_report_sheet(&mut self) {
        self.close_active_sheets();
        if let Some((started, rx)) = self.support_report_bg.take() {
            self.support_report_sheet = Some(SupportReportSheet::from_in_flight(rx, started));
            self.show_toast("Support report is already being generated", false);
            return;
        }
        self.log(
            '→',
            "creating a read-only support report (no camera capture)…",
        );
        self.support_report_sheet = Some(SupportReportSheet::spawn(self.now()));
    }

    /// Close `SupportReportSheet`, preserving any in-flight generation
    /// receiver in `self.support_report_bg` so completion still logs & toasts
    /// and a second invocation reattaches instead of losing it.
    pub(in crate::tui) fn dismiss_support_report_sheet(&mut self) {
        if let Some(mut sheet) = self.support_report_sheet.take() {
            let started = match sheet.state {
                SupportReportState::Generating { started } => started,
                _ => self.now(),
            };
            if let Some(rx) = sheet.rx.take() {
                self.support_report_bg = Some((started, rx));
            }
        }
    }

    pub(in crate::tui) fn handle_support_report_sheet_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => {
                self.dismiss_support_report_sheet();
            }
            KeyCode::Char('q') => {
                self.request_quit();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(sheet) = self.support_report_sheet.as_mut() {
                    sheet.scroll_by(-1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(sheet) = self.support_report_sheet.as_mut() {
                    sheet.scroll_by(1);
                }
            }
            KeyCode::PageUp => {
                if let Some(sheet) = self.support_report_sheet.as_mut() {
                    sheet.scroll_by(-8);
                }
            }
            KeyCode::PageDown => {
                if let Some(sheet) = self.support_report_sheet.as_mut() {
                    sheet.scroll_by(8);
                }
            }
            KeyCode::Char('y') => {
                let copy_target = self
                    .support_report_sheet
                    .as_ref()
                    .and_then(|s| match &s.state {
                        SupportReportState::Ready(out) => Some(out.copy_path.clone()),
                        _ => None,
                    });
                if let Some(path) = copy_target {
                    self.copy_text_osc52("report path", &path, true);
                }
            }
            _ => {}
        }
    }

    pub(in crate::tui) fn draw_support_report_sheet(&self, f: &mut Frame) {
        let Some(sheet) = &self.support_report_sheet else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();

        let bounds = self.modal_bounds(f.area());
        let rect = sheet_bounds(bounds, 92, 26);
        let inner = render_sheet_frame(
            self,
            f,
            rect,
            "Support Report (Read-Only)",
            Some(Click::CloseSheet),
        );
        if inner.width < 16 || inner.height < 4 {
            return;
        }
        let theme = th();
        let [body_area, footer_row] =
            Layout::vertical([Constraint::Min(2), Constraint::Length(1)]).areas(inner);

        match &sheet.state {
            SupportReportState::Generating { started } => {
                let elapsed = self.now().saturating_duration_since(*started).as_secs();
                let spin = if self.reduce_motion {
                    "·"
                } else {
                    SPIN[self.spin]
                };
                let lines = vec![
                    Line::raw(""),
                    Line::from(Span::styled(
                        format!("{spin} Collecting read-only support report… ({elapsed}s)"),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    )),
                    Line::raw(""),
                    Line::from(Span::styled(
                        "No camera capture is performed. Only share-safe diagnostics are written.",
                        theme.muted_style(),
                    )),
                ];
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body_area);
                f.render_widget(
                    Paragraph::new(clip_line(
                        Line::from(Span::styled(
                            "Esc hide (report finishes safely in background)",
                            theme.muted_style(),
                        )),
                        usize::from(footer_row.width),
                    )),
                    footer_row,
                );
            }
            SupportReportState::Failed(err) => {
                let lines = vec![
                    Line::from(Span::styled(
                        "✕ Could not create support report",
                        Style::new().fg(theme.err).add_modifier(Modifier::BOLD),
                    )),
                    Line::raw(""),
                    Line::raw(err.clone()),
                ];
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body_area);
                f.render_widget(
                    Paragraph::new(clip_line(
                        Line::from(Span::styled("Esc close", theme.muted_style())),
                        usize::from(footer_row.width),
                    )),
                    footer_row,
                );
            }
            SupportReportState::Ready(out) => {
                let has_warn = out.durability_warning.is_some();
                let hdr_h = if has_warn { 3 } else { 2 };
                let [hdr_area, preview_area] =
                    Layout::vertical([Constraint::Length(hdr_h), Constraint::Min(2)])
                        .areas(body_area);
                let mut hdr_lines = vec![
                    Line::from(vec![
                        Span::styled(
                            "● Saved: ",
                            Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(out.display_path.clone()),
                    ]),
                    Line::from(Span::styled(
                        "Read-only share-safe report (no camera capture). Inspect before sharing.",
                        theme.muted_style(),
                    )),
                ];
                if let Some(warn) = &out.durability_warning {
                    hdr_lines.push(Line::from(Span::styled(
                        format!("⚠ Durability warning: {warn}"),
                        Style::new().fg(theme.warn),
                    )));
                }
                f.render_widget(
                    Paragraph::new(hdr_lines).wrap(Wrap { trim: false }),
                    hdr_area,
                );

                // Place account-scope & where-to-report guidance (`after_support_report`)
                // inside the scrollable area above the committed report preview so long
                // notices (e.g. root/older-daemon scope) are never clipped at 80x24.
                let mut scroll_lines: Vec<Line<'static>> = Vec::new();
                if !out.after_report.trim().is_empty() {
                    for line in out.after_report.trim().lines() {
                        let style = if line.starts_with("This report was made")
                            || line.starts_with("It lists ")
                            || line.starts_with("It can list ")
                            || line.starts_with("Restart irlumed")
                            || line.starts_with("Run it as your own")
                            || line.starts_with("A probe needs root")
                        {
                            Style::new().fg(theme.warn)
                        } else {
                            theme.muted_style()
                        };
                        scroll_lines.push(Line::from(Span::styled(printable(line), style)));
                    }
                    scroll_lines.push(Line::raw(""));
                }
                scroll_lines.push(Line::from(Span::styled(
                    "─── Report preview ───",
                    theme.muted_style(),
                )));
                scroll_lines.extend(out.preview_lines.iter().map(|l| Line::raw(l.clone())));

                let text_w = preview_area.width.saturating_sub(1).max(1);
                let para = Paragraph::new(scroll_lines).wrap(Wrap { trim: false });
                let total_h = u16::try_from(para.line_count(text_w)).unwrap_or(u16::MAX);
                let max_s = total_h.saturating_sub(preview_area.height);
                sheet.max_scroll.set(max_s);
                let scroll = sheet.scroll.min(max_s);
                f.render_widget(
                    para.scroll((scroll, 0)),
                    Rect::new(preview_area.x, preview_area.y, text_w, preview_area.height),
                );
                if max_s > 0 {
                    draw_sheet_scrollbar(
                        self,
                        f,
                        preview_area,
                        scroll,
                        max_s,
                        ScrollbarKind::SupportReportSheet,
                        Click::ScrollSupportReportSheet,
                    );
                }

                // Footer with clickable copy path action.
                let copy_btn = "[y] Copy path";
                let copy_w = u16::try_from(copy_btn.len()).unwrap_or(13);
                let copy_rect =
                    Rect::new(footer_row.x, footer_row.y, copy_w.min(footer_row.width), 1);
                let copy_style = if self.is_hovered(copy_rect) {
                    button_hover_style()
                } else {
                    Style::new().fg(theme.accent).add_modifier(Modifier::BOLD)
                };
                self.hit(copy_rect, Click::SupportReportCopyPath);
                let tail = Line::from(vec![
                    Span::styled(copy_btn, copy_style),
                    Span::styled("   ↑↓ scroll · Esc close", theme.muted_style()),
                ]);
                f.render_widget(
                    Paragraph::new(clip_line(tail, usize::from(footer_row.width))),
                    footer_row,
                );
            }
        }
    }
}

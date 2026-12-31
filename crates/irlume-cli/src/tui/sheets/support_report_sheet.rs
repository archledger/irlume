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
    /// Exact UTF-8 path suitable for OSC 52 clipboard copy, or `None` when the
    /// filesystem path contains non-UTF-8 bytes (or control characters) so copy
    /// never emits a lossy replacement path.
    pub copy_path: Option<String>,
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
    /// Inline status feedback for sheet-local actions such as `[y]` copy path.
    pub feedback: Option<(String, bool)>,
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
            feedback: None,
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_outcome(outcome: SupportReportOutcome) -> Self {
        Self {
            state: SupportReportState::Ready(outcome),
            rx: None,
            scroll: 0,
            max_scroll: Cell::new(0),
            feedback: None,
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_generating(started: Instant) -> Self {
        Self {
            state: SupportReportState::Generating { started },
            rx: None,
            scroll: 0,
            max_scroll: Cell::new(0),
            feedback: None,
        }
    }

    pub(in crate::tui) fn poll(&mut self) -> Option<Result<(String, Option<String>), String>> {
        let rx = self.rx.as_ref()?;
        match rx.try_recv() {
            Ok(Ok(outcome)) => {
                let notice = outcome.notice.clone();
                let warning = outcome.durability_warning.clone();
                self.state = SupportReportState::Ready(outcome);
                self.feedback = None;
                self.rx = None;
                self.feedback = None;
                Some(Ok((notice, warning)))
            }
            Ok(Err(err)) => {
                self.state = SupportReportState::Failed(err.clone());
                self.feedback = None;
                self.rx = None;
                self.feedback = None;
                Some(Err(err))
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                let msg = "Support report worker ended unexpectedly.".to_string();
                self.state = SupportReportState::Failed(msg.clone());
                self.feedback = None;
                self.rx = None;
                self.feedback = None;
                Some(Err(msg))
            }
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }

    pub(in crate::tui) fn scroll_by(&mut self, delta: isize) {
        let prev = self.scroll;
        let max = self.max_scroll.get();
        let cur = prev.min(max);
        if delta < 0 {
            let step = u16::try_from(delta.unsigned_abs()).unwrap_or(u16::MAX);
            self.scroll = cur.saturating_sub(step);
        } else {
            let step = u16::try_from(delta).unwrap_or(u16::MAX);
            self.scroll = cur.saturating_add(step).min(max);
        }
        if self.scroll != prev {
            self.feedback = None;
        }
    }
}

/// Return the exact UTF-8 string of `path` only when it contains valid UTF-8
/// and no control characters, returning `None` for non-UTF-8 Unix paths so
/// OSC 52 clipboard copy never writes a lossy replacement-character path.
pub(in crate::tui) fn exact_copyable_path(path: &std::path::Path) -> Option<String> {
    let utf8 = path.to_str()?;
    if utf8.chars().any(char::is_control) {
        return None;
    }
    Some(utf8.to_owned())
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
        copy_path: exact_copyable_path(&absolute),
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
///
/// When truncation drops the bottom of the report, preserve any account-scope
/// or privacy-checklist `[!]` warning lines so the reader still sees what
/// account history the report carries before sharing.
#[cfg(test)]
pub(crate) fn preview_lines_from_text(text: &str) -> Vec<String> {
    preview_lines_from_text_impl(text)
}

#[cfg(not(test))]
pub(in crate::tui) fn preview_lines_from_text(text: &str) -> Vec<String> {
    preview_lines_from_text_impl(text)
}

fn preview_lines_from_text_impl(text: &str) -> Vec<String> {
    let mut end = text.len().min(MAX_PREVIEW_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let byte_truncated = end < text.len();
    let mut slice = &text[..end];
    // Cut at the last complete newline boundary when byte-truncating so the
    // preview never breaks mid-line or mid-token (for example `operation_finis`).
    if byte_truncated {
        if let Some(nl) = slice.rfind('\n') {
            slice = &slice[..nl];
        } else if let Some(ws) = slice.rfind(char::is_whitespace) {
            slice = &slice[..ws];
        }
    }
    let mut lines: Vec<String> = slice
        .lines()
        .take(MAX_PREVIEW_LINES)
        .map(printable)
        .collect();
    if byte_truncated || slice.lines().count() > MAX_PREVIEW_LINES {
        for raw in text.lines() {
            let is_scope_warning = raw.starts_with("  [!] ")
                || raw.starts_with("  events of other accounts: withheld")
                || raw.starts_with("  account scope: ");
            if is_scope_warning {
                let sanitized = printable(raw);
                if !lines.iter().any(|existing| existing == &sanitized) {
                    lines.push(sanitized);
                }
            }
        }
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
        if !matches!(code, KeyCode::Char('y')) {
            if let Some(sheet) = self.support_report_sheet.as_mut() {
                sheet.feedback = None;
            }
        }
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
            KeyCode::Home => {
                if let Some(sheet) = self.support_report_sheet.as_mut() {
                    sheet.scroll = 0;
                }
            }
            KeyCode::End => {
                if let Some(sheet) = self.support_report_sheet.as_mut() {
                    sheet.scroll = sheet.max_scroll.get();
                }
            }
            KeyCode::Char('y') => {
                enum CopyChoice {
                    Path(String),
                    NonUtf8,
                    Generating,
                    Failed,
                }
                let choice = self.support_report_sheet.as_ref().map(|s| match &s.state {
                    SupportReportState::Ready(out) => match &out.copy_path {
                        Some(path) => CopyChoice::Path(path.clone()),
                        None => CopyChoice::NonUtf8,
                    },
                    SupportReportState::Generating { .. } => CopyChoice::Generating,
                    SupportReportState::Failed(_) => CopyChoice::Failed,
                });
                let feedback = match choice {
                    Some(CopyChoice::Path(path)) => {
                        match self.copy_text_osc52("report path", &path, true) {
                            widgets::context_menu::CopyOutcome::SentToClipboard => {
                                Some(("Clipboard request sent (report path)".to_string(), false))
                            }
                            widgets::context_menu::CopyOutcome::FallbackLogged => Some((
                                "Clipboard unavailable; report path logged to Activity".to_string(),
                                true,
                            )),
                            widgets::context_menu::CopyOutcome::Unavailable => Some((
                                "Clipboard unavailable (OSC 52 unsupported or > 512 B)".to_string(),
                                true,
                            )),
                        }
                    }
                    Some(CopyChoice::NonUtf8) => {
                        self.show_toast(
                            "Copy path unavailable for non-UTF-8 path; copy from terminal or inspect saved path",
                            false,
                        );
                        Some(("Copy path unavailable (non-UTF-8 path)".to_string(), true))
                    }
                    Some(CopyChoice::Generating) => Some((
                        "Report is still generating; wait before copying path".to_string(),
                        true,
                    )),
                    Some(CopyChoice::Failed) => {
                        Some(("No saved report path to copy".to_string(), true))
                    }
                    None => None,
                };
                if let (Some(sheet), Some(fb)) = (self.support_report_sheet.as_mut(), feedback) {
                    sheet.feedback = Some(fb);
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
        let feedback_h = u16::from(sheet.feedback.is_some());
        let [body_area, feedback_row, footer_row] = Layout::vertical([
            Constraint::Min(2),
            Constraint::Length(feedback_h),
            Constraint::Length(1),
        ])
        .areas(inner);

        if let Some((msg, is_warn)) = &sheet.feedback {
            let (glyph, style) = if *is_warn {
                ("⚠ ", Style::new().fg(theme.warn))
            } else {
                ("● ", Style::new().fg(theme.ok))
            };
            let fb_line = clip_line(
                Line::from(vec![
                    Span::styled(glyph, style.add_modifier(Modifier::BOLD)),
                    Span::styled(msg.clone(), style),
                ]),
                usize::from(feedback_row.width),
            );
            f.render_widget(Paragraph::new(fb_line), feedback_row);
        }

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
                let preview_truncated = out
                    .preview_lines
                    .last()
                    .is_some_and(|line| line.starts_with("… (preview truncated"));
                if preview_truncated {
                    hdr_lines.push(Line::from(Span::styled(
                        "⚠ Preview truncated; inspect the full file before sharing.",
                        Style::new().fg(theme.warn),
                    )));
                }
                let hdr_para = Paragraph::new(hdr_lines.clone()).wrap(Wrap { trim: false });
                let measured_hdr_h =
                    u16::try_from(hdr_para.line_count(body_area.width.max(1))).unwrap_or(u16::MAX);
                // Measure exact wrapped header height so a long saved path plus
                // durability warning never clip at 80x24; on ultra-short panes
                // fold the header into the scrollable preview body instead.
                let pin_header = measured_hdr_h <= body_area.height.saturating_sub(3);
                let [hdr_area, preview_area] = Layout::vertical([
                    Constraint::Length(if pin_header { measured_hdr_h } else { 0 }),
                    Constraint::Min(2),
                ])
                .areas(body_area);
                if pin_header {
                    f.render_widget(hdr_para, hdr_area);
                }

                // Place account-scope & where-to-report guidance (`after_support_report`)
                // inside the scrollable area above the committed report preview so long
                // notices (e.g. root/older-daemon scope) are never clipped at 80x24.
                let mut scroll_lines: Vec<Line<'static>> = Vec::new();
                if !pin_header {
                    scroll_lines.extend(hdr_lines);
                    scroll_lines.push(Line::raw(""));
                }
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

                let para = Paragraph::new(scroll_lines).wrap(Wrap { trim: false });
                let full_h =
                    u16::try_from(para.line_count(preview_area.width.max(1))).unwrap_or(u16::MAX);
                let needs_sb = full_h > preview_area.height && preview_area.width > 4;
                let text_w = if needs_sb {
                    preview_area.width.saturating_sub(2).max(1)
                } else {
                    preview_area.width.max(1)
                };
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

                // Footer with clickable copy path action (disabled for non-UTF-8 paths).
                let tail = if out.copy_path.is_some() {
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
                    Line::from(vec![
                        Span::styled(copy_btn, copy_style),
                        Span::styled("   ↑↓ scroll · Esc close", theme.muted_style()),
                    ])
                } else {
                    Line::from(vec![
                        Span::styled("Copy path unavailable (non-UTF-8)", theme.muted_style()),
                        Span::styled("   ↑↓ scroll · Esc close", theme.muted_style()),
                    ])
                };
                f.render_widget(
                    Paragraph::new(clip_line(tail, usize::from(footer_row.width))),
                    footer_row,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::preview_lines_from_text;

    #[test]
    fn support_report_sheet_preview_preserves_account_scope_warning_when_truncated() {
        let mut long_report = String::from("IRLUME SUPPORT REPORT\n");
        for i in 0..450 {
            long_report.push_str(&format!("  #event-{i}\n"));
        }
        long_report
            .push_str("  events of other accounts: withheld, a report run as root lists them\n");
        long_report.push_str("Privacy checklist\n");
        long_report.push_str(
            "  [!] recent authentications of every account: when each happened and its outcome\n",
        );

        let lines = preview_lines_from_text(&long_report);
        let joined = lines.join("\n");
        assert!(
            joined.contains("preview truncated; inspect the full file before sharing"),
            "{joined}"
        );
        assert!(
            joined.contains("[!] recent authentications of every account:"),
            "truncated preview must keep privacy checklist account-scope warning:\n{joined}"
        );
        assert!(
            joined.contains("events of other accounts: withheld"),
            "truncated preview must keep withheld-events warning:\n{joined}"
        );
    }

    #[test]
    fn support_report_sheet_preview_preserves_warning_on_byte_truncation_and_sanitizes_controls() {
        let filler = "x".repeat(40 * 1024);
        let report = format!(
            "IRLUME SUPPORT REPORT\n  {filler}\n  account scope: all accounts (root view or older daemon)\n  [!] this account's recent authentications: when each happened and its outcome\x1b[31m\n"
        );
        let lines = preview_lines_from_text(&report);
        let joined = lines.join("\n");
        assert!(joined.contains("preview truncated"), "{joined}");
        assert!(
            joined.contains("account scope: all accounts"),
            "byte-truncated preview must keep account scope:\n{joined}"
        );
        assert!(
            joined.contains("[!] this account's recent authentications:"),
            "byte-truncated preview must keep authentication timeline warning:\n{joined}"
        );
        assert!(!joined.contains('\x1b'), "escape sequence leaked: {joined}");
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! In-TUI interactive Full Diagnostics inspector sheet (`DoctorSheet`).
//!
//! Elevates Diagnostics `[d]` off-thread via `doctor_report::Mode::Collect`
//! without leaving the alternate screen. Supports `All` / `Fail` / `Warn`
//! filter chips, keyboard + mouse-wheel scrolling, expandable check diagnosis
//! & remediation, and gated OSC 52 copy of suggested fix commands.

use super::super::*;
use super::{render_sheet_frame, sheet_bounds};
use crate::doctor_report::{
    Check as DoctorCheck, Mode as DoctorMode, Report as DoctorReport, State as DoctorState,
};
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};
use std::cell::Cell;
use std::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum DoctorFilter {
    All,
    Fail,
    Warn,
}

impl DoctorFilter {
    pub(in crate::tui) const ALL: [Self; 3] = [Self::All, Self::Fail, Self::Warn];

    pub(in crate::tui) const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Fail => "Fail",
            Self::Warn => "Warn",
        }
    }

    pub(in crate::tui) const fn next(self) -> Self {
        match self {
            Self::All => Self::Fail,
            Self::Fail => Self::Warn,
            Self::Warn => Self::All,
        }
    }

    pub(in crate::tui) const fn prev(self) -> Self {
        match self {
            Self::All => Self::Warn,
            Self::Fail => Self::All,
            Self::Warn => Self::Fail,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::tui) struct DoctorCheckRow {
    pub id: String,
    pub state: DoctorState,
    pub detail: Option<String>,
    pub fix_command: Option<String>,
}

impl DoctorCheckRow {
    pub(in crate::tui) fn from_report_check(check: DoctorCheck) -> Self {
        let fix_command = extract_fix_command(check.id, check.detail.as_deref(), check.state);
        Self {
            id: check.id.to_string(),
            state: check.state,
            detail: check.detail.map(|d| printable(&d)),
            fix_command,
        }
    }

    pub(in crate::tui) fn title(&self) -> String {
        let mut out = String::with_capacity(self.id.len());
        let mut cap = true;
        for ch in self.id.chars() {
            if ch == '_' || ch == '-' || ch == '.' {
                out.push(' ');
                cap = true;
            } else if cap {
                out.extend(ch.to_uppercase());
                cap = false;
            } else {
                out.push(ch);
            }
        }
        out
    }
}

/// Extract a share-safe suggested CLI fix command from a doctor check's detail
/// (preferring a backtick-quoted `irlume` or `sudo` command), or synthesize a
/// safe default remediation command for failing/warning checks.
pub(in crate::tui) fn extract_fix_command(
    id: &str,
    detail: Option<&str>,
    state: DoctorState,
) -> Option<String> {
    if let Some(text) = detail {
        let mut rest = text;
        while let Some(start) = rest.find('`') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('`') else {
                break;
            };
            let candidate = after[..end].trim();
            let has_shell_meta = candidate
                .chars()
                .any(|c| matches!(c, '<' | '>' | ';' | '|' | '&' | '`' | '$' | '\n' | '\r'));
            if !has_shell_meta
                && (candidate.starts_with("irlume ")
                    || candidate.starts_with("sudo ")
                    || candidate.starts_with("systemctl ")
                    || candidate.starts_with("journalctl "))
            {
                return Some(printable(candidate));
            }
            rest = &after[end + 1..];
        }
    }
    match state {
        DoctorState::Fail | DoctorState::Warn => {
            if id.contains("daemon") || id.contains("service") {
                Some("sudo systemctl restart irlumed".into())
            } else if id.contains("selinux") {
                Some("sudo irlume selinux install".into())
            } else if id.contains("pam") || id.contains("login") {
                Some("sudo irlume login reconcile".into())
            } else if id.contains("tpm") || id.contains("lockout") {
                Some("sudo irlume doctor".into())
            } else {
                Some("irlume doctor".into())
            }
        }
        DoctorState::Unknown => Some("sudo irlume doctor".into()),
        DoctorState::Pass | DoctorState::Info => None,
    }
}

pub(in crate::tui) struct DoctorSheet {
    pub loading: bool,
    pub checks: Vec<DoctorCheckRow>,
    pub filter: DoctorFilter,
    pub selected: usize,
    pub scroll: usize,
    pub expanded: bool,
    pub rx: Option<mpsc::Receiver<Vec<DoctorCheckRow>>>,
    pub list_height: Cell<usize>,
    pub user: String,
}

impl DoctorSheet {
    pub(in crate::tui) fn spawn(user: String, ir_pair: bool) -> Self {
        Self::spawn_with(user, move |worker_user| {
            let mut report = DoctorReport::new(DoctorMode::Collect);
            let _ = crate::doctor::doctor_run_passive_tui(
                &mut report,
                &["--user".to_string(), worker_user],
                ir_pair,
            );
            report
                .into_checks()
                .into_iter()
                .map(DoctorCheckRow::from_report_check)
                .collect()
        })
    }

    pub(in crate::tui) fn spawn_with(
        user: String,
        collector: impl FnOnce(String) -> Vec<DoctorCheckRow> + Send + 'static,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let worker_user = user.clone();
        let _ = std::thread::Builder::new()
            .name("tui-doctor-sheet".into())
            .spawn(move || {
                let rows = collector(worker_user);
                let _ = tx.send(rows);
            });
        Self {
            loading: true,
            checks: Vec::new(),
            filter: DoctorFilter::All,
            selected: 0,
            scroll: 0,
            expanded: false,
            rx: Some(rx),
            list_height: Cell::new(8),
            user,
        }
    }

    #[cfg(test)]
    pub(in crate::tui) fn from_checks(
        user: impl Into<String>,
        checks: Vec<DoctorCheckRow>,
    ) -> Self {
        Self {
            loading: false,
            checks,
            filter: DoctorFilter::All,
            selected: 0,
            scroll: 0,
            expanded: false,
            rx: None,
            list_height: Cell::new(8),
            user: user.into(),
        }
    }

    pub(in crate::tui) fn poll(&mut self) -> bool {
        let Some(rx) = &self.rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(rows) => {
                self.checks = rows;
                self.loading = false;
                self.rx = None;
                self.clamp_selection();
                true
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.loading = false;
                self.rx = None;
                true
            }
            Err(mpsc::TryRecvError::Empty) => false,
        }
    }

    pub(in crate::tui) fn filtered_indices(&self) -> Vec<usize> {
        self.checks
            .iter()
            .enumerate()
            .filter(|(_, row)| match self.filter {
                DoctorFilter::All => true,
                DoctorFilter::Fail => row.state == DoctorState::Fail,
                DoctorFilter::Warn => {
                    matches!(row.state, DoctorState::Warn | DoctorState::Unknown)
                }
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    pub(in crate::tui) fn selected_check(&self) -> Option<&DoctorCheckRow> {
        let indices = self.filtered_indices();
        let &idx = indices.get(self.selected)?;
        self.checks.get(idx)
    }

    pub(in crate::tui) fn set_filter(&mut self, filter: DoctorFilter) {
        if self.filter != filter {
            self.filter = filter;
            self.selected = 0;
            self.scroll = 0;
        }
    }

    pub(in crate::tui) fn clamp_selection(&mut self) {
        let len = self.filtered_indices().len();
        if len == 0 {
            self.selected = 0;
            self.scroll = 0;
        } else {
            self.selected = self.selected.min(len.saturating_sub(1));
            let h = self.list_height.get().max(1);
            if self.selected < self.scroll {
                self.scroll = self.selected;
            } else if self.selected >= self.scroll + h {
                self.scroll = self.selected + 1 - h;
            }
            self.scroll = self.scroll.min(len.saturating_sub(h));
        }
    }

    pub(in crate::tui) fn move_selection(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        if len == 0 {
            return;
        }
        let next = if delta < 0 {
            self.selected.saturating_sub(delta.unsigned_abs())
        } else {
            self.selected
                .saturating_add(delta as usize)
                .min(len.saturating_sub(1))
        };
        self.selected = next;
        self.clamp_selection();
    }

    pub(in crate::tui) fn scroll_by(&mut self, delta: isize) {
        let len = self.filtered_indices().len();
        let h = self.list_height.get().max(1);
        let max_off = len.saturating_sub(h);
        if delta < 0 {
            self.scroll = self.scroll.saturating_sub(delta.unsigned_abs());
        } else {
            self.scroll = self.scroll.saturating_add(delta as usize).min(max_off);
        }
        if self.selected < self.scroll {
            self.selected = self.scroll;
        } else if self.selected >= self.scroll + h {
            self.selected = (self.scroll + h)
                .saturating_sub(1)
                .min(len.saturating_sub(1));
        }
    }

    pub(in crate::tui) fn counts(&self) -> (usize, usize, usize, usize) {
        let mut pass = 0;
        let mut fail = 0;
        let mut warn = 0;
        let mut info = 0;
        for row in &self.checks {
            match row.state {
                DoctorState::Pass => pass += 1,
                DoctorState::Fail => fail += 1,
                DoctorState::Warn | DoctorState::Unknown => warn += 1,
                DoctorState::Info => info += 1,
            }
        }
        (pass, warn, fail, info)
    }
}

impl App {
    fn spawn_doctor_sheet_for(&self, user: String) -> DoctorSheet {
        #[cfg(test)]
        if let Some(runner) = self.doctor_sheet_runner {
            return DoctorSheet::spawn_with(user, runner);
        }
        DoctorSheet::spawn(user, self.caps.ir_pair)
    }

    pub(in crate::tui) fn open_doctor_sheet(&mut self) {
        self.close_active_sheets();
        self.log(
            '→',
            "irlume doctor (passive, no camera capture): platform readout (shows your account name)",
        );
        self.doctor_sheet = Some(self.spawn_doctor_sheet_for(self.user.clone()));
    }

    pub(in crate::tui) fn handle_doctor_sheet_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Esc => {
                self.doctor_sheet = None;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.move_selection(-1);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.move_selection(1);
                }
            }
            KeyCode::PageUp => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let step = sheet.list_height.get().max(1) as isize;
                    sheet.move_selection(-step);
                }
            }
            KeyCode::PageDown => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let step = sheet.list_height.get().max(1) as isize;
                    sheet.move_selection(step);
                }
            }
            KeyCode::Home => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.selected = 0;
                    sheet.scroll = 0;
                }
            }
            KeyCode::End => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let len = sheet.filtered_indices().len();
                    if len > 0 {
                        sheet.selected = len - 1;
                        sheet.clamp_selection();
                    }
                }
            }
            KeyCode::Enter => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.expanded = !sheet.expanded;
                }
            }
            KeyCode::Tab | KeyCode::Right => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let next = sheet.filter.next();
                    sheet.set_filter(next);
                }
            }
            KeyCode::BackTab | KeyCode::Left => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let prev = sheet.filter.prev();
                    sheet.set_filter(prev);
                }
            }
            KeyCode::Char('1') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.set_filter(DoctorFilter::All);
                }
            }
            KeyCode::Char('2') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.set_filter(DoctorFilter::Fail);
                }
            }
            KeyCode::Char('3') => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.set_filter(DoctorFilter::Warn);
                }
            }
            KeyCode::Char('y') => {
                let cmd = self
                    .doctor_sheet
                    .as_ref()
                    .and_then(|s| s.selected_check())
                    .and_then(|c| c.fix_command.clone());
                if let Some(cmd) = cmd {
                    self.copy_cli_command_osc52(&cmd);
                } else {
                    self.show_toast("No remediation command for this check", false);
                }
            }
            KeyCode::Char('r') => {
                if self.doctor_sheet.as_ref().is_some_and(|s| s.loading) {
                    return;
                }
                let user = self
                    .doctor_sheet
                    .as_ref()
                    .map(|s| s.user.clone())
                    .unwrap_or_else(|| self.user.clone());
                self.doctor_sheet = Some(self.spawn_doctor_sheet_for(user));
            }
            _ => {}
        }
    }

    pub(in crate::tui) fn draw_doctor_sheet(&self, f: &mut Frame) {
        let Some(sheet) = &self.doctor_sheet else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();

        let bounds = self.modal_bounds(f.area());
        let rect = sheet_bounds(bounds, 92, 28);
        let title = format!("Full Diagnostics ({})", printable(&sheet.user));
        let inner = render_sheet_frame(self, f, rect, &title, Some(Click::CloseSheet));
        if inner.width < 12 || inner.height < 4 {
            return;
        }
        let theme = th();
        let (pass, warn, fail, info) = sheet.counts();
        let show_detail = sheet.expanded || inner.height >= 14;
        let detail_h = if show_detail {
            if sheet.expanded {
                6
            } else {
                4
            }
        } else {
            0
        };
        let [chip_row, summary_row, list_area, detail_area, footer_row] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(detail_h),
            Constraint::Length(1),
        ])
        .areas(inner);

        // Filter chips row (`All` / `Fail` / `Warn`).
        let mut chip_x = chip_row.x;
        let mut chip_spans = Vec::new();
        for (idx, filter) in DoctorFilter::ALL.iter().copied().enumerate() {
            let count = match filter {
                DoctorFilter::All => sheet.checks.len(),
                DoctorFilter::Fail => fail,
                DoctorFilter::Warn => warn,
            };
            let text = format!(" {}: {} ({count}) ", idx + 1, filter.label());
            let w = u16::try_from(Line::raw(text.as_str()).width()).unwrap_or(10);
            let chip_rect = Rect::new(
                chip_x,
                chip_row.y,
                w.min(chip_row.right().saturating_sub(chip_x)),
                1,
            );
            let active = sheet.filter == filter;
            let style = if active {
                selected_style()
            } else if self.is_hovered(chip_rect) {
                hover_style()
            } else {
                theme.muted_style()
            };
            if chip_rect.width > 0 {
                self.hit(chip_rect, Click::DoctorFilter(filter));
            }
            chip_spans.push(Span::styled(text, style));
            chip_spans.push(Span::raw(" "));
            chip_x = chip_x.saturating_add(w).saturating_add(1);
        }
        f.render_widget(Paragraph::new(Line::from(chip_spans)), chip_row);

        // Summary line.
        let summary_line = if sheet.loading {
            let spin = if self.reduce_motion {
                "·"
            } else {
                SPIN[self.spin]
            };
            Line::from(Span::styled(
                format!("{spin} Collecting full platform diagnostics (read-only)…"),
                Style::new().fg(theme.accent),
            ))
        } else {
            Line::from(vec![
                Span::styled(format!("{pass} pass"), Style::new().fg(theme.ok)),
                Span::raw("  "),
                Span::styled(format!("{warn} warn"), Style::new().fg(theme.warn)),
                Span::raw("  "),
                Span::styled(format!("{fail} fail"), Style::new().fg(theme.err)),
                Span::raw("  "),
                Span::styled(format!("{info} info"), theme.muted_style()),
            ])
        };
        f.render_widget(Paragraph::new(summary_line), summary_row);

        // Scrollable check list.
        let filtered = sheet.filtered_indices();
        let list_h = usize::from(list_area.height).max(1);
        sheet.list_height.set(list_h);
        if sheet.loading {
            f.render_widget(
                Paragraph::new(Span::styled(
                    "Running checks off-thread; press Esc to cancel view.",
                    theme.muted_style(),
                )),
                list_area,
            );
        } else if filtered.is_empty() {
            f.render_widget(
                Paragraph::new(Span::styled(
                    "No checks match this filter.",
                    theme.muted_style(),
                )),
                list_area,
            );
        } else {
            let max_off = filtered.len().saturating_sub(list_h);
            let offset = sheet.scroll.min(max_off);
            let show_bar = max_off > 0 && list_area.width > 4;
            let text_w = usize::from(if show_bar {
                list_area.width.saturating_sub(1)
            } else {
                list_area.width
            });
            for (vis, &check_idx) in filtered.iter().skip(offset).take(list_h).enumerate() {
                let row_idx = offset + vis;
                let row = &sheet.checks[check_idx];
                let y = list_area.y.saturating_add(vis as u16);
                let row_rect = Rect::new(list_area.x, y, text_w as u16, 1);
                let is_sel = row_idx == sheet.selected;
                let (glyph, col) = match row.state {
                    DoctorState::Pass => ("●", theme.ok),
                    DoctorState::Fail => ("✕", theme.err),
                    DoctorState::Warn => ("⚠", theme.warn),
                    DoctorState::Unknown => ("◐", theme.warn),
                    DoctorState::Info => ("·", theme.muted),
                };
                let title_text = row.title();
                let preview = row.detail.as_deref().unwrap_or("");
                let lead = if is_sel && theme.uses_surface_elevation() {
                    "▎"
                } else {
                    " "
                };
                let line = if preview.is_empty() {
                    Line::from(vec![
                        Span::styled(lead, Style::new().fg(theme.accent)),
                        Span::styled(format!("{glyph} "), Style::new().fg(col)),
                        Span::raw(title_text),
                    ])
                } else {
                    let name_col = fit_columns(&title_text, 26);
                    Line::from(vec![
                        Span::styled(lead, Style::new().fg(theme.accent)),
                        Span::styled(format!("{glyph} "), Style::new().fg(col)),
                        Span::raw(format!("{name_col:<26} ")),
                        Span::styled(preview.to_string(), theme.muted_style()),
                    ])
                };
                let styled = if is_sel {
                    clip_line(line, text_w).style(list_selection_style())
                } else if self.is_hovered(row_rect) {
                    clip_line(line, text_w).style(hover_style())
                } else {
                    clip_line(line, text_w)
                };
                f.render_widget(Paragraph::new(styled), row_rect);
                self.hit(row_rect, Click::DoctorRow(row_idx));
            }
            if show_bar {
                let track = Rect::new(
                    list_area.right().saturating_sub(1),
                    list_area.y,
                    1,
                    list_area.height,
                );
                let mut sb = ScrollbarState::new(max_off.saturating_add(1)).position(offset);
                let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_symbol(None)
                    .end_symbol(None)
                    .track_symbol(Some("│"))
                    .thumb_symbol("█")
                    .thumb_style(Style::new().fg(theme.accent))
                    .track_style(Style::new().dim());
                f.render_stateful_widget(bar, track, &mut sb);
                self.register_drag(
                    track,
                    DragTarget::ModalScrollbar {
                        kind: ScrollbarKind::DoctorSheet,
                        track,
                        max: max_off,
                    },
                );
                let h = track.height;
                for r in 0..h {
                    let target = if h <= 1 {
                        0
                    } else {
                        (usize::from(r) * max_off) / usize::from(h - 1)
                    };
                    self.hit(
                        Rect::new(track.x, track.y.saturating_add(r), 1, 1),
                        Click::ScrollDoctorSheet(target),
                    );
                }
            }
        }

        // Selected check diagnosis & remediation preview.
        if detail_area.height > 0 {
            let mut dlines = Vec::new();
            if let Some(sel) = sheet.selected_check() {
                dlines.push(Line::from(vec![
                    Span::styled("Check: ", theme.muted_style()),
                    Span::styled(
                        format!("{} ({})", sel.title(), sel.id),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    ),
                ]));
                let body = sel
                    .detail
                    .as_deref()
                    .unwrap_or("No additional details reported.");
                dlines.push(Line::raw(body.to_string()));
                if let Some(cmd) = &sel.fix_command {
                    dlines.push(Line::from(vec![
                        Span::styled("Fix: ", Style::new().fg(theme.ok)),
                        Span::raw(cmd.clone()),
                        Span::styled("  ([y] copy)", theme.muted_style()),
                    ]));
                }
            }
            let sep = Block::new()
                .borders(ratatui::widgets::Borders::TOP)
                .border_style(theme.muted_style());
            let d_inner = sep.inner(detail_area);
            f.render_widget(sep, detail_area);
            f.render_widget(Paragraph::new(dlines).wrap(Wrap { trim: false }), d_inner);
        }

        // Footer bar.
        let footer = clip_line(
            Line::from(Span::styled(
                "↑↓ select · Enter expand · 1-3/Tab filter · y copy fix · r re-run · Esc close",
                theme.muted_style(),
            )),
            usize::from(footer_row.width),
        );
        f.render_widget(Paragraph::new(footer), footer_row);
    }
}

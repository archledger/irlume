// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Overview (`SC_WELCOME`) and Setup Status (`SC_DONE`) views.

use crate::tui::*;

impl App {
    /// How many enrolled scans the LOADED recognizer can match, or `None`
    /// when the daemon predates per-recognizer reporting (then nothing can be
    /// said and the flat total stands). Feeds [`count_badge`]: a profile full
    /// of another recognizer's scans is not healthy enrollment (#288).
    pub(in crate::tui) fn live_scans(&self) -> Option<usize> {
        // One daemon, one loaded recognizer: every summary carries the same
        // live_recognizer, so the first is the answer.
        let live = self
            .profiles
            .iter()
            .find_map(|p| p.live_recognizer.as_deref())?;
        Some(
            self.profiles
                .iter()
                .map(|p| p.scans_by_recognizer.get(live).copied().unwrap_or(0))
                .sum(),
        )
    }

    /// The few outcomes that matter on Overview. Advanced tools remain in the
    /// sidebar instead of turning the summary into a second copy of navigation.
    pub(in crate::tui) fn hub_rows(&self) -> Vec<(&'static str, Option<bool>, usize)> {
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        let diagnostics = if self
            .repair
            .iter()
            .any(|c| matches!(c.sev, Sev::Fail | Sev::Warn))
        {
            Some(false)
        } else if self.repair.iter().any(|c| c.sev == Sev::Unknown)
            || (!self.probes_landed && self.repair.is_empty())
        {
            None
        } else {
            Some(self.daemon_up)
        };
        // None means not observed yet, never "no". These rows express outcomes
        // in user language and follow the setup order in the sidebar.
        let all: [(&'static str, Option<bool>, usize); 6] = [
            (
                "Faces",
                self.profiles_loaded.then_some(scans > 0),
                SC_PROFILES,
            ),
            ("Login & Apps", self.login_wired_known(), SC_PAM),
            ("Password Wallet", self.keyring_armed, SC_KEYRING),
            (
                "Recovery",
                self.recovery
                    .map(|r| r.encrypted && r.recovery_set && r.key_present),
                SC_RECOVERY,
            ),
            (
                "Fingerprint",
                (self.source_usable(Source::FingerprintReader)
                    && self.source_usable(Source::Fingerprint))
                .then_some(self.fp_present && !self.fp.enrolled.is_empty()),
                SC_FINGERPRINT,
            ),
            (self.screen_title(SC_REPAIR), diagnostics, SC_REPAIR),
        ];
        all.into_iter()
            .filter(|(_, _, sc)| self.visible.contains(sc))
            .collect()
    }

    pub(in crate::tui) fn overview_primary(&self) -> (&'static str, &'static str) {
        let has_failure = !self.daemon_up || self.repair.iter().any(|c| c.sev == Sev::Fail);
        if self.is_first_run() && !has_failure {
            return ("e", "Enroll Face");
        }
        let needs_attention = has_failure || self.repair.iter().any(|c| c.sev == Sev::Warn);
        if needs_attention {
            ("d", "Open Diagnostics")
        } else if self.caps.rgb && self.enrolled_known() != Some(true) {
            ("e", "Enroll Face")
        } else if self.enrolled_known() == Some(true) && self.login_wired_known() == Some(false) {
            ("w", "Connect Login")
        } else if self.caps.rgb {
            ("i", "Test Recognition (RGB)")
        } else {
            ("r", "Refresh Status")
        }
    }

    /// Concrete factual summary for an Overview status row (ADR-0030 §1.6:
    /// facts instead of bare "yes"/"no").
    pub(in crate::tui) fn overview_row_badge(
        &self,
        screen: usize,
        ok: Option<bool>,
        scans: usize,
    ) -> Span<'static> {
        match screen {
            SC_PROFILES => count_badge(
                self.profiles_loaded,
                self.profiles.len(),
                scans,
                self.live_scans(),
            ),
            SC_PAM => match ok {
                Some(true) => {
                    let wired: Vec<&str> = self
                        .pam_cache
                        .rows
                        .iter()
                        .filter(|(_, present, is_wired)| *present && *is_wired)
                        .map(|(label, _, _)| match label.as_str() {
                            "polkit (apps)" => "polkit",
                            other => other,
                        })
                        .collect();
                    let text = if wired.is_empty() {
                        "● wired".to_string()
                    } else {
                        format!("● wired: {}", wired.join(", "))
                    };
                    Span::styled(text, Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ not connected", Style::new().dim()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_KEYRING => match ok {
                Some(true) => {
                    let text = match self.keyring_policy.as_deref().and_then(seal_tier_label) {
                        Some(tier) => format!("● armed · {tier}"),
                        None => "● armed".to_string(),
                    };
                    Span::styled(text, Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ not armed", Style::new().dim()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_RECOVERY => match self.recovery {
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
                Some(r) if r.encrypted && !r.key_present => {
                    let text = if r.recovery_set {
                        "✕ key missing · passphrase set"
                    } else {
                        "✕ key missing · passphrase not set"
                    };
                    Span::styled(text, Style::new().fg(th().err))
                }
                Some(r) if r.recovery_set && r.encrypted => {
                    Span::styled("● passphrase set", Style::new().fg(th().ok))
                }
                Some(r) if r.recovery_set => {
                    let text = if r.key_present {
                        "⚠ passphrase set · not encrypted"
                    } else {
                        "⚠ passphrase set · unencrypted, no key"
                    };
                    Span::styled(text, Style::new().fg(th().warn))
                }
                Some(_) => Span::styled("○ not set", Style::new().dim()),
            },
            SC_FINGERPRINT => match ok {
                Some(true) => {
                    let count = self.fp.enrolled.len();
                    let noun = if count == 1 { "finger" } else { "fingers" };
                    Span::styled(format!("● {count} {noun}"), Style::new().fg(th().ok))
                }
                Some(false) => Span::styled("○ none enrolled", Style::new().dim()),
                None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
            },
            SC_REPAIR => {
                if !self.daemon_up {
                    use crate::commands::DaemonReach as R;
                    use irlume_common::live::LiveStage;
                    let live_stage = self
                        .live
                        .as_ref()
                        .filter(|_| self.source_usable(Source::Live))
                        .map(|live| live.stage);
                    return match (live_stage, self.daemon_reach) {
                        (Some(LiveStage::Starting), _) | (None, R::Starting) => {
                            Span::styled("◐ daemon starting", Style::new().fg(th().warn))
                        }
                        (Some(LiveStage::Stopping), _) => {
                            Span::styled("⚠ daemon stopping", Style::new().fg(th().warn))
                        }
                        (Some(LiveStage::Unknown), _) => {
                            Span::styled("◐ daemon state unknown", Style::new().fg(th().warn))
                        }
                        (None, R::AccessDenied) => {
                            Span::styled("✕ daemon access denied", Style::new().fg(th().err))
                        }
                        _ => Span::styled("✕ daemon stopped", Style::new().fg(th().err)),
                    };
                }
                let ok_n = self.repair.iter().filter(|c| c.sev == Sev::Ok).count();
                let warn_n = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
                let fail_n = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
                let unk_n = self.repair.iter().filter(|c| c.sev == Sev::Unknown).count();
                if fail_n > 0 {
                    let text = if warn_n > 0 {
                        format!("✕ {fail_n} failed, {warn_n} advisory")
                    } else {
                        format!("✕ {fail_n} failed")
                    };
                    Span::styled(text, Style::new().fg(th().err))
                } else if warn_n > 0 {
                    let text = if ok_n > 0 {
                        format!("⚠ {ok_n} ok, {warn_n} advisory")
                    } else {
                        format!("⚠ {warn_n} advisory")
                    };
                    Span::styled(text, Style::new().fg(th().warn))
                } else if unk_n > 0 || (!self.probes_landed && self.repair.is_empty()) {
                    Span::styled("◐ unknown", Style::new().fg(th().warn))
                } else if ok_n > 0 {
                    Span::styled(format!("● {ok_n} ok"), Style::new().fg(th().ok))
                } else {
                    Span::styled("● all ok", Style::new().fg(th().ok))
                }
            }
            _ => onoff_opt(ok),
        }
    }

    /// Whether the Overview leads with the attempt record: only where face
    /// authentication can happen at all (the same camera notion as the
    /// navigation), since the record is a face record (ADR-0030 §3).
    pub(in crate::tui) fn shows_attempts(&self) -> bool {
        self.caps.rgb || self.reported_caps.rgb
    }

    /// Unix seconds now, for the "when" of the attempt line and of the
    /// Faces recognition-test line.
    pub(in crate::tui) fn wall_now(&self) -> u64 {
        self.wall_override.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs())
        })
    }

    /// The local zone's offset from UTC at `at` (unix seconds), for the
    /// attempt line's dates, the Faces capture dates and the recognition-test
    /// line. A pinned wall clock pins the zone too, so tests read the same
    /// dates in every time zone.
    pub(in crate::tui) fn utc_offset(&self, at: u64) -> i64 {
        if self.wall_override.is_some() {
            0
        } else {
            local_utc_offset(at).unwrap_or(0)
        }
    }

    /// The Overview's attempt block (ADR-0030 §2) for a pane `width` cells
    /// wide, the camera on a `spare_row` of its own when it needs one;
    /// `None` on a machine without face authentication.
    pub(in crate::tui) fn attempt_lines(
        &self,
        width: usize,
        spare_row: bool,
    ) -> Option<Vec<String>> {
        if !self.shows_attempts() {
            return None;
        }
        // Only a listing that is still current places a camera; the
        // Overview never asks for one (ADR-0030 §6: it opens devices).
        let listed = self
            .source_usable(Source::Cameras)
            .then_some(self.pairs.as_slice());
        Some(attempts::block(
            self.attempts.as_ref(),
            self.freshness
                .observation(Source::Attempts)
                .last_request_failed(),
            &self.user,
            self.wall_now(),
            &|at| self.utc_offset(at),
            listed,
            width,
            spare_row,
        ))
    }

    pub(in crate::tui) fn draw_welcome(&self, f: &mut Frame, area: Rect) {
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        let fails = self.repair.iter().filter(|c| c.sev == Sev::Fail).count();
        let warns = self.repair.iter().filter(|c| c.sev == Sev::Warn).count();
        let live_transition = self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .is_some_and(|live| {
                live.stage != irlume_common::live::LiveStage::Ready || !live.tracking_available
            });
        let (headline, detail, color) = if self.capture_blocked() {
            ("Camera capture blocked", crate::CAPTURE_BLOCKED, th().err)
        } else if live_transition {
            ("Checking daemon readiness", "The daemon responded; its work state is changing or unavailable. F4 shows the current observation.", th().warn)
        } else if !self.daemon_up {
            (
                "Irlume needs attention",
                "The background service is not responding.",
                th().err,
            )
        } else if !self
            .live
            .as_ref()
            .filter(|_| self.source_usable(Source::Live))
            .is_some_and(|live| {
                live.stage == irlume_common::live::LiveStage::Ready && live.tracking_available
            })
        {
            ("Checking daemon readiness", "Current daemon work state is unavailable or changing; F4 shows the latest observation.", th().warn)
        } else if fails > 0 {
            (
                "Irlume needs attention",
                "Diagnostics explains what failed and how to repair it.",
                th().err,
            )
        } else if self.caps.rgb && self.enrolled_known() == Some(false) {
            (
                "Set up face unlock",
                "Your password remains available during and after setup.",
                th().accent,
            )
        } else if self.enrolled_known() == Some(true) && self.login_wired_known() == Some(false) {
            (
                "Finish login setup",
                "Your face is enrolled; connect it to login and the lock screen.",
                th().warn,
            )
        } else if self.enrolled_known() == Some(true) && self.login_wired_known().is_none() {
            (
                "Checking login integration",
                "Your face is enrolled; login wiring has not been observed yet.",
                th().accent,
            )
        } else if self.enrolled_known() == Some(true) && self.face_camera_presence() != Some(true) {
            ("Camera availability unconfirmed", "The saved enrollment remains; current face-camera availability is not established.", th().warn)
        } else if !self.source_usable(Source::Machine) {
            (
                "Checking setup observations",
                "Current diagnostics are unavailable; previous checks are not a readiness result.",
                th().warn,
            )
        } else if warns > 0 {
            (
                "Setup has advisories",
                "Diagnostics has an advisory worth reviewing.",
                th().warn,
            )
        } else if self.enrolled_known() == Some(true) {
            (
                "Face unlock is ready",
                "Face unlock active; your password always remains available.",
                th().ok,
            )
        } else {
            (
                "Checking your setup",
                "Status fills in as the local service responds.",
                th().accent,
            )
        };
        // ADR-0030 §2: the Overview leads with the account's last face
        // attempt, and the one recommended step stays on screen under it. A
        // pane too short for every row at full spacing (`needed`; 13 rows at
        // 80x24) sheds the blank rows, then the "Recommended method" label,
        // before any row that carries content. Click targets take each row's
        // final place.
        let width = usize::from(area.width);
        let rows = self.hub_rows();
        let show_checklist = self.simple_checklist_active() && area.height >= 16;
        let checklist_rows = if show_checklist { 4 } else { 0 };
        let needed = |block: &Option<Vec<String>>| {
            block.as_ref().map_or(0, |block| block.len() + 1) + rows.len() + checklist_rows + 8
        };
        // The camera takes a row of its own only when the pane has one to
        // spare at full spacing.
        let mut block = self.attempt_lines(width, false);
        if needed(&block) < usize::from(area.height) {
            block = self.attempt_lines(width, true);
        }
        let needed = needed(&block);
        let mut excess = needed.saturating_sub(usize::from(area.height));
        let mut keep = || {
            if excess == 0 {
                return true;
            }
            excess -= 1;
            false
        };
        let gap_after_block = block.is_some() && keep();
        let gap_before_status = keep();
        let gap_before_action = keep();
        let method_label = keep();
        let overlay_open = self.dialog_open()
            || self.more_actions.is_some()
            || self.sections.is_some()
            || self.activity_history_open;

        // Recommended method color: never style unknown or unconfirmed hardware
        // green (`th().ok`); pair unknown/unconfirmed states with a `◐` glyph.
        let rec_text = self.recommended();
        let rec_unknown = rec_text.starts_with("Hardware availability unknown")
            || rec_text.contains("availability unconfirmed");
        let rec_line = if rec_unknown {
            Line::from(Span::styled(
                format!("  ◐ {rec_text}"),
                Style::new().fg(th().warn),
            ))
        } else {
            Line::from(Span::styled(
                format!("  {rec_text}"),
                Style::new().fg(th().ok),
            ))
        };

        let mut lines = Vec::new();
        if let Some(block) = block {
            for (index, text) in block.into_iter().enumerate() {
                let style = if index == 0 {
                    Style::new()
                } else {
                    Style::new().dim()
                };
                lines.push(Line::from(Span::styled(text, style)));
            }
            if gap_after_block {
                lines.push(Line::raw(""));
            }
        }
        lines.push(Line::from(Span::styled(
            format!("  {headline}"),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            format!("  {detail}"),
            Style::new().dim(),
        )));
        if show_checklist {
            let focused_key = self.focused_action().map(|(key, _)| key);
            let hdr_y = area.y.saturating_add(lines.len() as u16);
            let hdr_prefix = Span::styled(
                "  Setup checklist  ",
                Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
            );
            let dismiss_lbl = "[x] Dismiss";
            let dismiss_x = area.x.saturating_add(hdr_prefix.width() as u16);
            let dismiss_rect = Rect::new(dismiss_x, hdr_y, dismiss_lbl.len() as u16, 1);
            let dismiss_style = if focused_key == Some("x") {
                selected_style()
            } else if !overlay_open && self.is_hovered(dismiss_rect) {
                hover_style()
            } else {
                Style::new().dim()
            };
            if hdr_y < area.y.saturating_add(area.height) {
                self.hit(dismiss_rect, Click::Key(KeyCode::Char('x')));
            }
            lines.push(Line::from(vec![
                hdr_prefix,
                Span::styled(dismiss_lbl, dismiss_style),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  ● ", Style::new().fg(th().ok)),
                Span::raw("1. Face enrolled"),
            ]));
            let wire_y = area.y.saturating_add(lines.len() as u16);
            let wire_prefix = Span::raw("  ○ 2. Connect login & lock  ");
            let wire_btn = "[w] Connect Login";
            let wire_rect = Rect::new(
                area.x.saturating_add(wire_prefix.width() as u16),
                wire_y,
                wire_btn.len() as u16,
                1,
            );
            let wire_style = if focused_key == Some("w") {
                selected_style()
            } else if !overlay_open && self.is_hovered(wire_rect) {
                button_hover_style()
            } else {
                Style::new().fg(th().accent).add_modifier(Modifier::BOLD)
            };
            if wire_y < area.y.saturating_add(area.height) {
                self.hit(wire_rect, Click::Key(KeyCode::Char('w')));
            }
            lines.push(Line::from(vec![
                wire_prefix,
                Span::styled(wire_btn, wire_style),
            ]));
            let rec_done = !self.simple_checklist_recovery_visible();
            let rec_y = area.y.saturating_add(lines.len() as u16);
            if rec_done {
                lines.push(Line::from(vec![
                    Span::styled("  ● ", Style::new().fg(th().ok)),
                    Span::raw("3. Recovery backup set"),
                ]));
            } else {
                let (rec_prefix, rec_btn) = if self.simple_recovery_needs_restore() {
                    (
                        Span::raw("  ✕ 3. Template key missing  "),
                        "[c] Restore template key",
                    )
                } else {
                    (
                        Span::raw("  ○ 3. Recovery backup (optional)  "),
                        "[c] Set passphrase",
                    )
                };
                let rec_rect = Rect::new(
                    area.x.saturating_add(rec_prefix.width() as u16),
                    rec_y,
                    rec_btn.len() as u16,
                    1,
                );
                let rec_style = if focused_key == Some("c") {
                    selected_style()
                } else if !overlay_open && self.is_hovered(rec_rect) {
                    button_hover_style()
                } else {
                    Style::new().fg(th().accent)
                };
                if rec_y < area.y.saturating_add(area.height) {
                    self.hit(rec_rect, Click::Key(KeyCode::Char('c')));
                }
                lines.push(Line::from(vec![
                    rec_prefix,
                    Span::styled(rec_btn, rec_style),
                ]));
            }
        }
        if gap_before_status {
            lines.push(Line::raw(""));
        }

        // Reserve bottom rows for the pinned CTA dock whenever the Overview
        // pane would otherwise clip the primary action (e.g. 80x24 with
        // expanded Session activity). When all rows fit naturally, keep the
        // exact top-down flow with zero artificial gap.
        let cta_tail_rows = usize::from(gap_before_action) + usize::from(method_label) + 2; // recommended value + primary CTA
        let total_if_all = lines.len() + 1 + rows.len() + cta_tail_rows;
        let avail_h = usize::from(area.height);
        let (show_rec_value, visible_hub_count) = if total_if_all <= avail_h {
            (true, rows.len())
        } else {
            // Always reserve at least 1 row for the primary CTA, plus 1 row
            // for the recommended method when the pane has >= 7 rows.
            let pinned_cta = if avail_h >= 7 { 2 } else { 1 };
            let room_for_hub = avail_h.saturating_sub(lines.len() + 1 + pinned_cta);
            (pinned_cta == 2, room_for_hub.min(rows.len()))
        };
        let hub_total = rows.len();
        let hub_start = if visible_hub_count == 0 || hub_total <= visible_hub_count {
            0
        } else {
            let sel = self.hub_sel.min(hub_total.saturating_sub(1));
            let ideal = sel.saturating_sub(visible_hub_count.saturating_sub(1));
            ideal.min(hub_total.saturating_sub(visible_hub_count))
        };
        let hub_scrolled = visible_hub_count < hub_total;
        let status_hdr = if hub_scrolled && visible_hub_count > 0 {
            format!(
                "Status  (↑↓ select · {}/{} · Enter open)",
                self.hub_sel.min(hub_total.saturating_sub(1)) + 1,
                hub_total
            )
        } else {
            "Status  (↑↓ select · Enter open)".to_string()
        };
        if lines.len() + usize::from(show_rec_value) + 1 < avail_h {
            lines.push(section(&status_hdr));
        }
        for (i, (label, ok, screen)) in rows
            .into_iter()
            .enumerate()
            .skip(hub_start)
            .take(visible_hub_count)
        {
            let selected = i == self.hub_sel;
            let y = area.y.saturating_add(lines.len() as u16);
            let row_rect = Rect::new(area.x, y, area.width, 1);
            let hovered = !overlay_open
                && y < area.y.saturating_add(area.height)
                && self.is_hovered(row_rect);
            let mut style = Style::new();
            if selected {
                style = style.fg(th().accent).add_modifier(Modifier::BOLD);
            } else if hovered {
                style = hover_style();
            }
            let badge = self.overview_row_badge(screen, ok, scans);
            let marker = if selected { '▸' } else { ' ' };
            if y < area.y.saturating_add(area.height) {
                self.hit(row_rect, Click::Hub(i));
            }
            lines.push(Line::from(vec![
                Span::styled(format!("  {marker} {label:<20}"), style),
                badge,
            ]));
        }
        if gap_before_action && !hub_scrolled {
            lines.push(Line::raw(""));
        }
        let (key, label) = self.overview_primary();
        if method_label && !hub_scrolled {
            lines.push(Line::from(Span::styled(
                "  Recommended method",
                Style::new().dim(),
            )));
        }
        if show_rec_value {
            lines.push(rec_line);
        }
        // Guarantee the primary CTA fits inside `area` even on short panes.
        if avail_h > 0 && lines.len() >= avail_h {
            lines.truncate(avail_h.saturating_sub(1));
        }
        let action_y = area.y.saturating_add(lines.len() as u16);
        let action_rect = Rect::new(area.x, action_y, area.width, 1);
        let action_hovered = !overlay_open
            && action_y < area.y.saturating_add(area.height)
            && self.is_hovered(action_rect);
        if action_y < area.y.saturating_add(area.height) {
            self.hit(
                action_rect,
                Click::Key(footer_keycode(key).expect("overview actions use one key")),
            );
        }
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {key} "),
                if action_hovered {
                    button_hover_style()
                } else {
                    th().chip
                },
            ),
            Span::styled(
                label,
                if action_hovered {
                    hover_style()
                } else {
                    Style::new().add_modifier(Modifier::BOLD)
                },
            ),
        ]));
        // The Paragraph does not wrap (the hit rows above rely on one line
        // per row), so a line wider than the pane ends in an ellipsis rather
        // than being cut silently (ADR-0030 §1.7).
        let lines: Vec<Line> = lines
            .into_iter()
            .map(|line| clip_line(line, width))
            .collect();
        f.render_widget(Paragraph::new(lines), area);
    }

    pub(in crate::tui) fn draw_done(&self, f: &mut Frame, area: Rect) {
        let mut page_actions = Vec::new();
        let scans: usize = self.profiles.iter().map(|p| p.scans.len()).sum();
        // Tri-state, not the raw probe bool: before the first sweep lands the
        // bool is a default, and this screen must not read a default as "one
        // step left" (nor as done).
        let wired = self.login_wired_known();
        let mut lines = vec![
            section("Setup dashboard"),
            Line::raw(""),
            Line::from(vec![
                Span::raw("  daemon            "),
                onoff_opt(self.daemon_ready_observed()),
            ]),
            Line::from(vec![
                Span::raw("  auth method       "),
                Span::styled(method_label(&self.fp.method), Style::new().fg(th().accent)),
            ]),
            Line::from(vec![
                Span::raw("  enrollment        "),
                count_badge(
                    self.profiles_loaded,
                    self.profiles.len(),
                    scans,
                    self.live_scans(),
                ),
            ]),
            Line::from(vec![
                Span::raw("  keyring unlock    "),
                onoff_opt(self.keyring_armed),
            ]),
            Line::from(vec![
                Span::raw("  templates enc     "),
                // Three states, not two. An encrypted store whose key is gone
                // cannot be opened by anything, and `encrypted` alone drew it as
                // a green yes; drawing it as "no" would be just as wrong in the
                // other direction. The Recovery tab already says this loudly.
                match self.recovery {
                    Some(r) if r.encrypted && r.key_present => onoff(true),
                    Some(r) if r.encrypted => Span::styled(
                        "⚠ key missing",
                        Style::new().fg(th().err).add_modifier(Modifier::BOLD),
                    ),
                    Some(_) => onoff(false),
                    None => onoff_opt(None),
                },
            ]),
            Line::from(vec![
                Span::raw("  recovery pass     "),
                onoff_opt(self.recovery.map(|r| r.recovery_set)),
            ]),
            Line::from(vec![
                Span::raw("  biopolicy         "),
                // Same tri-state as the policy rows: the CLI half fixed
                // this in `status` (settings.conf is 0600 root-only, so an
                // unreadable key must not print as off), and the two surfaces
                // must agree on the daemon's truthy set and env override.
                match self.preference_state().enforce_biopolicy {
                    Some(v) => onoff(v),
                    None => Span::styled("◐ root-only", Style::new().fg(th().warn)),
                },
            ]),
            Line::from(vec![
                Span::raw("  fingerprint       "),
                onoff_opt(
                    self.source_usable(Source::FingerprintReader)
                        .then_some(self.fp.available),
                ),
            ]),
            Line::from(vec![Span::raw("  login connection  "), onoff_opt(wired)]),
            Line::raw(""),
            Line::from(Span::styled(
                "  These are setup observations, not an authentication-readiness check. Closing this panel does not stop irlumed.",
                Style::new().dim(),
            )),
        ];
        if !self.profiles.is_empty() && wired == Some(false) {
            push_page_actions(&mut lines, &mut page_actions, &[("w", "wire login")]);
        }
        push_page_actions(
            &mut lines,
            &mut page_actions,
            &[("r", "refresh"), ("q", "quit")],
        );
        self.draw_action_paragraph(f, area, lines, &page_actions);
    }
}

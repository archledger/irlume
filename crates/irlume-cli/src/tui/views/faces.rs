// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Faces (`SC_PROFILES`) and live enrollment views.

use crate::tui::*;

/// Compact single-line coverage badge for a Faces profile card (safe at 80x24).
pub(in crate::tui) fn format_tui_coverage_badge(cov: &irlume_common::ProfileCoverage) -> String {
    if cov.total_scans == 0 {
        return "coverage: 0 scans".into();
    }
    if cov.classified_scans == 0 {
        return "coverage: legacy scans (no pose/light data)".into();
    }
    let yaw_filled = usize::from(cov.yaw.left > 0)
        + usize::from(cov.yaw.center > 0)
        + usize::from(cov.yaw.right > 0);
    let pitch_filled = usize::from(cov.pitch.up > 0)
        + usize::from(cov.pitch.level > 0)
        + usize::from(cov.pitch.down > 0);
    let light_filled = usize::from(cov.lighting.dim > 0)
        + usize::from(cov.lighting.normal > 0)
        + usize::from(cov.lighting.bright > 0);
    format!(
        "coverage: yaw {yaw_filled}/3 · pitch {pitch_filled}/3 · light {light_filled}/3 ({}/{})",
        cov.total_scans, cov.max_scans
    )
}

/// Visual 6-segment pose-coverage heatbars for a Faces profile card.
/// Returns an empty list when the daemon omitted 6-bin histograms or the
/// profile has no classified scans yet. Renders crisp `░▒▓█` density blocks
/// that stay legible at `80x24`, `90x24`, and under `NO_COLOR=1`.
fn format_tui_pose_heatbar_lines(
    cov: &irlume_common::ProfileCoverage,
    width: usize,
) -> Vec<Line<'static>> {
    if cov.total_scans == 0 || cov.classified_scans == 0 {
        return Vec::new();
    }
    let theme = th();
    let mut parts: Vec<(&str, [usize; 6])> = Vec::new();
    if let Some(bins) = cov.yaw_bins_6 {
        parts.push(("Yaw", bins));
    }
    if let Some(bins) = cov.pitch_bins_6 {
        parts.push(("Pitch", bins));
    }
    if parts.is_empty() {
        return Vec::new();
    }
    // Try fitting both axes on one line (`     pose: Yaw ░▒██▓░ 4/6 · Pitch ░▓██▒░ 4/6`)
    // when room allows; wrap cleanly onto one indented line per axis on narrow panes.
    let mut single_spans = vec![Span::styled("     pose: ", theme.muted_style())];
    for (idx, (axis, bins)) in parts.iter().enumerate() {
        if idx > 0 {
            single_spans.push(Span::styled(" · ", theme.muted_style()));
        }
        single_spans.push(Span::styled(format!("{axis} "), theme.muted_style()));
        single_spans.extend(widgets::pose_heatbar_spans(bins));
    }
    let single = Line::from(single_spans);
    if single.width() <= width {
        return vec![single];
    }
    parts
        .into_iter()
        .enumerate()
        .map(|(idx, (axis, bins))| {
            let prefix = if idx == 0 {
                format!("     pose: {axis:<5} ")
            } else {
                format!("           {axis:<5} ")
            };
            let mut spans = vec![Span::styled(prefix, theme.muted_style())];
            spans.extend(widgets::pose_heatbar_spans(&bins));
            Line::from(spans)
        })
        .collect()
}

fn format_tui_improve_tip(cov: &irlume_common::ProfileCoverage, width: usize) -> Option<String> {
    let tips = cov.suggested_next_conditions();
    let first = tips.first()?;
    let text = format!("Tip: {first}");
    Some(clip_columns(&text, width))
}

/// Active scan count for the loaded recognizer (the 30-scan limit applies per
/// recognizer; falls back to total stored scans only when the daemon did not
/// report `live_recognizer`).
pub(in crate::tui) fn profile_recognizer_scan_count(p: &ProfileSummary) -> usize {
    match p.live_recognizer.as_deref() {
        Some(live) => p.scans_by_recognizer.get(live).copied().unwrap_or(0),
        None => p.scans.len(),
    }
}

/// True when `p` has reached the per-recognizer 30-scan capacity limit.
pub(in crate::tui) fn profile_at_scan_limit(p: &ProfileSummary) -> bool {
    profile_recognizer_scan_count(p) >= MAX_SCANS_PER_PROFILE
}

impl App {
    pub(in crate::tui) fn draw_enroll(&self, f: &mut Frame, area: Rect) {
        use framing_viewfinder::Guide;

        let e = self.enroll.as_ref().unwrap();
        let now = self.now();
        let fresh = |sampled_at| {
            now.checked_duration_since(sampled_at)
                .is_some_and(|age| age < Duration::from_secs(2))
        };
        let r = e.last.as_ref().filter(|(_, at)| fresh(*at)).map(|(r, _)| r);
        let framing_marker = e
            .viewfinder
            .as_ref()
            .and_then(|sample| sample.position.filter(|_| fresh(sample.sampled_at)));
        let captured = e.captured + e.base;
        let total = e.target + e.base;
        let cue = if e.stalled.is_some() {
            Line::from(Span::styled(
                "Camera guide not answering; this is not about your face or lighting.",
                Style::new().fg(th().err).bold(),
            ))
        } else if e.session_merge.is_some() {
            Line::from(Span::styled(
                "Waiting for confirmation",
                Style::new().bold(),
            ))
        } else if e.phase == EnrollmentPhase::Authorizing {
            Line::from(Span::styled(
                "Approve the system dialog if prompted",
                Style::new().bold(),
            ))
        } else if e.phase == EnrollmentPhase::LegacyScan {
            Line::from(Span::styled("Working on scan", Style::new().bold()))
        } else if e.phase == EnrollmentPhase::Capturing {
            let status = if captured >= total {
                "Finishing enrollment…"
            } else {
                "Keep facing the camera and hold still"
            };
            Line::from(Span::styled(status, Style::new().bold()))
        } else if let Some(count) = e.count {
            Line::from(Span::styled(
                format!("Hold still · {count}"),
                Style::new().bold(),
            ))
        } else {
            let guidance = r
                .map(|report| {
                    framing_marker
                        .and_then(|position| framing_direction(report, position))
                        .map(str::to_owned)
                        .unwrap_or_else(|| report.guidance.clone())
                })
                .unwrap_or_else(|| {
                    if e.last.is_some() {
                        return "Waiting for a fresh position…".into();
                    }
                    let spinner = if self.reduce_motion {
                        "·"
                    } else {
                        SPIN[self.spin]
                    };
                    format!("{spinner} Starting camera…")
                });
            Line::from(Span::styled(guidance, Style::new().bold()))
        };
        let guide = if !self.reduce_motion && f.area().width >= SIDEBAR_MIN_COLS && area.width >= 68
        {
            let marker = match e.phase {
                EnrollmentPhase::Framing if e.stalled.is_none() => framing_marker,
                EnrollmentPhase::Capturing if e.session_merge.is_none() && captured < total => {
                    e.capture_framing.and_then(|(position, sampled)| {
                        let now = irlume_common::enrollment_monotonic_ms()?;
                        irlume_common::enrollment_framing_is_fresh(sampled, now).then_some(position)
                    })
                }
                _ => None,
            };
            Guide::Frame(marker)
        } else {
            Guide::TextOnly
        };
        const ENROLL_CALIBRATION_HINT_DELAY: Duration = Duration::from_secs(3);
        let enroll_pair = self
            .source_usable(Source::Health)
            .then(|| {
                self.health
                    .as_ref()
                    .map(|h| (h.rgb_dev.as_deref(), h.ir_dev.as_deref()))
            })
            .flatten()
            .or_else(|| {
                e.camera_pair_at_start
                    .as_ref()
                    .map(|(rgb, ir)| (rgb.as_deref(), ir.as_deref()))
            });
        let active_pair_matches = |obs: &CaptureObservation| match enroll_pair {
            Some((rgb, ir)) => obs.rgb == rgb.unwrap_or("") && obs.ir == ir.unwrap_or(""),
            None => true,
        };
        let observed_calibration = if self.source_usable(Source::Qualification) {
            self.capture_mode
                .as_ref()
                .filter(|obs| active_pair_matches(obs))
                .and_then(|obs| obs.needs_calibration)
        } else {
            None
        };
        let has_possible_ir_pair = enroll_pair.is_none_or(|(_, ir)| ir.is_some());
        let waiting_for_calibration = e.phase == EnrollmentPhase::Capturing
            && captured == 0
            && !e.saw_capture_framing
            && e.session_merge.is_none()
            && !e.improve
            && match observed_calibration {
                Some(true) => true,
                Some(false) => false,
                None => {
                    has_possible_ir_pair
                        && e.capture_started_at.is_some_and(|started| {
                            now.saturating_duration_since(started) >= ENROLL_CALIBRATION_HINT_DELAY
                        })
                }
            };
        let detail = if let Some(error) = &e.stalled {
            format!("Check: journalctl -u irlumed -n 50 ({error})")
        } else if e.phase == EnrollmentPhase::LegacyScan {
            "Approve the system dialog if prompted".into()
        } else if waiting_for_calibration {
            clip_columns(
                "Calibrating camera pair before scan 1 (one-time check, up to a minute)…",
                usize::from(area.width),
            )
        } else if e.improve {
            self.profiles
                .iter()
                .find(|p| p.name == e.profile)
                .and_then(|p| p.coverage.as_ref())
                .and_then(|cov| format_tui_improve_tip(cov, usize::from(area.width)))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let wizard_step = if matches!(e.phase, EnrollmentPhase::Capturing) || captured > 0 {
            2
        } else {
            1
        };
        let panel_area =
            widgets::render_wizard_header(f, area, widgets::ENROLL_WIZARD_STEPS, wizard_step);
        draw_enrollment_panel(
            f,
            panel_area,
            cue,
            (captured, total),
            &e.profile,
            detail,
            guide,
            r,
        );
    }

    pub(in crate::tui) fn draw_enrollment_result(
        &self,
        f: &mut Frame,
        area: Rect,
        result: &EnrollmentResultView,
    ) {
        use framing_viewfinder::Guide;

        let cue = Line::from(Span::styled(result.message, Style::new().bold()));
        let guide = if !self.reduce_motion && f.area().width >= SIDEBAR_MIN_COLS && area.width >= 68
        {
            Guide::Frame(None)
        } else {
            Guide::TextOnly
        };
        let panel_area = widgets::render_wizard_header(f, area, widgets::ENROLL_WIZARD_STEPS, 3);
        draw_enrollment_panel(
            f,
            panel_area,
            cue,
            (result.captured, result.total),
            &result.profile,
            String::new(),
            guide,
            None,
        );
    }

    pub(in crate::tui) fn draw_profiles(&self, f: &mut Frame, area: Rect) {
        let rows = self.rows();
        let (left_area, inspector_area) = if rows.is_empty() {
            (area, None)
        } else {
            self.wide_split_layout(area, 94, Self::DETAILS_COLUMN_WIDTH)
        };
        let has_inspector = inspector_area.is_some();
        let area = Self::split_left_with_gutter(left_area, has_inspector);
        if let Some(right_area) = inspector_area {
            let utc_offset = |at| self.utc_offset(at);
            let spec = self.faces_inspector_spec(rows.get(self.sel).copied(), &utc_offset);
            self.draw_inspector_pane(f, right_area, spec);
        }

        // Whether the added cameras could be read, and this session's last
        // recognition test, sit under the list, not in it: a full list
        // cannot push them off the pane (the List draws nothing after the
        // selected row once it scrolls), and they stay while the listing
        // reloads after the test or cannot be read. Each wraps under its
        // own start; a bounded footer shows when more text was truncated.
        let show_readiness = area.height >= 18;
        let inner = area.width.saturating_sub(2);
        let mut footer = Vec::new();
        // Without the added-camera store every profile would look as if
        // it had its primary camera only (ADR-0030 §1.6).
        if let Some(err) = &self.camera_store_error {
            let mut facts = vec!["⚠ added cameras could not be read".to_string()];
            facts.extend(camera_store_cause(err).map(String::from));
            footer.extend(fact_lines(
                &facts,
                usize::from(inner),
                Style::new().fg(th().warn),
            ));
        }
        if self.require_eyes_open {
            let facts = vec![
                "⚠ legacy eyes-open policy blocks face authentication".to_string(),
                format!(
                    "clear it from {} or More actions",
                    self.screen_title(SC_REPAIR)
                ),
            ];
            footer.extend(fact_lines(
                &facts,
                usize::from(inner),
                Style::new().fg(th().warn),
            ));
        }
        footer.extend(self.recognition_test_line());
        let area = if footer.is_empty() {
            area
        } else {
            let footer = Paragraph::new(footer).wrap(Wrap { trim: false });
            let lines = footer.line_count(inner);
            let height = u16::try_from(lines)
                .unwrap_or(u16::MAX)
                .min(area.height / 2);
            let [list, _, strip] = Layout::vertical([
                Constraint::Min(0),
                Constraint::Length(1),
                Constraint::Length(height),
            ])
            .areas(area);
            let text_area = Rect {
                x: strip.x.saturating_add(2),
                width: inner,
                ..strip
            };
            f.render_widget(footer, text_area);
            if lines > usize::from(text_area.height) && !text_area.is_empty() {
                // Clear the whole row so no half of a wide glyph survives the marker.
                let overflow = Rect {
                    y: text_area.bottom().saturating_sub(1),
                    height: 1,
                    ..text_area
                };
                f.render_widget(Clear, overflow);
                f.render_widget(Paragraph::new("…"), overflow);
            }
            list
        };
        // An added camera whose profile is gone still lists (and can be
        // removed) with no profile beside it.
        if rows.is_empty() {
            // The list loads in the background (a TPM unseal, seconds on slow
            // TPMs). Until it lands, an empty list is "not loaded yet", and
            // saying "no profiles" would tell an enrolled user their face is
            // gone every time they open this tab.
            let msg = if self.profiles_load.is_some() {
                "\nLoading profiles…".to_string()
            } else if let Some(err) = &self.enroll_error {
                // Confirmed store/enrollment error. The [e] prompt here invited
                // overwriting an enrollment that exists; Repair carries the
                // recovery guidance.
                format!(
                    "\nProfile list unreadable: {err}\n\nDo not re-enroll over it; see Diagnostics first."
                )
            } else if let Some(failure) = self.enroll_query_failure {
                // Non-store refusal (authorization, starting, busy, unsupported):
                // never imply store corruption, backup restore, or a stopped daemon (`R2-PARITY-004`).
                format!(
                    "\nProfile list unavailable: {}.\n\nRefresh this page or open Diagnostics to inspect access and daemon state.",
                    crate::doctor::enrollment_unknown_detail(failure)
                )
            } else if !self.profiles_loaded {
                // Never answered (daemon unreachable): the enrollment may
                // exist and be fine, so no "none" and no enroll prompt.
                "\nProfile list not read yet: irlumed is not reachable, so nothing is known about your enrollment.\n\nStart the daemon from Diagnostics and this list loads by itself."
                    .to_string()
            } else {
                let msg = "\nNo face profiles yet.\n\nUse Enroll Face to guide your framing and capture automatically.";
                let msg_h = 4u16.min(area.height);
                f.render_widget(
                    Paragraph::new(msg)
                        .wrap(Wrap { trim: false })
                        .style(th().muted_style()),
                    Rect::new(area.x, area.y, area.width, msg_h),
                );
                let btn_y = area.y.saturating_add(msg_h).saturating_add(1);
                if btn_y < area.bottom() {
                    let buttons = vec![widgets::ActionButton::primary("e", "Enroll Face")];
                    self.draw_action_bar(
                        f,
                        Rect::new(
                            area.x,
                            btn_y,
                            area.width,
                            area.bottom().saturating_sub(btn_y),
                        ),
                        &buttons,
                        2,
                        false,
                    );
                }
                return;
            };
            f.render_widget(
                Paragraph::new(msg)
                    .wrap(Wrap { trim: false })
                    .style(th().muted_style()),
                area,
            );
            return;
        }
        let camera_observed_absent = !self.caps.rgb
            && !self.reported_caps.rgb
            && (self.probes_landed || self.health.is_some());
        let face_buttons = if camera_observed_absent {
            vec![
                widgets::ActionButton::secondary("n", "Rename"),
                widgets::ActionButton::destructive("d", "Delete"),
            ]
        } else {
            vec![
                widgets::ActionButton::primary("e", "Enroll Face"),
                widgets::ActionButton::secondary("a", "Improve"),
                widgets::ActionButton::secondary("R", "Refresh Scans"),
                widgets::ActionButton::secondary("n", "Rename"),
                widgets::ActionButton::secondary("t", "Test Auth"),
                widgets::ActionButton::secondary("i", "Test RGB"),
                widgets::ActionButton::destructive("d", "Delete"),
            ]
        };
        let action_h = u16::try_from(widgets::measure_action_bar_rows(
            &face_buttons,
            area.width,
            2,
            false,
        ))
        .unwrap_or(0);
        let area = if action_h > 0 && area.height >= action_h.saturating_add(13) {
            let [list, _, actions_area] = Layout::vertical([
                Constraint::Min(0),
                Constraint::Length(1),
                Constraint::Length(action_h),
            ])
            .areas(area);
            self.draw_action_bar(f, actions_area, &face_buttons, 2, false);
            list
        } else {
            area
        };
        let theme = th();
        let visible_indices = self.filtered_face_row_indices();
        let filtering = self.active_filter_query().is_some();
        let build_items = |draw_width: usize| -> (Vec<ListItem<'static>>, Vec<u16>) {
            let utc_offset = |at| self.utc_offset(at);
            let items: Vec<ListItem> = if filtering && visible_indices.is_empty() {
                vec![ListItem::new(Span::styled(
                    "  No profiles or scans match the active filter (press Esc to clear).",
                    theme.muted_style(),
                ))]
            } else {
                visible_indices
                    .iter()
                    .map(|&idx| {
                        let row = rows[idx];
                        let selected = idx == self.sel;
                        let lines =
                            self.face_row_lines(row, draw_width, &utc_offset, show_readiness);
                        let lines = lines
                            .into_iter()
                            .enumerate()
                            .map(|(line_idx, line)| {
                                let clipped = clip_line(line, draw_width);
                                if selected && !theme.uses_surface_elevation() {
                                    Line::from(
                                        clipped
                                            .spans
                                            .into_iter()
                                            .map(|span| Span::raw(span.content))
                                            .collect::<Vec<_>>(),
                                    )
                                } else if selected
                                    && line_idx == 0
                                    && theme.uses_surface_elevation()
                                {
                                    let mut spans =
                                        vec![Span::styled("▎", Style::new().fg(theme.accent))];
                                    spans.extend(clipped.spans);
                                    clip_line(Line::from(spans), draw_width)
                                } else {
                                    clipped
                                }
                            })
                            .collect::<Vec<_>>();
                        ListItem::new(lines)
                    })
                    .collect()
            };
            let all_heights: Vec<u16> = items
                .iter()
                .map(|item| u16::try_from(item.height()).unwrap_or(u16::MAX))
                .collect();
            (items, all_heights)
        };
        let (mut items, mut all_heights) = build_items(usize::from(area.width));
        let mut total_height: usize = items.iter().map(ListItem::height).sum();
        let show_scrollbar =
            total_height > usize::from(area.height) && area.width > 5 && area.height >= 2;
        let list_area = if show_scrollbar {
            let narrowed = Rect::new(area.x, area.y, area.width.saturating_sub(2), area.height);
            let rebuilt = build_items(usize::from(narrowed.width));
            items = rebuilt.0;
            all_heights = rebuilt.1;
            total_height = items.iter().map(ListItem::height).sum();
            narrowed
        } else {
            area
        };
        let vis_sel = visible_indices.iter().position(|&idx| idx == self.sel);
        let mut st = ListState::default().with_selected(vis_sel);
        f.render_stateful_widget(
            List::new(items).highlight_style(list_selection_style()),
            list_area,
            &mut st,
        );
        // Hit targets must use the offset chosen by the rendered List. Long
        // profiles scroll; row zero in the viewport is not row zero in storage.
        // The List draws only rows that fit whole, so a row cut by the
        // bottom edge is blank there and has nothing to click. A List that
        // scrolled (the state starts at offset 0 each frame) ends at the
        // selected row and leaves the lines under it blank.
        let last = if st.offset() > 0 { st.selected() } else { None };
        let bottom = list_area.y.saturating_add(list_area.height);
        let mut row_y = list_area.y;
        for (i, height) in all_heights.iter().copied().enumerate().skip(st.offset()) {
            if row_y.saturating_add(height) > bottom || last.is_some_and(|last| i > last) {
                break;
            }
            if let Some(&real_idx) = visible_indices.get(i) {
                let row_rect = Rect::new(list_area.x, row_y, list_area.width, height);
                self.hit(row_rect, Click::Select(real_idx));
                self.register_page_row_hit(row_rect, PageRowHit::FaceRow(real_idx));
            }
            row_y = row_y.saturating_add(height);
        }
        let drawn_height = row_y.saturating_sub(list_area.y);
        // On narrow viewports without the right-hand Inspector, render enrollment
        // guidance strictly in spare space below the selectable list (never inside
        // the List widget, so the scrollbar never advertises unreachable rows).
        if !has_inspector && !show_scrollbar && drawn_height.saturating_add(2) <= area.height {
            let guide_y = list_area.y.saturating_add(drawn_height).saturating_add(1);
            let guide_h = area.bottom().saturating_sub(guide_y);
            if guide_h > 0 && area.width >= 12 {
                let wrap_w = usize::from(area.width);
                let max_rows = usize::from(guide_h);
                let mut shown_lines = Vec::new();
                for (text, style) in [
                    (
                        "  One profile per person sharing this Linux account (up to 3).",
                        Style::default(),
                    ),
                    (
                        "  Each enrolled person can authenticate as this account.",
                        Style::default(),
                    ),
                    (
                        "  Tips: look different sometimes (glasses, low light)? Add scans with Improve Recognition; same identity, not a second profile.",
                        theme.muted_style(),
                    ),
                    (
                        "  Improve after big appearance changes, or where strong sunlight (high ambient IR) makes recognition unreliable.",
                        theme.muted_style(),
                    ),
                ] {
                    let wrapped = widgets::inspector_pane::wrap_styled_line(
                        &Line::from(Span::styled(text, style)),
                        2,
                        wrap_w,
                    );
                    if shown_lines.len().saturating_add(wrapped.len()) <= max_rows {
                        shown_lines.extend(wrapped);
                    } else {
                        break;
                    }
                }
                if !shown_lines.is_empty() {
                    f.render_widget(
                        Paragraph::new(shown_lines),
                        Rect::new(area.x, guide_y, area.width, guide_h),
                    );
                }
            }
        }
        if show_scrollbar && drawn_height >= 2 {
            // Compute the exact maximum reachable List offset when selecting
            // the final selectable row so the thumb reaches the bottom cleanly.
            let max_offset = if visible_indices.is_empty() {
                0
            } else {
                let mut used = 0usize;
                let mut first_fit = visible_indices.len().saturating_sub(1);
                for idx in (0..visible_indices.len()).rev() {
                    let h = usize::from(all_heights[idx]);
                    if used + h > usize::from(list_area.height) {
                        break;
                    }
                    used += h;
                    first_fit = idx;
                }
                first_fit
            };
            let mut bar_state = if max_offset > 0 {
                ScrollbarState::new(max_offset.saturating_add(1))
                    .position(st.offset().min(max_offset))
            } else {
                ScrollbarState::new(total_height)
                    .viewport_content_length(usize::from(list_area.height))
                    .position(0)
            };
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█")
                .thumb_style(Style::new().fg(theme.accent))
                .track_style(theme.muted_style());
            let bar_area = Rect::new(area.right().saturating_sub(1), list_area.y, 1, drawn_height);
            f.render_stateful_widget(bar, bar_area, &mut bar_state);
            if !visible_indices.is_empty() {
                self.register_drag(
                    bar_area,
                    DragTarget::PageScrollbar {
                        kind: ScrollbarKind::FacesList,
                        track: bar_area,
                        max: visible_indices.len().saturating_sub(1),
                    },
                );
            }
        }
    }

    /// One Faces row's lines within `width` cells where they can be
    /// (ADR-0030 §2): the facts of a row are " · "-separated, and a fact
    /// that does not fit moves whole to an indented line of its own.
    fn face_row_lines(
        &self,
        row: Row,
        width: usize,
        utc_offset: &dyn Fn(u64) -> i64,
        show_readiness: bool,
    ) -> Vec<Line<'static>> {
        match row {
            Row::Profile(pi) => {
                let p = &self.profiles[pi];
                // Only the loaded recognizer's scans can match (#288); a
                // reply from before per-recognizer counts has the total only.
                let live = p.live_recognizer.as_deref();
                let live_count = profile_recognizer_scan_count(p);
                let misleading = p.scans_by_recognizer.len() > 1
                    || (live.is_some() && live_count != p.scans.len());
                let count = capture_count(live_count, live_count >= ENROLL_SCANS, misleading);
                let name = format!("● {}", printable(&p.name));
                let name_style = Style::new().fg(th().accent).add_modifier(Modifier::BOLD);
                let mut lines = if Span::raw(format!("{name} · {count}")).width() <= width {
                    vec![Line::from(vec![
                        Span::styled(name, name_style),
                        Span::styled(format!(" · {count}"), th().muted_style()),
                    ])]
                } else {
                    vec![
                        Line::from(Span::styled(name, name_style)),
                        Line::from(Span::styled(format!("     {count}"), th().muted_style())),
                    ]
                };
                if misleading && live_count == 0 {
                    lines.push(Line::from(Span::styled(
                        "     none of these match the loaded recognizer; add scans with Improve Recognition",
                        Style::new().fg(th().warn),
                    )));
                }
                // Qualitative capture-readiness progress bar (scan count vs
                // capture target only; never numeric biometric scores/thresholds).
                if show_readiness {
                    let (ready_lbl, ready_tone) = if live_count >= ENROLL_SCANS {
                        ("Ready", widgets::CardTone::Ok)
                    } else if live_count > 0 {
                        ("Building", widgets::CardTone::Accent)
                    } else {
                        ("Needs scans", widgets::CardTone::Warn)
                    };
                    let bar_w = width.saturating_sub(34).clamp(6, 12);
                    let mut gauge_spans =
                        vec![Span::styled("     readiness: ", th().muted_style())];
                    gauge_spans.extend(widgets::qualitative_gauge_spans(
                        live_count,
                        ENROLL_SCANS,
                        bar_w,
                        ready_lbl,
                        ready_tone,
                    ));
                    lines.push(Line::from(gauge_spans));
                }
                for line in crate::profile_ir::lines(p) {
                    lines.push(Line::from(Span::styled(
                        format!("     {line}"),
                        th().muted_style(),
                    )));
                }
                if crate::profile_ir::needs_capture(p) {
                    lines.push(Line::from("     Improve Recognition with an IR camera."));
                }
                if profile_at_scan_limit(p) {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "     at {MAX_SCANS_PER_PROFILE}-scan limit; use Refresh to replace oldest scans"
                        ),
                        th().muted_style(),
                    )));
                }
                if let Some(cov) = &p.coverage {
                    lines.push(Line::from(Span::styled(
                        format!("     {}", format_tui_coverage_badge(cov)),
                        th().muted_style(),
                    )));
                    lines.extend(format_tui_pose_heatbar_lines(cov, width));
                }
                lines
            }
            Row::PrimaryCamera(pi) => {
                let p = &self.profiles[pi];
                let glyph = if self.faces_expanded.contains(&p.name) {
                    "▾"
                } else {
                    "▸"
                };
                let mut facts = vec![
                    format!("  {glyph} primary camera"),
                    scan_count(p.scans.len()),
                ];
                if !p.scans.is_empty() {
                    facts.push(match dates::aligned(&p.scan_captured_at, p.scans.len()) {
                        Some(captured) => dates::scan_dates(captured, utc_offset),
                        None => dates::UNDATED.into(),
                    });
                }
                fact_lines(&facts, width, Style::new())
            }
            Row::Scan(pi, si) => {
                let p = &self.profiles[pi];
                let date = dates::aligned(&p.scan_captured_at, p.scans.len())
                    .and_then(|captured| captured[si])
                    .map_or_else(
                        || dates::UNDATED.into(),
                        |at| dates::capture_range(at, at, utc_offset),
                    );
                fact_lines(
                    &[format!("      ↳ {}", printable(&p.scans[si])), date],
                    width,
                    Style::new(),
                )
            }
            Row::AddedCamera(gi, gpi) => {
                let group = &self.camera_groups[gi];
                let entry = &group.profiles[gpi];
                // U+25AA (East Asian Neutral) stays strictly single-width on
                // monospace terminal fonts (unlike U+25A3 which collided with text).
                let mut facts = vec![format!("  ▪ added camera #{}", gi + 1)];
                if !self.profiles.iter().any(|p| p.name == entry.profile) {
                    // The name gives way to the status: on a line of its
                    // own the fact always ends in "no longer present".
                    let room = width.saturating_sub(6 + "profile '' no longer present".len());
                    facts.push(format!(
                        "profile '{}' no longer present",
                        clip_columns(&printable(&entry.profile), room)
                    ));
                }
                facts.push(capture_count(entry.scans, entry.capture_target_met, false));
                facts.push(
                    if entry.calibrated {
                        "calibrated"
                    } else if entry.calibration_fittable {
                        "uncalibrated"
                    } else {
                        "no IR calibration"
                    }
                    .into(),
                );
                facts.push(dates::group_dates(
                    entry.first_captured_at,
                    entry.last_captured_at,
                    utc_offset,
                ));
                let mut state = String::from(if group.connected {
                    "connected"
                } else {
                    "not connected"
                });
                if group.selected {
                    state.push_str(", selected");
                }
                if group.stale {
                    state.push_str(
                        ", stale: remove (or profiles remove-camera --group ID), then re-add",
                    );
                }
                facts.push(state);
                // A stale group cannot authenticate until it is added again
                // (ADR-0024 §1.1).
                let style = if group.stale {
                    Style::new().fg(th().warn)
                } else {
                    Style::new()
                };
                fact_lines(&facts, width, style)
            }
        }
    }

    /// This session's last recognition test, for the Faces page (ADR-0030
    /// §2): a line under the list, not a row, so no key can act on it. The
    /// label already says what was tested, so a result that starts by
    /// saying so again ("recognition test needs a newer irlumed") drops it.
    pub(in crate::tui) fn recognition_test_line(&self) -> Option<Line<'static>> {
        let (recognized, text) = self.identify_result.as_ref()?;
        let age = self
            .now()
            .saturating_duration_since(self.identify_checked_at?)
            .as_secs();
        let now = self.wall_now();
        let when = attempts::relative_time(now.saturating_sub(age), now, &|at| self.utc_offset(at));
        let text = text.strip_prefix("recognition test ").unwrap_or(text);
        let (glyph, color) = if *recognized {
            ("● ", th().ok)
        } else {
            ("⚠ ", th().warn)
        };
        Some(Line::from(vec![
            Span::styled(glyph, Style::new().fg(color).add_modifier(Modifier::BOLD)),
            Span::raw("Last recognition test: "),
            Span::styled(printable(text), Style::new().fg(color)),
            Span::styled(format!(" · {when}"), th().muted_style()),
        ]))
    }

    /// Wide-viewport right-hand Profile / Camera / Scan Inspector for Faces.
    fn faces_inspector_spec(
        &self,
        selected: Option<Row>,
        utc_offset: &dyn Fn(u64) -> i64,
    ) -> widgets::InspectorSpec {
        use widgets::InspectorItem;
        let theme = th();
        let mut items = Vec::new();
        match selected {
            Some(Row::Profile(pi)) if pi < self.profiles.len() => {
                let p = &self.profiles[pi];
                let live = p.live_recognizer.as_deref();
                let live_count = profile_recognizer_scan_count(p);
                let (active_val, active_style) = match live {
                    Some(_) => (
                        format!(
                            "{live_count} / {MAX_SCANS_PER_PROFILE} matching loaded recognizer"
                        ),
                        if live_count > 0 {
                            Style::new().fg(theme.ok)
                        } else {
                            Style::new().fg(theme.warn)
                        },
                    ),
                    None => (
                        "unavailable (recognizer not reported)".to_string(),
                        theme.muted_style(),
                    ),
                };
                let stored_val = match live {
                    Some(_) if p.scans.len() != live_count => {
                        format!("{} total stored (all recognizers)", p.scans.len())
                    }
                    Some(_) => format!("{} stored", p.scans.len()),
                    None => format!("{} / {} stored", p.scans.len(), MAX_SCANS_PER_PROFILE),
                };
                items.push(InspectorItem::Section(format!(
                    "Profile: {}",
                    printable(&p.name)
                )));
                items.push(InspectorItem::Kv {
                    label: "active".into(),
                    value: active_val,
                    value_style: active_style,
                });
                items.push(InspectorItem::Kv {
                    label: "stored".into(),
                    value: stored_val,
                    value_style: Style::new(),
                });
                let ir_lines = crate::profile_ir::lines(p);
                let ir_summary = if ir_lines.is_empty() {
                    "compatible with current sensor policy".to_string()
                } else {
                    ir_lines.join("; ")
                };
                items.push(InspectorItem::Kv {
                    label: "IR status".into(),
                    value: ir_summary,
                    value_style: if crate::profile_ir::needs_capture(p) {
                        Style::new().fg(theme.warn)
                    } else {
                        Style::new().fg(theme.ok)
                    },
                });
                let dates_text = if p.scans.is_empty() {
                    "none".to_string()
                } else {
                    match dates::aligned(&p.scan_captured_at, p.scans.len()) {
                        Some(captured) => dates::scan_dates(captured, utc_offset),
                        None => dates::UNDATED.to_string(),
                    }
                };
                items.push(InspectorItem::Kv {
                    label: "captured".into(),
                    value: dates_text,
                    value_style: theme.muted_style(),
                });
                if let Some(cov) = &p.coverage {
                    items.push(InspectorItem::Blank);
                    items.push(InspectorItem::Section("Pose & lighting coverage".into()));
                    if cov.classified_scans == 0 {
                        items.push(InspectorItem::Text {
                            line: Line::from(Span::styled(
                                "  Legacy scans without pose metadata.",
                                theme.muted_style(),
                            )),
                            indent: 2,
                            action: None,
                            required: false,
                        });
                    } else {
                        if let Some(bins) = cov.yaw_bins_6 {
                            items.push(InspectorItem::Heatbar {
                                label: "Yaw".into(),
                                bins,
                            });
                        }
                        if let Some(bins) = cov.pitch_bins_6 {
                            items.push(InspectorItem::Heatbar {
                                label: "Pitch".into(),
                                bins,
                            });
                        }
                        items.push(InspectorItem::Kv {
                            label: "lighting".into(),
                            value: format!(
                                "dim {} · normal {} · bright {}",
                                cov.lighting.dim, cov.lighting.normal, cov.lighting.bright
                            ),
                            value_style: theme.muted_style(),
                        });
                        if let Some(tip) = cov.suggested_next_conditions().first() {
                            items.push(InspectorItem::Kv {
                                label: "next tip".into(),
                                value: (*tip).to_string(),
                                value_style: Style::new().fg(theme.accent),
                            });
                        }
                    }
                }
            }
            Some(Row::PrimaryCamera(pi)) if pi < self.profiles.len() => {
                let p = &self.profiles[pi];
                items.push(InspectorItem::Section("Primary camera store".into()));
                items.push(InspectorItem::Kv {
                    label: "profile".into(),
                    value: printable(&p.name),
                    value_style: Style::new().fg(theme.accent),
                });
                items.push(InspectorItem::Kv {
                    label: "scans".into(),
                    value: scan_count(p.scans.len()),
                    value_style: Style::new(),
                });
                let date_str = match dates::aligned(&p.scan_captured_at, p.scans.len()) {
                    Some(captured) => dates::scan_dates(captured, utc_offset),
                    None => dates::UNDATED.to_string(),
                };
                items.push(InspectorItem::Kv {
                    label: "dates".into(),
                    value: date_str,
                    value_style: theme.muted_style(),
                });
                items.push(InspectorItem::Kv {
                    label: "expand".into(),
                    value: if self.faces_expanded.contains(&p.name) {
                        "expanded (Enter to collapse)".into()
                    } else {
                        "collapsed (Enter to view scans)".into()
                    },
                    value_style: theme.muted_style(),
                });
            }
            Some(Row::Scan(pi, si))
                if pi < self.profiles.len() && si < self.profiles[pi].scans.len() =>
            {
                let p = &self.profiles[pi];
                let date = dates::aligned(&p.scan_captured_at, p.scans.len())
                    .and_then(|captured| captured[si])
                    .map_or_else(
                        || dates::UNDATED.to_string(),
                        |at| dates::capture_range(at, at, utc_offset),
                    );
                items.push(InspectorItem::Section("Enrolled scan".into()));
                items.push(InspectorItem::Kv {
                    label: "name".into(),
                    value: printable(&p.scans[si]),
                    value_style: Style::new().fg(theme.accent),
                });
                items.push(InspectorItem::Kv {
                    label: "profile".into(),
                    value: printable(&p.name),
                    value_style: Style::new(),
                });
                items.push(InspectorItem::Kv {
                    label: "position".into(),
                    value: format!("{} of {}", si + 1, p.scans.len()),
                    value_style: theme.muted_style(),
                });
                items.push(InspectorItem::Kv {
                    label: "captured".into(),
                    value: date,
                    value_style: theme.muted_style(),
                });
            }
            Some(Row::AddedCamera(gi, gpi))
                if gi < self.camera_groups.len() && gpi < self.camera_groups[gi].profiles.len() =>
            {
                let group = &self.camera_groups[gi];
                let entry = &group.profiles[gpi];
                items.push(InspectorItem::Section(format!("Added camera #{}", gi + 1)));
                items.push(InspectorItem::Kv {
                    label: "profile".into(),
                    value: printable(&entry.profile),
                    value_style: Style::new().fg(theme.accent),
                });
                items.push(InspectorItem::Kv {
                    label: "scans".into(),
                    value: capture_count(entry.scans, entry.capture_target_met, false),
                    value_style: Style::new(),
                });
                items.push(InspectorItem::Kv {
                    label: "calibration".into(),
                    value: if entry.calibrated {
                        "calibrated".into()
                    } else if entry.calibration_fittable {
                        "uncalibrated".into()
                    } else {
                        "no IR calibration".into()
                    },
                    value_style: if entry.calibrated {
                        Style::new().fg(theme.ok)
                    } else {
                        Style::new().fg(theme.warn)
                    },
                });
                items.push(InspectorItem::Kv {
                    label: "captured".into(),
                    value: dates::group_dates(
                        entry.first_captured_at,
                        entry.last_captured_at,
                        utc_offset,
                    ),
                    value_style: theme.muted_style(),
                });
                items.push(InspectorItem::Kv {
                    label: "status".into(),
                    value: format!(
                        "{}{}{}",
                        if group.connected {
                            "connected"
                        } else {
                            "not connected"
                        },
                        if group.selected { ", selected" } else { "" },
                        if group.stale {
                            ", stale (remove stale group first, then re-add)"
                        } else {
                            ""
                        }
                    ),
                    value_style: if group.stale {
                        Style::new().fg(theme.warn)
                    } else if group.connected {
                        Style::new().fg(theme.ok)
                    } else {
                        theme.muted_style()
                    },
                });
                if group.stale {
                    items.push(InspectorItem::Kv {
                        label: "next step".into(),
                        value: "Remove all retained stale groups (Delete on the group row, or `irlume profiles remove-camera --group <ID>`) before adding a secondary camera again.".into(),
                        value_style: Style::new().fg(theme.warn),
                    });
                }
                items.push(InspectorItem::Kv {
                    label: "generation".into(),
                    value: format!("{}", group.generation),
                    value_style: theme.muted_style(),
                });
            }
            _ => {
                items.push(InspectorItem::Section("Face inspector".into()));
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(
                        "  Select a profile, camera, or scan to inspect.",
                        theme.muted_style(),
                    )),
                    indent: 2,
                    action: None,
                    required: false,
                });
            }
        }
        items.push(InspectorItem::Blank);
        items.push(InspectorItem::Section("Enrollment tips".into()));
        for (text, style) in [
            (
                "  One profile per person sharing this Linux account (up to 3).",
                Style::default(),
            ),
            (
                "  Each enrolled person can authenticate as this account.",
                Style::default(),
            ),
            (
                "  Tips: look different sometimes (glasses, low light)? Add scans with Improve Recognition; same identity, not a second profile.",
                theme.muted_style(),
            ),
            (
                "  Improve after big appearance changes, or where strong sunlight (high ambient IR) makes recognition unreliable.",
                theme.muted_style(),
            ),
        ] {
            items.push(InspectorItem::Text {
                line: Line::from(Span::styled(text, style)),
                indent: 2,
                action: None,
                required: false,
            });
        }
        widgets::InspectorSpec::new(items).with_label_width(11)
    }
}

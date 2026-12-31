// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! TUI frame chrome, sidebar, modals, activity drawer, scrolling, and shared formatting helpers.

use super::*;

impl App {
    /// Bounding rectangle inside the main pane (`body.height - 2`) so elevated
    /// modals and their drop shadows stay strictly above Session activity and
    /// the footer.
    pub(super) fn modal_bounds(&self, area: Rect) -> Rect {
        let [_, _, body, _, _] = self.frame_rows(area);
        if body.height >= 4 {
            Rect::new(
                area.x,
                body.y.saturating_add(1),
                area.width,
                body.height.saturating_sub(2),
            )
            .intersection(area)
        } else if area.height >= 3 {
            Rect::new(
                area.x,
                area.y.saturating_add(1),
                area.width,
                area.height.saturating_sub(2),
            )
            .intersection(area)
        } else {
            area
        }
    }

    pub(super) fn more_actions_rect(area: Rect) -> Rect {
        let width = area
            .width
            .saturating_sub(4)
            .min(100)
            .max(20.min(area.width));
        let height = area.height.clamp(1, 24);
        Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        )
    }

    pub(super) fn draw_more_actions(&self, f: &mut Frame, query: &str, selected: usize) {
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        let bounds = self.modal_bounds(f.area());
        let rect = Self::more_actions_rect(bounds);
        self.overlay_rect.set(Some(rect));
        dim_backdrop(f, rect);
        f.render_widget(Clear, rect);
        let theme = th();
        let matches = actions::matching(query);
        let total_actions = actions::ACTIONS.len();
        let close_rect = Self::corner_close_rect(rect);
        let close_style = if close_rect.is_some_and(|r| self.is_hovered(r)) {
            button_hover_style()
        } else {
            Style::new().fg(theme.accent)
        };
        let mut block = Block::bordered()
            .border_type(theme.border_type())
            .title(format!(
                " More actions ({} / {}) ",
                matches.len(),
                total_actions
            ))
            .title_top(Line::from(Span::styled(" [×] ", close_style)).right_aligned())
            .padding(ratatui::widgets::Padding::horizontal(1))
            .border_style(theme.active_border_style())
            .shadow(theme.modal_shadow());
        if theme.uses_surface_elevation() {
            block = block.style(theme.card_surface_style());
        }
        let inner = block.inner(rect);
        f.render_widget(block, rect);
        if let Some(cr) = close_rect {
            self.hit(cr, Click::DialogKey(KeyCode::Esc));
        }
        let clamped_sel = selected.min(matches.len().saturating_sub(1));
        let selected_desc = matches.get(clamped_sel).map(|a| a.description);
        let avail_body = inner.height.saturating_sub(3);
        let desc_rows = if let Some(desc_text) = selected_desc {
            let needed = u16::try_from(
                Paragraph::new(desc_text)
                    .wrap(Wrap { trim: true })
                    .line_count(inner.width.max(1)),
            )
            .unwrap_or(u16::MAX)
            .max(1);
            let min_list = u16::try_from(matches.len())
                .unwrap_or(3)
                .clamp(1, 3)
                .min(avail_body.saturating_sub(1).max(1));
            let max_desc = avail_body.saturating_sub(min_list);
            if matches.len() <= 3 {
                // Lend unused list rows to the description preview so single
                // or few-match destructive actions display in full.
                let desired = if inner.height >= 11 && needed.saturating_add(1) <= max_desc {
                    needed.saturating_add(1)
                } else {
                    needed
                };
                desired.min(max_desc)
            } else {
                let base = if inner.height >= 11 { 4 } else { 2 };
                needed.max(base).min(max_desc)
            }
        } else {
            0
        };
        let rows = Layout::vertical([
            Constraint::Length(2.min(inner.height)),
            Constraint::Min(1),
            Constraint::Length(desc_rows),
            Constraint::Length(1),
        ])
        .split(inner);

        // Search input row rendered with cursor-aware horizontal scrolling TextInput.
        let prefix = "Search: ";
        let prefix_w = u16::try_from(Line::raw(prefix).width()).unwrap_or(8);
        let field_w = usize::from(rows[0].width.saturating_sub(prefix_w)).max(1);
        let mut cursor = self.more_actions_cursor.get();
        let rendered = cursor.render_line(
            query,
            false,
            field_w,
            theme.card_surface_style(),
            Style::new().fg(theme.accent),
        );
        self.more_actions_cursor.set(cursor);
        let mut search_spans = vec![Span::raw(prefix)];
        search_spans.extend(rendered.line.spans);
        let search_lines = vec![
            Line::from(search_spans),
            clip_line(
                Line::styled(
                    "Type to filter · ↑↓ navigate · Enter open",
                    theme.muted_style(),
                ),
                usize::from(rows[0].width),
            ),
        ];
        f.render_widget(Paragraph::new(search_lines), rows[0]);
        if rows[0].height > 0 && rows[0].width > prefix_w {
            let field_rect = Rect::new(
                rows[0].x.saturating_add(prefix_w),
                rows[0].y,
                rows[0].width.saturating_sub(prefix_w),
                1,
            );
            self.hit(
                field_rect,
                Click::TextField {
                    kind: TextFieldKind::MoreActions,
                    origin_x: field_rect.x,
                    scroll_cols: rendered.scroll_cols,
                    painted_caret_col: Some(rendered.caret_col),
                },
            );
        }

        let [close, open] =
            Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                .areas(rows[3]);
        let button_count = if matches.is_empty() { 1 } else { 2 };
        for (idx, (cell, label, key)) in [
            (close, "[Esc] Close", KeyCode::Esc),
            (open, "[Enter] Open", KeyCode::Enter),
        ]
        .into_iter()
        .enumerate()
        {
            if key == KeyCode::Enter && matches.is_empty() {
                continue;
            }
            let button_w = u16::try_from(Line::raw(label).width()).unwrap_or(u16::MAX);
            let button = Rect::new(cell.x, cell.y, cell.width.min(button_w), cell.height);
            let style = if self.is_hovered(button) {
                button_hover_style()
            } else {
                dialog_button_style(idx, button_count)
            };
            f.render_widget(Paragraph::new(label).style(style), button);
            self.hit(button, Click::DialogKey(key));
        }
        let page_h = usize::from(rows[1].height).max(1);
        self.more_actions_page_h.set(page_h);
        if matches.is_empty() {
            self.more_actions_desc_max.set(0);
            self.more_actions_desc_scroll.set(0);
            f.render_widget(
                Paragraph::new("No matching actions. Backspace to change the search."),
                rows[1],
            );
            return;
        }
        let max_off = matches.len().saturating_sub(page_h);
        let show_scrollbar = max_off > 0 && rows[1].width > 5 && rows[1].height >= 2;
        let list_area = if show_scrollbar {
            Rect::new(
                rows[1].x,
                rows[1].y,
                rows[1].width.saturating_sub(2),
                rows[1].height,
            )
        } else {
            rows[1]
        };
        let mut offset = self.more_actions_scroll.get().min(max_off);
        if clamped_sel < offset {
            offset = clamped_sel;
        } else if clamped_sel >= offset.saturating_add(page_h) {
            offset = clamped_sel.saturating_add(1).saturating_sub(page_h);
        }
        offset = offset.min(max_off);
        self.more_actions_scroll.set(offset);

        let mut hovered_row = None;
        for (row, index) in (offset..matches.len()).take(page_h).enumerate() {
            let row_rect = Rect::new(list_area.x, list_area.y + row as u16, list_area.width, 1);
            if index != clamped_sel && self.is_hovered(row_rect) {
                hovered_row = Some(index);
            }
            self.hit(row_rect, Click::ActionRow(index));
        }
        let items: Vec<_> = matches
            .iter()
            .enumerate()
            .map(|(i, a)| {
                if hovered_row == Some(i) {
                    ListItem::new(Span::styled(a.label, hover_style()))
                } else {
                    ListItem::new(a.label)
                }
            })
            .collect();
        let mut state = ListState::default().with_selected(Some(clamped_sel));
        *state.offset_mut() = offset;
        f.render_stateful_widget(
            List::new(items)
                .highlight_style(list_selection_style())
                .highlight_symbol(if theme.uses_surface_elevation() {
                    "▎ "
                } else {
                    "› "
                }),
            list_area,
            &mut state,
        );
        if show_scrollbar {
            let track = Rect::new(
                rows[1].right().saturating_sub(1),
                rows[1].y,
                1,
                rows[1].height,
            );
            let mut sb_state = ScrollbarState::new(max_off.saturating_add(1)).position(offset);
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█")
                .thumb_style(Style::new().fg(theme.accent))
                .track_style(theme.muted_style());
            f.render_stateful_widget(bar, track, &mut sb_state);
            self.register_drag(
                track,
                DragTarget::ModalScrollbar {
                    kind: ScrollbarKind::MoreActions,
                    track,
                    max: max_off,
                },
            );
            let h = track.height;
            for r in 0..h {
                let target = if h <= 1 {
                    0
                } else {
                    (usize::from(r).saturating_mul(max_off)) / usize::from(h - 1)
                };
                self.hit(
                    Rect::new(track.x, track.y + r, 1, 1),
                    Click::ScrollMoreActions(target),
                );
            }
        }
        if let Some(action) = matches.get(clamped_sel) {
            let desc_area = rows[2];
            self.more_actions_desc_rect.set(desc_area);
            if desc_area.height > 0 && desc_area.width > 0 {
                let raw_para = Paragraph::new(action.description).wrap(Wrap { trim: true });
                let raw_lines = u16::try_from(raw_para.line_count(desc_area.width))
                    .unwrap_or(u16::MAX)
                    .max(1);
                let use_leading_gap =
                    desc_area.height >= 4 && raw_lines.saturating_add(1) <= desc_area.height;
                if use_leading_gap {
                    self.more_actions_desc_max.set(0);
                    self.more_actions_desc_scroll.set(0);
                    f.render_widget(
                        Paragraph::new(format!("\n{}", action.description))
                            .wrap(Wrap { trim: true }),
                        desc_area,
                    );
                } else if raw_lines <= desc_area.height {
                    self.more_actions_desc_max.set(0);
                    self.more_actions_desc_scroll.set(0);
                    f.render_widget(raw_para, desc_area);
                } else if desc_area.height >= 2 {
                    let text_h = desc_area.height.saturating_sub(1);
                    let max_scroll = raw_lines.saturating_sub(text_h);
                    self.more_actions_desc_max.set(max_scroll);
                    let dscroll = self.more_actions_desc_scroll.get().min(max_scroll);
                    self.more_actions_desc_scroll.set(dscroll);
                    let text_rect = Rect::new(desc_area.x, desc_area.y, desc_area.width, text_h);
                    let cue_rect = Rect::new(
                        desc_area.x,
                        desc_area.y.saturating_add(text_h),
                        desc_area.width,
                        1,
                    );
                    f.render_widget(raw_para.scroll((dscroll, 0)), text_rect);
                    let cue = if dscroll < max_scroll {
                        "… more (Alt+↓ scroll)"
                    } else {
                        "▲ end of description (Alt+↑ up)"
                    };
                    let cue_style = if dscroll < max_scroll {
                        Style::new().fg(theme.accent)
                    } else {
                        theme.muted_style()
                    };
                    f.render_widget(
                        Paragraph::new(clip_line(
                            Line::styled(cue, cue_style),
                            usize::from(cue_rect.width),
                        )),
                        cue_rect,
                    );
                } else {
                    let max_scroll = raw_lines.saturating_sub(1);
                    self.more_actions_desc_max.set(max_scroll);
                    let dscroll = self.more_actions_desc_scroll.get().min(max_scroll);
                    self.more_actions_desc_scroll.set(dscroll);
                    f.render_widget(raw_para.scroll((dscroll, 0)), desc_area);
                }
            }
        } else {
            self.more_actions_desc_rect.set(Rect::default());
            self.more_actions_desc_max.set(0);
            self.more_actions_desc_scroll.set(0);
        }
    }

    pub(super) fn sections_rect(area: Rect) -> Rect {
        let width = area.width.saturating_sub(4).min(48).max(20.min(area.width));
        let height = area.height.clamp(1, 16);
        Rect::new(
            area.x + area.width.saturating_sub(width) / 2,
            area.y + area.height.saturating_sub(height) / 2,
            width,
            height,
        )
    }

    pub(super) fn draw_sections(&self, f: &mut Frame, selected: usize) {
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        let bounds = self.modal_bounds(f.area());
        let rect = Self::sections_rect(bounds);
        self.overlay_rect.set(Some(rect));
        dim_backdrop(f, rect);
        f.render_widget(Clear, rect);
        let theme = th();
        let close_rect = Self::corner_close_rect(rect);
        let close_style = if close_rect.is_some_and(|r| self.is_hovered(r)) {
            button_hover_style()
        } else {
            Style::new().fg(theme.accent)
        };
        let mut block = Block::bordered()
            .border_type(theme.border_type())
            .title(" Choose section ")
            .title_top(Line::from(Span::styled(" [×] ", close_style)).right_aligned())
            .padding(ratatui::widgets::Padding::horizontal(1))
            .border_style(theme.active_border_style())
            .shadow(theme.modal_shadow());
        if theme.uses_surface_elevation() {
            block = block.style(theme.card_surface_style());
        }
        let inner = block.inner(rect);
        f.render_widget(block, rect);
        if let Some(cr) = close_rect {
            self.hit(cr, Click::DialogKey(KeyCode::Esc));
        }
        let [list, controls] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);
        let format_row = |&screen: &usize| {
            let mark = if screen == self.screen { "●" } else { " " };
            let digit = section_digit(screen)
                .map(|d| format!("{d}  "))
                .unwrap_or_else(|| "   ".into());
            format!("{mark} {digit}{}", self.screen_title(screen))
        };
        let items = self
            .visible
            .iter()
            .map(|s| ListItem::new(format_row(s)))
            .collect::<Vec<_>>();
        let mut state = ListState::default().with_selected(Some(selected));
        let sel_sym = if theme.uses_surface_elevation() {
            "▎ "
        } else {
            "› "
        };
        f.render_stateful_widget(
            List::new(items)
                .highlight_style(list_selection_style())
                .highlight_symbol(sel_sym),
            list,
            &mut state,
        );
        let offset = state.offset();
        let mut hovered_row = None;
        for (row, index) in (offset..self.visible.len())
            .take(list.height as usize)
            .enumerate()
        {
            let row_rect = Rect::new(list.x, list.y + row as u16, list.width, 1);
            if index != selected && self.is_hovered(row_rect) {
                hovered_row = Some(index);
            }
            self.hit(row_rect, Click::SectionRow(index));
        }
        if let Some(hov) = hovered_row {
            let items = self
                .visible
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let text = format_row(s);
                    if i == hov {
                        ListItem::new(Span::styled(text, hover_style()))
                    } else {
                        ListItem::new(text)
                    }
                })
                .collect::<Vec<_>>();
            let mut state2 = ListState::default().with_selected(Some(selected));
            *state2.offset_mut() = offset;
            f.render_stateful_widget(
                List::new(items)
                    .highlight_style(list_selection_style())
                    .highlight_symbol(sel_sym),
                list,
                &mut state2,
            );
        }
        let [close, open] =
            Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                .areas(controls);
        for (idx, (cell, label, key)) in [
            (close, "[Esc] Close", KeyCode::Esc),
            (open, "[Enter] Open", KeyCode::Enter),
        ]
        .into_iter()
        .enumerate()
        {
            let button_w = u16::try_from(Line::raw(label).width()).unwrap_or(u16::MAX);
            let button = Rect::new(cell.x, cell.y, cell.width.min(button_w), cell.height);
            let style = if self.is_hovered(button) {
                button_hover_style()
            } else {
                dialog_button_style(idx, 2)
            };
            f.render_widget(Paragraph::new(label).style(style), button);
            self.hit(button, Click::DialogKey(key));
        }
    }

    pub(super) fn frame_rows(&self, area: Rect) -> [Rect; 5] {
        let expanded = self.activity_open || self.act_scroll > 0 || self.daemon_task_running();
        if expanded {
            tui_rows_with_activity(area, ACTIVITY_EXPANDED_ROWS)
        } else if self.show_activity_strip() {
            tui_rows(area)
        } else {
            tui_rows_with_activity(area, 0)
        }
    }

    /// Render only the resize notice below the supported terminal size.
    pub(super) fn draw_window(&self, f: &mut Frame) {
        let area = f.area();
        self.window_area.set(Some(area));
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        if window_fits(area) {
            self.draw(f);
            return;
        }
        f.render_widget(Clear, area);
        let mut lines = vec![
            Line::styled("Window too small", Style::new().fg(th().warn).bold()),
            Line::raw(""),
            Line::raw(format!("Minimum: {MIN_WINDOW_COLS} × {MIN_WINDOW_ROWS}")),
            Line::raw(format!("Current: {} × {}", area.width, area.height)),
            Line::raw(""),
            Line::raw("Enlarge the terminal to continue."),
        ];
        if self.enroll.is_some() {
            lines.push(Line::raw("Esc: request enrollment cancellation"));
        }
        lines.push(Line::raw(if self.daemon_task_running() {
            "q: exit (current task keeps running)"
        } else {
            "q: exit"
        }));
        let notice = Paragraph::new(lines).centered().wrap(Wrap { trim: false });
        let rows = notice.line_count(area.width).min(usize::from(u16::MAX)) as u16;
        let offset = area.height.saturating_sub(rows) / 2;
        f.render_widget(
            notice,
            Rect::new(
                area.x,
                area.y.saturating_add(offset),
                area.width,
                area.height.saturating_sub(offset),
            ),
        );
        if th().linux_console {
            sanitize_linux_console_buffer(f);
        }
    }

    pub(super) fn draw(&self, f: &mut Frame) {
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        self.drag_thumbs.borrow_mut().clear();
        self.setting_row_hits.borrow_mut().clear();
        self.page_row_hits.borrow_mut().clear();
        self.overlay_rect.set(None);
        // Clear inspector hit geometry every frame so shrinking out of a wide
        // split never leaves stale inspector bounds intercepting page scroll.
        self.inspector_view.set((usize::MAX, Rect::default(), 0, 0));
        self.inspector_pane_rect.set((usize::MAX, Rect::default()));

        let top = self.top_layer();
        if !matches!(
            top,
            TopLayer::Error
                | TopLayer::Input
                | TopLayer::Confirm
                | TopLayer::SessionMerge
                | TopLayer::EnrollMerge
                | TopLayer::Help
                | TopLayer::LiveOverlay
        ) {
            self.clear_dialog_scroll_layer();
        }

        self.draw_layers(f, top);
        self.record_painted_scrollbar_thumbs(f);
        if th().linux_console {
            sanitize_linux_console_buffer(f);
        }
    }

    fn draw_layers(&self, f: &mut Frame, top: TopLayer) {
        if top == TopLayer::ActivityHistory {
            self.draw_activity_history(f);
            return;
        }
        let [header, hint, body, activity, footer] = self.frame_rows(f.area());
        self.draw_header(f, header);
        self.draw_hint(f, hint);
        // Redesign: the body splits into a settings-app sidebar and the content
        // pane on a roomy terminal, collapsing to full-width content below
        // SIDEBAR_MIN_COLS (login greeters / TTYs / SSH at 80). Arrows/Tab and
        // sidebar clicks both drive `self.screen`; `body_split` is shared with
        // `on_click` so a click lands on exactly the row the eye sees.
        let main_pane = if self.is_first_run() {
            // A not-yet-enrolled user gets a focused front door: one screen, one
            // action, no 12-item sidebar to parse. Tab or [v] leaves it.
            self.draw_firstrun(f, body);
            body
        } else {
            let (sidebar, content) = self.body_split(body);
            if let Some(sb) = sidebar {
                self.draw_sidebar(f, sb);
            }
            // `draw_content` already frames each screen in its own titled card,
            // so the content pane needs no extra border here.
            self.draw_content(f, content);
            content
        };
        if activity.height > 0 {
            self.draw_activity(f, activity);
        }
        self.draw_footer(f, footer);
        // Paint ONLY the single resolved top layer so blocking confirmations
        // always render last and retain exclusive hit-map and scroll ownership.
        match top {
            TopLayer::Page => self.draw_toast(f, main_pane),
            TopLayer::Error => {
                if let Some(err) = &self.error {
                    self.error_modal(f, err);
                }
            }
            TopLayer::Input => {
                if let Some((prompt, buf, pending)) = &self.input {
                    let prompt =
                        self.webcam_setup_copy(matches!(pending, Pending::EnrollName), prompt);
                    self.draw_input_modal(
                        f,
                        &prompt,
                        buf,
                        pending.masked(),
                        matches!(pending, Pending::EnrollName),
                    );
                }
            }
            TopLayer::Confirm => {
                if let Some((what, verb, act)) = &self.confirm {
                    // Question in the body so a long target name isn't clipped by the
                    // single-line border title.
                    let face_setup = match act {
                        ConfirmAct::Sus(
                            Suspend::LoginEnable
                            | Suspend::LoginEnableSudo
                            | Suspend::LoginEnablePolkit,
                        ) => true,
                        ConfirmAct::Sus(Suspend::MoreAction(invocation)) => matches!(
                            invocation.action.args,
                            ["enroll"]
                                | ["enroll", "--reset"]
                                | ["login", "enable", "--with-sudo", "--with-polkit", "--apply"]
                        ),
                        _ => false,
                    };
                    let what = self.webcam_setup_copy(face_setup, what);
                    let body = match self.confirm_target_scope_line(act) {
                        Some(scope) if !what.contains(&scope) => format!("{scope}\n\n{what}"),
                        _ => what.into_owned(),
                    };
                    self.modal(
                        f,
                        "Confirm",
                        &body,
                        &[
                            ("[Esc] Cancel", KeyCode::Esc),
                            (&format!("[y] {verb}"), KeyCode::Char('y')),
                        ],
                    );
                }
            }
            TopLayer::SessionMerge => {
                if let Some(prompt) = self.enroll.as_ref().and_then(|e| e.session_merge.as_ref()) {
                    self.modal(
                        f,
                        "Already enrolled",
                        &format!(
                            "This capture matches '{}'. Improve Recognition for this person?\n\nNo scans have been saved. Continue with up to {} more scans, then save the completed capture.",
                            prompt.profile, prompt.remaining
                        ),
                        &[
                            ("[Esc] Cancel", KeyCode::Esc),
                            ("[y] Continue", KeyCode::Char('y')),
                        ],
                    );
                }
            }
            TopLayer::EnrollMerge => {
                if let Some(mc) = &self.enroll_merge {
                    // Keep the message in the wrapping body, not the border title (which
                    // is a single line clamped to the box width and would truncate).
                    let body = format!(
                        "This capture matches '{}' on this account. Improve Recognition for this person instead of creating another profile?\n\nOne scan has been added; [y] keeps it and captures up to {} more. [n]/Esc cancels and removes that scan.",
                        mc.profile, mc.remaining
                    );
                    self.modal(
                        f,
                        "Already enrolled",
                        &body,
                        &[
                            ("[Esc] Cancel", KeyCode::Esc),
                            ("[y] add scans", KeyCode::Char('y')),
                        ],
                    );
                }
            }
            TopLayer::Sections => {
                if let Some(selected) = self.sections {
                    self.draw_sections(f, selected);
                }
            }
            TopLayer::Help => {
                self.modal(
                    f,
                    "Keyboard and mouse",
                    &self.help_body(),
                    &[("[Esc] Close", KeyCode::Esc)],
                );
            }
            TopLayer::LiveOverlay => {
                self.modal(
                    f,
                    "Current observations",
                    &self.live_details(),
                    &[("[Esc / F4] Close", KeyCode::Esc)],
                );
            }
            TopLayer::MoreActions => {
                if let Some((query, selected)) = &self.more_actions {
                    self.draw_more_actions(f, query, *selected);
                }
            }
            TopLayer::Palette => self.draw_command_palette(f),
            TopLayer::ContextMenu => self.draw_context_menu(f),
            TopLayer::PageContextMenu => self.draw_page_context_menu(f),
            TopLayer::DoctorSheet => self.draw_doctor_sheet(f),
            TopLayer::CameraDiagSheet => self.draw_camera_diag_sheet(f),
            TopLayer::SupportReportSheet => self.draw_support_report_sheet(f),
            TopLayer::LogsDrawer => self.draw_logs_drawer(f),
            TopLayer::AuthTestSheet => self.draw_auth_test_sheet(f),
            TopLayer::ActivityHistory => {}
        }
    }

    /// Compact affected-target scope line shown inside confirmation modal bodies
    /// (`R2-TUI-UX-001`): names the configured pair, proposed pair, full account,
    /// or `This computer` without secrets, raw `/dev/video*` paths, or scores.
    pub(super) fn confirm_target_scope_line(&self, act: &ConfirmAct) -> Option<String> {
        let pair_name_for = |rgb: &str, ir: &str| -> String {
            self.pairs
                .iter()
                .find(|p| p.rgb == rgb && p.ir == ir)
                .map(Self::camera_pair_safe_scope_name)
                .unwrap_or_else(|| "selected camera pair".into())
        };
        match act {
            ConfirmAct::Quit => None,
            ConfirmAct::CameraQualification
            | ConfirmAct::CameraDiagnostics
            | ConfirmAct::InspectV4l2 => Some(
                self.configured_pair_confirmation
                    .as_ref()
                    .map(|snap| snap.scope_label.clone())
                    .unwrap_or_else(|| self.configured_pair_scope_label()),
            ),
            ConfirmAct::ImproveProfile { .. }
            | ConfirmAct::TestRecognition
            | ConfirmAct::AuthTest => Some(format!("Account: {}", printable(&self.user))),
            ConfirmAct::SupportReport => Some("Target: This computer (read-only report)".into()),
            ConfirmAct::Daemon(req) => match req {
                Request::DeleteProfile { user, .. }
                | Request::DeleteScan { user, .. }
                | Request::RemoveCameraGroup { user, .. }
                | Request::RefreshScan { user, .. }
                | Request::RecoveryForget { user, .. } => {
                    Some(format!("Account: {}", printable(user)))
                }
                Request::BackendProfileMutation { mutation, .. } => {
                    Some(format!("Account: {}", printable(mutation.user())))
                }
                _ => Some("Target: This computer".into()),
            },
            ConfirmAct::Sus(sus) => match sus {
                Suspend::CameraTune | Suspend::IrSetup => Some(
                    self.configured_pair_confirmation
                        .as_ref()
                        .map(|snap| snap.scope_label.clone())
                        .unwrap_or_else(|| self.configured_pair_scope_label()),
                ),
                Suspend::SetCameras(rgb, ir, _) => Some(format!(
                    "Target: This computer | Proposed pair: {}",
                    pair_name_for(rgb, ir)
                )),
                Suspend::EnrollAddCamera { choice, profile } => Some(match profile {
                    Some(name) => format!(
                        "Account: {} | Profile: {} | Proposed pair: {}",
                        printable(&self.user),
                        printable(name),
                        pair_name_for(&choice.rgb, &choice.ir)
                    ),
                    None => format!(
                        "Account: {} | Proposed pair: {}",
                        printable(&self.user),
                        pair_name_for(&choice.rgb, &choice.ir)
                    ),
                }),
                Suspend::FingerprintAdd
                | Suspend::FingerprintVerify
                | Suspend::FingerprintReset
                | Suspend::Diag => Some(format!("Account: {}", printable(&self.user))),
                Suspend::DoctorAsRoot => Some(format!(
                    "Target: This computer | Account: {}",
                    printable(&self.user)
                )),
                Suspend::MoreAction(inv) => {
                    if inv.action.per_user {
                        Some(format!("Account: {}", printable(&self.user)))
                    } else {
                        Some("Target: This computer".into())
                    }
                }
                Suspend::TraceRecord
                | Suspend::LoginStatus
                | Suspend::LoginEnable
                | Suspend::RestartDaemon
                | Suspend::RestartDaemonOnly
                | Suspend::RestartFprintd
                | Suspend::SelinuxLoad
                | Suspend::Logs
                | Suspend::Uninstall
                | Suspend::BitwardenSetup
                | Suspend::LoginEnableSudo
                | Suspend::LoginEnablePolkit
                | Suspend::LoginDisable
                | Suspend::LoginReconcile
                | Suspend::LogsDebug(_)
                | Suspend::FingerprintEnable
                | Suspend::FingerprintDisable
                | Suspend::Update
                | Suspend::PcrlockMakePolicy
                | Suspend::Biopolicy(_)
                | Suspend::PrivilegedConsent(_)
                | Suspend::FaceSensorPolicy(_)
                | Suspend::BackendSwitch(_)
                | Suspend::SelfTestLiveness
                | Suspend::ConfigSet { .. }
                | Suspend::ConfigReset { .. } => Some("Target: This computer".into()),
            },
        }
    }

    /// Capture the exact painted thumb interval `(track, start_rel, len)` from
    /// the rendered buffer for every registered vertical scrollbar track.
    fn record_painted_scrollbar_thumbs(&self, f: &mut Frame) {
        let buf = f.buffer_mut();
        let area = buf.area;
        let regions = self.drag_regions.borrow();
        let mut thumbs = self.drag_thumbs.borrow_mut();
        for &(_, target) in regions.iter() {
            let (DragTarget::PageScrollbar { track, .. }
            | DragTarget::ModalScrollbar { track, .. }) = target
            else {
                continue;
            };
            if track.width == 0 || track.height == 0 || track.x < area.x || track.x >= area.right()
            {
                continue;
            }
            let mut first: Option<usize> = None;
            let mut len = 0usize;
            for rel in 0..usize::from(track.height) {
                let y = track.y.saturating_add(rel as u16);
                if y < area.y || y >= area.bottom() {
                    break;
                }
                if buf[(track.x, y)].symbol() == "█" {
                    if first.is_none() {
                        first = Some(rel);
                    }
                    len += 1;
                } else if first.is_some() {
                    break;
                }
            }
            if let Some(start_rel) = first {
                thumbs.push((track, start_rel, len.max(1)));
            }
        }
    }

    /// Elevated floating modal for single-line text and masked passphrase entry
    /// using cursor-aware horizontal-scrolling `TextInput`.
    pub(super) fn draw_input_modal(
        &self,
        f: &mut Frame,
        prompt: &str,
        buf: &str,
        masked: bool,
        is_enroll_wizard: bool,
    ) {
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        let bounds = self.modal_bounds(f.area());
        let w = bounds.width.saturating_sub(4).clamp(1, 70);
        let inner_w = w.saturating_sub(4).max(1);
        let prompt_lines = Paragraph::new(prompt)
            .wrap(Wrap { trim: true })
            .line_count(inner_w)
            .min(usize::from(u16::MAX)) as u16;
        let show_lock_hint = self.dialog_lock_hint;
        // Prompt + blank spacer + 1 input row + optional lock hint + 1 button row + 2 borders.
        let desired_h = prompt_lines
            .saturating_add(4)
            .saturating_add(u16::from(show_lock_hint))
            .saturating_add(u16::from(is_enroll_wizard))
            .saturating_add(2);
        let h = desired_h.min(bounds.height.max(1));
        let rect = Rect::new(
            bounds.x + bounds.width.saturating_sub(w) / 2,
            bounds.y + bounds.height.saturating_sub(h) / 2,
            w,
            h,
        );
        self.overlay_rect.set(Some(rect));
        dim_backdrop(f, rect);
        f.render_widget(Clear, rect);
        let theme = th();
        let modal_title = if is_enroll_wizard {
            " Enroll Face "
        } else {
            " Input "
        };
        let mut blk = Block::bordered()
            .title(modal_title)
            .border_type(theme.border_type())
            .border_style(theme.active_border_style())
            .padding(ratatui::widgets::Padding::horizontal(1))
            .shadow(theme.modal_shadow());
        if theme.uses_surface_elevation() {
            blk = blk.style(theme.card_surface_style());
        }
        let inner = blk.inner(rect);
        f.render_widget(blk, rect);
        if inner.width == 0 || inner.height == 0 {
            return;
        }
        // Only show the 1-line wizard stepper when vertical slack remains so
        // 80x24 webcam disclosure copy is never crowded out.
        let show_stepper = is_enroll_wizard
            && inner.height
                >= prompt_lines
                    .saturating_add(4)
                    .saturating_add(u16::from(show_lock_hint));
        let inner = if show_stepper {
            widgets::render_wizard_header(f, inner, widgets::ENROLL_WIZARD_STEPS, 0)
        } else {
            inner
        };
        let [prompt_area, _gap, input_area, hint_area, button_area] = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(u16::from(inner.height >= 4)),
            Constraint::Length(1),
            Constraint::Length(u16::from(show_lock_hint)),
            Constraint::Length(1),
        ])
        .areas(inner);
        let max_scroll = prompt_lines.saturating_sub(prompt_area.height);
        self.sync_dialog_scroll_layer(TopLayer::Input);
        self.dialog_view.set((rect, max_scroll));
        let scroll = self.dialog_scroll.get().min(max_scroll);
        self.dialog_scroll.set(scroll);
        f.render_widget(
            Paragraph::new(prompt)
                .style(theme.card_surface_style())
                .wrap(Wrap { trim: true })
                .scroll((scroll, 0)),
            prompt_area,
        );
        if max_scroll > 0 {
            self.draw_vertical_scrollbar(
                f,
                rect,
                scroll,
                max_scroll,
                ScrollbarKind::Dialog,
                Click::ScrollDialog,
            );
        }
        let hide_chars = masked && !self.input_reveal;
        let mut cursor = self.input_cursor.get();
        let rendered = cursor.render_line(
            buf,
            hide_chars,
            usize::from(input_area.width).max(1),
            theme.card_surface_style(),
            Style::new().fg(theme.accent),
        );
        self.input_cursor.set(cursor);
        f.render_widget(Paragraph::new(rendered.line), input_area);
        self.hit(
            input_area,
            Click::TextField {
                kind: TextFieldKind::ModalInput,
                origin_x: input_area.x,
                scroll_cols: rendered.scroll_cols,
                painted_caret_col: Some(rendered.caret_col),
            },
        );
        if show_lock_hint && hint_area.height > 0 {
            f.render_widget(
                Paragraph::new("Choose a button or press Esc (background clicks locked)")
                    .style(Style::new().fg(theme.warn)),
                hint_area,
            );
        }
        let buttons: Vec<(&str, Click)> = if masked {
            vec![
                ("[Esc] Cancel", Click::DialogKey(KeyCode::Esc)),
                (
                    if self.input_reveal {
                        "[Tab] Hide"
                    } else {
                        "[Tab] Show"
                    },
                    Click::ToggleInputReveal,
                ),
                ("[Enter] Continue", Click::DialogKey(KeyCode::Enter)),
            ]
        } else {
            vec![
                ("[Esc] Cancel", Click::DialogKey(KeyCode::Esc)),
                ("[Enter] Continue", Click::DialogKey(KeyCode::Enter)),
            ]
        };
        let cells = Layout::horizontal(
            buttons
                .iter()
                .map(|_| Constraint::Ratio(1, buttons.len() as u32)),
        )
        .split(button_area);
        for (idx, ((label, click), cell)) in buttons.iter().zip(cells.iter()).enumerate() {
            let button_w = u16::try_from(Line::raw(*label).width()).unwrap_or(u16::MAX);
            let button = Rect::new(cell.x, cell.y, cell.width.min(button_w), cell.height);
            let style = if self.is_hovered(button) {
                button_hover_style()
            } else {
                dialog_button_style(idx, buttons.len())
            };
            f.render_widget(Paragraph::new(*label).style(style), button);
            self.hit(button, *click);
        }
    }

    /// Floating elevated context popover for Faces, Cameras, Diagnostics, and
    /// Login & Apps (right-click, `Shift+F10`, `Alt+Enter`, or `Menu`).
    pub(super) fn draw_page_context_menu(&self, f: &mut Frame) {
        let Some(menu) = &self.page_context_menu else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        let bounds = self.modal_bounds(f.area());
        let max_item_w = menu
            .items
            .iter()
            .map(|item| {
                let hint_w = item.shortcut_hint.map_or(0, |h| h.len() + 4);
                Line::raw(item.label.as_str()).width() + hint_w + 4
            })
            .max()
            .unwrap_or(24);
        let title_w = Line::raw(menu.title.as_str()).width() + 9;
        // Reserve Block::shadow extent (2 cols right, 1 row bottom) inside
        // modal_bounds so neither the popover nor its shadow ever crosses into
        // Session activity or the footer bar.
        let max_w = bounds.width.saturating_sub(2).max(1);
        let max_h = bounds.height.saturating_sub(1).max(3).min(bounds.height);
        let width = (max_item_w.max(title_w).clamp(24, 54) as u16).min(max_w);
        let height = (menu.items.len() as u16).saturating_add(2).min(max_h);
        if width < 6 || height < 3 {
            self.overlay_rect.set(Some(Rect::default()));
            return;
        }
        let max_x = bounds
            .right()
            .saturating_sub(width.saturating_add(2))
            .max(bounds.x);
        let max_y = bounds
            .bottom()
            .saturating_sub(height.saturating_add(1))
            .max(bounds.y);
        let x = menu.anchor_x.clamp(bounds.x, max_x);
        let y = menu.anchor_y.clamp(bounds.y, max_y);
        let rect = Rect::new(x, y, width, height);
        self.overlay_rect.set(Some(rect));
        f.render_widget(Clear, rect);
        let theme = th();
        let close_rect = Self::corner_close_rect(rect);
        let close_style = if close_rect.is_some_and(|r| self.is_hovered(r)) {
            button_hover_style()
        } else {
            theme.muted_style()
        };
        let title_budget =
            usize::from(width.saturating_sub(if close_rect.is_some() { 9 } else { 4 }));
        let mut blk = Block::bordered()
            .border_type(theme.border_type())
            .title(format!(" {} ", clip_columns(&menu.title, title_budget)))
            .border_style(theme.active_border_style())
            .shadow(theme.modal_shadow());
        if close_rect.is_some() {
            blk = blk.title_top(Line::from(Span::styled(" [×] ", close_style)).right_aligned());
        }
        if theme.uses_surface_elevation() {
            blk = blk.style(theme.card_surface_style());
        }
        let inner = blk.inner(rect);
        f.render_widget(blk, rect);
        if let Some(cr) = close_rect {
            self.hit(cr, Click::DialogKey(KeyCode::Esc));
        }
        let inner_w = usize::from(inner.width);
        for (idx, item) in menu
            .items
            .iter()
            .enumerate()
            .take(usize::from(inner.height))
        {
            let row_rect = Rect::new(inner.x, inner.y.saturating_add(idx as u16), inner.width, 1);
            let is_sel = idx == menu.selected;
            let style = if is_sel {
                list_selection_style()
            } else if self.is_hovered(row_rect) {
                hover_style()
            } else {
                theme.card_surface_style()
            };
            let hint_text = item
                .shortcut_hint
                .map(|h| format!("[{h}]"))
                .unwrap_or_default();
            let hint_w = Line::raw(&hint_text).width();
            let prefix = if is_sel { "▸ " } else { "  " };
            let label_budget = inner_w.saturating_sub(hint_w + 3);
            let label = fit_columns(&item.label, label_budget);
            let pad = inner_w
                .saturating_sub(Line::raw(prefix).width() + Line::raw(&label).width() + hint_w);
            let line = Line::from(vec![
                Span::styled(prefix, style),
                Span::styled(label, style),
                Span::styled(" ".repeat(pad), style),
                Span::styled(hint_text, if is_sel { style } else { theme.muted_style() }),
            ]);
            f.render_widget(Paragraph::new(clip_line(line, inner_w)), row_rect);
            self.hit(row_rect, Click::PageContextMenuItem(idx));
        }
    }

    /// A red, dismissible error banner centred on screen.
    pub(super) fn error_modal(&self, f: &mut Frame, msg: &str) {
        self.modal(f, "⚠ Problem", msg, &[("[Esc] Dismiss", KeyCode::Esc)]);
    }

    /// A brand-new user (face camera present, nothing enrolled yet, sitting on
    /// Welcome, no capture in flight) gets one focused screen with one action
    /// instead of the full sidebar. Tab moves off Welcome and restores the
    /// sidebar; `[v]` changes which technical sections Tab can reach.
    /// Fingerprint-only / no-camera hosts keep the classic Welcome, whose wording
    /// already adapts to their hardware.
    pub(super) fn is_first_run(&self) -> bool {
        self.enroll.is_none()
            && self.enrollment_result.is_none()
            && self.screen == SC_WELCOME
            && self.face_method_active()
            && self.enrolled_known() == Some(false)
    }

    /// The first-run front door: a single "scan your face" call to action, the
    /// three steps of what happens, and the reassurance that the password never
    /// stops working. Deliberately no sidebar — nothing to parse on run one.
    pub(super) fn draw_firstrun(&self, f: &mut Frame, area: Rect) {
        let raw_title = format!(
            " Set up face unlock · daemon {} · F4 details ",
            self.daemon_state_label()
        );
        let title = fit_border_title_with_f4(&raw_title, usize::from(area.width.saturating_sub(2)));
        let hpad = if area.width >= 50 { 2 } else { 1 };
        let block = Block::bordered()
            .title(title.clone())
            .title_bottom(if self.focused_action().is_some() {
                " PgUp/Dn read · F6 back "
            } else {
                " F6 controls · wheel to read "
            })
            .border_type(th().border_type())
            .border_style(self.focus_border_style())
            .padding(ratatui::widgets::Padding::new(
                hpad,
                hpad,
                u16::from(area.height >= 8),
                0,
            ));
        let inner = block.inner(area);
        f.render_widget(block, area);
        self.hit_border_text(area, &title, "F4 details", Click::Key(KeyCode::F(4)));
        let spacer = u16::from(inner.height >= 6);
        let [button_area, _, guidance] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(spacer),
            Constraint::Min(0),
        ])
        .areas(inner);
        // The only primary action stays visible even with a one-line guidance
        // viewport. Its hit region is the rendered button, not blank row space.
        let button_text = " [e] Scan my face ";
        let button_w = u16::try_from(Line::raw(button_text).width()).unwrap_or(u16::MAX);
        let button_area = Rect::new(
            button_area.x,
            button_area.y,
            button_area.width.min(button_w),
            button_area.height,
        );
        let hovered = !self.any_overlay_open() && self.is_hovered(button_area);
        let button = Line::from(Span::styled(button_text, th().btn_primary_style(hovered)));
        f.render_widget(Paragraph::new(button), button_area);
        self.hit(button_area, Click::Key(KeyCode::Char('e')));
        let camera = if self.caps.ir_pair {
            "Private, local enrollment with your RGB + infrared cameras."
        } else {
            "Private, local enrollment with your RGB camera."
        };
        let webcam_only = self.observed_webcam_only();
        let mut lines = vec![Line::raw(camera)];
        if webcam_only {
            lines.extend(WEBCAM_ONLY_NOTICE.lines().map(Line::raw));
        } else {
            lines.push(Line::raw(
                "Your password remains available during and after setup.",
            ));
        }
        lines.extend([
            Line::raw(""),
            Line::raw("1  Look at the camera"),
            Line::raw("2  Follow the cues"),
            Line::raw(if webcam_only {
                "3  Finish setup"
            } else {
                "3  Finish login setup"
            }),
            Line::raw(""),
            Line::raw("F3 chooses a section; Tab goes to the next section."),
            Line::raw("v shows or hides technical tools."),
        ]);
        self.draw_action_paragraph(f, guidance, lines, &[]);
    }

    /// The left navigation rail: the visible screens grouped Setup / System /
    /// Advanced, current screen marked with an accent bar. This renders the same
    /// `self.visible` / `self.screen` model the horizontal step-walk used, so
    /// Tab and the arrows keep working unchanged.
    /// The grouped rail as a flat row list. Shared by `draw_sidebar` (render)
    /// and `on_click` (hit-testing) so the two never drift.
    pub(super) fn sidebar_rows(&self) -> Vec<SidebarRow> {
        if !self.advanced {
            return self.visible.iter().copied().map(SidebarRow::Nav).collect();
        }
        let groups: [(&str, &[usize]); 3] = [
            (
                "Setup",
                &[
                    SC_WELCOME,
                    SC_PROFILES,
                    SC_FINGERPRINT,
                    SC_KEYRING,
                    SC_RECOVERY,
                    SC_PAM,
                ],
            ),
            ("System", &[SC_REPAIR, SC_CAMERAS]),
            ("Advanced", &[SC_CAMERA_CONTROLS, SC_SETTINGS]),
        ];
        let mut rows: Vec<SidebarRow> = Vec::new();
        for (name, members) in groups {
            let shown = members.iter().copied().filter(|s| self.visible.contains(s));
            let mut any = false;
            for s in shown {
                if !any {
                    if !rows.is_empty() {
                        rows.push(SidebarRow::Blank);
                    }
                    rows.push(SidebarRow::Group(name));
                    any = true;
                }
                rows.push(SidebarRow::Nav(s));
            }
        }
        rows
    }

    pub(super) fn sidebar_nav_label(&self, screen: usize) -> String {
        let label = self.screen_title(screen);
        if screen != SC_REPAIR {
            return label.to_string();
        }
        let mut issues = self
            .repair
            .iter()
            .filter(|c| c.sev == Sev::Fail || c.sev == Sev::Warn)
            .count();
        if !self.daemon_up && issues == 0 {
            issues = 1;
        }
        if issues == 0 {
            label.to_string()
        } else {
            format!("{label}  {issues}")
        }
    }

    pub(super) fn draw_sidebar(&self, f: &mut Frame, area: Rect) {
        let blk = Block::bordered()
            .border_type(th().border_type())
            .border_style(th().inactive_border_style());
        let inner = blk.inner(area);
        let offset = self.sidebar_offset(inner.height);
        let overlay_open = self.any_overlay_open();
        let hovered_idx = (!overlay_open)
            .then_some(self.pointer)
            .flatten()
            .filter(|&(col, row)| inner.contains((col, row).into()))
            .map(|(_, row)| usize::from(row.saturating_sub(inner.y)) + offset);
        let lines: Vec<Line> = self
            .sidebar_rows()
            .into_iter()
            .enumerate()
            .map(|(idx, r)| match r {
                SidebarRow::Blank => Line::raw(""),
                SidebarRow::Group(name) => Line::from(Span::styled(
                    format!(" {name}"),
                    th().muted_style().add_modifier(Modifier::BOLD),
                )),
                SidebarRow::Nav(s) if s == self.screen => {
                    let digit = section_digit(s)
                        .map(|d| format!(" {d} "))
                        .unwrap_or_else(|| " ".into());
                    Line::from(vec![
                        Span::styled("▎", Style::new().fg(th().accent)),
                        Span::styled(digit, th().muted_style()),
                        Span::styled(
                            self.sidebar_nav_label(s),
                            Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
                        ),
                    ])
                }
                SidebarRow::Nav(s) => {
                    let prefix = section_digit(s)
                        .map(|d| format!("  {d} "))
                        .unwrap_or_else(|| "  ".into());
                    let style = if hovered_idx == Some(idx) {
                        hover_style()
                    } else {
                        th().muted_style()
                    };
                    Line::from(Span::styled(
                        format!("{prefix}{}", self.sidebar_nav_label(s)),
                        style,
                    ))
                }
            })
            .collect();
        f.render_widget(
            Paragraph::new(lines).scroll((offset as u16, 0)).block(blk),
            area,
        );
    }

    pub(super) fn sidebar_offset(&self, height: u16) -> usize {
        let rows = self.sidebar_rows();
        let selected = rows
            .iter()
            .position(|row| matches!(row, SidebarRow::Nav(screen) if *screen == self.screen))
            .unwrap_or(0);
        selected
            .saturating_sub(usize::from(height.saturating_sub(1)))
            .min(rows.len().saturating_sub(usize::from(height)))
    }

    /// Split the body area into (optional sidebar, content). Shared by `draw`
    /// and `on_click`. Returns no sidebar on the first-run front door or a
    /// narrow terminal, where the content takes the whole body.
    pub(super) fn body_split(&self, body: Rect) -> (Option<Rect>, Rect) {
        if self.is_first_run() || body.width < SIDEBAR_MIN_COLS {
            return (None, body);
        }
        let [sidebar, content] =
            Layout::horizontal([Constraint::Length(22), Constraint::Min(20)]).areas(body);
        (Some(sidebar), content)
    }

    /// Record a clickable content region for this frame.
    pub(super) fn hit(&self, rect: Rect, c: Click) {
        self.click_targets.borrow_mut().push((rect, c));
    }

    /// Record a draggable scrollbar track or split divider for this frame.
    pub(super) fn register_drag(&self, rect: Rect, target: DragTarget) {
        self.drag_regions.borrow_mut().push((rect, target));
    }

    /// Record a row hitbox for right-click context menu targeting on Faces,
    /// Cameras, Diagnostics, and Login & Apps.
    pub(super) fn register_page_row_hit(&self, rect: Rect, hit: PageRowHit) {
        self.page_row_hits.borrow_mut().push((rect, hit));
    }

    /// Active pane border style: subtly dimmed when the terminal window loses
    /// focus (`Event::FocusLost`), preserving zero ANSI color escapes under
    /// `NO_COLOR=1` and avoiding `Modifier::DIM` on `TERM=linux` and `--high-contrast`.
    pub(super) fn focus_border_style(&self) -> Style {
        let theme = th();
        if self.window_focused {
            theme.active_border_style()
        } else if theme.high_contrast || theme.linux_console {
            Style::new()
        } else {
            Style::new().dim()
        }
    }

    /// Record a clickable region on a block's top border where `needle` appears
    /// inside `title` (one column past the left corner).
    pub(super) fn hit_border_text(&self, area: Rect, title: &str, needle: &str, click: Click) {
        if area.height == 0 || area.width < 3 {
            return;
        }
        let Some(index) = title.find(needle) else {
            return;
        };
        let left = u16::try_from(Line::raw(&title[..index]).width()).unwrap_or(u16::MAX);
        let width = u16::try_from(Line::raw(needle).width()).unwrap_or(u16::MAX);
        let max_x = area.right().saturating_sub(1);
        let x = area.x.saturating_add(1).saturating_add(left);
        if x >= max_x {
            return;
        }
        let rect = Rect::new(x, area.y, width.min(max_x.saturating_sub(x)), 1);
        if !rect.is_empty() {
            self.hit(rect, click);
        }
    }

    pub(super) fn live_overlay_visible(&self) -> bool {
        self.show_live
            && !self.blocking_modal_open()
            && !self.show_help
            && self.sections.is_none()
            && self.more_actions.is_none()
    }

    pub(super) fn dialog_open(&self) -> bool {
        self.error.is_some()
            || self.input.is_some()
            || self.confirm.is_some()
            || self.enroll_merge.is_some()
            || self.show_help
            || self.show_live
            || self
                .enroll
                .as_ref()
                .is_some_and(|e| e.session_merge.is_some())
    }

    pub(super) fn enrollment_result_is_exposed(&self) -> bool {
        self.enroll.is_none() && !self.any_overlay_open()
    }

    pub(super) fn draw_header(&self, f: &mut Frame, area: Rect) {
        // Slim one-line title bar. On a wide terminal the sidebar shows position;
        // on a narrow terminal a compact N/M location keeps orientation when the
        // managed account name also fits cleanly.
        let theme = th();
        let build_title = |include_step: bool| {
            let mut spans = vec![
                Span::styled(" irlume ", theme.chrome_pill_style()),
                Span::raw("  "),
            ];
            if include_step {
                spans.push(Span::styled(
                    format!(
                        "{}/{} · ",
                        self.visible
                            .iter()
                            .position(|&s| s == self.screen)
                            .map_or(1, |p| p + 1),
                        self.visible.len()
                    ),
                    theme.muted_style(),
                ));
            }
            spans.push(Span::styled(
                self.screen_title(self.screen),
                Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
            ));
            Line::from(spans)
        };
        let overlay_open = self.any_overlay_open();
        // Give the page title, managed account, mode toggle pill, and Exit
        // separate rectangles so nothing overwrites on compact terminals.
        let exit_span = Span::styled(" ✕ Exit (q) ", theme.chrome_pill_style());
        let exit_width = (exit_span.width() as u16).min(area.width);
        let exit = Rect::new(
            area.right().saturating_sub(exit_width),
            area.y,
            exit_width,
            area.height,
        );
        let avail = exit.x.saturating_sub(area.x);
        let want_step = (60..SIDEBAR_MIN_COLS).contains(&area.width);
        let full_title = build_title(want_step);
        let full_title_w = (full_title.width().min(u16::MAX as usize) as u16).saturating_add(1);
        let compact_title = build_title(false);
        let compact_title_w =
            (compact_title.width().min(u16::MAX as usize) as u16).saturating_add(1);

        const FULL_SIMPLE: &str = " Simple ";
        const FULL_ADV: &str = " Advanced ";
        const SHORT_SIMPLE: &str = " Sim ";
        const SHORT_ADV: &str = " Adv ";
        let full_mode_w = (FULL_SIMPLE.len() + 1 + FULL_ADV.len() + 2) as u16;
        let short_mode_w = (SHORT_SIMPLE.len() + 1 + SHORT_ADV.len() + 2) as u16;
        let user_full_w = (Span::raw(&self.user).width().min(u16::MAX as usize) as u16)
            .saturating_add(u16::from(!self.user.is_empty()));
        // Budget the managed account name before optional chrome (step counter
        // and full-width mode labels) so long account names retain room for
        // distinguishable head + tail characters.
        let min_account_w = user_full_w.min(10);
        let (title, title_w, mode_labels) = if area.width >= 60 {
            if avail
                >= full_title_w
                    .saturating_add(full_mode_w)
                    .saturating_add(user_full_w)
            {
                (
                    full_title,
                    full_title_w,
                    Some((FULL_SIMPLE, FULL_ADV, full_mode_w)),
                )
            } else if avail
                >= compact_title_w
                    .saturating_add(full_mode_w)
                    .saturating_add(user_full_w)
            {
                (
                    compact_title,
                    compact_title_w,
                    Some((FULL_SIMPLE, FULL_ADV, full_mode_w)),
                )
            } else if avail
                >= compact_title_w
                    .saturating_add(short_mode_w)
                    .saturating_add(min_account_w)
            {
                (
                    compact_title,
                    compact_title_w,
                    Some((SHORT_SIMPLE, SHORT_ADV, short_mode_w)),
                )
            } else if avail >= full_title_w.saturating_add(full_mode_w) {
                (
                    full_title,
                    full_title_w,
                    Some((FULL_SIMPLE, FULL_ADV, full_mode_w)),
                )
            } else {
                (compact_title, compact_title_w, None)
            }
        } else {
            (compact_title, compact_title_w, None)
        };

        let mut right_edge = exit.x;
        if let Some((simple_lbl, adv_lbl, mode_w)) = mode_labels {
            let pill_x = right_edge.saturating_sub(mode_w);
            let simple_rect = Rect::new(pill_x, area.y, simple_lbl.len() as u16, area.height);
            let sep_rect = Rect::new(simple_rect.right(), area.y, 1, area.height);
            let adv_rect = Rect::new(sep_rect.right(), area.y, adv_lbl.len() as u16, area.height);
            let simple_style = if !self.advanced {
                theme.chrome_pill_active_style()
            } else if !overlay_open && self.is_hovered(simple_rect) {
                hover_style()
            } else {
                theme.muted_style()
            };
            let adv_style = if self.advanced {
                theme.chrome_pill_active_style()
            } else if !overlay_open && self.is_hovered(adv_rect) {
                hover_style()
            } else {
                theme.muted_style()
            };
            f.render_widget(
                Paragraph::new(Span::styled(simple_lbl, simple_style)),
                simple_rect,
            );
            f.render_widget(
                Paragraph::new(Span::styled("│", theme.muted_style())),
                sep_rect,
            );
            f.render_widget(Paragraph::new(Span::styled(adv_lbl, adv_style)), adv_rect);
            self.hit(simple_rect, Click::SetMode(false));
            self.hit(adv_rect, Click::SetMode(true));
            right_edge = pill_x;
        }
        let remaining = right_edge.saturating_sub(area.x);
        let account_room = remaining.saturating_sub(title_w);
        let account_width = user_full_w.min(account_room);
        let title_area = Rect::new(
            area.x,
            area.y,
            remaining.saturating_sub(account_width),
            area.height,
        );
        let account_area = Rect::new(title_area.right(), area.y, account_width, area.height);
        f.render_widget(Paragraph::new(title), title_area);
        if account_width > 1 {
            let fitted = middle_ellipsis_columns(&self.user, usize::from(account_width - 1));
            f.render_widget(
                Paragraph::new(format!("{fitted} "))
                    .style(theme.muted_style())
                    .right_aligned(),
                account_area,
            );
        }
        let exit_style = if !overlay_open && self.is_hovered(exit) {
            theme.chrome_pill_hover_style()
        } else {
            theme.chrome_pill_style()
        };
        f.render_widget(
            Paragraph::new(Span::styled(" ✕ Exit (q) ", exit_style)),
            exit,
        );
        self.hit(exit, Click::Key(KeyCode::Char('q')));
    }

    /// A single plain-language line under the header: what THIS tab is for and
    /// the one thing to do here. The whole point is that a first-time user never
    /// lands on a screen not knowing why they're there: no jargon, names the key.
    pub(super) fn draw_hint(&self, f: &mut Frame, area: Rect) {
        // During a capture the whole UI is about holding still; don't distract.
        // Kept to ~72 chars so it never wraps off this single row on an 80-col
        // terminal (the "  ℹ " prefix eats ~4). Each names the key to press.
        //
        // The four setup screens key their hint off observed state: a fixed
        // "go configure this" line told a fully configured user to redo every
        // step, which reads as "your setup did not take". Unknown state
        // (daemon unreachable, sweep not landed) asserts neither direction;
        // the tri-state rule the rest of this file follows.
        let text = if self.enroll.is_some() {
            "Follow the guide. Progress counts accepted scans."
        } else {
            match self.screen {
                SC_WELCOME => match self.enrolled_known() {
                    Some(true) => "Live status and the next recommended action.",
                    Some(false) => "Set up face unlock while keeping password access available.",
                    None => "Checking face authentication and system status.",
                },
                SC_REPAIR => "System health, clear explanations, and focused repairs.",
                SC_CAMERAS => {
                    "Cameras for face unlock; USB identity is verified, not the display name."
                }
                SC_PROFILES => "Manage enrolled faces and improve recognition over time.",
                SC_KEYRING => match self.keyring_armed {
                    Some(true) => "Face or fingerprint login can open the password wallet.",
                    Some(false) => "Connect biometric login to the password wallet.",
                    None => "Checking password-wallet integration.",
                },
                SC_RECOVERY => match self.recovery.map(|r| r.recovery_set) {
                    Some(true) => "A recovery passphrase protects access if the TPM seal changes.",
                    Some(false) => "Add a recovery passphrase to protect the enrollment.",
                    None => "Checking enrollment recovery.",
                },
                SC_FINGERPRINT => "Manage fingerprint as an optional companion unlock method.",
                SC_PAM => match self.login_wired_known() {
                    Some(true) => "Face authentication is connected to system login surfaces.",
                    Some(false) => "Connect face authentication to login and the lock screen.",
                    None => "Checking login, lock-screen, and application integration.",
                },
                SC_SETTINGS => "Security preferences and per-service consent behavior.",
                SC_CAMERA_CONTROLS => {
                    "RGB lighting, IR washout, camera policy, and on-demand V4L2 inspect."
                }
                _ => "",
            }
        };
        let line = clip_line(
            Line::from(vec![
                Span::styled(
                    "  ℹ ",
                    Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
                ),
                Span::styled(text, Style::new().fg(th().accent)),
            ]),
            usize::from(area.width),
        );
        f.render_widget(Paragraph::new(line), area);
    }

    /// Plain-language status title shown on the content frame in Simple Mode.
    pub(super) fn simple_status_title(&self) -> String {
        use views::overview::OverviewReadiness as R;
        match self.overview_readiness() {
            R::Reconnecting => " ◐ Reconnecting to irlumed… ".to_string(),
            R::CaptureBlocked | R::DaemonAccessDenied | R::DaemonDown | R::FailedChecks => {
                " ✕ Needs attention ".to_string()
            }
            R::Warnings(warns) => {
                let noun = if warns == 1 { "notice" } else { "notices" };
                format!(" ⚠ {warns} {noun} ")
            }
            R::NeedsEnroll | R::NeedsLoginWiring | R::CameraUnconfirmed => {
                " ◐ Finish setup ".to_string()
            }
            R::DaemonStarting
            | R::LiveTransition
            | R::LiveUnavailable
            | R::CheckingLogin
            | R::CheckingObservations
            | R::CheckingChecks
            | R::CheckingSetup => " ◐ Checking… ".to_string(),
            R::Ready => " ● Ready ".to_string(),
        }
    }

    pub(super) fn draw_content(&self, f: &mut Frame, area: Rect) {
        let (screen, _, scroll, max) = self.page_view.get();
        self.page_view.set((screen, Rect::default(), scroll, max));
        let blk = Block::bordered()
            .border_type(th().border_type())
            .border_style(self.focus_border_style())
            // Breathing room (whitespace over chrome): content never touches
            // the frame.
            .padding(ratatui::widgets::Padding::new(
                2,
                2,
                u16::from(area.height >= 6),
                0,
            ));
        // During enrollment the observation caption gives way to the
        // capture flow, but the daemon's state stays visible (ADR-0030
        // §1.9): a daemon that stops mid-capture must not vanish from view.
        let raw_obs_title = if self.enroll.is_some() {
            format!(
                " daemon {} · enrolling · F4 details ",
                self.daemon_state_label()
            )
        } else if self.daemon_reconnecting() {
            let glyph = if self.reduce_motion {
                "◐"
            } else {
                SPIN[self.spin]
            };
            format!(" {glyph} Reconnecting to irlumed… · F4 details ")
        } else if self.advanced || self.daemon_task_running() {
            self.page_observation()
        } else {
            self.simple_status_title()
        };
        let obs_title =
            fit_border_title_with_f4(&raw_obs_title, usize::from(area.width.saturating_sub(2)));
        let blk = blk.title(obs_title.clone());
        let inner = blk.inner(area);
        f.render_widget(blk.clone(), area);
        if self.advanced
            || self.enroll.is_some()
            || self.daemon_task_running()
            || self.daemon_reconnecting()
        {
            self.hit_border_text(area, &obs_title, "F4 details", Click::Key(KeyCode::F(4)));
        }
        if self.enroll.is_some() {
            self.draw_enroll(f, inner);
            return;
        }
        if let Some(result) = &self.enrollment_result {
            self.draw_enrollment_result(f, inner, result);
            return;
        }
        let page_inner = self.draw_inline_filter_bar(f, inner);
        match self.screen {
            SC_WELCOME => self.draw_welcome(f, page_inner),
            SC_REPAIR => self.draw_repair(f, page_inner),
            SC_CAMERAS => self.draw_cameras(f, page_inner),
            SC_PROFILES => self.draw_profiles(f, page_inner),
            SC_KEYRING => self.draw_keyring(f, page_inner),
            SC_RECOVERY => self.draw_recovery(f, page_inner),
            SC_FINGERPRINT => self.draw_fingerprint(f, page_inner),
            SC_PAM => self.draw_pam(f, page_inner),
            SC_SETTINGS => self.draw_settings(f, page_inner),
            SC_CAMERA_CONTROLS => self.draw_camera_controls(f, page_inner),
            _ => self.draw_welcome(f, page_inner),
        }
        let (screen, bounds, scroll, max) = self.page_view.get();
        let has_viewport = screen == self.screen && !bounds.is_empty();
        let scroll_cue = (has_viewport && max > 0).then(|| {
            if scroll == 0 {
                "▼ more below".to_string()
            } else if scroll >= max {
                "▲ more above".to_string()
            } else {
                let pct = ((u32::from(scroll) * 100) / u32::from(max.max(1))).clamp(1, 99);
                format!("▲▼ {pct}%")
            }
        });
        if let Some((_, label)) = self.focused_action() {
            let action_title = format!(" Action: {label} ");
            let inner_border_w = usize::from(area.width.saturating_sub(2));
            let action_w = Line::raw(&action_title).width();
            let right_hint = match (scroll_cue, has_viewport) {
                (Some(cue), true) => format!(" {cue} · ↑↓ · Enter · PgUp/Dn "),
                (None, true) => " ↑↓ · Enter · PgUp/Dn ".to_string(),
                (_, false) => " ↑↓ · Enter · F6 back ".to_string(),
            };
            let blk = blk.title_bottom(action_title);
            let blk = if action_w + 1 + Line::raw(&right_hint).width() <= inner_border_w {
                blk.title_bottom(Line::raw(right_hint).right_aligned())
            } else {
                blk
            };
            f.render_widget(blk, area);
        } else if let Some(cue) = scroll_cue {
            f.render_widget(
                blk.title_bottom(format!(" {cue} · Wheel scroll · F6 keyboard controls ")),
                area,
            );
        }
        if screen == self.screen && max > 0 {
            let scrollbar_frame =
                if !bounds.is_empty() && bounds.right() < area.right().saturating_sub(4) {
                    Rect::new(
                        bounds.x,
                        bounds.y.saturating_sub(1),
                        bounds.width,
                        bounds.height.saturating_add(2),
                    )
                } else if !bounds.is_empty() && area.width >= 4 {
                    // Place the full-width scrollbar in the inner right padding
                    // column (`area.right() - 2`) aligned vertically to `bounds`,
                    // keeping a 1-col inner gap from content and leaving the
                    // outer rounded border (`│` / `╮` / `╯`) untouched.
                    let right_track_x = area.right().saturating_sub(2);
                    let w = right_track_x.saturating_sub(bounds.x).saturating_add(1);
                    let top_y = bounds.y.max(area.y.saturating_add(1));
                    let bottom_y = bounds.bottom().min(area.bottom().saturating_sub(1));
                    let h = bottom_y.saturating_sub(top_y);
                    Rect::new(bounds.x, top_y.saturating_sub(1), w, h.saturating_add(2))
                } else {
                    area
                };
            self.draw_vertical_scrollbar(
                f,
                scrollbar_frame,
                scroll,
                max,
                ScrollbarKind::Page,
                Click::ScrollPage,
            );
        }
    }

    /// Render the inline `/` / `Ctrl+F` filter bar at the top of `inner` when
    /// active for the current screen, returning the remaining page area.
    fn draw_inline_filter_bar(&self, f: &mut Frame, inner: Rect) -> Rect {
        let Some(fb) = self
            .filter_bar
            .as_ref()
            .filter(|fb| fb.screen == self.screen)
        else {
            return inner;
        };
        if inner.height < 2 || inner.width < 12 {
            return inner;
        }
        let [bar_area, rest] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
        let theme = th();
        let prefix = if fb.editing { "Filter: " } else { "Filtered: " };
        let badge = self.filter_bar_badge();
        let clear_label = "[×]";
        let prefix_w = u16::try_from(Line::raw(prefix).width()).unwrap_or(8);
        let badge_w = u16::try_from(Line::raw(&badge).width()).unwrap_or(6);
        let clear_w = u16::try_from(Line::raw(clear_label).width()).unwrap_or(3);
        let suffix_w = badge_w.saturating_add(clear_w);
        let field_w = bar_area
            .width
            .saturating_sub(prefix_w.saturating_add(suffix_w))
            .max(1);
        let mut spans = vec![Span::styled(
            prefix,
            Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
        )];
        let (field_scroll, painted_caret_col) = if fb.editing {
            let rendered = fb.input.render_line_with_scroll_cell(
                &self.filter_bar_scroll,
                usize::from(field_w),
                Style::default(),
                Style::new().fg(theme.accent),
            );
            let used = rendered.line.width();
            spans.extend(rendered.line.spans);
            let pad = usize::from(field_w).saturating_sub(used);
            if pad > 0 {
                spans.push(Span::raw(" ".repeat(pad)));
            }
            (rendered.scroll_cols, Some(rendered.caret_col))
        } else {
            let shown_text = fit_columns(fb.input.value(), usize::from(field_w));
            let used = Line::raw(&shown_text).width();
            spans.push(Span::styled(
                shown_text,
                Style::new().add_modifier(Modifier::BOLD),
            ));
            let pad = usize::from(field_w).saturating_sub(used);
            if pad > 0 {
                spans.push(Span::raw(" ".repeat(pad)));
            }
            (0, None)
        };
        let clear_rect = Rect::new(
            bar_area.right().saturating_sub(clear_w),
            bar_area.y,
            clear_w,
            1,
        );
        let clear_style = if self.is_hovered(clear_rect) {
            button_hover_style()
        } else {
            Style::new().fg(theme.accent)
        };
        spans.push(Span::styled(badge, theme.muted_style()));
        spans.push(Span::styled(clear_label, clear_style));
        f.render_widget(
            Paragraph::new(clip_line(Line::from(spans), usize::from(bar_area.width))),
            bar_area,
        );
        let field_rect = Rect::new(bar_area.x.saturating_add(prefix_w), bar_area.y, field_w, 1);
        self.hit(
            field_rect,
            Click::TextField {
                kind: TextFieldKind::FilterBar,
                origin_x: field_rect.x,
                scroll_cols: field_scroll,
                painted_caret_col,
            },
        );
        self.hit(clear_rect, Click::ClearFilter);
        rest
    }

    pub(super) fn draw_action_paragraph(
        &self,
        f: &mut Frame,
        area: Rect,
        lines: Vec<Line<'_>>,
        actions: &[(usize, KeyCode)],
    ) {
        let targets: Vec<PageTarget> = actions
            .iter()
            .map(|&(row, key)| PageTarget::whole(row, Click::Key(key)))
            .collect();
        self.draw_page_paragraph(f, area, lines, &targets, None);
    }

    /// A page's lines in one wrapped, scrolling paragraph: the page view
    /// the wheel and PgUp/PgDn read. `targets` says what a click on a line
    /// does: an action row's key, or selecting the list row the line
    /// draws, over the whole line or, on a row that carries several
    /// actions, over each action's own cells (ADR-0030 §1.4); other lines
    /// never act. The F6-focused action is highlighted the same way, its
    /// line or its cells. `reveal` is a line range (a selected row and what
    /// it has open) to bring into view on this frame with the least
    /// movement; a range taller than the page shows its start.
    pub(super) fn draw_page_paragraph(
        &self,
        f: &mut Frame,
        area: Rect,
        lines: Vec<Line<'_>>,
        targets: &[PageTarget],
        reveal: Option<std::ops::Range<usize>>,
    ) {
        let _ = self.draw_page_paragraph_rects(f, area, lines, targets, reveal);
    }

    /// Same as [`Self::draw_page_paragraph`], returning the rendered screen
    /// `Rect` of each logical line (`None` when scrolled out of view) so
    /// right-click hitboxes track wrapped heights and scrolling accurately.
    pub(super) fn draw_page_paragraph_rects(
        &self,
        f: &mut Frame,
        area: Rect,
        lines: Vec<Line<'_>>,
        targets: &[PageTarget],
        reveal: Option<std::ops::Range<usize>>,
    ) -> Vec<Option<Rect>> {
        let measure = |width: u16| -> (Vec<u16>, u16) {
            let heights: Vec<u16> = lines
                .iter()
                .map(|line| {
                    Paragraph::new(line.clone())
                        .wrap(Wrap { trim: false })
                        .line_count(width)
                        .min(u16::MAX as usize) as u16
                })
                .collect();
            let total = heights.iter().fold(0u16, |sum, h| sum.saturating_add(*h));
            (heights, total)
        };
        let (mut heights, mut total) = measure(area.width);
        // Inside wide split panes (`bounds.right() < frame.right() - 4`), the
        // vertical scrollbar renders at `area.right() - 1` so the 1-col gutter
        // before the split divider stays blank; reserve 2 cols (1 blank gap +
        // 1 scrollbar track) when content overflows. Full-width pages already
        // have the content block's 2-col right padding before the border track.
        let split_pane = area.right() < f.area().right().saturating_sub(4);
        let draw_width = if split_pane && total > area.height && area.width > 8 {
            let narrowed = area.width.saturating_sub(2);
            let (narrow_heights, narrow_total) = measure(narrowed);
            heights = narrow_heights;
            total = narrow_total;
            narrowed
        } else {
            area.width
        };
        let max = total.saturating_sub(area.height);
        let (screen, _, old_scroll, _) = self.page_view.get();
        let mut scroll = if screen == self.screen {
            old_scroll.min(max)
        } else {
            0
        };
        let row_of = |line: usize| {
            heights
                .iter()
                .take(line)
                .fold(0u16, |sum, height| sum.saturating_add(*height))
        };
        if let Some(range) = reveal {
            let (start, end) = (row_of(range.start), row_of(range.end));
            if start < scroll || end.saturating_sub(start) > area.height {
                scroll = start;
            } else if end > scroll.saturating_add(area.height) {
                scroll = end.saturating_sub(area.height);
            }
            scroll = scroll.min(max);
        }
        let focused_key = self
            .focused_action()
            .and_then(|(key, _)| footer_keycode(key));
        let focused = targets
            .iter()
            .find(|target| matches!(target.click, Click::Key(key) if Some(key) == focused_key));
        let focused_row = focused.map(|target| target.line);
        if self.action_reveal.replace(false) {
            if let Some(row) = focused_row {
                let start = heights
                    .iter()
                    .take(row)
                    .fold(0u16, |sum, height| sum.saturating_add(*height));
                let end = start.saturating_add(heights.get(row).copied().unwrap_or(1));
                if start < scroll || end > scroll.saturating_add(area.height) {
                    // Prioritize the beginning of a wrapped action even when
                    // its explanation is taller than the whole viewport.
                    scroll = if heights.get(row).copied().unwrap_or(0) > area.height {
                        start
                    } else {
                        end.saturating_sub(area.height).min(start)
                    }
                    .min(max);
                }
            }
        }
        self.page_view.set((self.screen, area, scroll, max));
        let overlay_open = self.any_overlay_open();
        let mut rendered_rects = vec![None; lines.len()];
        let mut offset = 0u16;
        for (index, (line, height)) in lines.into_iter().zip(heights).enumerate() {
            let end = offset.saturating_add(height);
            let skipped = scroll.saturating_sub(offset);
            let y = area.y.saturating_add(offset.saturating_sub(scroll));
            if end > scroll && y < area.bottom() {
                let rect = Rect::new(
                    area.x,
                    y,
                    draw_width,
                    height.saturating_sub(skipped).min(area.bottom() - y),
                );
                rendered_rects[index] = Some(rect);
                let mut line = match focused.filter(|target| target.line == index) {
                    // A row of several actions highlights only the focused
                    // action's cells.
                    Some(PageTarget {
                        columns: Some(columns),
                        ..
                    }) => highlight_columns(line, *columns),
                    Some(_) => line.style(selected_style()),
                    None => line,
                };
                let is_focused_line = focused.is_some_and(|t| t.line == index);
                for target in targets.iter().filter(|target| target.line == index) {
                    match target.columns {
                        None => {
                            if !overlay_open && !is_focused_line && self.is_hovered(rect) {
                                line = line.style(hover_style());
                            }
                            self.hit(rect, target.click);
                        }
                        // Cells are exact on a line drawn as one row (fast path).
                        Some((start, end)) if height == 1 && start < draw_width => {
                            let target_rect = Rect::new(
                                area.x.saturating_add(start),
                                rect.y,
                                end.min(draw_width).saturating_sub(start),
                                1,
                            );
                            let same_focused_cols = focused.is_some_and(|t| {
                                t.line == index && t.columns == Some((start, end))
                            });
                            if !overlay_open && !same_focused_cols && self.is_hovered(target_rect) {
                                line = highlight_columns_style(line, (start, end), hover_style());
                            }
                            self.hit(target_rect, target.click);
                        }
                        // Wrapped line: locate exact visible sub-rects through Ratatui's
                        // own wrapper so narrow viewports (80x24 / 90x24) stay clickable.
                        Some((start, end)) => {
                            let sub_rects = wrapped_column_rects(
                                &line,
                                (start, end),
                                area.x,
                                rect,
                                height,
                                skipped,
                            );
                            let same_focused_cols = focused.is_some_and(|t| {
                                t.line == index && t.columns == Some((start, end))
                            });
                            if !overlay_open
                                && !same_focused_cols
                                && sub_rects.iter().any(|&r| self.is_hovered(r))
                            {
                                line = highlight_columns_style(line, (start, end), hover_style());
                            }
                            for sub_rect in sub_rects {
                                self.hit(sub_rect, target.click);
                            }
                        }
                    }
                }
                f.render_widget(
                    Paragraph::new(line)
                        .wrap(Wrap { trim: false })
                        .scroll((skipped, 0)),
                    rect,
                );
            }
            offset = end;
        }
        rendered_rects
    }

    /// Split a wide master-detail area with an optional live-draggable vertical
    /// divider. Preserves the exact default right-pane width when the user has
    /// not dragged the divider (`split_ratio_pct == None`), and clamps dragged
    /// splits to `35..=70%` with at least 24 columns on each side.
    pub(super) fn wide_split_layout(
        &self,
        area: Rect,
        min_total_width: u16,
        default_right_w: u16,
    ) -> (Rect, Option<Rect>) {
        if area.width < min_total_width || area.width < 48 {
            return (area, None);
        }
        let default_left_w = area.width.saturating_sub(default_right_w);
        let default_pct = ((u32::from(default_left_w) * 100) / u32::from(area.width.max(1))).clamp(
            u32::from(ui_prefs::SPLIT_RATIO_MIN_PCT),
            u32::from(ui_prefs::SPLIT_RATIO_MAX_PCT),
        ) as u8;
        let (left, right) = if let Some(pct) = self.split_ratio_pct {
            let clamped = pct.clamp(ui_prefs::SPLIT_RATIO_MIN_PCT, ui_prefs::SPLIT_RATIO_MAX_PCT);
            let min_side = 24u16.min(area.width / 2);
            let left_w = ((u32::from(area.width) * u32::from(clamped)) / 100).clamp(
                u32::from(min_side),
                u32::from(area.width.saturating_sub(min_side)),
            ) as u16;
            let [l, r] =
                Layout::horizontal([Constraint::Length(left_w), Constraint::Fill(1)]).areas(area);
            (l, r)
        } else {
            let [l, r] =
                Layout::horizontal([Constraint::Fill(1), Constraint::Length(default_right_w)])
                    .areas(area);
            (l, r)
        };
        if right.width > 0 && right.height > 0 {
            self.inspector_pane_rect.set((self.screen, right));
            let divider = Rect::new(right.x, right.y, 1, right.height);
            self.register_drag(
                divider,
                DragTarget::SplitDivider {
                    container: area,
                    default_pct,
                },
            );
        }
        (left, Some(right))
    }

    /// Style for a wide split pane's left border divider: highlights on hover
    /// or during active drag so the resize handle is discoverable.
    pub(super) fn split_divider_style(&self, right_area: Rect) -> Style {
        let divider = Rect::new(right_area.x, right_area.y, 1, right_area.height);
        let dragging = matches!(self.active_drag, Some(DragTarget::SplitDivider { .. }));
        if dragging || (!self.any_overlay_open() && self.is_hovered(divider)) {
            Style::new().fg(th().accent).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        }
    }

    /// Width of the right-hand details column on list pages (ADR-0030 §1.8).
    pub(super) const DETAILS_COLUMN_WIDTH: u16 = 42;

    /// Cameras rows keep their status column beside the details column
    /// from here: 142 terminal columns with the sidebar (22) and the
    /// content frame (6).
    pub(super) const CAMERA_LIST_MIN_WIDTH: u16 = 72;

    /// Diagnostics rows beside the details column: a 120-column terminal
    /// leaves the content 92 columns with the sidebar open, 50 for the
    /// rows and 42 for the column, the width ADR-0030 §1.8 names.
    pub(super) const DIAGNOSTICS_LIST_MIN_WIDTH: u16 = 50;

    /// Split a list page's content into the list and, when `area` holds
    /// both `list_min` columns for the rows and the details column, a
    /// right-hand details column (ADR-0030 §1.8). Each page passes what its
    /// rows need, so the column appears only where the rows keep what they
    /// must show.
    pub(super) fn details_split(&self, area: Rect, list_min: u16) -> (Rect, Option<Rect>) {
        self.wide_split_layout(
            area,
            list_min.saturating_add(Self::DETAILS_COLUMN_WIDTH),
            Self::DETAILS_COLUMN_WIDTH,
        )
    }

    /// Draw a list page's details column (ADR-0030 §1.8): the selected
    /// row's `lines`, wrapped behind a rule on the left, with the action
    /// rows `actions` names clickable and the F6-focused one highlighted as
    /// on the page. The column does not scroll: content taller than the
    /// column ends in an ellipsis row (§1.7), and what Enter opens on the
    /// page is the readable copy. Returns whether every action row, and
    /// every row `required` names (a remedy with no key of its own), was
    /// drawn whole, so the page can keep its own copy of one the column cut.
    #[cfg(test)]
    pub(super) fn draw_details_column(
        &self,
        f: &mut Frame,
        area: Rect,
        lines: Vec<Line<'_>>,
        actions: &[(usize, KeyCode)],
        required: &[usize],
    ) -> bool {
        let block = Block::new()
            .borders(ratatui::widgets::Borders::LEFT)
            .border_style(self.split_divider_style(area));
        let inner = block.inner(area);
        f.render_widget(block, area);
        let heights: Vec<u16> = lines
            .iter()
            .map(|line| {
                Paragraph::new(line.clone())
                    .wrap(Wrap { trim: false })
                    .line_count(inner.width)
                    .min(u16::MAX as usize) as u16
            })
            .collect();
        let total = heights.iter().fold(0u16, |sum, h| sum.saturating_add(*h));
        let room = if total <= inner.height || inner.height == 0 {
            inner.height
        } else {
            // The last row says there is more; Enter opens it on the page.
            let room = inner.height.saturating_sub(1);
            f.render_widget(
                Paragraph::new(Span::styled("  …", th().muted_style())),
                Rect::new(inner.x, inner.y.saturating_add(room), inner.width, 1),
            );
            room
        };
        let focused_key = self
            .focused_action()
            .and_then(|(key, _)| footer_keycode(key));
        let mut whole = 0;
        let mut required_whole = 0;
        let mut used = 0u16;
        for (index, (line, height)) in lines.into_iter().zip(heights).enumerate() {
            if used >= room {
                break;
            }
            let rect = Rect::new(
                inner.x,
                inner.y.saturating_add(used),
                inner.width,
                height.min(room - used),
            );
            let key = actions
                .iter()
                .find(|(row, _)| *row == index)
                .map(|(_, key)| *key);
            let overlay_open = self.any_overlay_open();
            let line = if key.is_some() && key == focused_key {
                line.style(selected_style())
            } else if key.is_some()
                && rect.height == height
                && !overlay_open
                && self.is_hovered(rect)
            {
                line.style(hover_style())
            } else {
                line
            };
            f.render_widget(Paragraph::new(line).wrap(Wrap { trim: false }), rect);
            // Only a whole action row acts: a cut one would click a fix
            // whose words the column does not show.
            if let Some(key) = key.filter(|_| rect.height == height) {
                self.hit(rect, Click::Key(key));
                whole += 1;
            }
            if required.contains(&index) && rect.height == height {
                required_whole += 1;
            }
            used = used.saturating_add(rect.height);
        }
        whole == actions.len() && required_whole == required.len()
    }

    pub(super) fn draw_activity(&self, f: &mut Frame, area: Rect) {
        let expanded = area.height >= ACTIVITY_EXPANDED_ROWS;
        let scrolled = self.act_scroll > 0;
        let spinner = if self.reduce_motion {
            "·"
        } else {
            SPIN[self.spin]
        };
        let title = match (&self.op, expanded, scrolled) {
            (Some(op), _, _) => format!(" Activity · {spinner} {}… ", op.label),
            (None, true, true) => format!(
                " Activity · ↑ history ({} up · PgDn/End to follow) ",
                self.act_scroll
            ),
            (None, true, false) => {
                " Activity · newest last · [A] collapse · [L] full history ".to_string()
            }
            (None, false, _) => " Session activity · [A] expand · [L] full history ".to_string(),
        };
        let history_button = title.find("[L]").map(|index| {
            let left = u16::try_from(Line::raw(&title[..index]).width()).unwrap_or(u16::MAX);
            Rect::new(area.x.saturating_add(1).saturating_add(left), area.y, 16, 1)
                .intersection(area)
        });
        let blk = Block::bordered()
            .title(title)
            .border_type(th().border_type())
            .border_style(Style::new().fg(if scrolled { th().accent } else { th().blue }));
        let inner = blk.inner(area);
        f.render_widget(blk, area);
        // The collapsed strip is one large disclosure target. Once expanded,
        // only its title row collapses it, leaving log text easy to select/copy.
        let activity_target = if expanded {
            Rect::new(area.x, area.y, area.width, 1)
        } else {
            area
        };
        if let Some(button) = history_button {
            self.hit(button, Click::Key(KeyCode::Char('L')));
        }
        self.hit(activity_target, Click::Key(KeyCode::Char('A')));
        // Detail text always opens a fully readable view; the title keeps the
        // compact disclosure behavior. No normal screen action is dispatched.
        self.hit(inner, Click::Key(KeyCode::Char('L')));
        let h = inner.height as usize;
        // Window ends `act_scroll` lines up from the newest entry.
        // Designed empty state (HIG placeholders): say what will appear, not
        // nothing.
        if self.activity.is_empty() {
            f.render_widget(
                Paragraph::new("No actions recorded in this TUI session.")
                    .style(th().muted_style()),
                inner,
            );
            return;
        }
        let end = self.activity.len().saturating_sub(self.act_scroll);
        let start = end.saturating_sub(h);
        let lines: Vec<Line> = self.activity[start..end]
            .iter()
            .enumerate()
            .map(|(offset, (g, message))| {
                if !expanded
                    && !scrolled
                    && (self.enroll.is_some() || self.enrollment_result.is_some())
                    && *g == '✓'
                    && message.starts_with(CAPTURED_SCAN_LOG_PREFIX)
                {
                    return Line::raw("Scan progress is shown above.");
                }
                let gs = match g {
                    '→' => Style::new().fg(th().accent),
                    '✓' => Style::new().fg(th().ok),
                    '✗' => Style::new().fg(th().err),
                    '!' | '⚠' => Style::new().fg(th().warn),
                    _ => th().muted_style(),
                };
                Line::styled(self.activity.summary(start + offset, inner.width), gs)
            })
            .collect();
        f.render_widget(Paragraph::new(lines), inner);
    }

    pub(super) fn draw_activity_history(&self, f: &mut Frame) {
        let area = f.area();
        self.overlay_rect.set(Some(area));
        f.render_widget(Clear, area);
        let close_rect = Self::corner_close_rect(area);
        let close_style = if close_rect.is_some_and(|r| self.is_hovered(r)) {
            button_hover_style()
        } else {
            Style::new().fg(th().accent)
        };
        const TITLE: &str = " Session history · [F4] Current status ";
        let block = Block::bordered()
            .title(TITLE)
            .title_top(Line::from(Span::styled(" [×] ", close_style)).right_aligned())
            .border_type(th().border_type())
            .border_style(Style::new().fg(th().accent));
        let inner = block.inner(area);
        f.render_widget(block, area);
        if let Some(cr) = close_rect {
            self.hit(cr, Click::DialogKey(KeyCode::Esc));
        }
        // Register only `[F4] Current status` (clamped before `[×]`) so blank
        // border cells remain inert.
        let f4_area = match close_rect {
            Some(cr) => Rect::new(
                area.x,
                area.y,
                cr.x.saturating_sub(area.x).saturating_add(1),
                area.height,
            ),
            None => area,
        };
        self.hit_border_text(
            f4_area,
            TITLE,
            "[F4] Current status",
            Click::DialogKey(KeyCode::F(4)),
        );
        let descriptions = [
            "This TUI session: selected actions only; other apps and past sessions are not recorded. Status refreshes automatically query daemon, device and setup observations; camera enumeration may open devices. Setup/test actions can use the camera or TPM, or change configuration. Completion does not prove rollback or camera shutoff. F2 on the main screen opens history and diagnostic tools.",
            "This TUI session only. Refreshes query devices; actions may use hardware or change settings. F2: history/diagnostics.",
            "This TUI session. F2: tools.",
        ];
        // Shorten the explanation on small terminals, never the retained
        // detail viewport. All entry text remains available through scrolling.
        let scope = descriptions
            .iter()
            .copied()
            .find(|text| {
                Paragraph::new(*text)
                    .wrap(Wrap { trim: false })
                    .line_count(inner.width)
                    <= usize::from((inner.height / 2).max(1))
            })
            .unwrap_or(descriptions[2]);
        let scope_rows = Paragraph::new(scope)
            .wrap(Wrap { trim: false })
            .line_count(inner.width) as u16;
        let [context, state, _separator, body, controls] = Layout::vertical([
            Constraint::Length(scope_rows),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(inner);
        f.render_widget(
            Paragraph::new(scope)
                .wrap(Wrap { trim: false })
                .style(th().muted_style()),
            context,
        );
        let retention = self.activity.retention();
        let status = if let Some(op) = &self.op {
            format!("In progress: {} (history does not cancel it)", op.label)
        } else if self.enroll.is_some() {
            "Enrollment in progress (history does not cancel it)".to_string()
        } else if self.activity.following() {
            let full = format!("{retention} · Following newest · ↑/PgUp to read earlier");
            if Line::raw(&full).width() <= usize::from(state.width) {
                "Following newest · ↑/PgUp to read earlier".to_string()
            } else {
                "Following · ↑/PgUp scroll".to_string()
            }
        } else {
            let full = format!("{retention} · Reading history · End to follow newest");
            if Line::raw(&full).width() <= usize::from(state.width) {
                "Reading history · End to follow newest".to_string()
            } else {
                "Paused · End newest".to_string()
            }
        };
        let state_w = usize::from(state.width);
        f.render_widget(
            Paragraph::new(vec![
                clip_line(Line::raw(format!("{retention} · {status}")), state_w),
                clip_line(
                    Line::raw(format!("{} · F4 details", self.live_summary())),
                    state_w,
                ),
            ]),
            state,
        );
        if self.activity.is_empty() {
            f.render_widget(
                Paragraph::new("No actions recorded in this TUI session."),
                body,
            );
        } else {
            f.render_widget(self.activity.paragraph(body.width, body.height), body);
            let (scroll, max_scroll) = self.activity.scroll_metrics();
            if max_scroll > 0 && area.width >= 2 && body.height >= 2 {
                let track = Rect::new(area.right().saturating_sub(1), body.y, 1, body.height);
                let mut sb_state =
                    ScrollbarState::new(max_scroll.saturating_add(1)).position(scroll);
                let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                    .begin_symbol(None)
                    .end_symbol(None)
                    .track_symbol(Some("│"))
                    .thumb_symbol("█")
                    .thumb_style(Style::new().fg(th().accent))
                    .track_style(th().muted_style());
                f.render_stateful_widget(bar, track, &mut sb_state);
                self.register_drag(
                    track,
                    DragTarget::ModalScrollbar {
                        kind: ScrollbarKind::ActivityHistory,
                        track,
                        max: max_scroll,
                    },
                );
                let h = track.height;
                for r in 0..h {
                    let target = if h <= 1 {
                        0
                    } else {
                        (usize::from(r).saturating_mul(max_scroll)) / usize::from(h - 1)
                    };
                    self.hit(
                        Rect::new(track.x, track.y + r, 1, 1),
                        Click::ScrollActivityHistory(target),
                    );
                }
            }
        }
        let labels = if controls.width >= 39 {
            ["[Esc/L] Close", "[Home] First", "[End] Last"]
        } else {
            ["[Esc] Close", "[Home]", "[End]"]
        };
        let theme = th();
        let mut x = controls.x;
        for (label, key) in labels
            .into_iter()
            .zip([KeyCode::Esc, KeyCode::Home, KeyCode::End])
        {
            let width = (label.len() as u16).min(controls.right().saturating_sub(x));
            let button = Rect::new(x, controls.y, width, controls.height);
            let style = if self.is_hovered(button) {
                theme.chrome_pill_hover_style()
            } else {
                theme.chrome_pill_style()
            };
            f.render_widget(Paragraph::new(label).style(style), button);
            self.hit(button, Click::DialogKey(key));
            x = x
                .saturating_add(width)
                .saturating_add(2)
                .min(controls.right());
        }
    }

    pub(super) fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let theme = th();
        let key = |k: &str| Span::styled(format!(" {k} "), theme.chrome_pill_style());
        // These controls replay the same state-specific keys as the keyboard.
        // Leaving a generic operation does not retract its daemon request.
        if self.enroll.is_some()
            || self.daemon_task_running()
            || (self.enrollment_result.is_some() && self.enrollment_result_is_exposed())
        {
            // Esc cancels an enrollment; during a generic task only q leaves
            // (ADR-0030 §1.2: Esc never quits).
            let (chip, code, label) = if self.enroll.is_some() {
                ("esc", KeyCode::Esc, " cancel enrollment")
            } else if self.running_daemon_sheet_open() {
                ("esc", KeyCode::Esc, " cancel · q quit")
            } else if self.daemon_task_running() {
                ("q", KeyCode::Char('q'), " quit · task keeps running")
            } else {
                ("enter", KeyCode::Enter, " dismiss enrollment result")
            };
            let line = Line::from(vec![
                key(chip),
                Span::raw(label),
                Span::raw(if self.daemon_task_running() && area.width >= 60 {
                    " · working…"
                } else {
                    ""
                }),
            ]);
            let block = Block::bordered()
                .border_type(theme.border_type())
                .border_style(theme.inactive_border_style());
            let inner = block.inner(area);
            let width = (line.width().min(u16::MAX as usize) as u16).min(inner.width);
            f.render_widget(block, area);
            f.render_widget(Paragraph::new(line), inner);
            if width > 0 && inner.height > 0 {
                self.hit(Rect::new(inner.x, inner.y, width, 1), Click::Key(code));
            }
            return;
        }
        let block = Block::bordered()
            .border_type(theme.border_type())
            .border_style(theme.inactive_border_style());
        let inner = block.inner(area);
        let narrow = area.width < SIDEBAR_MIN_COLS;
        let tight = inner.width < 88;
        let control = |key: &str, label: &str, primary: bool, compact_gap: bool| {
            let display = label.trim_end_matches('…');
            let key_style = if primary && self.focused_action().is_some() {
                theme.selected_style()
            } else if primary {
                theme.chrome_pill_active_style()
            } else {
                theme.chrome_pill_style()
            };
            Line::from(vec![
                Span::styled(format!(" {key} "), key_style),
                Span::styled(
                    if display.is_empty() {
                        " ".to_string()
                    } else if compact_gap {
                        format!("{display} ")
                    } else {
                        format!(" {display}  ")
                    },
                    if primary {
                        Style::new().bold()
                    } else {
                        Style::new()
                    },
                ),
            ])
        };
        let mut fixed: Vec<(Line<'_>, KeyCode)> = Vec::new();
        let mut controls = Vec::new();
        let mut used = 0usize;
        let mut optional_f3: Option<(Line<'_>, KeyCode)> = None;
        if self.advanced {
            if inner.width < 36 {
                fixed.extend([
                    (control("F3", "", false, true), KeyCode::F(3)),
                    (
                        control("F6", "", self.focused_action().is_some(), true),
                        KeyCode::F(6),
                    ),
                    (control("F2", "", false, true), KeyCode::F(2)),
                    (control("?", "", false, true), KeyCode::Char('?')),
                ]);
            } else if narrow {
                // Below SIDEBAR_MIN_COLS (e.g. 80x24) there is no sidebar, so
                // keep compact F3 Menu alongside F6/F2/? while leaving enough
                // budget (~38 cols at 80w) for the screen's primary CTA.
                fixed.extend([
                    (control("F3", "Menu", false, true), KeyCode::F(3)),
                    (
                        control("F6", "Focus", self.focused_action().is_some(), true),
                        KeyCode::F(6),
                    ),
                    (control("F2", "More", false, true), KeyCode::F(2)),
                    (control("?", "Help", false, true), KeyCode::Char('?')),
                ]);
            } else {
                // Sidebar is visible (>= 90 cols): keep Tab sections + F6/F2/?
                // and prioritize the screen's primary CTA ahead of redundant
                // F3 sections when space is tight (90..109 cols).
                let tab = control("Tab", "sections", false, tight);
                used += tab.width();
                controls.push((tab, KeyCode::Tab));
                fixed.extend([
                    (
                        control("F6", "controls", self.focused_action().is_some(), tight),
                        KeyCode::F(6),
                    ),
                    (control("F2", "actions", false, tight), KeyCode::F(2)),
                    (control("?", "shortcuts", false, tight), KeyCode::Char('?')),
                ]);
                optional_f3 = Some((control("F3", "sections", false, tight), KeyCode::F(3)));
            }
        } else {
            // Simple Mode keeps a calm, non-duplicative bar: primary CTA +
            // More + Help (and Sections only on narrow terminals without sidebar).
            if narrow {
                let lbl = if inner.width >= 36 { "Sections" } else { "" };
                fixed.push((control("F3", lbl, false, tight), KeyCode::F(3)));
            }
            let more_lbl = if inner.width >= 36 { "More" } else { "" };
            let help_lbl = if inner.width >= 36 { "Help" } else { "" };
            fixed.push((control("F2", more_lbl, false, tight), KeyCode::F(2)));
            fixed.push((control("?", help_lbl, false, tight), KeyCode::Char('?')));
        }
        let reserved = fixed.iter().map(|(line, _)| line.width()).sum::<usize>();
        let action_limit = if self.advanced { 2 } else { 1 };
        let actions = self.focused_action().map_or_else(
            || {
                self.screen_actions()
                    .iter()
                    .take(action_limit)
                    .copied()
                    .collect::<Vec<_>>()
            },
            |action| vec![action],
        );
        let mut inserted_f3 = false;
        for (index, (key, description)) in actions.into_iter().enumerate() {
            let line = control(key, description, index == 0, narrow || tight);
            if used + line.width() + reserved <= usize::from(inner.width) {
                if let Some(key) = footer_keycode(key) {
                    used += line.width();
                    controls.push((line, key));
                }
            }
            // After the primary CTA lands on wide terminals, include F3 sections
            // if space remains before pulling in a secondary action.
            if index == 0 && !inserted_f3 {
                if let Some((f3_line, f3_key)) = optional_f3.take() {
                    if used + f3_line.width() + reserved <= usize::from(inner.width) {
                        used += f3_line.width();
                        fixed.insert(0, (f3_line, f3_key));
                        inserted_f3 = true;
                    }
                }
            }
        }
        if !inserted_f3 {
            if let Some((f3_line, f3_key)) = optional_f3.take() {
                if used + f3_line.width() + reserved <= usize::from(inner.width) {
                    fixed.insert(0, (f3_line, f3_key));
                }
            }
        }
        controls.extend(fixed);
        f.render_widget(block, area);
        let overlay_open = self.any_overlay_open();
        let mut x = inner.x;
        for (line, key) in controls {
            let width =
                (line.width().min(u16::MAX as usize) as u16).min(inner.right().saturating_sub(x));
            if width == 0 || inner.height == 0 {
                break;
            }
            let rect = Rect::new(x, inner.y, width, 1);
            let line = if !overlay_open && self.is_hovered(rect) {
                line.style(hover_style())
            } else {
                line
            };
            f.render_widget(Paragraph::new(line), rect);
            self.hit(rect, Click::Key(key));
            x = x.saturating_add(width);
        }
    }

    pub(super) fn modal(
        &self,
        f: &mut Frame,
        title: &str,
        body: &str,
        buttons: &[(&str, KeyCode)],
    ) {
        let mapped: Vec<(&str, Click)> = buttons
            .iter()
            .map(|&(label, key)| (label, Click::DialogKey(key)))
            .collect();
        self.modal_with_clicks(f, title, body, &mapped);
    }

    pub(super) fn modal_with_clicks(
        &self,
        f: &mut Frame,
        title: &str,
        body: &str,
        buttons: &[(&str, Click)],
    ) {
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();
        let bounds = self.modal_bounds(f.area());
        let dismissible = !self.blocking_modal_open();
        let show_lock_hint = !dismissible && self.dialog_lock_hint;
        let w = bounds
            .width
            .saturating_sub(4)
            .clamp(20, 72)
            .min(bounds.width);
        // Grow the box to fit the wrapped body so a long message never clips,
        // on any terminal width; borders + 1-col horizontal padding = 4 chars.
        let inner = (w as usize).saturating_sub(4).max(1);
        let lines = wrapped_line_count(body, inner) as u16;
        // Clamp strictly within `bounds.height` (main_pane.height - 2) so F4,
        // Help, and confirmations never crash vertically into Session activity.
        let max_h = bounds.height.max(1);
        let extra_hint = u16::from(show_lock_hint);
        let controls = if buttons.is_empty() {
            extra_hint
        } else {
            2 + extra_hint
        };
        let h = lines
            .saturating_add(2 + controls)
            .clamp(3.min(max_h), max_h);
        let rect = Rect {
            x: bounds.x.saturating_add(bounds.width.saturating_sub(w) / 2),
            y: bounds.y.saturating_add(bounds.height.saturating_sub(h) / 2),
            width: w,
            height: h,
        };
        self.overlay_rect.set(Some(rect));
        dim_backdrop(f, rect);
        f.render_widget(Clear, rect);
        let theme = th();
        let close_rect = dismissible.then(|| Self::corner_close_rect(rect)).flatten();
        let border_style = if title == "⚠ Problem" {
            if theme.high_contrast {
                Style::new().add_modifier(Modifier::BOLD)
            } else {
                Style::new().fg(theme.err)
            }
        } else {
            theme.active_border_style()
        };
        let mut blk = Block::bordered()
            .title(format!(" {title} "))
            .border_type(theme.border_type())
            .border_style(border_style)
            .padding(ratatui::widgets::Padding::horizontal(1))
            .shadow(theme.modal_shadow());
        if theme.uses_surface_elevation() {
            blk = blk.style(theme.card_surface_style());
        }
        if let Some(cr) = close_rect {
            let close_style = if self.is_hovered(cr) {
                button_hover_style()
            } else {
                Style::new().fg(theme.accent)
            };
            blk = blk.title_top(Line::from(Span::styled(" [×] ", close_style)).right_aligned());
        }
        let inner = blk.inner(rect);
        f.render_widget(blk, rect);
        if let Some(cr) = close_rect {
            self.hit(cr, Click::DialogKey(KeyCode::Esc));
        }
        let [body_area, hint_area, button_area] = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(controls.saturating_sub(u16::from(!buttons.is_empty()))),
            Constraint::Length(u16::from(!buttons.is_empty())),
        ])
        .areas(inner);
        let top = self.top_layer();
        self.sync_dialog_scroll_layer(top);
        let max_scroll = lines.saturating_sub(body_area.height);
        self.dialog_view.set((rect, max_scroll));
        let scroll = self.dialog_scroll.get().min(max_scroll);
        self.dialog_scroll.set(scroll);
        if top == TopLayer::Help {
            self.help_scroll.set(scroll);
        }
        f.render_widget(
            Paragraph::new(body.to_string())
                .style(theme.card_surface_style())
                .wrap(Wrap { trim: true })
                .scroll((scroll, 0)),
            body_area,
        );
        if max_scroll > 0 {
            self.draw_vertical_scrollbar(
                f,
                rect,
                scroll,
                max_scroll,
                ScrollbarKind::Dialog,
                Click::ScrollDialog,
            );
        }
        if show_lock_hint && hint_area.height > 0 {
            let hint_rect = Rect::new(hint_area.x, hint_area.y, hint_area.width, 1);
            f.render_widget(
                Paragraph::new("Choose a button or press Esc (background clicks locked)")
                    .style(Style::new().fg(th().warn)),
                hint_rect,
            );
        } else if title == "⚠ Problem" && hint_area.height > 0 {
            let hint_rect = Rect::new(hint_area.x, hint_area.y, hint_area.width, 1);
            f.render_widget(
                Paragraph::new("[Esc] dismiss · arrows scroll").style(th().muted_style()),
                hint_rect,
            );
        } else if max_scroll > 0 {
            let hint = Rect::new(inner.x, button_area.y.saturating_sub(1), inner.width, 1)
                .intersection(inner);
            f.render_widget(
                Paragraph::new("↑↓ / PgUp/Dn / wheel: read more").style(th().muted_style()),
                hint,
            );
        }
        if !buttons.is_empty() {
            let cells = Layout::horizontal(
                buttons
                    .iter()
                    .map(|_| Constraint::Ratio(1, buttons.len() as u32)),
            )
            .split(button_area);
            for (idx, ((label, click), cell)) in buttons.iter().zip(cells.iter()).enumerate() {
                let button_w = u16::try_from(Line::raw(*label).width()).unwrap_or(u16::MAX);
                let button = Rect::new(cell.x, cell.y, cell.width.min(button_w), cell.height);
                let style = if self.is_hovered(button) {
                    button_hover_style()
                } else {
                    dialog_button_style(idx, buttons.len())
                };
                f.render_widget(Paragraph::new(*label).style(style), button);
                self.hit(button, *click);
            }
        }
    }

    /// Top-right border rectangle for an overlay's ` [×] ` close button.
    pub(super) fn corner_close_rect(rect: Rect) -> Option<Rect> {
        if rect.height == 0 || rect.width < 8 {
            return None;
        }
        Some(Rect::new(rect.right().saturating_sub(6), rect.y, 5, 1))
    }

    /// Render a vertical scrollbar on the right border of `frame_rect` and
    /// register clickable + draggable track rows mapping proportionally onto `0..=max`.
    pub(super) fn draw_vertical_scrollbar<F>(
        &self,
        f: &mut Frame,
        frame_rect: Rect,
        scroll: u16,
        max: u16,
        kind: ScrollbarKind,
        make_click: F,
    ) where
        F: Fn(u16) -> Click,
    {
        if max == 0 || frame_rect.width < 2 || frame_rect.height < 3 {
            return;
        }
        let track = Rect::new(
            frame_rect.right().saturating_sub(1),
            frame_rect.y.saturating_add(1),
            1,
            frame_rect.height.saturating_sub(2),
        );
        let mut state =
            ScrollbarState::new(usize::from(max).saturating_add(1)).position(usize::from(scroll));
        let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None)
            .track_symbol(Some("│"))
            .thumb_symbol("█")
            .thumb_style(Style::new().fg(th().accent))
            .track_style(th().muted_style());
        f.render_stateful_widget(bar, track, &mut state);
        let is_modal = matches!(
            kind,
            ScrollbarKind::Dialog
                | ScrollbarKind::MoreActions
                | ScrollbarKind::ActivityHistory
                | ScrollbarKind::DoctorSheet
                | ScrollbarKind::DoctorDetail
                | ScrollbarKind::CameraDiagSheet
                | ScrollbarKind::SupportReportSheet
                | ScrollbarKind::LogsDrawer
                | ScrollbarKind::CommandPalette
        );
        let drag_target = if is_modal {
            DragTarget::ModalScrollbar {
                kind,
                track,
                max: usize::from(max),
            }
        } else {
            DragTarget::PageScrollbar {
                kind,
                track,
                max: usize::from(max),
            }
        };
        self.register_drag(track, drag_target);
        let h = track.height;
        for row in 0..h {
            let target = if h <= 1 {
                0
            } else {
                ((u32::from(row) * u32::from(max)) / u32::from(h - 1)) as u16
            };
            self.hit(Rect::new(track.x, track.y + row, 1, 1), make_click(target));
        }
    }

    /// Floating non-blocking status toast stack anchored cleanly inside the
    /// bottom-right interior of `main_pane` (never overlapping Session activity
    /// or the footer). Up to `MAX_VISIBLE_TOASTS` cards stack upward.
    pub(super) fn draw_toast(&self, f: &mut Frame, main_pane: Rect) {
        let toasts = self.visible_toasts();
        if toasts.is_empty() {
            return;
        }
        let inner = Rect::new(
            main_pane.x.saturating_add(1),
            main_pane.y.saturating_add(1),
            main_pane.width.saturating_sub(2),
            main_pane.height.saturating_sub(2),
        );
        if inner.width < 18 || inner.height == 0 {
            return;
        }
        let theme = th();
        let max_cards = usize::from(inner.height).min(MAX_VISIBLE_TOASTS);
        let bottom_y = inner.bottom().saturating_sub(1);
        let max_card_w = inner.width.min(72);
        for (slot, toast) in toasts.into_iter().rev().take(max_cards).enumerate() {
            let (glyph, sev_color) = match toast.kind {
                ToastKind::Info => ("✓", theme.ok),
                ToastKind::Warn => ("⚠", theme.warn),
                ToastKind::Error => ("✗", theme.err),
            };
            let max_msg_w = usize::from(max_card_w.saturating_sub(9)).max(6);
            let trimmed = clip_columns(&printable(&toast.message), max_msg_w);
            let full_text = format!(" {glyph} {trimmed}  [×] ");
            let w = (Line::raw(&full_text).width() as u16).min(inner.width);
            let y = bottom_y.saturating_sub(slot as u16);
            let x = inner.right().saturating_sub(w);
            let rect = Rect::new(x, y, w, 1);
            let close_rect =
                Rect::new(rect.right().saturating_sub(5), rect.y, 5.min(rect.width), 1);
            let line = if theme.uses_surface_elevation() {
                let bg = theme.bg_elevated;
                let close_style = if self.is_hovered(close_rect) {
                    theme.chrome_pill_hover_style()
                } else {
                    Style::new().fg(theme.muted).bg(bg)
                };
                Line::from(vec![
                    Span::styled(
                        format!(" {glyph} "),
                        Style::new()
                            .fg(sev_color)
                            .bg(bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{trimmed} "),
                        Style::new().fg(theme.fg_primary).bg(bg),
                    ),
                    Span::styled(" [×] ", close_style),
                ])
            } else {
                let close_style = if self.is_hovered(close_rect) {
                    button_hover_style()
                } else {
                    Style::new().add_modifier(Modifier::REVERSED)
                };
                Line::from(vec![
                    Span::styled(
                        format!(" {glyph} {trimmed} "),
                        Style::new()
                            .fg(sev_color)
                            .add_modifier(Modifier::REVERSED | Modifier::BOLD),
                    ),
                    Span::styled(" [×] ", close_style),
                ])
            };
            f.render_widget(Clear, rect);
            f.render_widget(Paragraph::new(line), rect);
            self.hit(rect, Click::DismissToast(toast.id));
        }
    }
}

/// Use the same grapheme-aware wrapper for layout and the scroll limit.
pub(super) fn wrapped_line_count(text: &str, width: usize) -> usize {
    if width == 0 {
        return 1;
    }
    Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .line_count(width.clamp(1, u16::MAX as usize) as u16)
}

/// A bold accent section header line.
/// The default five stacked regions of the screen. Tests and ordinary frames
/// use the compact recent-activity strip; [`App::frame_rows`] selects the
/// expanded history height when needed.
pub(super) fn tui_rows(area: Rect) -> [Rect; 5] {
    tui_rows_with_activity(area, ACTIVITY_COLLAPSED_ROWS)
}

pub(super) fn tui_rows_with_activity(area: Rect, activity_rows: u16) -> [Rect; 5] {
    // Keep three rows for the footer and recent Activity, plus a usable page
    // before expanding history. Overconstraining Min(6) at small heights can
    // squeeze the bordered footer/history down to two rows with no content.
    let activity_rows = activity_rows.min(area.height.saturating_sub(9));
    let body_min = 6.min(area.height.saturating_sub(5 + activity_rows));
    Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(body_min),
        Constraint::Length(activity_rows),
        Constraint::Length(3),
    ])
    .areas(area)
}

/// Map a footer chip's label to the key it fires when clicked.
pub(super) fn footer_keycode(k: &str) -> Option<KeyCode> {
    match k {
        "Tab" => Some(KeyCode::Tab),
        "enter" => Some(KeyCode::Enter),
        "space" => Some(KeyCode::Char(' ')),
        "esc" => Some(KeyCode::Esc),
        _ => {
            let mut ch = k.chars();
            match (ch.next(), ch.next()) {
                (Some(c), None) => Some(KeyCode::Char(c)),
                _ => None,
            }
        }
    }
}

/// A name clipped to a column slot with an ellipsis, so a long USB name
/// never pushes the role and status columns off the row. Measured in
/// terminal cells, not characters: a wide (CJK, emoji) name takes two
/// cells per character and is clipped accordingly.
pub(super) fn clip_columns(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let cells = |s: &str| Span::raw(s.to_owned()).width();
    if cells(text) <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    for ch in text.chars() {
        let mut candidate = out.clone();
        candidate.push(ch);
        if cells(&candidate) > width.saturating_sub(1) {
            break;
        }
        out = candidate;
    }
    out.push('…');
    out
}

/// Keep the trailing `F4 details` click target intact on narrow top borders by
/// clipping only the leading status caption when the full title overflows.
pub(super) fn fit_border_title_with_f4(title: &str, inner_w: usize) -> String {
    if Line::raw(title).width() <= inner_w {
        return title.to_owned();
    }
    const SUFFIX: &str = " · F4 details ";
    const COMPACT: &str = " F4 details ";
    let Some(prefix) = title.strip_suffix(SUFFIX) else {
        return clip_columns(title, inner_w);
    };
    let suffix_w = Line::raw(SUFFIX).width();
    if inner_w >= suffix_w + 4 {
        let prefix_budget = inner_w - suffix_w;
        format!("{}{SUFFIX}", clip_columns(prefix, prefix_budget))
    } else if inner_w >= Line::raw(COMPACT).width() {
        COMPACT.to_owned()
    } else {
        title.to_owned()
    }
}

/// "1 scan", "3 scans".
pub(super) fn scan_count(scans: usize) -> String {
    if scans == 1 {
        "1 scan".into()
    } else {
        format!("{scans} scans")
    }
}

/// A scan count against the capture target (ADR-0030 §2): what is stored,
/// never whether recognition is ready, and nothing about glasses or
/// lighting, which the store does not record. `live_only` marks a count
/// that is the loaded recognizer's share of scans made by several.
pub(super) fn capture_count(scans: usize, target_met: bool, live_only: bool) -> String {
    let which = if live_only {
        " for the loaded recognizer"
    } else {
        ""
    };
    if target_met {
        format!("{}{which} · capture target met", scan_count(scans))
    } else {
        format!("{scans} of {ENROLL_SCANS} scans{which} (capture target)")
    }
}

/// `facts` joined by " · " into lines at most `width` cells wide where
/// they fit: a fact that does not fit moves whole to the next line,
/// indented under the first. What still does not fit is for [`clip_line`]
/// to end in an ellipsis.
pub(super) fn fact_lines(facts: &[String], width: usize, style: Style) -> Vec<Line<'static>> {
    let indent = facts
        .first()
        .map_or(0, |first| first.len() - first.trim_start().len());
    let indent = " ".repeat(indent + 4);
    let mut lines: Vec<String> = Vec::new();
    for fact in facts {
        match lines.last_mut() {
            Some(line) if Span::raw(format!("{line} · {fact}")).width() <= width => {
                line.push_str(" · ");
                line.push_str(fact);
            }
            Some(_) => lines.push(format!("{indent}{fact}")),
            None => lines.push(fact.clone()),
        }
    }
    lines
        .into_iter()
        .map(|line| Line::from(Span::styled(line, style)))
        .collect()
}

/// A styled line clipped to `width` cells, ending in an ellipsis when it
/// was wider (ADR-0030 §1.7): [`clip_columns`] across spans, each kept
/// span keeping its style.
pub(super) fn clip_line(mut line: Line<'_>, width: usize) -> Line<'_> {
    if line.width() <= width {
        return line;
    }
    let mut room = width.saturating_sub(1);
    let mut kept = Vec::new();
    for span in std::mem::take(&mut line.spans) {
        let cells = span.width();
        if cells <= room {
            room -= cells;
            kept.push(span);
            continue;
        }
        let mut text = String::new();
        for ch in span.content.chars() {
            let mut candidate = text.clone();
            candidate.push(ch);
            if Span::raw(candidate.clone()).width() > room {
                break;
            }
            text = candidate;
        }
        text.push('…');
        kept.push(Span::styled(text, span.style));
        break;
    }
    line.spans = kept;
    line
}

/// The local zone's offset from UTC at `at` (unix seconds), in seconds
/// east, for dates a person reads; `None` when the C library cannot say.
pub(super) fn local_utc_offset(at: u64) -> Option<i64> {
    let at = libc::time_t::try_from(at).ok()?;
    let mut broken_down = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: `at` is a live local and `broken_down` is writable storage for
    // exactly one `tm`; `localtime_r` keeps neither pointer.
    let result = unsafe { libc::localtime_r(&at, broken_down.as_mut_ptr()) };
    if result.is_null() {
        return None;
    }
    // SAFETY: `localtime_r` returned its non-null destination pointer, so it
    // initialized the `tm` before this read.
    let broken_down = unsafe { broken_down.assume_init() };
    #[allow(
        clippy::unnecessary_cast,
        reason = "`c_long` is 32 bits on some targets"
    )]
    let offset = broken_down.tm_gmtoff as i64;
    Some(offset)
}

/// `text` clipped to `width` cells and padded with spaces to exactly that
/// many cells, so the next column starts where it should whatever the
/// script.
pub(super) fn fit_columns(text: &str, width: usize) -> String {
    let mut out = clip_columns(text, width);
    let used = Span::raw(out.clone()).width();
    out.extend(std::iter::repeat_n(' ', width.saturating_sub(used)));
    out
}

/// Truncate `text` to fit within `max_width` display columns using a visible
/// middle ellipsis (`abc…456`) so both leading and trailing distinguishing
/// characters stay visible when shortening long managed account names.
pub(super) fn middle_ellipsis_columns(text: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if Span::raw(text).width() <= max_width {
        return text.to_string();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let char_width = |ch: char| {
        let mut buf = [0u8; 4];
        Span::raw(&*ch.encode_utf8(&mut buf)).width()
    };
    let budget = max_width - 1;
    let mut head_budget = budget / 2;
    let mut tail_budget = budget - head_budget;
    if head_budget == 0 {
        // Prefer at least one leading cell when max_width == 2.
        head_budget = 1;
        tail_budget = 0;
    }

    let mut head = String::new();
    let mut head_w = 0usize;
    let mut head_count = 0usize;
    for ch in text.chars() {
        let cw = char_width(ch);
        if head_w + cw > head_budget {
            break;
        }
        head.push(ch);
        head_w += cw;
        head_count += 1;
    }
    // Reclaim any unused head cells (e.g. before a 2-cell CJK char) for tail.
    tail_budget += head_budget.saturating_sub(head_w);

    let total_chars = text.chars().count();
    let mut tail_rev: Vec<char> = Vec::new();
    let mut tail_w = 0usize;
    for ch in text
        .chars()
        .rev()
        .take(total_chars.saturating_sub(head_count))
    {
        let cw = char_width(ch);
        if tail_w + cw > tail_budget {
            break;
        }
        tail_rev.push(ch);
        tail_w += cw;
    }
    tail_rev.reverse();

    let mut out = String::with_capacity(head.len() + 3 + tail_rev.len() * 4);
    out.push_str(&head);
    out.push('…');
    for ch in tail_rev {
        out.push(ch);
    }
    out
}

/// Exact `ratatui-widgets` vertical scrollbar thumb interval `(thumb_start_rel, thumb_len)`
/// for a track with `begin_symbol(None)`, `end_symbol(None)`, `content_length = max + 1`,
/// and default viewport length equal to `track_len`.
pub(super) fn ratatui_scrollbar_thumb(track_len: usize, pos: usize, max: usize) -> (usize, usize) {
    if track_len == 0 {
        return (0, 0);
    }
    let rounding_divide = |num: usize, den: usize| (num + den / 2) / den;
    let start_position = pos.min(max);
    let max_viewport_position = max.saturating_add(track_len);
    if max_viewport_position == 0 {
        return (0, track_len);
    }
    let thumb_len = rounding_divide(track_len.saturating_mul(track_len), max_viewport_position)
        .clamp(1, track_len);
    let thumb_start = rounding_divide(
        start_position.saturating_mul(track_len),
        max_viewport_position,
    )
    .clamp(0, track_len.saturating_sub(thumb_len));
    (thumb_start, thumb_len)
}

/// Rewrite rendered buffer cells on bare Linux virtual consoles (`TERM=linux`)
/// so stock VGA console fonts never substitute solid replacement blocks for
/// rounded corners or geometric marks, and never render low-contrast `DIM`
/// (`#555555`), `DarkGray`, brown `Yellow` (`#AA5500`), or dark `Red`/`Blue`.
pub(super) fn sanitize_linux_console_buffer(f: &mut Frame) {
    let theme = th();
    let keep_no_color = theme.depth == theme::ColorDepth::Monochrome || theme.high_contrast;
    let area = f.area();
    let buf = f.buffer_mut();
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            let cell = &mut buf[(x, y)];
            cell.modifier.remove(Modifier::DIM);
            // On bare Linux VGA consoles (`TERM=linux`), combining BOLD with
            // REVERSED (`SGR 1;7`) renders VGA bright-black `#555555` over
            // `#AAAAAA` (3.21:1). Normal-intensity REVERSED renders `#000000`
            // over `#AAAAAA` (9.04:1), exceeding WCAG AA 4.5:1.
            if cell.modifier.contains(Modifier::REVERSED) {
                cell.modifier.remove(Modifier::BOLD);
            }
            if !keep_no_color {
                match cell.fg {
                    Color::DarkGray => {
                        cell.set_fg(Color::Reset);
                    }
                    Color::Yellow => {
                        cell.set_fg(Color::LightYellow);
                    }
                    Color::Red => {
                        cell.set_fg(Color::LightRed);
                    }
                    Color::Blue => {
                        cell.set_fg(Color::Cyan);
                    }
                    _ => {}
                }
            }
            let replacement = match cell.symbol() {
                "╭" => Some("┌"),
                "╮" => Some("┐"),
                "╰" => Some("└"),
                "╯" => Some("┘"),
                "ℹ" => Some("i"),
                "●" | "•" => Some("*"),
                "○" => Some("o"),
                "◐" | "⠋" | "⠙" | "⠹" | "⠸" | "⠼" | "⠴" | "⠦" | "⠧" | "⠇" | "⠏" => {
                    Some("~")
                }
                "✕" | "✗" | "×" => Some("x"),
                "⚠" | "≠" => Some("!"),
                "✓" => Some("+"),
                "▏" => Some("|"),
                "▎" | "›" | "▸" | "→" | "↳" | "▶" => Some(">"),
                "←" | "≤" => Some("<"),
                "▾" | "▼" | "↓" => Some("v"),
                "▲" | "↑" => Some("^"),
                "…" => Some("."),
                "·" => Some("-"),
                "━" | "▓" => Some("="),
                "█" => Some("#"),
                "▒" => Some("+"),
                "░" => Some("."),
                "▪" | "◆" => Some("*"),
                _ => None,
            };
            if let Some(sym) = replacement {
                cell.set_symbol(sym);
            }
        }
    }
}

/// Device-supplied text for a screen: control characters blanked so a
/// crafted descriptor (name or serial) cannot inject terminal sequences.
pub(super) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// What the suspended terminal prints after the TUI wrote a support report,
/// and its Activity entry: the report's absolute path with the running
/// account's home (`homes`, empty for root) shown as `~`, then where to
/// report a problem.
pub(super) fn support_report_created(
    absolute: &std::path::Path,
    homes: &[std::path::PathBuf],
    who: crate::where_to_report::ReportRun,
) -> (String, String) {
    let shown = crate::where_to_report::display_path(absolute, homes);
    (
        format!(
            "Support report created: {shown}\n\
             Inspect it before sharing (no camera data was captured).\n{}",
            crate::where_to_report::after_support_report(who)
        ),
        format!("Support report created: {shown}; inspect it before sharing"),
    )
}

pub(super) fn section(title: &str) -> Line<'static> {
    Line::from(Span::styled(
        title.to_string(),
        Style::new().fg(th().accent).add_modifier(Modifier::BOLD),
    ))
}

/// Green ● ON / dim ○ off badge.
pub(super) fn onoff(on: bool) -> Span<'static> {
    if on {
        Span::styled(
            "● yes",
            Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled("○ no", th().muted_style())
    }
}

/// [`onoff`] with the honest third state: `None` means the question was never
/// answered (daemon unreachable), which must render as unknown, never as "no".
/// Same glyph and reasoning as the Done tab's root-only badge.
pub(super) fn onoff_opt(state: Option<bool>) -> Span<'static> {
    match state {
        Some(v) => onoff(v),
        None => Span::styled("◐ unknown", Style::new().fg(th().warn)),
    }
}

/// A screen state row: 2-space indent, label padded to `w`, then the value
/// span. One shape for every status line so screens line up the same way.
pub(super) fn state_row(label: &str, w: usize, value: Span<'static>) -> Line<'static> {
    Line::from(vec![Span::raw(format!("  {label:<w$}")), value])
}

/// Explicit authored actions: one row per action, no spacer rows (ADR-0030
/// §1.4). The row metadata travels with the text so labels and wrapped
/// continuations share one target.
pub(super) fn push_page_actions(
    lines: &mut Vec<Line<'_>>,
    actions: &mut Vec<(usize, KeyCode)>,
    items: &[(&str, &str)],
) {
    for (key, label) in items {
        push_page_action(lines, actions, key, label, "");
    }
}

pub(super) fn push_page_action(
    lines: &mut Vec<Line<'_>>,
    actions: &mut Vec<(usize, KeyCode)>,
    key: &str,
    label: &str,
    detail: &str,
) {
    if let Some(code) = footer_keycode(key) {
        actions.push((lines.len(), code));
    }
    let mut spans = vec![Span::styled(
        format!("  [{key}] {label}"),
        Style::new().fg(th().accent),
    )];
    if !detail.is_empty() {
        spans.push(Span::styled(format!("  {detail}"), th().muted_style()));
    }
    lines.push(Line::from(spans));
}

/// Append the action `[key] label` to `spans`, the row that becomes line
/// `line` of a page paragraph, with a click target on the cells it
/// occupies (ADR-0030 §1.4): several actions, or a fact and its action,
/// can share a row, and each acts only where its words are. The row must
/// fit the page's width: a row that wraps gets no column target.
pub(super) fn append_row_action(
    spans: &mut Vec<Span<'_>>,
    targets: &mut Vec<PageTarget>,
    line: usize,
    key: &str,
    label: &str,
) {
    let start = spans.iter().map(Span::width).sum::<usize>();
    let action = Span::styled(format!("[{key}] {label}"), Style::new().fg(th().accent));
    let end = start + action.width();
    if let Some(code) = footer_keycode(key) {
        let cell = |x: usize| u16::try_from(x).unwrap_or(u16::MAX);
        targets.push(PageTarget {
            line,
            columns: Some((cell(start), cell(end))),
            click: Click::Key(code),
        });
    }
    spans.push(action);
}

/// A page's actions on one row (ADR-0030 §1.4): `[key] label` two spaces
/// apart, each a click target on its own cells. An action the row cannot
/// hold within `width` starts a further row rather than being cut; one
/// wider than `width` on its own takes a row alone, which wraps and acts
/// as a whole, as a `push_page_action` row does.
pub(super) fn push_action_row(
    lines: &mut Vec<Line<'_>>,
    targets: &mut Vec<PageTarget>,
    items: &[(&str, &str)],
    width: u16,
) {
    let width = usize::from(width);
    let mut row: Vec<Span<'static>> = Vec::new();
    let mut row_targets = Vec::new();
    for (key, label) in items {
        let needed = Span::raw(format!("  [{key}] {label}")).width();
        let used = row.iter().map(Span::width).sum::<usize>();
        if !row.is_empty() && used + needed > width {
            lines.push(Line::from(std::mem::take(&mut row)));
            targets.append(&mut row_targets);
        }
        if row.is_empty() && needed > width {
            let mut alone = Vec::new();
            push_page_action(lines, &mut alone, key, label, "");
            targets.extend(
                alone
                    .into_iter()
                    .map(|(line, code)| PageTarget::whole(line, Click::Key(code))),
            );
            continue;
        }
        row.push(Span::raw("  "));
        append_row_action(&mut row, &mut row_targets, lines.len(), key, label);
    }
    if !row.is_empty() {
        lines.push(Line::from(row));
        targets.append(&mut row_targets);
    }
}

/// Highlight one action on a row that carries several (ADR-0030 §1.4):
/// only the spans inside `columns`, the cells its words occupy.
pub(super) fn highlight_columns(line: Line<'_>, cols: (u16, u16)) -> Line<'_> {
    highlight_columns_style(line, cols, selected_style())
}

/// Patch `style` onto only the spans inside `columns` on a shared row.
pub(super) fn highlight_columns_style(
    mut line: Line<'_>,
    (start, end): (u16, u16),
    style: Style,
) -> Line<'_> {
    let mut x = 0usize;
    for span in &mut line.spans {
        let width = span.width();
        if x >= usize::from(start) && x + width <= usize::from(end) {
            span.style = span.style.patch(style);
        }
        x += width;
    }
    line
}

/// Human label for the stored auth method string (`Method::as_str()`): the raw
/// `"both"` reads as opaque, so spell out the coexistence.
pub(super) fn method_label(method: &str) -> String {
    match method {
        "both" => "face + fingerprint (either)".to_string(),
        "auto" => "auto (face; fingerprint if present)".to_string(),
        "fingerprint" => "fingerprint".to_string(),
        "face" => "face".to_string(),
        other => other.to_string(),
    }
}

/// The Wallet's binding in words (ADR-0030 §1.10): the seal's tier and how
/// it binds, from the daemon's policy text (`PolicyKind::describe` in
/// irlume-core), without the NV index that text carries for a pcrlock
/// seal. `None` for text that names no tier.
pub(super) fn seal_tier_label(policy: &str) -> Option<String> {
    let tier = ["Tier 1", "Tier 2", "Tier 3"]
        .into_iter()
        .find(|tier| policy.contains(tier))?;
    let how = if policy.contains("pcrlock") {
        "pcrlock"
    } else if policy.contains("PolicyAuthorize") {
        "signed policy"
    } else if policy.contains("PolicyPCR") {
        "literal PCRs"
    } else {
        return Some(tier.to_string());
    };
    Some(format!("{tier} · {how}"))
}

/// "N profile(s), M scan(s)" or a dim "none". `live` is how many of those
/// scans the loaded recognizer can match, `None` when the daemon does not
/// report it. Zero live scans is a warning, not a green badge: enrollment
/// that cannot match is not healthy, however many scans it holds (#288).
/// `known` = a ListProfiles has landed; an empty list before that is "not
/// observed", and "○ none" there prompted enrolled users to re-enroll.
pub(super) fn count_badge(
    known: bool,
    profiles: usize,
    scans: usize,
    live: Option<usize>,
) -> Span<'static> {
    if profiles == 0 {
        if !known {
            return Span::styled(
                "◐ unknown (profile list not read)",
                Style::new().fg(th().warn),
            );
        }
        return Span::styled("○ none", th().muted_style());
    }
    match live {
        Some(0) => Span::styled(
            format!("● {profiles} profile(s), {scans} scan(s), none for the loaded recognizer"),
            Style::new().fg(th().warn).add_modifier(Modifier::BOLD),
        ),
        _ => Span::styled(
            format!("● {profiles} profile(s), {scans} scan(s)"),
            Style::new().fg(th().ok).add_modifier(Modifier::BOLD),
        ),
    }
}

pub(super) fn enrollment_progress_line(
    captured: usize,
    total: usize,
    width: usize,
) -> Line<'static> {
    let digits = captured.max(total).to_string().len();
    let count = format!("{captured:digits$} of {total} captured");
    if width == 0 {
        return Line::raw(count);
    }
    let filled = (captured.saturating_mul(width) / total.max(1)).min(width);
    let empty = width.saturating_sub(filled);
    let theme = th();
    let muted_style = if theme.high_contrast {
        Style::new()
    } else {
        Style::new().fg(theme.muted).add_modifier(Modifier::DIM)
    };
    let filled_style = Style::new().fg(theme.accent).add_modifier(Modifier::BOLD);
    let mut spans = vec![Span::styled("[", muted_style)];
    if filled > 0 {
        spans.push(Span::styled("━".repeat(filled), filled_style));
    }
    if empty > 0 {
        spans.push(Span::styled("─".repeat(empty), muted_style));
    }
    spans.push(Span::styled("]", muted_style));
    spans.push(Span::raw(format!("  {count}")));
    Line::from(spans)
}

#[expect(
    clippy::too_many_arguments,
    reason = "draws one enrollment screen panel from current view state"
)]
pub(super) fn draw_enrollment_panel(
    f: &mut Frame,
    area: Rect,
    cue: Line<'_>,
    (captured, total): (usize, usize),
    profile: &str,
    detail: String,
    guide: framing_viewfinder::Guide,
    report: Option<&irlume_common::PositionReport>,
) {
    let bar_width = usize::from(area.width.saturating_sub(23).min(24));
    let progress = enrollment_progress_line(captured, total, bar_width);
    let profile = Line::raw(format!("Profile '{profile}'"));
    let detail = if detail.is_empty() {
        Line::from(Span::styled(
            "Embeddings only · no photos saved",
            th().muted_style(),
        ))
    } else {
        Line::raw(detail)
    };
    if !framing_viewfinder::draw_stack_with_telemetry(
        f,
        area,
        cue.clone(),
        vec![progress.clone()],
        vec![profile.clone(), detail.clone()],
        guide,
        report,
        Some((captured, total)),
    ) {
        f.render_widget(
            Paragraph::new(vec![cue, progress, profile, detail]).wrap(Wrap { trim: false }),
            area,
        );
    }
}

/// Locate the exact visible screen rectangles of a column span `(start, end)`
/// inside a wrapped paragraph line by rendering that single line through
/// Ratatui's own wrapper into a scratch buffer with an unused modifier tag.
fn wrapped_column_rects(
    line: &Line<'_>,
    columns: (u16, u16),
    area_x: u16,
    rect: Rect,
    height: u16,
    skipped: u16,
) -> Vec<Rect> {
    if rect.width == 0 || rect.height == 0 || height == 0 {
        return Vec::new();
    }
    let tagged = highlight_columns_style(
        line.clone(),
        columns,
        Style::new().add_modifier(Modifier::SLOW_BLINK),
    );
    let scratch_area = Rect::new(0, 0, rect.width, height);
    let mut buf = ratatui::buffer::Buffer::empty(scratch_area);
    ratatui::widgets::Widget::render(
        Paragraph::new(tagged).wrap(Wrap { trim: false }),
        scratch_area,
        &mut buf,
    );
    let mut out = Vec::new();
    let last_row = skipped.saturating_add(rect.height).min(height);
    for row_idx in skipped..last_row {
        let mut run_start: Option<u16> = None;
        let mut continuation_marked: usize = 0;
        for col in 0..rect.width {
            let marked = buf.cell((col, row_idx)).is_some_and(|c| {
                if c.modifier.contains(Modifier::SLOW_BLINK) {
                    continuation_marked = Span::raw(c.symbol()).width().saturating_sub(1);
                    true
                } else if continuation_marked > 0 {
                    continuation_marked -= 1;
                    true
                } else {
                    false
                }
            });
            match (marked, run_start) {
                (true, None) => run_start = Some(col),
                (false, Some(start)) => {
                    out.push(Rect::new(
                        area_x.saturating_add(start),
                        rect.y.saturating_add(row_idx.saturating_sub(skipped)),
                        col.saturating_sub(start),
                        1,
                    ));
                    run_start = None;
                }
                _ => {}
            }
        }
        if let Some(start) = run_start {
            out.push(Rect::new(
                area_x.saturating_add(start),
                rect.y.saturating_add(row_idx.saturating_sub(skipped)),
                rect.width.saturating_sub(start),
                1,
            ));
        }
    }
    out
}

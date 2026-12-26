// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Cameras (`SC_CAMERAS`) and Fingerprint (`SC_FINGERPRINT`) views.

use crate::tui::*;

impl App {
    /// The details panel for one listed pair (ADR-0029): identity, nodes,
    /// connection, enrollment facts and privacy — everything the row used
    /// to carry, plus what the enrollment knows about this camera.
    pub(in crate::tui) fn camera_details_lines(
        &self,
        p: &irlume_common::CameraPairInfo,
        configured: bool,
    ) -> Vec<Line<'static>> {
        let role = self.camera_role(p);
        let role_text = match role {
            CameraRole::Secondary(index) => format!("Added camera #{index}"),
            // Unknown for one of three reasons the details can name.
            CameraRole::Unknown
                if p.identity.is_none() && p.serial_present && p.handle.is_none() =>
            {
                "role unknown (serial shown to root only; a newer daemon resolves this)".into()
            }
            CameraRole::Unknown if p.id.is_none() => "role unknown (no USB identity)".into(),
            CameraRole::Unknown => "role unknown (enrollment not observed yet)".into(),
            other => other.label().to_string(),
        };
        let mut lines = vec![section(&format!("{} — {role_text}", camera_row_name(p)))];
        // The full binding identity when the daemon sends it; the legacy
        // vid:pid alone from an older daemon, whose serial state is then
        // unknown rather than "none".
        let identity = match (
            p.identity.as_deref().map(printable),
            p.id.as_deref().map(printable),
        ) {
            (Some(identity), _) if p.serial_present => {
                Span::raw(format!("{identity} · serial present"))
            }
            (Some(identity), _) => Span::styled(
                format!(
                    "{identity} · no serial: another unit of this model could not be told apart"
                ),
                Style::new().fg(th().warn),
            ),
            // No identity: the daemon withholds the serial from a non-root
            // peer (serial_present still tells whether one exists), or it
            // predates the field.
            (None, Some(id)) if p.serial_present => Span::styled(
                format!("{id} · serial present (shown to root only)"),
                Style::new().dim(),
            ),
            (None, Some(id)) => Span::styled(
                format!("{id} · no serial reported (none, or an older daemon)"),
                Style::new().dim(),
            ),
            (None, None) => {
                Span::styled("no USB descriptor readable".to_string(), Style::new().dim())
            }
        };
        lines.push(state_row("identity", 12, identity));
        lines.push(state_row(
            "nodes",
            12,
            Span::raw(format!("{} (RGB) + {} (IR)", p.rgb, p.ir)),
        ));
        lines.push(state_row(
            "connection",
            12,
            Span::raw(format!(
                "{}{}",
                if p.fixed { "built-in" } else { "external USB" },
                if configured {
                    " · the daemon's configured pair"
                } else {
                    ""
                }
            )),
        ));
        let enrolled = match role {
            CameraRole::Primary => Span::raw(format!(
                "primary enrollment · {} profile(s)",
                self.profiles.len()
            )),
            CameraRole::Secondary(index) => {
                let group = &self.camera_groups[index - 1];
                let scans: usize = group.profiles.iter().map(|profile| profile.scans).sum();
                Span::raw(format!(
                    "added camera · {} profile(s), {scans} scan(s) · store generation {}{}",
                    group.profiles.len(),
                    group.generation,
                    if group.stale {
                        " · inactive: the primary enrollment changed"
                    } else {
                        ""
                    }
                ))
            }
            // `irlume enroll --add-camera` adds the daemon's configured pair
            // to an existing enrollment, for the one profile it names when
            // there are several, so the advice depends on all three.
            CameraRole::Unenrolled => {
                let add = format!(
                    "`irlume enroll --add-camera{}`",
                    if self.profiles.len() > 1 {
                        " --name <profile>"
                    } else {
                        ""
                    }
                );
                Span::styled(
                    if self.profiles_loaded && self.profiles.is_empty() {
                        "not enrolled for this account · enroll a face on Faces first".to_string()
                    } else if configured {
                        format!("not enrolled for this account · add it with {add}")
                    } else {
                        format!(
                            "not enrolled for this account · make it the daemon's camera, then add it with {add}"
                        )
                    },
                    Style::new().dim(),
                )
            }
            CameraRole::Unknown => Span::styled("unknown".to_string(), Style::new().dim()),
        };
        lines.push(state_row("enrolled", 12, enrolled));
        let privacy = if p.privacy && self.source_usable(Source::CameraPrivacy) {
            let label = match self.probes.smbios_shutter {
                Some(shutter) => match shutter.privacy_refusal_hint() {
                    Some(hint) => format!("⚠ {} ({hint})", shutter.label()),
                    None => "⚠ shutter or switch ON".to_string(),
                },
                None => "⚠ shutter or switch ON".to_string(),
            };
            Span::styled(label, Style::new().fg(th().err))
        } else if !self.source_usable(Source::CameraPrivacy) {
            Span::styled("◐ unobserved".to_string(), Style::new().fg(th().warn))
        } else {
            Span::styled("● open".to_string(), Style::new().fg(th().ok))
        };
        lines.push(state_row("privacy", 12, privacy));
        lines
    }

    /// Responsive column widths `(name_w, role_w, kind_w)` for the Cameras
    /// table. Reserves `>= 20` columns at `90x24` and `>= 16` columns on
    /// narrower panes for `Status` so `⚠ privacy ON` and `● ready` stay whole
    /// while long camera names ellipsize first.
    pub(in crate::tui) fn camera_column_widths(
        total_width: usize,
        wide: bool,
    ) -> (usize, usize, usize) {
        let avail = total_width.saturating_sub(3); // leading " ● " / "▎● " marker
        let kind_w = if !wide && total_width >= 86 { 10 } else { 0 };
        let status_min = if total_width >= 60 { 20 } else { 16 };
        let budget = avail.saturating_sub(kind_w + status_min);
        let role_w = if budget >= 49 {
            22
        } else if budget >= 38 {
            19
        } else if budget >= 30 {
            16
        } else {
            budget / 2
        };
        let name_w = budget.saturating_sub(role_w).clamp(8, 27);
        (name_w, role_w, kind_w)
    }

    pub(in crate::tui) fn draw_cameras(&self, f: &mut Frame, area: Rect) {
        // Wide terminals get the selected camera's details in a right-hand
        // column, always; narrower ones keep the Enter panel below the list.
        let (left_area, details_area) = self.details_split(area, Self::CAMERA_LIST_MIN_WIDTH);
        let wide = details_area.is_some();
        let area = Self::split_left_with_gutter(left_area, wide);
        let mut page_actions = Vec::new();
        // The active pair comes from the daemon's Health, NOT from
        // select_pair(): that helper falls through to discovery when no
        // explicit pair is configured, and discovery opens every node. This
        // is a DRAW function, so it ran per frame (#187). Health reports the
        // selected configuration, not open devices or an active capture.
        let (argb, air) = self
            .health
            .as_ref()
            .map(|h| {
                (
                    h.rgb_dev.clone().unwrap_or_default(),
                    h.ir_dev.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        let inventory = self.current_inventory();
        let pairs = if inventory.is_some() && self.source_usable(Source::Cameras) {
            self.pairs.as_slice()
        } else {
            &[]
        };
        let filtered_indices: Vec<usize> = if pairs.is_empty() {
            Vec::new()
        } else {
            self.filtered_camera_indices()
                .into_iter()
                .filter(|&idx| idx < pairs.len())
                .collect()
        };
        let filtering = self.active_filter_query().is_some();
        // Size the list to its rows (header + one row per camera/note) so the
        // info block sits right under it instead of a stretched gap; leftover
        // space stays empty at the bottom (content near the top).
        let shown_count = if filtering {
            filtered_indices.len()
        } else {
            pairs.len()
        };
        let wrap_advisory = |advisory: &str, max_cols: usize| -> Vec<String> {
            let first_prefix = " ⚠ ";
            let cont_prefix = "   ";
            let prefix_w = Line::raw(first_prefix).width();
            let avail = max_cols.saturating_sub(prefix_w).max(8);
            let mut out = Vec::new();
            let mut cur = String::new();
            let mut cur_w = 0usize;
            for word in advisory.split_whitespace() {
                let ww = Line::raw(word).width();
                if cur.is_empty() {
                    cur.push_str(word);
                    cur_w = ww;
                } else if cur_w + 1 + ww <= avail {
                    cur.push(' ');
                    cur.push_str(word);
                    cur_w += 1 + ww;
                } else {
                    let prefix = if out.is_empty() {
                        first_prefix
                    } else {
                        cont_prefix
                    };
                    out.push(format!("{prefix}{cur}"));
                    cur = word.to_string();
                    cur_w = ww;
                }
            }
            if !cur.is_empty() || out.is_empty() {
                let prefix = if out.is_empty() {
                    first_prefix
                } else {
                    cont_prefix
                };
                out.push(format!("{prefix}{cur}"));
            }
            out
        };
        let wrapped_mipi: Vec<Vec<String>> = if pairs.is_empty()
            && inventory.is_some_and(|inv| inv.candidates.is_empty())
            && !self.probes.mipi_advisories.is_empty()
        {
            self.probes
                .mipi_advisories
                .iter()
                .map(|adv| wrap_advisory(adv, usize::from(area.width)))
                .collect()
        } else {
            Vec::new()
        };
        let mipi_lines: usize = wrapped_mipi.iter().map(Vec::len).sum();
        let list_rows = shown_count
            .max(inventory.map_or(0, |value| value.candidates.len()))
            .max(mipi_lines)
            .max(1) as u16
            + 1;
        let [list_area, info_area] = Layout::vertical([
            Constraint::Length((list_rows + 1).min(area.height.saturating_sub(1).max(1))),
            Constraint::Min(0),
        ])
        .areas(area);

        // No inner border (whitespace over chrome; the content panel already
        // frames this). A section header carries what the border title did.
        let [hdr_area, rows_area] = Layout::vertical([
            Constraint::Length(u16::from(list_area.height > 1)),
            Constraint::Min(1),
        ])
        .areas(list_area);
        let show_scrollbar = shown_count > usize::from(rows_area.height)
            && rows_area.width > 3
            && rows_area.height >= 2;
        let list_draw_area = if show_scrollbar {
            Rect::new(
                rows_area.x,
                rows_area.y,
                rows_area.width.saturating_sub(1),
                rows_area.height,
            )
        } else {
            rows_area
        };
        let row_width = usize::from(list_draw_area.width);
        let (name_w, role_w, kind_w) = Self::camera_column_widths(row_width, wide);
        let theme = th();

        // ---- selectable list of trusted (physical) Hello camera pairs ----
        // No pair ≠ no camera: an RGB-only device still serves the convenience
        // tier, so show what exists instead of only an error line.
        let items: Vec<ListItem> = if pairs.is_empty() {
            let mut v = Vec::new();
            if let Some(inventory) = inventory {
                for candidate in &inventory.candidates {
                    v.push(ListItem::new(Line::raw(format!(
                        " ◐ {} · {}",
                        if self.camera_load.is_some() {
                            "Inspecting"
                        } else {
                            "Attached; inspect roles"
                        },
                        candidate.endpoint_paths.join(" + ")
                    ))));
                }
            }
            if v.is_empty() {
                if !wrapped_mipi.is_empty() {
                    let warn_style = Style::new().fg(theme.warn);
                    for adv_lines in &wrapped_mipi {
                        let text: Vec<Line<'static>> = adv_lines
                            .iter()
                            .map(|line| Line::from(Span::styled(line.clone(), warn_style)))
                            .collect();
                        v.push(ListItem::new(text));
                    }
                } else {
                    // Only claim "none" when the daemon actually said so. An
                    // unanswered ListCameras (daemon down, busy with a capture,
                    // or older than the request) is not an observation, and
                    // printing "no camera found" for it contradicted the active
                    // pair shown right below (#187).
                    v.push(ListItem::new(Span::styled(
                        if inventory.is_some() {
                            "No UVC candidates in the current passive inventory; other camera backends are not covered."
                        } else {
                            "Current camera inventory unavailable; no hardware absence is inferred."
                        },
                        Style::new().dim(),
                    )));
                }
            }
            v
        } else if filtered_indices.is_empty() {
            vec![ListItem::new(Span::styled(
                "No cameras match the active filter (press Esc to clear).",
                Style::new().dim(),
            ))]
        } else {
            // Name, role, kind, then the one status that matters right now
            // (ADR-0029). Nodes and USB ids live in the details panel.
            let external_blocked = self
                .preferences
                .filter(|_| self.source_usable(Source::Preferences))
                .and_then(|state| state.forbid_external_cameras);
            filtered_indices
                .iter()
                .map(|&idx| {
                    let p = &pairs[idx];
                    let selected = idx == self.cam_sel;
                    let active = p.rgb == argb && p.ir == air;
                    let kind = if p.fixed { "built-in" } else { "external" };
                    let priv_on = p.privacy && self.source_usable(Source::CameraPrivacy);
                    let role = self.camera_role(p);
                    let role_text = match role {
                        CameraRole::Secondary(index) => format!("Added camera #{index}"),
                        other => other.label().to_string(),
                    };
                    // A group whose store is stale cannot authenticate until
                    // it is re-authorized (ADR-0024 §1.1): the row says so
                    // instead of "ready".
                    let stale = matches!(role, CameraRole::Secondary(index)
                        if self.camera_groups.get(index - 1).is_some_and(|group| group.stale));
                    let no_usable_scans = self.no_usable_scans_for(role);
                    let lead = if selected && theme.uses_surface_elevation() {
                        Span::styled("▎", Style::new().fg(theme.accent))
                    } else {
                        Span::raw(" ")
                    };
                    let mut spans = vec![
                        lead,
                        Span::styled(
                            if active { "● " } else { "○ " },
                            Style::new().fg(if active { theme.ok } else { Color::Reset }),
                        ),
                        Span::styled(
                            format!(
                                "{} ",
                                fit_columns(&camera_row_name(p), name_w.saturating_sub(1))
                            ),
                            if active {
                                Style::new().add_modifier(Modifier::BOLD)
                            } else {
                                Style::new()
                            },
                        ),
                        Span::styled(
                            format!("{} ", fit_columns(&role_text, role_w.saturating_sub(1))),
                            match role {
                                CameraRole::Unenrolled | CameraRole::Unknown => Style::new().dim(),
                                _ => Style::new().fg(theme.accent),
                            },
                        ),
                    ];
                    if kind_w > 0 {
                        spans.push(Span::styled(format!("{kind:<kind_w$}"), Style::new().dim()));
                    }
                    spans.push(if priv_on {
                        Span::styled("⚠ privacy ON", Style::new().fg(theme.err))
                    } else if !p.fixed && external_blocked == Some(true) {
                        // The daemon refuses every non-fixed camera under
                        // this policy: "ready" would be a false promise.
                        Span::styled("○ blocked by policy", Style::new().dim())
                    } else if !p.fixed && external_blocked.is_none() {
                        Span::styled("◐ policy unobserved", Style::new().fg(theme.warn))
                    } else if matches!(role, CameraRole::Unenrolled) {
                        // An unenrolled pair cannot sign in: "ready"
                        // would contradict the refusal it would get.
                        Span::styled("○ cannot sign in", Style::new().dim())
                    } else if matches!(role, CameraRole::Unknown) {
                        Span::styled("◐ role unknown", Style::new().dim())
                    } else if stale {
                        Span::styled("⚠ inactive (primary changed)", Style::new().fg(theme.warn))
                    } else if no_usable_scans {
                        // The enrollment matches this camera but holds no
                        // template the loaded recognizer can use: the
                        // daemon refuses before capture, so not "ready".
                        Span::styled("○ no usable scans", Style::new().dim())
                    } else if !self.source_usable(Source::CameraPrivacy) {
                        Span::styled("◐ privacy unobserved", Style::new().fg(theme.warn))
                    } else {
                        Span::styled("● ready", Style::new().fg(theme.ok))
                    });
                    ListItem::new(clip_line(Line::from(spans), row_width))
                })
                .collect()
        };
        let vis_selected = filtered_indices.iter().position(|&idx| idx == self.cam_sel);
        let mut st = ListState::default().with_selected(vis_selected);
        f.render_widget(
            Paragraph::new(clip_line(
                section("Cameras  (● active · ↑↓ select · Enter details · u use · a add)"),
                usize::from(hdr_area.width),
            )),
            hdr_area,
        );
        f.render_stateful_widget(
            List::new(items).highlight_style(list_selection_style()),
            list_draw_area,
            &mut st,
        );
        if show_scrollbar {
            let max_pos = filtered_indices
                .len()
                .saturating_sub(usize::from(rows_area.height));
            let mut bar_state =
                ScrollbarState::new(max_pos.saturating_add(1)).position(st.offset().min(max_pos));
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█")
                .thumb_style(Style::new().fg(theme.accent))
                .track_style(Style::new().dim());
            f.render_stateful_widget(bar, rows_area, &mut bar_state);
            let track = Rect::new(
                rows_area.right().saturating_sub(1),
                rows_area.y,
                1,
                rows_area.height,
            );
            self.register_drag(
                track,
                DragTarget::PageScrollbar {
                    kind: ScrollbarKind::CamerasList,
                    track,
                    max: filtered_indices.len().saturating_sub(1),
                },
            );
        }
        for i in 0..filtered_indices
            .len()
            .saturating_sub(st.offset())
            .min(list_draw_area.height as usize)
        {
            let real_idx = filtered_indices[i + st.offset()];
            let row_rect = Rect::new(
                list_draw_area.x,
                list_draw_area.y.saturating_add(i as u16),
                list_draw_area.width,
                1,
            );
            self.hit(row_rect, Click::Select(real_idx));
            self.register_page_row_hit(row_rect, PageRowHit::CameraPair(real_idx));
        }

        // Health carries the daemon's cached device observation. Client-side
        // path visibility (permissions or a different mount namespace) cannot
        // establish camera absence, and rendering must not probe devices.
        let (active, active_style) = if self.health.is_none() {
            (
                "unknown (observation unavailable; see Diagnostics)".to_string(),
                Style::new().dim(),
            )
        } else {
            let ok = Style::new().fg(th().ok).add_modifier(Modifier::BOLD);
            match (!argb.is_empty(), !air.is_empty()) {
                (true, true) => (format!("{argb} + {air}"), ok),
                (true, false) => (format!("{argb} (RGB only)"), ok),
                (false, true) => (format!("{air} (IR only)"), ok),
                (false, false) => (
                    "no camera reported by daemon".to_string(),
                    Style::new().dim(),
                ),
            }
        };
        // Capture schedule in force (the `irlume camera-mode` answer): a
        // user deciding whether to run [t] tune wants the current verdict
        // without leaving the screen. Not-fetched draws as not fetched,
        // never as the default schedule and never as a daemon fault: the
        // poll simply has not run yet.
        // A failed latest request is reported before any cached schedule:
        // an old verdict must not read as the answer to the retry.
        let qualification_failed = self
            .freshness
            .observation(Source::Qualification)
            .last_request_failed();
        let capture = match &self.capture_mode {
            Some(_) if qualification_failed => Span::styled(
                "last inspection failed; press c to retry".to_string(),
                Style::new().fg(th().warn),
            ),
            // The observation belongs to the pair it was measured on; the
            // health snapshot names the pair the daemon holds now, so after
            // a camera switch it is not this pair's until re-inspected.
            Some(observed)
                if self.health.is_some() && (observed.rgb != argb || observed.ir != air) =>
            {
                Span::styled(
                    "measured on a previous pair; press c to inspect this one".to_string(),
                    Style::new().dim(),
                )
            }
            Some(observed) => Span::raw(format!(
                "last observation ({}): {}",
                self.source_status(Source::Qualification),
                observed.text
            )),
            // A request that ran and failed is reported as such; only a
            // request that was never made reads as not fetched.
            None if self
                .freshness
                .observation(Source::Qualification)
                .last_request_failed() =>
            {
                Span::styled(
                    "last inspection failed; press c to retry".to_string(),
                    Style::new().fg(th().warn),
                )
            }
            None => Span::styled("not fetched yet".to_string(), Style::new().dim()),
        };
        let details_for = |p: &irlume_common::CameraPairInfo, with_actions: bool| {
            let configured = argb == p.rgb && air == p.ir;
            let mut lines = self.camera_details_lines(p, configured);
            // The schedule observation belongs to the configured pair;
            // another camera's details do not borrow it.
            lines.push(Line::from(vec![
                Span::styled("  capture schedule  ", Style::new().dim()),
                if configured {
                    capture.clone()
                } else {
                    Span::styled(
                        "measured for the configured pair only; use this camera (u) to qualify it"
                            .to_string(),
                        Style::new().dim(),
                    )
                },
            ]));
            if configured && !qualification_failed {
                if let Some(observed) = self
                    .capture_mode
                    .as_ref()
                    .filter(|obs| self.health.is_none() || (obs.rgb == argb && obs.ir == air))
                {
                    if let Some(ctx) = &observed.runtime_context {
                        lines.push(state_row(
                            "runtime ctx",
                            12,
                            Span::styled(ctx.clone(), Style::new().dim()),
                        ));
                    }
                    if let Some(ctx) = &observed.qualification_context {
                        lines.push(state_row(
                            "qualify ctx",
                            12,
                            Span::styled(ctx.clone(), Style::new().dim()),
                        ));
                    }
                }
            }
            let mut actions = Vec::new();
            if with_actions {
                lines.push(Line::raw(""));
                push_page_actions(
                    &mut lines,
                    &mut actions,
                    &[
                        (
                            "u",
                            "always use this camera (writes /etc/irlume/cameras.conf)",
                        ),
                        ("a", "add as secondary camera (asks first)"),
                        ("s", "set up IR emitter"),
                        (
                            "d",
                            "camera diagnostics (asks first; restores session controls)",
                        ),
                        ("t", "tune capture (holds the camera ~1 min)"),
                        ("p", "list emitter units (writes nothing)"),
                        ("o", "open Camera Controls (RGB/IR tuning & V4L2 inspect)"),
                        ("esc", "back to the list"),
                    ],
                );
            }
            (lines, actions)
        };
        let selected_pair = filtered_indices
            .contains(&self.cam_sel)
            .then(|| pairs.get(self.cam_sel))
            .flatten();
        if let Some(details_area) = details_area {
            let spec = self.camera_inspector_spec(
                selected_pair,
                &argb,
                &air,
                &capture,
                qualification_failed,
            );
            self.draw_inspector_pane(f, details_area, spec);
        }
        // Enter opens the full panel below the list in either layout: on a
        // wide terminal it is the readable, scrollable copy of the column
        // (a short window clips the column) with the camera's actions, so
        // the state Esc closes is always one the person can see.
        if self.cam_details {
            if let Some(p) = selected_pair {
                let (lines, actions) = details_for(p, true);
                page_actions = actions;
                self.draw_action_paragraph(f, info_area, lines, &page_actions);
                return;
            }
        }
        let mut lines = vec![Line::from(vec![
            Span::styled("  configured ", Style::new().dim()),
            Span::styled(active, active_style),
        ])];
        if let Some(p) = selected_pair {
            if p.rgb != argb || p.ir != air {
                lines.push(Line::from(vec![
                    Span::styled("  selected ", Style::new().dim()),
                    Span::styled(camera_row_name(p), Style::new()),
                    Span::styled("   [u] to use it", Style::new().fg(th().accent)),
                ]));
            }
        }
        lines.push(Line::from(vec![
            Span::styled("  capture history  ", Style::new().dim()),
            capture,
        ]));
        // Read-only split-pair trust summary from daemon Health (ADR-0032
        // amendment 2026-10-13). Never exposes privileged device paths,
        // serials, or USB topology and adds no mutation controls.
        let split_pairs = match self.health.as_ref().map(|h| h.split_trust) {
            None => Span::styled("◐ unobserved (see Diagnostics)", Style::new().dim()),
            Some(Some(true)) => Span::styled(
                "⚠ experimental (sudo irlume split status)",
                Style::new().fg(th().warn),
            ),
            Some(Some(false)) => {
                Span::styled("○ disabled (sudo irlume split setup)", Style::new().dim())
            }
            Some(None) => Span::styled("◐ unsupported (older daemon)", Style::new().dim()),
        };
        lines.push(Line::from(vec![
            Span::styled("  split pairs      ", Style::new().dim()),
            split_pairs,
        ]));
        lines.push(Line::raw(""));
        lines.push(section("IR emitter (850nm)"));
        lines.push(Line::from(Span::styled(
            "  Setting this up writes to your camera. It uses only the controls",
            Style::new().dim(),
        )));
        lines.push(Line::from(Span::styled(
            "  your camera's USB descriptor documents; this setup runs on request.",
            Style::new().dim(),
        )));
        lines.push(Line::raw(
            "  Authentication and automatic qualification may use the emitter.",
        ));
        lines.push(Line::raw(
            "  F4 shows known current work; it does not prove physical camera power.",
        ));
        push_page_actions(
            &mut lines,
            &mut page_actions,
            &[
                ("a", "add selected pair as secondary camera (asks first)"),
                ("r", "refresh the camera list"),
                ("c", "inspect capture qualification (asks first)"),
                (
                    "d",
                    "camera diagnostics (asks first; restores session controls)",
                ),
                ("s", "set up emitter"),
                ("t", "tune capture (holds the camera ~1 min)"),
                ("p", "list units (writes nothing)"),
                ("o", "open Camera Controls (RGB/IR tuning & V4L2 inspect)"),
            ],
        );
        // Borderless (no box-in-box); the content panel is the only frame.
        self.draw_action_paragraph(f, info_area, lines, &page_actions);
    }

    /// Chronological `capture_ms` latency samples from already-populated
    /// `LastAttempts` for `pair` (zero extra daemon calls or camera opens).
    pub(in crate::tui) fn camera_latency_samples(
        &self,
        pair: &irlume_common::CameraPairInfo,
    ) -> Vec<u64> {
        let Some(attempts::AttemptsReply::Loaded(record)) = &self.attempts else {
            return Vec::new();
        };
        let row_name = camera_row_name(pair);
        let model_unique = pair.id.as_deref().is_some_and(|id| {
            self.pairs
                .iter()
                .filter(|other| other.id.as_deref() == Some(id))
                .count()
                == 1
        });
        let name_unique = self
            .pairs
            .iter()
            .filter(|other| camera_row_name(other) == row_name)
            .count()
            == 1;
        let bucket = record
            .cameras
            .iter()
            .filter(|b| b.connected != Some(false))
            .find(|b| {
                if b.camera.descriptor_token.is_some()
                    && pair.descriptor_token.is_some()
                    && b.camera.port_chain.is_some()
                    && pair.port_chain.is_some()
                {
                    b.camera.descriptor_token == pair.descriptor_token
                        && b.camera.port_chain == pair.port_chain
                } else {
                    (model_unique && pair.id.as_deref() == Some(b.camera.model.as_str()))
                        || (name_unique && b.name.as_deref() == Some(row_name.as_str()))
                }
            });
        let Some(bucket) = bucket else {
            return Vec::new();
        };
        // `bucket.attempts` is newest-first; reverse so the Sparkline flows
        // chronologically left-to-right.
        bucket
            .attempts
            .iter()
            .rev()
            .filter_map(|entry| entry.capture_ms)
            .collect()
    }

    /// Wide-viewport right-hand Camera Inspector with hanging-indent KV rows
    /// and a per-camera capture latency `Sparkline`.
    fn camera_inspector_spec(
        &self,
        selected: Option<&irlume_common::CameraPairInfo>,
        argb: &str,
        air: &str,
        capture: &Span<'static>,
        qualification_failed: bool,
    ) -> widgets::InspectorSpec {
        use widgets::InspectorItem;
        let theme = th();
        let Some(p) = selected else {
            return widgets::InspectorSpec::new(vec![InspectorItem::Text {
                line: Line::from(Span::styled(
                    "  select a camera to see its details",
                    theme.muted_style(),
                )),
                indent: 2,
                action: None,
                required: false,
            }]);
        };

        let configured = argb == p.rgb && air == p.ir;
        let role = self.camera_role(p);
        let role_text = match role {
            CameraRole::Secondary(index) => format!("Added camera #{index}"),
            CameraRole::Unknown
                if p.identity.is_none() && p.serial_present && p.handle.is_none() =>
            {
                "role unknown (serial shown to root only; a newer daemon resolves this)".into()
            }
            CameraRole::Unknown if p.id.is_none() => "role unknown (no USB identity)".into(),
            CameraRole::Unknown => "role unknown (enrollment not observed yet)".into(),
            other => other.label().to_string(),
        };
        let (identity_text, identity_style) = match (
            p.identity.as_deref().map(printable),
            p.id.as_deref().map(printable),
        ) {
            (Some(id), _) if p.serial_present => (format!("{id} · serial present"), Style::new()),
            (Some(id), _) => (
                format!("{id} · no serial: another unit of this model could not be told apart"),
                Style::new().fg(theme.warn),
            ),
            (None, Some(id)) if p.serial_present => (
                format!("{id} · serial present (shown to root only)"),
                theme.muted_style(),
            ),
            (None, Some(id)) => (
                format!("{id} · no serial reported (none, or an older daemon)"),
                theme.muted_style(),
            ),
            (None, None) => ("no USB descriptor readable".into(), theme.muted_style()),
        };
        let enrolled_val = match role {
            CameraRole::Primary => (
                format!("primary enrollment · {} profile(s)", self.profiles.len()),
                Style::new(),
            ),
            CameraRole::Secondary(index) => {
                let group = &self.camera_groups[index - 1];
                let scans: usize = group.profiles.iter().map(|profile| profile.scans).sum();
                (
                    format!(
                        "added camera · {} profile(s), {scans} scan(s) · store generation {}{}",
                        group.profiles.len(),
                        group.generation,
                        if group.stale {
                            " · inactive: the primary enrollment changed"
                        } else {
                            ""
                        }
                    ),
                    Style::new(),
                )
            }
            CameraRole::Unenrolled => {
                let add = format!(
                    "`irlume enroll --add-camera{}`",
                    if self.profiles.len() > 1 {
                        " --name <profile>"
                    } else {
                        ""
                    }
                );
                let msg = if self.profiles_loaded && self.profiles.is_empty() {
                    "not enrolled for this account · enroll a face on Faces first".into()
                } else if configured {
                    format!("not enrolled for this account · add it with {add}")
                } else {
                    format!(
                        "not enrolled for this account · make it the daemon's camera, then add it with {add}"
                    )
                };
                (msg, theme.muted_style())
            }
            CameraRole::Unknown => ("unknown".into(), theme.muted_style()),
        };
        let (privacy_text, privacy_style) =
            if p.privacy && self.source_usable(Source::CameraPrivacy) {
                let label = match self.probes.smbios_shutter {
                    Some(shutter) => match shutter.privacy_refusal_hint() {
                        Some(hint) => format!("⚠ {} ({hint})", shutter.label()),
                        None => "⚠ shutter or switch ON".into(),
                    },
                    None => "⚠ shutter or switch ON".into(),
                };
                (label, Style::new().fg(theme.err))
            } else if !self.source_usable(Source::CameraPrivacy) {
                ("◐ unobserved".into(), Style::new().fg(theme.warn))
            } else {
                ("● open".into(), Style::new().fg(theme.ok))
            };

        let mut items = vec![
            InspectorItem::Section(format!("{} - {role_text}", camera_row_name(p))),
            InspectorItem::Kv {
                label: "identity".into(),
                value: identity_text,
                value_style: identity_style,
            },
            InspectorItem::Kv {
                label: "nodes".into(),
                value: format!("{} (RGB) + {} (IR)", p.rgb, p.ir),
                value_style: Style::new(),
            },
            InspectorItem::Kv {
                label: "connection".into(),
                value: format!(
                    "{}{}",
                    if p.fixed { "built-in" } else { "external USB" },
                    if configured {
                        " · the daemon's configured pair"
                    } else {
                        ""
                    }
                ),
                value_style: Style::new(),
            },
            InspectorItem::Kv {
                label: "enrolled".into(),
                value: enrolled_val.0,
                value_style: enrolled_val.1,
            },
            InspectorItem::Kv {
                label: "privacy".into(),
                value: privacy_text,
                value_style: privacy_style,
            },
            InspectorItem::Kv {
                label: "schedule".into(),
                value: if configured {
                    capture.content.to_string()
                } else {
                    "measured for the configured pair only; use this camera (u) to qualify it"
                        .into()
                },
                value_style: if configured {
                    capture.style
                } else {
                    theme.muted_style()
                },
            },
        ];

        if configured && !qualification_failed {
            if let Some(observed) = self
                .capture_mode
                .as_ref()
                .filter(|obs| self.health.is_none() || (obs.rgb == argb && obs.ir == air))
            {
                if let Some(ctx) = &observed.runtime_context {
                    items.push(InspectorItem::Kv {
                        label: "runtime ctx".into(),
                        value: ctx.clone(),
                        value_style: theme.muted_style(),
                    });
                }
                if let Some(ctx) = &observed.qualification_context {
                    items.push(InspectorItem::Kv {
                        label: "qualify ctx".into(),
                        value: ctx.clone(),
                        value_style: theme.muted_style(),
                    });
                }
            }
        }

        items.push(InspectorItem::Blank);
        items.push(InspectorItem::Section("Capture latency".into()));
        let samples = self.camera_latency_samples(p);
        if samples.is_empty() {
            items.push(InspectorItem::Kv {
                label: "latency".into(),
                value: "no recent capture timings yet".into(),
                value_style: theme.muted_style(),
            });
        } else {
            let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
            let avg = (sum / (samples.len() as u128)) as u64;
            let max_ms = samples.iter().copied().max().unwrap_or(avg);
            let n = samples.len();
            items.push(InspectorItem::Sparkline {
                label: "latency".into(),
                samples,
                summary: format!("avg {avg} ms · max {max_ms} ms ({n} samples)"),
            });
        }

        widgets::InspectorSpec::new(items).with_label_width(10)
    }

    pub(in crate::tui) fn draw_fingerprint(&self, f: &mut Frame, area: Rect) {
        let mut page_actions = Vec::new();
        if !self.fp_known {
            self.draw_action_paragraph(
                f,
                area,
                vec![
                    section("Fingerprint"),
                    Line::raw("  reader   unknown (waiting for background observation)"),
                    Line::raw("  enrolled unknown"),
                ],
                &page_actions,
            );
            return;
        }
        let reader = match (&self.fp.device, self.fp.available) {
            (Some(n), _) => Span::styled(format!("● {n}"), Style::new().fg(th().ok)),
            (None, true) => Span::styled("● present (unnamed)", Style::new().fg(th().ok)),
            // Observed absence is ✕, not ○: nothing is switched off here.
            (None, false) => Span::styled("✕ none detected", Style::new().dim()),
        };
        let enrolled = if !self.source_usable(Source::Fingerprint) {
            Span::styled(
                "unknown (enrollment observation unavailable)",
                Style::new().fg(th().warn),
            )
        } else if self.fp.enrolled.is_empty() {
            Span::styled("none".to_string(), Style::new().dim())
        } else {
            Span::styled(
                format!(
                    "{} ({})",
                    self.fp.enrolled.len(),
                    self.fp.enrolled.join(", ")
                ),
                Style::new().fg(th().ok),
            )
        };
        let mut lines = vec![
            section("Fingerprint"),
            state_row("reader", 14, reader),
            state_row("enrolled", 14, enrolled),
            state_row(
                "active method",
                14,
                Span::raw(method_label(&self.fp.method)),
            ),
            Line::raw(""),
        ];
        if self.fp.available {
            lines.push(Line::from(Span::styled(
                "  Uses stock fprintd + pam_fprintd. The active method determines whether face is enabled.",
                Style::new().dim(),
            )));
            // Per-surface coverage (#155), the same table `fingerprint status`
            // prints: which prompts a finger actually answers, over the same
            // search path libpam uses (machine then vendor, #208).
            // Shown only when at least one surface reaches the module; a
            // face-only box would render a column of ✗ noise.
            if self.fp_coverage.iter().any(|(_, _, reaches)| *reaches) {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "  Where a finger can answer the prompt (per the PAM service path):",
                    Style::new().dim(),
                )));
                for (_, label, reaches) in &self.fp_coverage {
                    let mark = if *reaches {
                        Span::styled("● ", Style::new().fg(th().ok))
                    } else {
                        Span::styled("○ ", Style::new().dim())
                    };
                    lines.push(Line::from(vec![
                        Span::raw("    "),
                        mark,
                        Span::styled((*label).to_string(), Style::new().dim()),
                    ]));
                }
            }
            lines.push(Line::raw(""));
            push_page_actions(
                &mut lines,
                &mut page_actions,
                &[
                    ("a", "enroll a finger"),
                    ("t", "test a finger"),
                    ("x", "wipe all"),
                ],
            );
            push_page_actions(
                &mut lines,
                &mut page_actions,
                &[
                    ("e", "enable fingerprint login (sudo)"),
                    ("d", "remove from login"),
                ],
            );
        } else {
            lines.push(Line::from(Span::styled(
                "  No usable reader on this device; fingerprint unavailable.",
                Style::new().dim(),
            )));
        }
        self.draw_action_paragraph(f, area, lines, &page_actions);
    }
}

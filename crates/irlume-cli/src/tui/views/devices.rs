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
        let mut lines = vec![section(&format!("{} - {role_text}", camera_row_name(p)))];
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
                th().muted_style(),
            ),
            (None, Some(id)) => Span::styled(
                format!("{id} · no serial reported (none, or an older daemon)"),
                th().muted_style(),
            ),
            (None, None) => {
                Span::styled("no USB descriptor readable".to_string(), th().muted_style())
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
                    th().muted_style(),
                )
            }
            CameraRole::Unknown => Span::styled("unknown".to_string(), th().muted_style()),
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

    /// Action key table for Cameras (`SC_CAMERAS`): promotes Refresh,
    /// Diagnostics, and Camera Controls when no matching camera pair is visible
    /// rather than unavailable pair-only actions (`Enter`, `u`, `a`), and gates
    /// IR emitter setup (`s`) when no candidate or configured pair exists.
    pub(in crate::tui) fn cameras_screen_actions(&self) -> &'static [(&'static str, &'static str)] {
        match (self.has_visible_camera_pair(), self.has_ir_emitter_target()) {
            (true, true) => &[
                ("enter", "Camera Details"),
                ("u", "Use This Camera…"),
                ("a", "Add Secondary Camera…"),
                ("r", "Refresh Cameras"),
                ("c", "Inspect Configured Pair"),
                ("d", "Camera Diagnostics…"),
                ("s", "Set Up Emitter…"),
                ("p", "List Units"),
                ("t", "Tune Capture (Configured)…"),
                ("o", "Camera Controls"),
            ],
            (true, false) => &[
                ("enter", "Camera Details"),
                ("u", "Use This Camera…"),
                ("a", "Add Secondary Camera…"),
                ("r", "Refresh Cameras"),
                ("c", "Inspect Configured Pair"),
                ("d", "Camera Diagnostics…"),
                ("p", "List Units"),
                ("t", "Tune Capture (Configured)…"),
                ("o", "Camera Controls"),
            ],
            (false, true) => &[
                ("r", "Refresh Cameras"),
                ("d", "Camera Diagnostics…"),
                ("o", "Camera Controls"),
                ("c", "Inspect Configured Pair"),
                ("s", "Set Up Emitter…"),
                ("p", "List Units"),
                ("t", "Tune Capture (Configured)…"),
            ],
            (false, false) => &[
                ("r", "Refresh Cameras"),
                ("d", "Camera Diagnostics…"),
                ("o", "Camera Controls"),
                ("c", "Inspect Configured Pair"),
                ("p", "List Units"),
                ("t", "Tune Capture (Configured)…"),
            ],
        }
    }

    /// True when Cameras has a visible matching pair under the current filter.
    pub(in crate::tui) fn has_visible_camera_pair(&self) -> bool {
        self.has_usable_camera_pairs()
            && (self.active_filter_query().is_none() || !self.filtered_camera_indices().is_empty())
    }

    /// True unless camera absence is positively observed (empty classified list,
    /// empty passive UVC inventory, or daemon `tier == "none"` with no camera
    /// nodes) (`VM-VIS-006`).
    pub(in crate::tui) fn has_ir_emitter_target(&self) -> bool {
        let has_configured = self
            .health
            .as_ref()
            .is_some_and(|h| h.ir_dev.as_deref().is_some_and(|d| !d.is_empty()));
        let has_candidate = self
            .current_inventory()
            .is_some_and(|inv| !inv.candidates.is_empty());
        let has_pair = !self.pairs.is_empty();
        if has_configured || has_candidate || has_pair {
            return true;
        }
        let observed_empty_pairs = self.pairs_known && self.pairs.is_empty();
        let observed_empty_inv = self
            .current_inventory()
            .is_some_and(|inv| inv.candidates.is_empty());
        let observed_none_tier = self
            .health
            .as_ref()
            .is_some_and(|h| h.tier == "none" && h.rgb_dev.is_none() && h.ir_dev.is_none());
        !(observed_empty_pairs || observed_empty_inv || observed_none_tier)
    }

    /// Matching read-only candidate endpoint strings when `SC_CAMERAS` is in
    /// candidate-only mode (`R2-TUI-BUG-014`).
    pub(in crate::tui) fn filtered_camera_candidate_labels(&self) -> Vec<String> {
        let Some(inventory) = self.current_inventory() else {
            return Vec::new();
        };
        let query = self
            .active_filter_query()
            .map(str::trim)
            .filter(|q| !q.is_empty());
        inventory
            .candidates
            .iter()
            .map(|c| c.endpoint_paths.join(" + "))
            .filter(|label| query.is_none_or(|q| Self::filter_matches(q, label)))
            .collect()
    }

    /// True when `pair` is the daemon's currently known configured pair under a
    /// usable `Source::Health` observation.
    pub(in crate::tui) fn is_configured_camera_pair(
        &self,
        pair: &irlume_common::CameraPairInfo,
    ) -> bool {
        self.source_usable(Source::Health)
            && self.health.as_ref().is_some_and(|h| {
                h.rgb_dev
                    .as_deref()
                    .is_some_and(|r| !r.is_empty() && r == pair.rgb)
                    && h.ir_dev
                        .as_deref()
                        .is_some_and(|i| !i.is_empty() && i == pair.ir)
            })
    }

    /// Safe display label for a camera pair without raw `/dev/video*` paths.
    pub(in crate::tui) fn camera_pair_safe_scope_name(
        pair: &irlume_common::CameraPairInfo,
    ) -> String {
        pair.name
            .as_deref()
            .map(printable)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if pair.fixed {
                    "built-in camera pair".into()
                } else {
                    "external USB camera pair".into()
                }
            })
    }

    /// Safe display name for the daemon's currently configured pair, when both
    /// `Source::Health` and a matching classified pair are usable. Never emits
    /// raw `/dev/video*` device paths.
    pub(in crate::tui) fn configured_pair_safe_name(&self) -> Option<String> {
        if !self.source_usable(Source::Health) {
            return None;
        }
        let h = self.health.as_ref()?;
        let rgb = h.rgb_dev.as_deref().filter(|s| !s.is_empty())?;
        let ir = h.ir_dev.as_deref().filter(|s| !s.is_empty())?;
        if self.source_usable(Source::Cameras) {
            if let Some(pair) = self.pairs.iter().find(|p| p.rgb == rgb && p.ir == ir) {
                return Some(Self::camera_pair_safe_scope_name(pair));
            }
        }
        Some("current daemon pair".into())
    }

    /// Compact scope line naming the daemon's configured camera pair for
    /// confirmation modals (`R2-TUI-UX-001` / `R2-TUI-BUG-001`).
    pub(in crate::tui) fn configured_pair_scope_label(&self) -> String {
        match self.configured_pair_safe_name() {
            Some(name) => format!("Configured pair: {name}"),
            None => "Configured pair: unknown (refresh observations)".into(),
        }
    }

    /// True when Cameras has a current classified pair list with at least one pair.
    pub(in crate::tui) fn has_usable_camera_pairs(&self) -> bool {
        self.current_inventory().is_some()
            && self.source_usable(Source::Cameras)
            && !self.pairs.is_empty()
    }

    /// Scroll the read-only unpaired camera candidates / advisories viewport on
    /// `SC_CAMERAS` when no classified pairs exist. Returns `true` when consumed.
    pub(in crate::tui) fn scroll_camera_candidates_by(&mut self, delta: i32) -> bool {
        if self.screen != SC_CAMERAS || self.has_usable_camera_pairs() {
            return false;
        }
        let (_, max_scroll) = self.cam_candidate_view.get();
        if max_scroll == 0 {
            return false;
        }
        let cur = self.cam_candidate_scroll.get().min(max_scroll);
        let next = if delta < 0 {
            cur.saturating_sub(delta.unsigned_abs() as usize)
        } else {
            cur.saturating_add(delta as usize).min(max_scroll)
        };
        self.cam_candidate_scroll.set(next);
        true
    }

    /// Jump the read-only unpaired camera candidates viewport to top (`last=false`)
    /// or bottom (`last=true`). Returns `true` when consumed.
    pub(in crate::tui) fn scroll_camera_candidates_to_end(&mut self, last: bool) -> bool {
        if self.screen != SC_CAMERAS || self.has_usable_camera_pairs() {
            return false;
        }
        let (_, max_scroll) = self.cam_candidate_view.get();
        if max_scroll == 0 {
            return false;
        }
        self.cam_candidate_scroll
            .set(if last { max_scroll } else { 0 });
        true
    }

    /// Set the read-only unpaired camera candidates scroll position directly
    /// (scrollbar drag/click). Returns `true` when consumed.
    pub(in crate::tui) fn scroll_camera_candidates_to(&mut self, pos: usize) -> bool {
        if self.screen != SC_CAMERAS || self.has_usable_camera_pairs() {
            return false;
        }
        let (_, max_scroll) = self.cam_candidate_view.get();
        if max_scroll == 0 {
            return false;
        }
        self.cam_candidate_scroll.set(pos.min(max_scroll));
        true
    }

    /// Split Cameras into list + details inspector while protecting a minimum
    /// usable left list width so saved 35% splits never erase status wording,
    /// leaving the user's persisted `split_ratio_pct` untouched.
    fn cameras_split_layout(&self, area: Rect) -> (Rect, Option<Rect>) {
        let min_total = Self::CAMERA_LIST_MIN_WIDTH.saturating_add(Self::DETAILS_COLUMN_WIDTH);
        if area.width < min_total || area.width < 48 {
            return (area, None);
        }
        let Some(pct) = self.split_ratio_pct else {
            return self.details_split(area, Self::CAMERA_LIST_MIN_WIDTH);
        };
        let default_left_w = area.width.saturating_sub(Self::DETAILS_COLUMN_WIDTH);
        let default_pct = ((u32::from(default_left_w) * 100) / u32::from(area.width.max(1))).clamp(
            u32::from(ui_prefs::SPLIT_RATIO_MIN_PCT),
            u32::from(ui_prefs::SPLIT_RATIO_MAX_PCT),
        ) as u8;
        let clamped = pct.clamp(ui_prefs::SPLIT_RATIO_MIN_PCT, ui_prefs::SPLIT_RATIO_MAX_PCT);
        let min_right = 24u16.min(area.width / 2);
        let min_left = 48u16.min(area.width.saturating_sub(min_right));
        let left_w = ((u32::from(area.width) * u32::from(clamped)) / 100).clamp(
            u32::from(min_left),
            u32::from(area.width.saturating_sub(min_right)),
        ) as u16;
        let [left, right] =
            Layout::horizontal([Constraint::Length(left_w), Constraint::Fill(1)]).areas(area);
        if right.width > 0 && right.height > 0 {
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

    pub(in crate::tui) fn draw_cameras(&self, f: &mut Frame, area: Rect) {
        // Wide terminals get the selected camera's details in a right-hand
        // column, always; narrower ones keep the Enter panel below the list.
        let (left_area, details_area) = self.cameras_split_layout(area);
        let wide = details_area.is_some();
        let area = Self::split_left_with_gutter(left_area, wide);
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
        let wrap_plain = |text: &str, max_cols: usize| -> Vec<String> {
            let avail = max_cols.max(8);
            let mut out = Vec::new();
            let mut cur = String::new();
            let mut cur_w = 0usize;
            for word in text.split_whitespace() {
                let ww = Line::raw(word).width();
                if cur.is_empty() {
                    cur.push_str(word);
                    cur_w = ww;
                } else if cur_w + 1 + ww <= avail {
                    cur.push(' ');
                    cur.push_str(word);
                    cur_w += 1 + ww;
                } else {
                    out.push(cur);
                    cur = word.to_string();
                    cur_w = ww;
                }
            }
            if !cur.is_empty() || out.is_empty() {
                out.push(cur);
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
        let empty_inventory_lines: Vec<String> = if pairs.is_empty()
            && inventory.is_none_or(|inv| inv.candidates.is_empty())
            && wrapped_mipi.is_empty()
        {
            let msg = if inventory.is_some() {
                "No UVC candidates in the current passive inventory; other camera backends are not covered."
            } else {
                "Current camera inventory unavailable; no hardware absence is inferred."
            };
            wrap_plain(msg, usize::from(area.width))
        } else {
            Vec::new()
        };
        let active_query = self
            .active_filter_query()
            .map(str::trim)
            .filter(|q| !q.is_empty());
        let filtered_candidates: Vec<String> = if pairs.is_empty() {
            self.filtered_camera_candidate_labels()
        } else {
            Vec::new()
        };
        let candidate_filter_empty = pairs.is_empty()
            && inventory.is_some_and(|inv| !inv.candidates.is_empty())
            && active_query.is_some()
            && filtered_candidates.is_empty();
        let readonly_row_count = if pairs.is_empty() {
            if !filtered_candidates.is_empty() {
                filtered_candidates.len()
            } else if candidate_filter_empty {
                1
            } else if mipi_lines > 0 {
                mipi_lines
            } else {
                empty_inventory_lines.len().max(1)
            }
        } else {
            0
        };
        // Camera pairs render as 2-line topology cards (`Name [Role] ... Status`
        // + `├─ RGB /dev/videoX   └─ IR /dev/videoY · built-in`).
        let pair_card_lines = shown_count.saturating_mul(2);
        let list_rows = pair_card_lines.max(readonly_row_count).max(1) as u16 + 1;
        let max_list_h = if area.height >= 12 {
            area.height.saturating_sub(6)
        } else {
            area.height.saturating_sub(1).max(1)
        };
        let [list_area, info_area] = Layout::vertical([
            Constraint::Length((list_rows + 1).min(max_list_h).max(2.min(area.height))),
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
        let visible_pair_slots = usize::from(rows_area.height / 2).max(1);
        let visible_ro_rows = usize::from(rows_area.height).max(1);
        let ro_max_scroll = readonly_row_count.saturating_sub(visible_ro_rows);
        let show_ro_scrollbar =
            pairs.is_empty() && ro_max_scroll > 0 && rows_area.width > 5 && rows_area.height >= 2;
        let show_scrollbar = if pairs.is_empty() {
            show_ro_scrollbar
        } else {
            shown_count > visible_pair_slots && rows_area.width > 5 && rows_area.height >= 2
        };
        let list_draw_area = if show_scrollbar {
            Rect::new(
                rows_area.x,
                rows_area.y,
                rows_area.width.saturating_sub(2),
                rows_area.height,
            )
        } else {
            rows_area
        };
        let row_width = usize::from(list_draw_area.width);
        let theme = th();

        // ---- selectable list of trusted (physical) Hello camera pairs ----
        // No pair ≠ no camera: an RGB-only device still serves the convenience
        // tier, so show what exists instead of only an error line.
        let mut ro_scroll_offset = 0usize;
        let items: Vec<ListItem> = if pairs.is_empty() {
            let mut ro_lines: Vec<Line<'static>> = Vec::new();
            if inventory.is_some() {
                for label in &filtered_candidates {
                    ro_lines.push(clip_line(
                        Line::raw(format!(
                            " ◐ {} · {label}",
                            if self.camera_load.is_some() {
                                "Inspecting"
                            } else {
                                "Attached; inspect roles"
                            },
                        )),
                        row_width,
                    ));
                }
                if candidate_filter_empty {
                    ro_lines.push(Line::from(Span::styled(
                        "No camera candidates match the active filter (press Esc to clear).",
                        theme.muted_style(),
                    )));
                }
            }
            if ro_lines.is_empty() {
                if !wrapped_mipi.is_empty() {
                    let warn_style = Style::new().fg(theme.warn);
                    for adv in &self.probes.mipi_advisories {
                        for line in wrap_advisory(adv, row_width) {
                            ro_lines.push(Line::from(Span::styled(line, warn_style)));
                        }
                    }
                } else {
                    let msg = if inventory.is_some() {
                        "No UVC candidates in the current passive inventory; other camera backends are not covered."
                    } else {
                        "Current camera inventory unavailable; no hardware absence is inferred."
                    };
                    for line in wrap_plain(msg, row_width) {
                        ro_lines.push(Line::from(Span::styled(line, theme.muted_style())));
                    }
                }
            }
            let max_ro = ro_lines.len().saturating_sub(visible_ro_rows);
            ro_scroll_offset = self.cam_candidate_scroll.get().min(max_ro);
            self.cam_candidate_scroll.set(ro_scroll_offset);
            self.cam_candidate_view.set((rows_area, max_ro));
            ro_lines.into_iter().map(ListItem::new).collect()
        } else if filtered_indices.is_empty() {
            self.cam_candidate_scroll.set(0);
            self.cam_candidate_view.set((Rect::default(), 0));
            vec![ListItem::new(Span::styled(
                "No cameras match the active filter (press Esc to clear).",
                theme.muted_style(),
            ))]
        } else {
            self.cam_candidate_scroll.set(0);
            self.cam_candidate_view.set((Rect::default(), 0));
            // 2-line Camera Pair Topology Cards:
            // Line 1: `● Built-in Camera  [Primary]` + right-aligned status pill
            // Line 2: `  ├─ RGB /dev/video0   └─ IR /dev/video2  · built-in`
            let external_blocked = self.preference_state().forbid_external_cameras;
            let elevated = theme.uses_surface_elevation();
            filtered_indices
                .iter()
                .map(|&idx| {
                    let p = &pairs[idx];
                    let selected = idx == self.cam_sel;
                    let active = p.rgb == argb && p.ir == air;
                    let kind = if p.fixed { "built-in" } else { "external USB" };
                    let priv_on = p.privacy && self.source_usable(Source::CameraPrivacy);
                    let role = self.camera_role(p);
                    let role_badge = match role {
                        CameraRole::Primary => "[Primary camera]".to_string(),
                        CameraRole::Secondary(index) => format!("[Added camera #{index}]"),
                        CameraRole::Unenrolled => "[not enrolled]".to_string(),
                        CameraRole::Unknown => "[role unknown]".to_string(),
                    };
                    let compact_role_badge = match role {
                        CameraRole::Primary => "[Primary]".to_string(),
                        CameraRole::Secondary(index) => format!("[Added #{index}]"),
                        CameraRole::Unenrolled => "[unenrolled]".to_string(),
                        CameraRole::Unknown => "[unknown]".to_string(),
                    };
                    let stale = matches!(role, CameraRole::Secondary(index)
                        if self.camera_groups.get(index - 1).is_some_and(|group| group.stale));
                    let no_usable_scans = self.no_usable_scans_for(role);
                    let status_span = if priv_on {
                        Span::styled(
                            "⚠ privacy ON",
                            Style::new().fg(theme.err).add_modifier(Modifier::BOLD),
                        )
                    } else if !p.fixed && external_blocked == Some(true) {
                        Span::styled("○ blocked by policy", theme.muted_style())
                    } else if !p.fixed && external_blocked.is_none() {
                        Span::styled("◐ policy unobserved", Style::new().fg(theme.warn))
                    } else if matches!(role, CameraRole::Unenrolled) {
                        Span::styled("○ cannot sign in", theme.muted_style())
                    } else if matches!(role, CameraRole::Unknown) {
                        Span::styled("◐ role unknown", theme.muted_style())
                    } else if stale {
                        Span::styled("⚠ inactive (primary changed)", Style::new().fg(theme.warn))
                    } else if no_usable_scans {
                        Span::styled("○ no usable scans", theme.muted_style())
                    } else if !self.source_usable(Source::CameraPrivacy) {
                        Span::styled("◐ privacy unobserved", Style::new().fg(theme.warn))
                    } else {
                        Span::styled(
                            "● ready",
                            Style::new().fg(theme.ok).add_modifier(Modifier::BOLD),
                        )
                    };
                    let lead = if selected && elevated {
                        Span::styled("▎", Style::new().fg(theme.accent))
                    } else {
                        Span::raw(" ")
                    };
                    let dot = Span::styled(
                        if active { "● " } else { "○ " },
                        Style::new().fg(if active { theme.ok } else { Color::Reset }),
                    );
                    let role_style = match role {
                        CameraRole::Unenrolled | CameraRole::Unknown => theme.muted_style(),
                        _ => Style::new().fg(theme.accent),
                    };
                    let status_w = status_span.width();
                    let role_w = Line::raw(&role_badge).width();
                    let compact_role_w = Line::raw(&compact_role_badge).width();
                    // Protect a readable status phrase before spending room on
                    // verbose role tags or long names on narrow split panes.
                    let min_status_w = status_w.min(14);
                    let (shown_role, name_budget) = if row_width >= 60 {
                        (
                            Some(role_badge),
                            row_width
                                .saturating_sub(3 + role_w + 2 + status_w + 2)
                                .max(8),
                        )
                    } else if 3 + 16 + 2 + role_w + 1 + min_status_w <= row_width {
                        (
                            Some(role_badge),
                            row_width.saturating_sub(3 + role_w + 2 + 12).max(16),
                        )
                    } else if 3 + 10 + 2 + compact_role_w + 1 + min_status_w <= row_width {
                        let budget = row_width
                            .saturating_sub(3 + compact_role_w + 2 + status_w + 1)
                            .max(10)
                            .min(
                                row_width
                                    .saturating_sub(3 + compact_role_w + 2 + min_status_w + 1)
                                    .max(10),
                            );
                        (Some(compact_role_badge), budget)
                    } else {
                        // Ultra-narrow pane: omit role tag on line 1 (still
                        // shown in Details/Inspector) so status words stay intact.
                        (None, row_width.saturating_sub(3 + min_status_w + 1).max(6))
                    };
                    let name_fit = clip_columns(&camera_row_name(p), name_budget);
                    let mut line1_spans = vec![
                        lead,
                        dot,
                        Span::styled(name_fit, Style::new().add_modifier(Modifier::BOLD)),
                    ];
                    if let Some(badge) = shown_role {
                        line1_spans.push(Span::raw("  "));
                        line1_spans.push(Span::styled(badge, role_style));
                    }
                    let left1_w: usize = line1_spans.iter().map(Span::width).sum();
                    let pad1 = row_width.saturating_sub(left1_w + status_w);
                    if pad1 > 0 {
                        line1_spans.push(Span::raw(" ".repeat(pad1)));
                    } else {
                        line1_spans.push(Span::raw(" "));
                    }
                    line1_spans.push(status_span);
                    let line1 = clip_line(Line::from(line1_spans), row_width);

                    let lead2 = if selected && elevated {
                        Span::styled("▎", Style::new().fg(theme.accent))
                    } else {
                        Span::raw(" ")
                    };
                    let branch_text = if row_width >= 56 {
                        format!(
                            "  ├─ RGB {}   └─ IR {}  · {kind}",
                            printable(&p.rgb),
                            printable(&p.ir)
                        )
                    } else {
                        format!("  ├─ {}  └─ {}", printable(&p.rgb), printable(&p.ir))
                    };
                    let line2 = clip_line(
                        Line::from(vec![lead2, Span::styled(branch_text, theme.muted_style())]),
                        row_width,
                    );
                    ListItem::new(vec![line1, line2])
                })
                .collect()
        };
        let vis_selected = filtered_indices.iter().position(|&idx| idx == self.cam_sel);
        let mut st = ListState::default().with_selected(vis_selected);
        if pairs.is_empty() {
            *st.offset_mut() = ro_scroll_offset;
        }
        let header_title = if pairs.is_empty() && show_ro_scrollbar {
            let total_ro = items.len();
            let first = ro_scroll_offset.saturating_add(1).min(total_ro);
            let last = ro_scroll_offset
                .saturating_add(visible_ro_rows)
                .min(total_ro);
            let noun = if !filtered_candidates.is_empty() {
                "candidates"
            } else if !wrapped_mipi.is_empty() {
                "advisory lines"
            } else {
                "lines"
            };
            format!("Cameras  ({noun} {first}-{last} of {total_ro} · ↑↓ scroll)")
        } else if pairs.is_empty() || filtered_indices.is_empty() {
            "Cameras".to_string()
        } else {
            "Cameras  (● active · ↑↓ select · Enter details · u use · a add)".to_string()
        };
        f.render_widget(
            Paragraph::new(clip_line(
                section(&header_title),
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
            let (max_pos, cur_pos, drag_max) = if pairs.is_empty() {
                let (_, max_ro) = self.cam_candidate_view.get();
                (max_ro, ro_scroll_offset.min(max_ro), max_ro)
            } else {
                let max_p = filtered_indices.len().saturating_sub(visible_pair_slots);
                (
                    max_p,
                    st.offset().min(max_p),
                    filtered_indices.len().saturating_sub(1),
                )
            };
            let mut bar_state = ScrollbarState::new(max_pos.saturating_add(1)).position(cur_pos);
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█")
                .thumb_style(Style::new().fg(theme.accent))
                .track_style(theme.muted_style());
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
                    max: drag_max,
                },
            );
        }
        let mut card_y = list_draw_area.y;
        for &real_idx in filtered_indices.iter().skip(st.offset()) {
            let card_h = 2u16;
            if card_y.saturating_add(card_h) > list_draw_area.bottom() {
                break;
            }
            let row_rect = Rect::new(list_draw_area.x, card_y, list_draw_area.width, card_h);
            self.hit(row_rect, Click::Select(real_idx));
            self.register_page_row_hit(row_rect, PageRowHit::CameraPair(real_idx));
            card_y = card_y.saturating_add(card_h);
        }

        // Health carries the daemon's cached device observation. Client-side
        // path visibility (permissions or a different mount namespace) cannot
        // establish camera absence, and rendering must not probe devices.
        let (active, active_style) = if self.health.is_none() {
            (
                "unknown (observation unavailable; see Diagnostics)".to_string(),
                th().muted_style(),
            )
        } else {
            let ok = Style::new().fg(th().ok).add_modifier(Modifier::BOLD);
            match (!argb.is_empty(), !air.is_empty()) {
                (true, true) => (format!("{argb} + {air}"), ok),
                (true, false) => (format!("{argb} (RGB only)"), ok),
                (false, true) => (format!("{air} (IR only)"), ok),
                (false, false) => (
                    if inventory.is_some_and(|inv| inv.candidates.is_empty()) {
                        "No configured camera; passive inventory found no UVC candidates"
                            .to_string()
                    } else {
                        "no camera reported by daemon".to_string()
                    },
                    th().muted_style(),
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
                    th().muted_style(),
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
            None => Span::styled("not fetched yet".to_string(), th().muted_style()),
        };
        let bar_w = if wide && info_area.width > 8 {
            info_area.width.saturating_sub(2)
        } else {
            info_area.width
        };
        let details_for = |p: &irlume_common::CameraPairInfo, with_actions: bool| {
            let configured = argb == p.rgb && air == p.ir;
            let mut lines = self.camera_details_lines(p, configured);
            lines.push(Line::from(vec![
                Span::styled("  capture schedule  ", theme.muted_style()),
                if configured {
                    capture.clone()
                } else {
                    Span::styled(
                        "measured for the configured pair only; use this camera (u) to qualify it"
                            .to_string(),
                        theme.muted_style(),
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
                            Span::styled(ctx.clone(), theme.muted_style()),
                        ));
                    }
                    if let Some(ctx) = &observed.qualification_context {
                        lines.push(state_row(
                            "qualify ctx",
                            12,
                            Span::styled(ctx.clone(), theme.muted_style()),
                        ));
                    }
                }
            }
            let mut targets = Vec::new();
            if with_actions {
                lines.push(Line::raw(""));
                let buttons = vec![
                    if configured {
                        widgets::ActionButton::secondary("u", "Use Camera")
                    } else {
                        widgets::ActionButton::primary("u", "Use Camera")
                    },
                    widgets::ActionButton::secondary("a", "Add Secondary"),
                    widgets::ActionButton::secondary("s", "IR Emitter"),
                    widgets::ActionButton::secondary("d", "Diagnostics"),
                    widgets::ActionButton::secondary("t", "Tune Capture"),
                    widgets::ActionButton::secondary("p", "List Units"),
                    widgets::ActionButton::secondary("o", "Controls"),
                    widgets::ActionButton::secondary("esc", "Back"),
                ];
                self.push_action_bar_lines(&mut lines, &mut targets, &buttons, bar_w, 2, false);
            }
            (lines, targets)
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
        // Keep separate scroll offsets for Cameras summary vs Camera Details
        // so opening details starts at 0 and pressing Back restores summary.
        let (pv_screen, pv_bounds, pv_scroll, pv_max) = self.page_view.get();
        let (was_details, last_sel) = self.cam_page_mode.get();
        let now_details = self.cam_details && selected_pair.is_some();
        if pv_screen != SC_CAMERAS {
            self.cam_summary_scroll.set(0);
            self.cam_page_mode.set((now_details, self.cam_sel));
        } else if now_details != was_details {
            if now_details {
                self.cam_summary_scroll.set(pv_scroll);
                self.page_view.set((SC_CAMERAS, pv_bounds, 0, pv_max));
            } else {
                let saved = self.cam_summary_scroll.get();
                self.page_view.set((SC_CAMERAS, pv_bounds, saved, pv_max));
            }
            self.cam_page_mode.set((now_details, self.cam_sel));
        } else if now_details && self.cam_sel != last_sel {
            self.page_view.set((SC_CAMERAS, pv_bounds, 0, pv_max));
            self.cam_page_mode.set((now_details, self.cam_sel));
        } else if self.cam_sel != last_sel {
            self.cam_page_mode.set((now_details, self.cam_sel));
        }

        if self.cam_details {
            if let Some(p) = selected_pair {
                let (lines, targets) = details_for(p, true);
                self.draw_page_paragraph(f, info_area, lines, &targets, None);
                return;
            }
        }
        let mut lines = vec![Line::from(vec![
            Span::styled("  configured ", theme.muted_style()),
            Span::styled(active, active_style),
        ])];
        let selected_unconfigured = selected_pair.is_some_and(|p| p.rgb != argb || p.ir != air);
        if let Some(p) = selected_pair {
            if p.rgb != argb || p.ir != air {
                lines.push(Line::from(vec![
                    Span::styled("  selected   ", theme.muted_style()),
                    Span::styled(
                        camera_row_name(p),
                        Style::new().add_modifier(Modifier::BOLD),
                    ),
                ]));
            }
        }
        lines.push(Line::from(vec![
            Span::styled("  capture history  ", theme.muted_style()),
            capture,
        ]));
        let split_pairs = match self.health.as_ref().map(|h| h.split_trust) {
            None => Span::styled("◐ unobserved (see Diagnostics)", theme.muted_style()),
            Some(Some(true)) => Span::styled(
                "⚠ running (split experimental status)",
                Style::new().fg(theme.warn),
            ),
            Some(Some(false)) => Span::styled(
                "○ off (running; split experimental status)",
                theme.muted_style(),
            ),
            Some(None) => Span::styled("◐ unsupported (older daemon)", theme.muted_style()),
        };
        lines.push(Line::from(vec![
            Span::styled("  split pairs      ", theme.muted_style()),
            split_pairs,
        ]));
        if !wide {
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "  IR emitter (850nm): setup writes documented UVC controls on request; F4 shows known work.",
                theme.muted_style(),
            )));
        }
        lines.push(Line::raw(""));
        let mut targets = Vec::new();
        let mut cam_buttons = Vec::new();
        let has_emitter = self.has_ir_emitter_target();
        if selected_pair.is_none() {
            cam_buttons.extend([
                widgets::ActionButton::primary("r", "Refresh"),
                widgets::ActionButton::secondary("d", "Diagnostics"),
                widgets::ActionButton::secondary("o", "Camera Controls"),
                widgets::ActionButton::secondary("c", "Qualification"),
            ]);
            if has_emitter {
                cam_buttons.push(widgets::ActionButton::secondary("s", "IR Emitter"));
            }
            cam_buttons.extend([
                widgets::ActionButton::secondary("t", "Tune Capture"),
                widgets::ActionButton::secondary("p", "List Units"),
            ]);
        } else {
            if selected_unconfigured {
                cam_buttons.push(widgets::ActionButton::primary("u", "Use Camera"));
                cam_buttons.push(widgets::ActionButton::secondary("o", "Camera Controls"));
            } else {
                cam_buttons.push(widgets::ActionButton::primary("o", "Camera Controls"));
            }
            cam_buttons.extend([
                widgets::ActionButton::secondary("a", "Add Secondary"),
                widgets::ActionButton::secondary("r", "Refresh"),
                widgets::ActionButton::secondary("c", "Qualification"),
                widgets::ActionButton::secondary("d", "Diagnostics"),
            ]);
            if has_emitter {
                cam_buttons.push(widgets::ActionButton::secondary("s", "IR Emitter"));
            }
            cam_buttons.extend([
                widgets::ActionButton::secondary("t", "Tune Capture"),
                widgets::ActionButton::secondary("p", "List Units"),
            ]);
        }
        self.push_action_bar_lines(&mut lines, &mut targets, &cam_buttons, bar_w, 2, false);
        self.draw_page_paragraph(f, info_area, lines, &targets, None);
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
            let mut items = Vec::new();
            if self.pairs.is_empty() {
                items.push(InspectorItem::Section("Camera prerequisites".into()));
                let summary = if self
                    .current_inventory()
                    .is_some_and(|inv| !inv.candidates.is_empty())
                {
                    "UVC camera nodes were spotted in passive inventory, but no classified RGB+IR pair is ready yet. Refresh Cameras or open Diagnostics."
                } else if self.current_inventory().is_some() {
                    "No UVC RGB+IR camera pair is currently attached. Face unlock needs a standard USB/UVC webcam (RGB+IR for login, or RGB-only for convenience lock screens)."
                } else {
                    "Current camera inventory is unavailable; no hardware absence is inferred. Refresh Cameras or open Diagnostics."
                };
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(format!("  {summary}"), theme.muted_style())),
                    indent: 2,
                    action: None,
                    required: false,
                });
                if !self.probes.mipi_advisories.is_empty() {
                    items.push(InspectorItem::Blank);
                    for adv in &self.probes.mipi_advisories {
                        items.push(InspectorItem::Text {
                            line: Line::from(Span::styled(
                                format!("  ⚠ {}", printable(adv)),
                                Style::new().fg(theme.warn),
                            )),
                            indent: 2,
                            action: None,
                            required: false,
                        });
                    }
                }
            } else {
                items.push(InspectorItem::Text {
                    line: Line::from(Span::styled(
                        "  No camera pair matches the active filter (press Esc to clear), then select a camera to see its details.",
                        theme.muted_style(),
                    )),
                    indent: 2,
                    action: None,
                    required: false,
                });
            }
            return widgets::InspectorSpec::new(items);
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
            let latest = samples.last().copied().unwrap_or(avg);
            let n = samples.len();
            let noun = if n == 1 { "sample" } else { "samples" };
            items.push(InspectorItem::Sparkline {
                label: "latency".into(),
                samples,
                summary: format!("latest {latest} ms · avg {avg} ms ({n} {noun})"),
            });
        }

        items.push(InspectorItem::Blank);
        items.push(InspectorItem::Section("IR emitter (850nm)".into()));
        items.push(InspectorItem::Text {
            line: Line::from(Span::styled(
                "  IR emitter setup writes only documented UVC extension controls on request. Authentication and qualification may fire the emitter; F4 shows known work.",
                theme.muted_style(),
            )),
            indent: 2,
            action: None,
            required: false,
        });

        widgets::InspectorSpec::new(items).with_label_width(10)
    }

    pub(in crate::tui) fn draw_fingerprint(&self, f: &mut Frame, area: Rect) {
        if !self.fp_known {
            self.draw_action_paragraph(
                f,
                area,
                vec![
                    section("Fingerprint"),
                    Line::raw("  reader   unknown (waiting for background observation)"),
                    Line::raw("  enrolled unknown"),
                ],
                &[],
            );
            return;
        }
        let reader = match (&self.fp.device, self.fp.available) {
            (Some(n), _) => Span::styled(format!("● {n}"), Style::new().fg(th().ok)),
            (None, true) => Span::styled("● present (unnamed)", Style::new().fg(th().ok)),
            // Observed absence is ✕, not ○: nothing is switched off here.
            (None, false) => Span::styled("✕ none detected", th().muted_style()),
        };
        let enrolled = if !self.source_usable(Source::Fingerprint) {
            Span::styled(
                "unknown (enrollment observation unavailable)",
                Style::new().fg(th().warn),
            )
        } else if self.fp.enrolled.is_empty() {
            Span::styled("none".to_string(), th().muted_style())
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
        let mut targets = Vec::new();
        if self.fp.available {
            lines.push(Line::from(Span::styled(
                "  Uses stock fprintd + pam_fprintd. The active method determines whether face is enabled.",
                th().muted_style(),
            )));
            if self.fp_coverage.iter().any(|(_, _, reaches)| *reaches) {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(
                    "  Where a finger can answer the prompt (per the PAM service path):",
                    th().muted_style(),
                )));
                for (_, label, reaches) in &self.fp_coverage {
                    let mark = if *reaches {
                        Span::styled("● ", Style::new().fg(th().ok))
                    } else {
                        Span::styled("○ ", th().muted_style())
                    };
                    lines.push(Line::from(vec![
                        Span::raw("    "),
                        mark,
                        Span::styled((*label).to_string(), th().muted_style()),
                    ]));
                }
            }
            lines.push(Line::raw(""));
            let fp_buttons = vec![
                widgets::ActionButton::primary("a", "enroll a finger"),
                widgets::ActionButton::secondary("t", "test a finger"),
                widgets::ActionButton::secondary("e", "enable fingerprint login"),
                widgets::ActionButton::secondary("d", "remove from login"),
                widgets::ActionButton::destructive("x", "wipe all"),
            ];
            self.push_action_bar_lines(&mut lines, &mut targets, &fp_buttons, area.width, 2, false);
        } else {
            lines.push(Line::from(Span::styled(
                "  No usable reader on this device; fingerprint unavailable.",
                th().muted_style(),
            )));
        }
        self.draw_page_paragraph(f, area, lines, &targets, None);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Zero-dependency fuzzy categorized `Ctrl+K` Command Palette.
//!
//! Features:
//! - Case-insensitive fuzzy subsequence scorer with word-boundary, prefix, and
//!   consecutive-run bonuses plus character-index spans for inline highlighting.
//! - Grouped categories (`Recent`, `Sheets & Actions`, `Screens`,
//!   `Camera Controls`, `Preferences`).
//! - Right-aligned shortcut and `in-TUI` / `sudo` / `camera` badges.
//! - Live `N / M` match counter, dynamic height clamped strictly inside
//!   [`sheet_bounds`], draggable vertical scrollbar, and 2-line preview footer.

use super::super::*;
use super::{render_sheet_frame, sheet_bounds};
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::tui) enum PaletteCategory {
    Recent,
    SheetsAndActions,
    Screens,
    CameraControls,
    Preferences,
}

impl PaletteCategory {
    pub(in crate::tui) const fn label(self) -> &'static str {
        match self {
            Self::Recent => "Recent",
            Self::SheetsAndActions => "Sheets & Actions",
            Self::Screens => "Screens",
            Self::CameraControls => "Camera Controls",
            Self::Preferences => "Preferences",
        }
    }
}

/// Page-scoped or global shortcut metadata displayed in the Command Palette
/// preview only when that shortcut applies in the current view/capability set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::tui) enum PaletteShortcut {
    Global(&'static str),
    Screen {
        screen: usize,
        key: &'static str,
        advanced_only: bool,
    },
}

#[derive(Clone, Debug)]
pub(in crate::tui) struct PaletteItem {
    pub category: PaletteCategory,
    pub title: String,
    pub keywords: String,
    pub preview: String,
    pub shortcut: Option<PaletteShortcut>,
    pub badge: Option<&'static str>,
    pub action: PaletteAction,
}

#[derive(Clone, Debug)]
pub(in crate::tui) struct PaletteMatch {
    pub item: PaletteItem,
    pub score: i32,
    pub matched_indices: Vec<usize>,
}

/// Zero-dependency fuzzy subsequence matcher.
///
/// Matches every non-whitespace query character against `target` in order
/// (case-insensitively), returning `(score, char_indices_in_target)`.
/// Empty or whitespace-only queries match with `(0, vec![])`.
pub(in crate::tui) fn fuzzy_match(query: &str, target: &str) -> Option<(i32, Vec<usize>)> {
    let q_chars: Vec<char> = query
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    if q_chars.is_empty() {
        return Some((0, Vec::new()));
    }
    let t_chars: Vec<char> = target.chars().collect();
    // Preserve full Unicode case-folding while mapping each folded character
    // back to its original character index in `t_chars`.
    let t_folded: Vec<(usize, char)> = t_chars
        .iter()
        .enumerate()
        .flat_map(|(ti, ch)| ch.to_lowercase().map(move |lc| (ti, lc)))
        .collect();

    let mut matched = Vec::with_capacity(q_chars.len());
    let mut qi = 0usize;
    let mut score: i32 = 0;
    let mut prev_match: Option<usize> = None;

    for &(ti, tc) in &t_folded {
        if qi >= q_chars.len() {
            break;
        }
        if tc == q_chars[qi] {
            if matched.last().copied() != Some(ti) {
                matched.push(ti);
            }
            score += 10;
            if ti == 0 && qi == 0 {
                score += 40;
            } else if ti > 0 && is_word_boundary(t_chars[ti - 1]) {
                score += 20;
            }
            if let Some(prev) = prev_match {
                if ti == prev + 1 {
                    score += 15;
                } else {
                    score -= (ti - prev).min(12) as i32;
                }
            }
            prev_match = Some(ti);
            qi += 1;
        }
    }
    if qi < q_chars.len() {
        return None;
    }
    // Mild preference for tighter/shorter labels when scores tie.
    score -= (t_chars.len() / 6) as i32;
    Some((score, matched))
}

fn is_word_boundary(ch: char) -> bool {
    matches!(ch, ' ' | '-' | '_' | '/' | ':' | '·' | '(' | '.')
}

/// Build styled spans highlighting every matched character index in bold accent.
pub(in crate::tui) fn highlight_fuzzy_spans(
    text: &str,
    matched: &[usize],
    base_style: Style,
    match_style: Style,
) -> Vec<Span<'static>> {
    if matched.is_empty() {
        return vec![Span::styled(text.to_string(), base_style)];
    }
    let mut spans = Vec::new();
    let mut cur = String::new();
    let mut cur_hi = false;
    let mut m_idx = 0usize;
    for (ci, ch) in text.chars().enumerate() {
        let is_hi = matched.get(m_idx).copied() == Some(ci);
        if is_hi {
            m_idx += 1;
        }
        if is_hi != cur_hi && !cur.is_empty() {
            spans.push(Span::styled(
                std::mem::take(&mut cur),
                if cur_hi { match_style } else { base_style },
            ));
        }
        cur_hi = is_hi;
        cur.push(ch);
    }
    if !cur.is_empty() {
        spans.push(Span::styled(
            cur,
            if cur_hi { match_style } else { base_style },
        ));
    }
    spans
}

enum DisplayRow {
    Header(PaletteCategory),
    Item(usize),
}

impl App {
    /// Full categorized catalog of Command Palette entries for the current host
    /// capabilities and visibility mode.
    pub(in crate::tui) fn palette_catalog(&self) -> Vec<PaletteItem> {
        let mut items = Vec::new();

        // 1. Sheets & Actions (Wave 3 in-TUI sheets + quick utilities).
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Full Diagnostics (Doctor)".into(),
            keywords: "doctor diagnostics health checks platform repair".into(),
            preview: "Run full read-only platform diagnostics in an interactive filterable sheet."
                .into(),
            shortcut: Some(PaletteShortcut::Screen {
                screen: SC_REPAIR,
                key: "d",
                advanced_only: true,
            }),
            badge: Some("in-TUI"),
            action: PaletteAction::OpenDoctorSheet,
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Live Authentication Logs".into(),
            keywords: "logs journalctl watch stream debug pam keyring".into(),
            preview: "Stream live irlume/PAM/keyring journal entries with level and text filters."
                .into(),
            shortcut: Some(PaletteShortcut::Screen {
                screen: SC_REPAIR,
                key: "w",
                advanced_only: true,
            }),
            badge: Some("in-TUI"),
            action: PaletteAction::OpenLogsDrawer,
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Create Support Report (Read-Only)".into(),
            keywords: "support report bug bundle export share-safe".into(),
            preview:
                "Write a camera-free share-safe support report and preview it in-TUI (asks first)."
                    .into(),
            shortcut: Some(PaletteShortcut::Screen {
                screen: SC_REPAIR,
                key: "s",
                advanced_only: false,
            }),
            badge: Some("in-TUI"),
            action: PaletteAction::OpenSupportReportSheet,
        });
        if self.caps.rgb || self.reported_caps.rgb || self.caps.ir_pair {
            items.push(PaletteItem {
                category: PaletteCategory::SheetsAndActions,
                title: "Test Authentication (Live Coaching)".into(),
                keywords: "auth test verify policy coaching viewfinder".into(),
                preview: "Open the live verification coaching overlay honoring your login sensor policy (asks first)."
                    .into(),
                shortcut: Some(PaletteShortcut::Screen {
                    screen: SC_PROFILES,
                    key: "t",
                    advanced_only: false,
                }),
                badge: Some("camera"),
                action: PaletteAction::OpenAuthTestSheet,
            });
            items.push(PaletteItem {
                category: PaletteCategory::SheetsAndActions,
                title: "Camera Diagnostics (FPS, Format & Skew)".into(),
                keywords: "camera diagnostics fps format skew warmup v4l2 controls".into(),
                preview: "Measure negotiated RGB/IR format, delivered FPS, warmup, skew, and RGB controls (asks first)."
                    .into(),
                shortcut: Some(PaletteShortcut::Screen {
                    screen: SC_CAMERAS,
                    key: "d",
                    advanced_only: true,
                }),
                badge: Some("camera"),
                action: PaletteAction::OpenCameraDiagSheet,
            });
        }
        if self.live_camera_observed() {
            items.push(PaletteItem {
                category: PaletteCategory::SheetsAndActions,
                title: "Inspect Live RGB V4L2 Controls".into(),
                keywords: "inspect v4l2 rgb controls probe camera diagnostics".into(),
                preview: "Probe live RGB V4L2 control values via camera diagnostics (asks first; restores on close)."
                    .into(),
                shortcut: Some(PaletteShortcut::Screen {
                    screen: SC_CAMERA_CONTROLS,
                    key: "p",
                    advanced_only: true,
                }),
                badge: Some("camera"),
                action: PaletteAction::InspectV4l2,
            });
        }
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Set Custom Auth Grace Window (0..=60000 ms)".into(),
            keywords: "grace_ms custom timeout milliseconds single attempt zero".into(),
            preview: "Enter any grace_ms value from 0 (single attempt) to 60000 ms, or blank for per-service defaults."
                .into(),
            shortcut: None,
            badge: Some("setting"),
            action: PaletteAction::CustomGraceMs,
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Reset Camera Controls to Defaults".into(),
            keywords: "reset defaults camera controls settings.conf".into(),
            preview: "Reset camera tuning keys to factory defaults via sudo irlume config reset --section camera."
                .into(),
            shortcut: None,
            badge: Some("sudo"),
            action: PaletteAction::ResetSection(
                irlume_common::settings::SettingSection::Camera,
            ),
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Reset Settings to Defaults".into(),
            keywords: "reset defaults settings preferences settings.conf".into(),
            preview: "Reset general settings keys to defaults via sudo irlume config reset --section settings."
                .into(),
            shortcut: None,
            badge: Some("sudo"),
            action: PaletteAction::ResetSection(
                irlume_common::settings::SettingSection::Settings,
            ),
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Reset All Settings to Defaults (Camera + Preferences)".into(),
            keywords: "reset all defaults settings camera preferences settings.conf".into(),
            preview: "Reset all registered Camera Controls and Preferences keys in /etc/irlume/settings.conf in one atomic step via sudo irlume config reset --all --yes (unrelated keys stay intact)."
                .into(),
            shortcut: None,
            badge: Some("sudo"),
            action: PaletteAction::ResetAllSettings,
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Check IR-Only Readiness (Preflight)".into(),
            keywords: "ir-only preflight readiness sensor auth".into(),
            preview: "Run camera-free experimental IR-only prerequisites preflight.".into(),
            shortcut: None,
            badge: Some("CLI"),
            action: PaletteAction::IrPreflight,
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: if self.restart_needed {
                "Restart irlumed Daemon (recommended now)".into()
            } else {
                "Restart irlumed Daemon".into()
            },
            keywords: "restart daemon irlumed service systemctl sudo".into(),
            preview: "Restart the background irlumed service via sudo systemctl restart irlumed."
                .into(),
            shortcut: None,
            badge: Some("sudo"),
            action: PaletteAction::RestartDaemon,
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Reset Split Pane Layout".into(),
            keywords: "reset split layout default width columns".into(),
            preview: "Restore the default master-detail split ratio across wide screens.".into(),
            shortcut: None,
            badge: Some("in-TUI"),
            action: PaletteAction::ResetSplitRatio,
        });
        items.push(PaletteItem {
            category: PaletteCategory::SheetsAndActions,
            title: "Refresh All Status".into(),
            keywords: "refresh reload status poll daemon".into(),
            preview: "Trigger a fresh non-blocking read of daemon status, profiles, and checks."
                .into(),
            shortcut: Some(PaletteShortcut::Global("r")),
            badge: Some("in-TUI"),
            action: PaletteAction::RefreshStatus,
        });

        // 2. Visible screens.
        for &sc in &self.visible {
            let screen_title = self.screen_title(sc);
            let digit_hint = section_digit(sc)
                .map(|d| format!("Screen [{d}]"))
                .unwrap_or_else(|| "Screen".into());
            items.push(PaletteItem {
                category: PaletteCategory::Screens,
                title: format!("Go to {screen_title}"),
                keywords: format!(
                    "go to jump screen tab open {screen_title} {} {digit_hint}",
                    SCREENS[sc]
                ),
                preview: format!("Switch directly to the {screen_title} screen ({digit_hint})."),
                shortcut: None,
                badge: Some("screen"),
                action: PaletteAction::GotoScreen(sc),
            });
        }

        // 3. Camera Controls & Preferences settings (`R2-PARITY-024`: expose
        // saved camera controls even offline without a live camera observation,
        // matching `--page camera-controls`, while keeping live V4L2 probes gated).
        let camera_available = self.live_camera_observed();
        for def in irlume_common::settings::ALL_SETTINGS {
            let is_camera = def.section() == irlume_common::settings::SettingSection::Camera;
            let cat = if is_camera {
                PaletteCategory::CameraControls
            } else {
                PaletteCategory::Preferences
            };
            let label = views::settings_controls::setting_label(def.key);
            let desc = views::settings_controls::setting_short_desc(def.key);
            let title = format!("{label} ({})", def.key.as_str());
            let preview = if is_camera && !camera_available {
                format!("{desc} (saved setting; no live camera observed)")
            } else {
                desc.to_string()
            };
            items.push(PaletteItem {
                category: cat,
                title,
                keywords: format!(
                    "{} {} {} {:?} {}",
                    def.key.as_str(),
                    label,
                    def.env_var.unwrap_or(""),
                    def.category,
                    desc
                ),
                preview,
                shortcut: None,
                badge: Some("setting"),
                action: PaletteAction::JumpSetting(def.key),
            });
        }

        items
    }

    /// Ranked fuzzy matches across the categorized palette, prepending matching
    /// MRU `Recent` entries when present.
    pub(in crate::tui) fn palette_matches(&self, query: &str) -> (Vec<PaletteMatch>, usize) {
        let catalog = self.palette_catalog();
        let total = catalog.len();
        let q = query.trim();
        let mut results: Vec<PaletteMatch> = Vec::new();

        // Prepend MRU Recent items (matching query if non-empty) and deduplicate
        // them out of the remaining catalog so every item appears at most once
        // and `N <= M` always holds.
        let mut recent_actions = Vec::new();
        for recent_act in &self.palette_recent {
            if let Some(base) = catalog.iter().find(|it| it.action == *recent_act) {
                let mut recent_item = base.clone();
                recent_item.category = PaletteCategory::Recent;
                let matched = if q.is_empty() {
                    Some((1000, Vec::new()))
                } else if let Some((sc, idxs)) = fuzzy_match(q, &recent_item.title) {
                    Some((sc + 200, idxs))
                } else {
                    fuzzy_match(q, &recent_item.keywords).map(|(sc, _)| (sc + 150, Vec::new()))
                };
                if let Some((score, matched_indices)) = matched {
                    recent_actions.push(*recent_act);
                    results.push(PaletteMatch {
                        item: recent_item,
                        score,
                        matched_indices,
                    });
                }
            }
        }

        let mut scored_catalog = Vec::new();
        for item in catalog {
            if recent_actions.contains(&item.action) {
                continue;
            }
            if q.is_empty() {
                scored_catalog.push(PaletteMatch {
                    item,
                    score: 0,
                    matched_indices: Vec::new(),
                });
            } else if let Some((sc, idxs)) = fuzzy_match(q, &item.title) {
                scored_catalog.push(PaletteMatch {
                    item,
                    score: sc + 30,
                    matched_indices: idxs,
                });
            } else if let Some((sc, _)) = fuzzy_match(q, &item.keywords) {
                scored_catalog.push(PaletteMatch {
                    item,
                    score: sc,
                    matched_indices: Vec::new(),
                });
            }
        }
        if !q.is_empty() {
            // Sort by category group order first when query is empty; when
            // searching, keep category grouping while ordering matches by score
            // inside each category.
            scored_catalog.sort_by(|a, b| {
                a.item
                    .category
                    .cmp(&b.item.category)
                    .then_with(|| b.score.cmp(&a.score))
            });
        }
        results.extend(scored_catalog);
        (results, total)
    }

    /// Record a recently executed palette action (MRU, max 4 unique entries).
    pub(in crate::tui) fn record_palette_recent(&mut self, action: PaletteAction) {
        self.palette_recent.retain(|a| *a != action);
        self.palette_recent.insert(0, action);
        self.palette_recent.truncate(4);
    }

    /// Format a page-scoped shortcut hint (e.g. `Diagnostics: d`, `Cameras: d`)
    /// only when that shortcut is active for the current visibility and mode.
    pub(in crate::tui) fn palette_shortcut_hint(&self, sc: PaletteShortcut) -> Option<String> {
        match sc {
            PaletteShortcut::Global(key) => Some(format!("Global: {key}")),
            PaletteShortcut::Screen {
                screen,
                key,
                advanced_only,
            } => {
                if advanced_only && !self.advanced {
                    return None;
                }
                if !self.visible.contains(&screen) {
                    return None;
                }
                Some(format!("{}: {key}", self.screen_title(screen)))
            }
        }
    }

    /// Resolve effective selection index for `pal` against `matches`, preferring
    /// `pal.selected_action` when present so hardware capability changes keep
    /// the highlighted command anchored.
    fn resolve_palette_selected(pal: &CommandPaletteState, matches: &[PaletteMatch]) -> usize {
        if matches.is_empty() {
            return 0;
        }
        if let Some(target) = pal.selected_action {
            if let Some(pos) = matches.iter().position(|m| m.item.action == target) {
                return pos;
            }
        }
        pal.selected.min(matches.len().saturating_sub(1))
    }

    /// Reconcile `self.palette`'s stored selection against the current catalog
    /// by stable `PaletteAction`, clamping `selected` when the catalog shrinks
    /// and surfacing a visible fallback notice when the tracked item vanished.
    /// Returns `true` when the previously tracked action is no longer present.
    pub(in crate::tui) fn reconcile_palette_selection(&mut self) -> bool {
        let Some(query) = self.palette.as_ref().map(|p| p.query.clone()) else {
            return false;
        };
        let (matches, _) = self.palette_matches(&query);
        let Some(pal) = self.palette.as_mut() else {
            return false;
        };
        if matches.is_empty() {
            let vanished = pal.selected_action.is_some();
            pal.selected = 0;
            self.palette_scroll.set(0);
            if vanished {
                pal.vanished_notice =
                    Some("Previous command became unavailable; no matching command.".into());
            }
            return vanished;
        }
        let max_idx = matches.len().saturating_sub(1);
        if let Some(target) = pal.selected_action {
            if let Some(pos) = matches.iter().position(|m| m.item.action == target) {
                pal.selected = pos;
                pal.vanished_notice = None;
                false
            } else {
                // Keep `selected_action` pointing at the vanished action until
                // the user explicitly moves or presses Enter once, so Enter
                // never silently executes a substituted fallback command.
                pal.selected = pal.selected.min(max_idx);
                pal.vanished_notice = Some(
                    "Previous command unavailable; press Enter again to run nearest match.".into(),
                );
                true
            }
        } else {
            pal.selected = pal.selected.min(max_idx);
            pal.selected_action = matches.get(pal.selected).map(|m| m.item.action);
            false
        }
    }

    /// Handle keyboard input while `Ctrl+K` Command Palette is active.
    pub(in crate::tui) fn handle_palette_key(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        let ctrl = modifiers.contains(KeyModifiers::CONTROL);
        let alt = modifiers.contains(KeyModifiers::ALT);
        match code {
            KeyCode::Esc if !ctrl && !alt => self.palette = None,
            KeyCode::Up if !ctrl && !alt => {
                self.reconcile_palette_selection();
                let query = self
                    .palette
                    .as_ref()
                    .map(|p| p.query.clone())
                    .unwrap_or_default();
                let (matches, _) = self.palette_matches(&query);
                if let Some(pal) = self.palette.as_mut() {
                    pal.selected = pal.selected.saturating_sub(1);
                    pal.selected_action = matches.get(pal.selected).map(|m| m.item.action);
                    pal.vanished_notice = None;
                }
            }
            KeyCode::Down if !ctrl && !alt => {
                self.reconcile_palette_selection();
                let query = self
                    .palette
                    .as_ref()
                    .map(|p| p.query.clone())
                    .unwrap_or_default();
                let (matches, _) = self.palette_matches(&query);
                if let Some(pal) = self.palette.as_mut() {
                    pal.selected = (pal.selected + 1).min(matches.len().saturating_sub(1));
                    pal.selected_action = matches.get(pal.selected).map(|m| m.item.action);
                    pal.vanished_notice = None;
                }
            }
            KeyCode::PageUp if !ctrl && !alt => {
                self.reconcile_palette_selection();
                let step = self.palette_page_h.get().max(1);
                let query = self
                    .palette
                    .as_ref()
                    .map(|p| p.query.clone())
                    .unwrap_or_default();
                let (matches, _) = self.palette_matches(&query);
                if let Some(pal) = self.palette.as_mut() {
                    pal.selected = pal.selected.saturating_sub(step);
                    pal.selected_action = matches.get(pal.selected).map(|m| m.item.action);
                    pal.vanished_notice = None;
                }
            }
            KeyCode::PageDown if !ctrl && !alt => {
                self.reconcile_palette_selection();
                let step = self.palette_page_h.get().max(1);
                let query = self
                    .palette
                    .as_ref()
                    .map(|p| p.query.clone())
                    .unwrap_or_default();
                let (matches, _) = self.palette_matches(&query);
                if let Some(pal) = self.palette.as_mut() {
                    pal.selected = pal
                        .selected
                        .saturating_add(step)
                        .min(matches.len().saturating_sub(1));
                    pal.selected_action = matches.get(pal.selected).map(|m| m.item.action);
                    pal.vanished_notice = None;
                }
            }
            KeyCode::Enter if !ctrl && !alt => {
                if self.reconcile_palette_selection() {
                    // Acknowledge the substituted fallback row without executing
                    // it so a second explicit Enter (or navigation) confirms it.
                    let query = self
                        .palette
                        .as_ref()
                        .map(|p| p.query.clone())
                        .unwrap_or_default();
                    let (matches, _) = self.palette_matches(&query);
                    if let Some(pal) = self.palette.as_mut() {
                        pal.selected_action = matches.get(pal.selected).map(|m| m.item.action);
                    }
                    return;
                }
                let chosen = self.palette.as_ref().and_then(|p| {
                    let (matches, _) = self.palette_matches(&p.query);
                    let idx = Self::resolve_palette_selected(p, &matches);
                    matches.get(idx).map(|m| m.item.action)
                });
                if let Some(action) = chosen {
                    self.execute_palette_action(action);
                }
            }
            _ => {
                let mut changed = false;
                if let Some(pal) = self.palette.as_mut() {
                    let mut cursor = self.palette_cursor.get();
                    let outcome = cursor.handle_key(&mut pal.query, code, modifiers, 128);
                    self.palette_cursor.set(cursor);
                    if outcome == widgets::text_input::EditOutcome::Changed {
                        pal.selected = 0;
                        pal.vanished_notice = None;
                        changed = true;
                    }
                }
                if changed {
                    let query = self
                        .palette
                        .as_ref()
                        .map(|p| p.query.clone())
                        .unwrap_or_default();
                    let (matches, _) = self.palette_matches(&query);
                    if let Some(pal) = self.palette.as_mut() {
                        pal.selected_action = matches.first().map(|m| m.item.action);
                    }
                    self.palette_scroll.set(0);
                }
            }
        }
    }

    /// Handle bracketed paste while `Ctrl+K` Command Palette is active.
    pub(in crate::tui) fn paste_palette(&mut self, text: &str) {
        let mut changed = false;
        if let Some(pal) = self.palette.as_mut() {
            let mut cursor = self.palette_cursor.get();
            if cursor.paste(&mut pal.query, text, 128) {
                pal.selected = 0;
                pal.vanished_notice = None;
                changed = true;
            }
            self.palette_cursor.set(cursor);
        }
        if changed {
            let query = self
                .palette
                .as_ref()
                .map(|p| p.query.clone())
                .unwrap_or_default();
            let (matches, _) = self.palette_matches(&query);
            if let Some(pal) = self.palette.as_mut() {
                pal.selected_action = matches.first().map(|m| m.item.action);
            }
            self.palette_scroll.set(0);
        }
    }

    /// Scroll Command Palette display rows to `pos` (from scrollbar click/drag)
    /// and clamp `pal.selected` into the newly visible viewport so the next
    /// draw never snaps the scrollbar back to the old selection.
    pub(in crate::tui) fn scroll_command_palette_to(&mut self, pos: usize) {
        let Some(query) = self.palette.as_ref().map(|p| p.query.clone()) else {
            return;
        };
        let (matches, _) = self.palette_matches(&query);
        if matches.is_empty() {
            self.palette_scroll.set(0);
            return;
        }
        let mut rows: Vec<DisplayRow> = Vec::new();
        let mut item_to_display: Vec<usize> = Vec::with_capacity(matches.len());
        let mut last_cat: Option<PaletteCategory> = None;
        for (idx, m) in matches.iter().enumerate() {
            if last_cat != Some(m.item.category) {
                rows.push(DisplayRow::Header(m.item.category));
                last_cat = Some(m.item.category);
            }
            item_to_display.push(rows.len());
            rows.push(DisplayRow::Item(idx));
        }
        let list_h = self.palette_page_h.get().max(1);
        let max_off = rows.len().saturating_sub(list_h);
        let off = pos.min(max_off);
        self.palette_scroll.set(off);
        let current_sel = self
            .palette
            .as_ref()
            .map(|pal| Self::resolve_palette_selected(pal, &matches));
        let current_disp = current_sel
            .and_then(|sel| item_to_display.get(sel).copied())
            .unwrap_or(0);
        // Preserve in-view selection when scrolling; clamp to nearest visible
        // non-header item only when the selection leaves `[off, off + list_h)` (`R2-TUI-BUG-002`).
        let in_view = current_sel.is_some()
            && current_disp >= off
            && current_disp < off.saturating_add(list_h);
        if in_view {
            return;
        }
        let visible_item = if current_disp >= off.saturating_add(list_h) {
            rows.iter()
                .skip(off)
                .take(list_h)
                .rev()
                .find_map(|r| match r {
                    DisplayRow::Item(idx) => Some(*idx),
                    DisplayRow::Header(_) => None,
                })
        } else {
            rows.iter().skip(off).take(list_h).find_map(|r| match r {
                DisplayRow::Item(idx) => Some(*idx),
                DisplayRow::Header(_) => None,
            })
        }
        .or_else(|| {
            rows.iter().rev().find_map(|r| match r {
                DisplayRow::Item(idx) => Some(*idx),
                DisplayRow::Header(_) => None,
            })
        });
        if let (Some(pal), Some(sel)) = (self.palette.as_mut(), visible_item) {
            let changed = current_sel != Some(sel);
            pal.selected = sel;
            pal.selected_action = matches.get(sel).map(|m| m.item.action);
            if changed {
                pal.vanished_notice = None;
            }
        }
    }

    pub(in crate::tui) fn draw_command_palette_upgraded(&self, f: &mut Frame) {
        let Some(pal) = &self.palette else {
            return;
        };
        self.click_targets.borrow_mut().clear();
        self.drag_regions.borrow_mut().clear();

        let (matches, total) = self.palette_matches(&pal.query);
        // Build flattened display rows with non-selectable category headers.
        let mut rows: Vec<DisplayRow> = Vec::new();
        let mut item_to_display: Vec<usize> = Vec::with_capacity(matches.len());
        let mut last_cat: Option<PaletteCategory> = None;
        for (idx, m) in matches.iter().enumerate() {
            if last_cat != Some(m.item.category) {
                rows.push(DisplayRow::Header(m.item.category));
                last_cat = Some(m.item.category);
            }
            item_to_display.push(rows.len());
            rows.push(DisplayRow::Item(idx));
        }

        let bounds = self.modal_bounds(f.area());
        // Dynamic height: header (2) + list (clamped 4..=16) + preview footer (3, or 4 with vanished notice) + hint (1) + borders (2).
        let has_vanished_notice = pal.vanished_notice.is_some();
        let desired_list_h = u16::try_from(rows.len()).unwrap_or(16).clamp(4, 16);
        let desired_h = desired_list_h.saturating_add(if has_vanished_notice { 9 } else { 8 });
        let rect = sheet_bounds(bounds, 78, desired_h);
        let inner = render_sheet_frame(
            self,
            f,
            rect,
            "Command Palette (Ctrl+K)",
            Some(Click::CloseSheet),
        );
        if inner.width < 16 || inner.height < 5 {
            return;
        }
        let theme = th();
        let show_preview = inner.height >= 8;
        let preview_h = if !show_preview {
            0
        } else if has_vanished_notice && inner.height >= 9 {
            4
        } else {
            3
        };
        let [search_area, list_area, preview_area, hint_row] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(2),
            Constraint::Length(preview_h),
            Constraint::Length(1),
        ])
        .areas(inner);

        // Search input + right-aligned live `N / M` match count.
        let count_str = format!("{} / {}", matches.len(), total);
        let count_w = u16::try_from(count_str.len() + 2).unwrap_or(8);
        let prefix = "Search: ";
        let prefix_w = u16::try_from(prefix.len()).unwrap_or(8);
        let field_w = usize::from(
            search_area
                .width
                .saturating_sub(prefix_w)
                .saturating_sub(count_w),
        )
        .max(1);
        let mut cursor = self.palette_cursor.get();
        let rendered = cursor.render_line(
            &pal.query,
            false,
            field_w,
            Style::default(),
            Style::new().fg(theme.accent),
        );
        self.palette_cursor.set(cursor);
        let mut line0_spans = vec![Span::styled(prefix, Style::new().fg(theme.accent))];
        line0_spans.extend(rendered.line.spans);
        let used_w = Line::from(line0_spans.clone()).width();
        let gap = usize::from(search_area.width)
            .saturating_sub(used_w)
            .saturating_sub(count_str.len());
        if gap > 0 {
            line0_spans.push(Span::raw(" ".repeat(gap)));
            line0_spans.push(Span::styled(count_str, theme.muted_style()));
        }
        // High-priority second search row: render any vanished-command warning
        // here whenever the bottom preview is hidden (`inner.height < 8`, e.g.
        // compact 80x24/90x24) or when zero matches remain (`R2-TUI-BUG-007`),
        // leaving the full preview's dedicated notice row uncollided when shown.
        let search_subline =
            if (!show_preview || matches.is_empty()) && pal.vanished_notice.is_some() {
                let notice = pal.vanished_notice.as_deref().unwrap_or("");
                clip_line(
                    Line::styled(
                        format!("⚠ {notice}"),
                        Style::new().fg(theme.warn).add_modifier(Modifier::BOLD),
                    ),
                    usize::from(search_area.width),
                )
            } else {
                Line::styled(
                    "Fuzzy search screens, sheets, camera controls, or preferences",
                    theme.muted_style(),
                )
            };
        f.render_widget(
            Paragraph::new(vec![Line::from(line0_spans), search_subline]),
            search_area,
        );
        if search_area.width > prefix_w {
            let field_rect = Rect::new(
                search_area.x.saturating_add(prefix_w),
                search_area.y,
                field_w as u16,
                1,
            );
            self.hit(
                field_rect,
                Click::TextField {
                    kind: TextFieldKind::Palette,
                    origin_x: field_rect.x,
                    scroll_cols: rendered.scroll_cols,
                    painted_caret_col: Some(rendered.caret_col),
                },
            );
        }

        // Scrollable categorized list with fuzzy match highlights & badges.
        let list_h = usize::from(list_area.height).max(1);
        self.palette_page_h.set(list_h);
        if matches.is_empty() {
            f.render_widget(
                Paragraph::new(Span::styled(
                    "No matches. Press Backspace to edit your search.",
                    theme.muted_style(),
                )),
                list_area,
            );
            if show_preview {
                if let Some(notice) = &pal.vanished_notice {
                    let sep = Block::new()
                        .borders(ratatui::widgets::Borders::TOP)
                        .border_style(theme.muted_style());
                    let p_inner = sep.inner(preview_area);
                    f.render_widget(sep, preview_area);
                    f.render_widget(
                        Paragraph::new(Line::styled(notice.clone(), Style::new().fg(theme.warn)))
                            .wrap(Wrap { trim: true }),
                        p_inner,
                    );
                }
            }
        } else {
            let selected = Self::resolve_palette_selected(pal, &matches);
            let sel_disp = item_to_display.get(selected).copied().unwrap_or(0);
            let max_off = rows.len().saturating_sub(list_h);
            let mut offset = self.palette_scroll.get().min(max_off);
            if sel_disp < offset {
                // Keep the category header immediately above visible when jumping up.
                offset = sel_disp.saturating_sub(1);
            } else if sel_disp >= offset + list_h {
                offset = sel_disp + 1 - list_h;
            }
            offset = offset.min(max_off);
            self.palette_scroll.set(offset);

            let show_bar = max_off > 0 && list_area.width > 5;
            let text_w = usize::from(if show_bar {
                list_area.width.saturating_sub(2)
            } else {
                list_area.width
            });
            let match_hi_style = Style::new().fg(theme.accent).add_modifier(Modifier::BOLD);

            for (vis, disp) in rows.iter().skip(offset).take(list_h).enumerate() {
                let y = list_area.y.saturating_add(vis as u16);
                let row_rect = Rect::new(list_area.x, y, text_w as u16, 1);
                match disp {
                    DisplayRow::Header(cat) => {
                        let hdr = format!("── {} ──", cat.label());
                        f.render_widget(
                            Paragraph::new(clip_line(
                                Line::from(Span::styled(hdr, theme.muted_style())),
                                text_w,
                            )),
                            row_rect,
                        );
                    }
                    DisplayRow::Item(idx) => {
                        let m = &matches[*idx];
                        let is_sel = *idx == selected;
                        let lead = if is_sel && theme.uses_surface_elevation() {
                            "▎ "
                        } else if is_sel {
                            "› "
                        } else {
                            "  "
                        };
                        let right_tag = m
                            .item
                            .badge
                            .map(|badge| format!("[{badge}]"))
                            .unwrap_or_default();
                        let right_w = Line::raw(right_tag.as_str()).width();
                        let title_budget = text_w
                            .saturating_sub(2)
                            .saturating_sub(if right_w > 0 { right_w + 2 } else { 0 });
                        let fitted_title = fit_columns(&m.item.title, title_budget);
                        let mut spans = vec![Span::styled(
                            lead,
                            if is_sel {
                                Style::new().fg(theme.accent)
                            } else {
                                Style::default()
                            },
                        )];
                        spans.extend(highlight_fuzzy_spans(
                            &fitted_title,
                            &m.matched_indices,
                            Style::default(),
                            match_hi_style,
                        ));
                        let used = Line::from(spans.clone()).width();
                        let pad = text_w.saturating_sub(used).saturating_sub(right_w);
                        if right_w > 0 && pad > 0 {
                            spans.push(Span::raw(" ".repeat(pad)));
                            let badge_style = match m.item.badge {
                                Some("sudo") => Style::new().fg(theme.warn),
                                Some("camera") => Style::new().fg(theme.accent),
                                Some("in-TUI") => Style::new().fg(theme.ok),
                                _ => theme.muted_style(),
                            };
                            spans.push(Span::styled(right_tag, badge_style));
                        }
                        let styled = if is_sel {
                            clip_line(Line::from(spans), text_w).style(list_selection_style())
                        } else if self.is_hovered(row_rect) {
                            clip_line(Line::from(spans), text_w).style(hover_style())
                        } else {
                            clip_line(Line::from(spans), text_w)
                        };
                        f.render_widget(Paragraph::new(styled), row_rect);
                        self.hit(row_rect, Click::PaletteRow(*idx));
                    }
                }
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
                    .track_style(theme.muted_style());
                f.render_stateful_widget(bar, track, &mut sb);
                self.register_drag(
                    track,
                    DragTarget::ModalScrollbar {
                        kind: ScrollbarKind::CommandPalette,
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
                        Click::ScrollCommandPalette(target),
                    );
                }
            }

            // Preview footer for the selected item, with a dedicated top row
            // when a vanished-command notice is active so the notice never
            // collides with or clips the selected description or `[sc_hint]`.
            if show_preview {
                let sel_item = &matches[selected].item;
                let sep = Block::new()
                    .borders(ratatui::widgets::Borders::TOP)
                    .border_style(theme.muted_style());
                let p_inner = sep.inner(preview_area);
                f.render_widget(sep, preview_area);
                let mut desc_spans: Vec<Span<'static>> =
                    vec![Span::styled(sel_item.preview.clone(), theme.muted_style())];
                if let Some(sc_hint) = sel_item
                    .shortcut
                    .and_then(|sc| self.palette_shortcut_hint(sc))
                {
                    desc_spans.push(Span::styled(
                        format!("  [{sc_hint}]"),
                        Style::new().fg(theme.accent).add_modifier(Modifier::BOLD),
                    ));
                }
                if let Some(notice) = &pal.vanished_notice {
                    if p_inner.height >= 2 {
                        let [notice_row, desc_area] =
                            Layout::vertical([Constraint::Length(1), Constraint::Min(1)])
                                .areas(p_inner);
                        f.render_widget(
                            Paragraph::new(clip_line(
                                Line::styled(notice.clone(), Style::new().fg(theme.warn)),
                                usize::from(notice_row.width),
                            )),
                            notice_row,
                        );
                        f.render_widget(
                            Paragraph::new(Line::from(desc_spans)).wrap(Wrap { trim: true }),
                            desc_area,
                        );
                    } else {
                        f.render_widget(
                            Paragraph::new(clip_line(
                                Line::styled(notice.clone(), Style::new().fg(theme.warn)),
                                usize::from(p_inner.width),
                            )),
                            p_inner,
                        );
                    }
                } else {
                    f.render_widget(
                        Paragraph::new(Line::from(desc_spans)).wrap(Wrap { trim: true }),
                        p_inner,
                    );
                }
            }
        }

        f.render_widget(
            Paragraph::new(clip_line(
                Line::from(Span::styled(
                    "↑↓ select · Enter run/open · Esc close",
                    theme.muted_style(),
                )),
                usize::from(hint_row.width),
            )),
            hint_row,
        );
    }
}

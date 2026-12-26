// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Keyboard and mouse event dispatch, screen navigation, dialogs, and screen action bindings.

use super::*;

impl App {
    /// Jump to the Welcome/Overview hub. Shared by 'h' and by Esc-with-
    /// nothing-to-close, so the reflexive "back out" key lands somewhere
    /// predictable instead of exiting the app.
    pub(super) fn go_home(&mut self) {
        if self.visible.contains(&SC_WELCOME) && self.screen != SC_WELCOME {
            self.enter_screen(SC_WELCOME);
        }
    }

    pub(super) fn on_key(&mut self, code: KeyCode) {
        let log_seq = self.log_seq;
        let toast_seq = self.toast_seq;
        self.on_key_inner(code);
        self.surface_hidden_activity_feedback(log_seq, toast_seq);
        self.flush_pending_toast();
    }

    fn on_key_inner(&mut self, code: KeyCode) {
        // A key between two clicks ends a double click and clears pointer hover.
        self.repair_click = None;
        self.action_click = None;
        self.pointer = None;
        self.dialog_lock_hint = false;
        if matches!(code, KeyCode::Enter | KeyCode::Esc)
            && self.enrollment_result_is_exposed()
            && self.enrollment_result.take().is_some()
        {
            return;
        }
        // A long dialog owns its reading keys. They never dismiss/approve the
        // dialog or scroll the Activity behind it. Text-entry keeps its keys.
        if self.input.is_none() && self.dialog_open() {
            let (bounds, max) = self.dialog_view.get();
            let step = match code {
                KeyCode::Up => Some(-1),
                KeyCode::Down => Some(1),
                KeyCode::PageUp => Some(-i32::from(bounds.height.saturating_sub(4).max(1))),
                KeyCode::PageDown => Some(i32::from(bounds.height.saturating_sub(4).max(1))),
                _ => None,
            };
            if let Some(step) = step.filter(|_| max > 0 || self.error.is_none()) {
                self.dialog_scroll.set(
                    (i32::from(self.dialog_scroll.get()) + step).clamp(0, i32::from(max)) as u16,
                );
                return;
            }
        }
        if let Some(selected) = self.sections.filter(|_| self.error.is_none()) {
            match code {
                KeyCode::Esc | KeyCode::F(3) => self.sections = None,
                KeyCode::Up => self.sections = Some(selected.saturating_sub(1)),
                KeyCode::Down => {
                    self.sections = Some((selected + 1).min(self.visible.len().saturating_sub(1)))
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    self.sections = None;
                    if let Some(&screen) = self.visible.get(selected) {
                        self.enter_screen(screen);
                    }
                }
                _ => {}
            }
            return;
        }
        self.dialog_scroll.set(0);
        // Reading keys were handled above. Every other key dismisses an error
        // before it can reach background controls or Activity.
        if self.error.is_some() {
            self.error = None;
            return;
        }
        if self.live_overlay_visible() {
            if matches!(code, KeyCode::Esc | KeyCode::F(4)) {
                self.show_live = false;
            }
            return;
        }
        if code == KeyCode::F(4)
            && !self.dialog_open()
            && self.sections.is_none()
            && self.more_actions.is_none()
            && self.palette.is_none()
            && self.context_menu.is_none()
        {
            self.show_live = true;
            return;
        }
        if self.activity_history_open && !self.dialog_open() {
            match code {
                KeyCode::Esc | KeyCode::Char('L') => self.activity_history_open = false,
                key => self.activity.scroll(key),
            }
            return;
        }
        if let Some((query, selected)) = self.more_actions.as_mut() {
            match code {
                KeyCode::Esc | KeyCode::F(2) => self.more_actions = None,
                KeyCode::Char(c) if !c.is_control() && query.len() < 128 => {
                    query.push(c);
                    *selected = 0;
                }
                KeyCode::Backspace => {
                    query.pop();
                    *selected = 0;
                }
                KeyCode::Up => *selected = selected.saturating_sub(1),
                KeyCode::Down => {
                    *selected =
                        (*selected + 1).min(actions::matching(query).len().saturating_sub(1));
                }
                KeyCode::Enter => {
                    if let Some(action) = actions::matching(query).get(*selected).copied() {
                        self.more_actions = None;
                        self.prepare_action(actions::Invocation {
                            action,
                            values: Vec::new(),
                        });
                    }
                }
                _ => {}
            }
            return;
        }
        if self.palette.is_some() && !self.dialog_open() {
            match code {
                KeyCode::Esc => self.palette = None,
                KeyCode::Char(c) if !c.is_control() => {
                    if let Some(pal) = self.palette.as_mut() {
                        if pal.query.len() < 128 {
                            pal.query.push(c);
                            pal.selected = 0;
                        }
                    }
                }
                KeyCode::Backspace => {
                    if let Some(pal) = self.palette.as_mut() {
                        pal.query.pop();
                        pal.selected = 0;
                    }
                }
                KeyCode::Up => {
                    if let Some(pal) = self.palette.as_mut() {
                        pal.selected = pal.selected.saturating_sub(1);
                    }
                }
                KeyCode::Down => {
                    let count = self
                        .palette
                        .as_ref()
                        .map_or(0, |p| self.palette_entries(&p.query).len());
                    if let Some(pal) = self.palette.as_mut() {
                        pal.selected = (pal.selected + 1).min(count.saturating_sub(1));
                    }
                }
                KeyCode::Enter => {
                    let chosen = self.palette.as_ref().and_then(|p| {
                        let entries = self.palette_entries(&p.query);
                        entries
                            .get(p.selected.min(entries.len().saturating_sub(1)))
                            .map(|(_, _, action)| *action)
                    });
                    if let Some(action) = chosen {
                        self.execute_palette_action(action);
                    }
                }
                _ => {}
            }
            return;
        }
        if self.context_menu.is_some() && !self.dialog_open() {
            match code {
                KeyCode::Esc => self.context_menu = None,
                KeyCode::Up | KeyCode::Char('k') => {
                    if let Some(menu) = self.context_menu.as_mut() {
                        menu.selected = menu.selected.saturating_sub(1);
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if let Some(menu) = self.context_menu.as_mut() {
                        menu.selected = (menu.selected + 1).min(2);
                    }
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    if let Some(menu) = self.context_menu {
                        self.execute_context_menu_item(menu.selected);
                    }
                }
                _ => {}
            }
            return;
        }
        // Explicit page focus owns page reading. Without it, keep Activity's
        // established PgUp/PgDn contract, including during a running operation.
        if self.focused_action().is_some()
            && !self.dialog_open()
            && self.op.is_none()
            && self.enroll.is_none()
        {
            let (screen, bounds, scroll, max) = self.page_view.get();
            if screen == self.screen && bounds.height > 0 {
                let next = match code {
                    KeyCode::PageUp => Some(scroll.saturating_sub(bounds.height)),
                    KeyCode::PageDown => Some(scroll.saturating_add(bounds.height).min(max)),
                    _ => None,
                };
                if let Some(next) = next {
                    self.page_view.set((screen, bounds, next, max));
                    self.action_reveal.set(false);
                    return;
                }
            }
        }
        // Activity history scroll works in every state except text entry:
        // mid-enroll and mid-op, when lines stream fastest, is exactly when
        // the user wants to read back. Handled before the state gates below
        // so those can't swallow it.
        if self.input.is_none() {
            match code {
                KeyCode::Char('L') if !self.dialog_open() => {
                    self.activity_history_open = true;
                    self.activity.follow();
                    return;
                }
                KeyCode::Char('A') => {
                    self.activity_open = !self.activity_open;
                    if !self.activity_open {
                        self.act_scroll = 0;
                    }
                    return;
                }
                KeyCode::PageUp => {
                    self.activity_open = true;
                    self.act_scroll = (self.act_scroll + 3).min(self.act_max());
                    return;
                }
                KeyCode::PageDown => {
                    self.act_scroll = self.act_scroll.saturating_sub(3);
                    return;
                }
                _ => {}
            }
        }
        if self
            .enroll
            .as_ref()
            .is_some_and(|e| e.session_merge.is_some())
        {
            match code {
                KeyCode::Char('y') => {
                    if let Some(e) = &mut self.enroll {
                        if let Some(prompt) = e.session_merge.take() {
                            let _ = prompt.answer.send(true);
                        }
                    }
                }
                KeyCode::Char('n') | KeyCode::Esc => {
                    if let Some(e) = self.enroll.take() {
                        self.enrollment_result = Some(e.result_view("Cancellation requested"));
                        if let Some(prompt) = e.session_merge {
                            let _ = prompt.answer.send(false);
                        }
                        e.stop.store(true, Ordering::Relaxed);
                    }
                    self.log(
                        '·',
                        "enrollment cancellation requested; refreshing saved profiles",
                    );
                    self.refresh_profiles();
                }
                _ => {}
            }
            return;
        }
        // Guided enroll: only Esc (cancel).
        if let Some(e) = &self.enroll {
            if matches!(code, KeyCode::Esc) {
                e.stop.store(true, Ordering::Relaxed);
                self.enrollment_result = Some(e.result_view("Cancellation requested"));
                self.enroll = None;
                self.log(
                    '·',
                    "enrollment cancellation requested; refreshing saved profiles",
                );
                // The daemon may already hold what the cancelled run created:
                // scan 1 creates the profile before any of the later scans, so
                // stopping after it leaves a real profile the cached list has
                // never seen. Without this the screen shows no profile at all,
                // and the user's reasonable next move is to enroll again on top
                // of it. Async, so the cancel stays instant.
                self.refresh_profiles();
            }
            return;
        }
        if self.daemon_task_running() {
            // An op (Identify / IR self-test / V4L2 inspect) otherwise eats every
            // key until the worker returns, up to the daemon budget. Keep a quit
            // escape hatch so a stalled probe can never trap the user; the worker
            // result is harmlessly dropped when we exit.
            // q remains the one escape hatch (ADR-0030 §1.2: Esc never
            // quits); Esc says so instead of ending the session.
            if code == KeyCode::Char('q') {
                self.quit = true;
            } else if code == KeyCode::Esc {
                self.log('·', "a task is running; q quits, other keys wait for it");
            }
            return;
        }
        if let Some((_, buf, pending)) = self.input.as_mut() {
            match code {
                KeyCode::Esc => {
                    // Wipe a half-typed password/passphrase on cancel.
                    if pending.masked() {
                        use zeroize::Zeroize;
                        buf.zeroize();
                    }
                    self.input_reveal = false;
                    self.input = None;
                }
                KeyCode::Tab if pending.masked() => {
                    self.input_reveal = !self.input_reveal;
                }
                KeyCode::Enter => {
                    self.input_reveal = false;
                    self.submit_input();
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) => buf.push(c),
                _ => {}
            }
            return;
        }
        // Generic confirm (delete scan/profile, recovery-forget, keyring-forget):
        // [y] confirms, [n]/Esc cancels, any other key is ignored so a stray
        // keypress can't confirm OR cancel a destructive action.
        if self.confirm.is_some() {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let (_, _, act) = self.confirm.take().unwrap();
                    if matches!(&act, ConfirmAct::Sus(Suspend::SetCameras(..)))
                        && !self
                            .camera_confirmation
                            .as_ref()
                            .is_some_and(|choice| self.camera_choice_current(choice))
                    {
                        self.camera_confirmation = None;
                        self.set_error("Current camera connection could not be confirmed. Select the camera again.");
                        return;
                    }
                    self.camera_confirmation = None;
                    match act {
                        // Async so the UI keeps animating; poll() logs the
                        // result (✓/error banner) and refreshes. map_confirm
                        // handles the Ok acks and PasswordForgotten.
                        // Its replies name the group by id, which never shows.
                        ConfirmAct::Daemon(req) => {
                            let group = match &req {
                                Request::RemoveCameraGroup { group, .. }
                                | Request::BackendProfileMutation {
                                    mutation:
                                        irlume_common::BackendProfileMutation::RemoveCameraGroup {
                                            group,
                                            ..
                                        },
                                    ..
                                } => Some(group.clone()),
                                _ => None,
                            };
                            if let Some(group) = group {
                                self.start_async_observed(
                                    "Remove Added Camera",
                                    OpTag::Generic,
                                    req,
                                    move |resp| map_camera_removed(resp, &group),
                                );
                            } else {
                                self.start_async_observed(
                                    "(confirmed)",
                                    OpTag::Generic,
                                    req,
                                    map_confirm,
                                );
                            }
                        }
                        // Root op: leave the alt-screen and run it under sudo.
                        ConfirmAct::Sus(Suspend::BackendSwitch(target))
                            if self.backend.target(self.now()) != Ok(target) =>
                        {
                            self.log('·', "Backend status changed or expired. Check it before confirming again.");
                        }
                        ConfirmAct::Sus(s) => self.suspend = Some(s),
                        ConfirmAct::CameraQualification => self.refresh_qualification(),
                        ConfirmAct::InspectV4l2 => self.start_v4l2_inspect(),
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.confirm = None;
                    self.camera_confirmation = None;
                    self.resume_enroll = None;
                }
                _ => {} // ignore stray keys
            }
            return;
        }
        // Merge confirm: scan 1 of a "new profile" enroll matched an existing
        // identity. [y] adds the rest of the scans to that profile, [n]/Esc
        // cancels (removing the one merged scan). Any other key is ignored so a
        // stray keypress can't silently cancel the enroll.
        if self.enroll_merge.is_some() {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let mc = self.enroll_merge.take().unwrap();
                    self.confirm_enroll_merge(mc);
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    let mc = self.enroll_merge.take().unwrap();
                    self.cancel_enroll_merge(mc);
                }
                _ => {} // ignore stray keys; the modal stays up
            }
            return;
        }
        if self.show_help {
            // Any of the closers dismisses; other keys are ignored so the
            // overlay can't trigger actions the user can't see.
            if matches!(code, KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q')) {
                self.show_help = false;
            }
            return;
        }
        match code {
            // 'q' is the ONLY global quit. Esc deliberately does not quit:
            // users press it reflexively to "back out", and at 0.11.0rc1 it
            // silently exited the whole TUI (verified on two hosts). Esc with
            // nothing to close lands on Overview instead — a harmless "back".
            KeyCode::Char('q') => self.quit = true,
            // The Cameras details panel is "something open": Esc closes it
            // instead of going home (ADR-0029).
            KeyCode::Esc if self.screen == SC_CAMERAS && self.cam_details => {
                self.cam_details = false;
            }
            // An open Diagnostics check is "something open" too.
            KeyCode::Esc
                if self.screen == SC_REPAIR && self.repair_expanded && !self.repair.is_empty() =>
            {
                self.repair_expanded = false;
                self.repair_reveal.set(true);
            }
            KeyCode::Esc if self.screen == SC_CAMERA_CONTROLS && self.cam_ctrl_details_expanded => {
                self.cam_ctrl_details_expanded = false;
            }
            KeyCode::Esc if self.screen == SC_SETTINGS && self.settings_details_expanded => {
                self.settings_details_expanded = false;
            }
            KeyCode::Esc => self.go_home(),
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::F(2) => self.more_actions = Some((String::new(), 0)),
            KeyCode::F(3) => {
                self.sections = Some(
                    self.visible
                        .iter()
                        .position(|&s| s == self.screen)
                        .unwrap_or(0),
                );
            }
            KeyCode::F(6) => {
                self.action_focus = if self.focused_action().is_some() {
                    None
                } else {
                    self.focus_actions()
                        .first()
                        .map(|&(key, _)| (self.screen, key))
                };
                self.action_reveal.set(true);
            }
            // Home: jump back to the Welcome hub from any tab, so the "at a
            // glance" summary is one key away instead of a Tab walk. (Home the
            // KEY is taken by activity scroll; 'h' for home is unused globally.)
            KeyCode::Char('h') if self.visible.contains(&SC_WELCOME) => self.go_home(),
            // Release/recapture the mouse: captured, the wheel scrolls the TUI
            // but the terminal cannot select text; released, highlight-to-copy
            // works. A toggle because both are legitimate wants.
            KeyCode::Char('M') => self.toggle_mouse(),
            // Advanced view: also show the diagnostic/tuning tabs.
            KeyCode::Char('v') => {
                self.set_advanced(!self.advanced, true);
            }
            KeyCode::Tab | KeyCode::Right => self.step(1),
            KeyCode::BackTab | KeyCode::Left => self.step(-1),
            // ADR-0030 §1.3: digits jump to sections by a fixed table, so a
            // digit means the same thing whatever the sidebar shows; a
            // section this machine hides is named, not silently ignored.
            KeyCode::Char(digit @ '0'..='9') => {
                let target = match digit {
                    '0' => SC_CAMERA_CONTROLS,
                    '1' => SC_WELCOME,
                    '2' => SC_PROFILES,
                    '3' => SC_KEYRING,
                    '4' => SC_RECOVERY,
                    '5' => SC_PAM,
                    '6' => SC_REPAIR,
                    '7' => SC_CAMERAS,
                    '8' => SC_SETTINGS,
                    _ => SC_FINGERPRINT,
                };
                if self.visible.contains(&target) {
                    self.enter_screen(target);
                } else {
                    let reason = self.hidden_section_reason(target);
                    self.log('·', format!("{} is hidden: {reason}", SCREENS[target]));
                }
            }
            KeyCode::Char('g') => self.move_sel_to_end(false),
            KeyCode::Char('G') => self.move_sel_to_end(true),
            KeyCode::Up | KeyCode::Char('k') if self.focused_action().is_some() => {
                self.move_action_focus(-1)
            }
            KeyCode::Down | KeyCode::Char('j') if self.focused_action().is_some() => {
                self.move_action_focus(1)
            }
            KeyCode::Enter | KeyCode::Char(' ') if self.focused_action().is_some() => {
                if let Some((key, _)) = self
                    .focused_action()
                    .and_then(|(k, d)| footer_keycode(k).map(|k| (k, d)))
                {
                    // Replay the established handler without interpreting a
                    // focused Enter (e.g. Use camera) recursively as activation.
                    let focus = self.action_focus.take();
                    self.on_key(key);
                    self.action_focus = focus;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            // Activity jump-to-oldest/newest (PgUp/PgDn are handled at the top
            // of on_key so they also work mid-op and mid-enroll).
            KeyCode::Home => self.act_scroll = self.act_max(),
            KeyCode::End => self.act_scroll = 0,
            _ => {
                self.on_action(code);
                if self.input.is_some() {
                    self.input_profile_generation = self.profile_generation;
                }
                if let (Some(generation), Some((_, _, ConfirmAct::Daemon(req)))) =
                    (self.profile_generation, self.confirm.as_mut())
                {
                    *req = req.clone().bind_profile_generation(generation);
                }
            }
        }
    }

    pub(super) fn act_max(&self) -> usize {
        self.activity.len().saturating_sub(ACT_H)
    }

    pub(super) fn focused_action(&self) -> Option<(&'static str, &'static str)> {
        self.action_focus
            .filter(|(screen, _)| *screen == self.screen)
            .and_then(|(_, focused)| {
                self.focus_actions()
                    .into_iter()
                    .find(|&(key, _)| key == focused)
            })
    }

    /// The actions F6 walks, in the page's reading order: the remedy row
    /// under unknown facts while the page draws it (ADR-0030 §1.6), then
    /// the page's own actions. The remedies' keys are global (`r`, `6`),
    /// which the [?] overlay's global list names, so `screen_actions`, and
    /// with it the unfocused bottom bar and the overlay's page list, keep
    /// to the page's own actions.
    pub(super) fn focus_actions(&self) -> Vec<(&'static str, &'static str)> {
        if self.is_first_run() {
            return vec![("e", "Scan my face")];
        }
        self.unanswered_remedy()
            .iter()
            .map(|&(key, _, name)| (key, name))
            .chain(self.screen_actions().iter().copied())
            .collect()
    }

    /// Steps the focus one action along the walk, stopping at either end.
    /// The focus names its action by key, so a remedy row that appears or
    /// leaves above it never moves it onto a different action.
    pub(super) fn move_action_focus(&mut self, direction: i32) {
        let actions = self.focus_actions();
        let position = self
            .focused_action()
            .and_then(|(focused, _)| actions.iter().position(|&(key, _)| key == focused));
        if let Some(index) = position {
            let index = if direction < 0 {
                index.saturating_sub(1)
            } else {
                index.saturating_add(1).min(actions.len().saturating_sub(1))
            };
            self.action_focus = actions.get(index).map(|&(key, _)| (self.screen, key));
        }
        self.action_reveal.set(true);
    }

    /// Step `d` tabs through the VISIBLE (hardware-applicable) screens, wrapping.
    /// Repair/Fingerprint pull their heavier probes immediately so the tab is
    /// fresh on open (the slow timer only refreshes them every ~10s).
    pub(super) fn step(&mut self, d: i32) {
        if self.visible.is_empty() {
            return;
        }
        let n = self.visible.len() as i32;
        let pos = self
            .visible
            .iter()
            .position(|&s| s == self.screen)
            .unwrap_or(0) as i32;
        let new_pos = (((pos + d) % n + n) % n) as usize;
        self.enter_screen(self.visible[new_pos]);
    }

    /// Land on a screen, from Tab/arrows OR a sidebar click, and run the same
    /// per-screen refresh the step-walk did.
    pub(super) fn enter_screen(&mut self, screen: usize) {
        if Self::is_advanced_only_screen(screen) && !self.advanced {
            self.enable_session_advanced();
        }
        self.enrollment_result = None;
        self.context_menu = None;
        self.palette = None;
        self.screen = screen;
        self.sel = 0;
        // Fast diagnostics on entering Repair/Fingerprint (no slow profile
        // poll, so the switch is instant); a fresh profile poll only when
        // landing on Profiles, where an external `irlume enroll` should show.
        // Repair too, not just Cameras. Its camera verdicts read the same
        // listing, and Cameras is hidden unless advanced view is on, so on a
        // default session the list was always empty and the "a privacy switch is
        // ON" warning could never fire: the one hardware state that silently
        // stops face auth was unreportable on the screen built to find it.
        if self.screen == SC_CAMERAS || self.screen == SC_REPAIR {
            self.refresh_camera_listing();
        }
        if self.screen == SC_REPAIR || self.screen == SC_FINGERPRINT {
            self.refresh_diagnostics();
        } else if self.screen == SC_PROFILES {
            self.refresh_profiles();
        }
        if self.screen == SC_REPAIR || self.screen == SC_KEYRING {
            self.refresh_keyring_diagnostic();
        }
        if self.screen == SC_WELCOME {
            self.refresh_attempts();
        }
        if self.screen == SC_SETTINGS {
            let now = self.now();
            self.backend.refresh(now, true);
            self.backend.refresh_tier(now, true);
            self.refresh_settings();
        }
        if self.screen == SC_CAMERA_CONTROLS {
            self.refresh_settings();
        }
        if self.screen == SC_REPAIR {
            self.repair_reveal.set(true);
        }
    }

    /// Move the current page's selection; pages without a selectable list
    /// are left alone (the Faces selection is not theirs to move).
    pub(super) fn move_sel(&mut self, d: i32) {
        if self.screen == SC_REPAIR {
            // Bring the newly selected check, and what it has open, into view.
            self.repair_reveal.set(true);
        } else if self.screen == SC_SETTINGS {
            self.settings_reveal.set(true);
        }
        let len = match self.screen {
            SC_REPAIR => self.repair.len(),
            SC_CAMERAS => self.pairs.len(),
            SC_CAMERA_CONTROLS => self.camera_controls_row_count(),
            SC_SETTINGS => self.settings_section_row_count(),
            SC_WELCOME => self.hub_rows().len(),
            SC_PROFILES => self.rows().len(),
            _ => return,
        };
        let n = len.max(1) as i32;
        let cur = match self.screen {
            SC_REPAIR => &mut self.repair_sel,
            SC_CAMERAS => &mut self.cam_sel,
            SC_CAMERA_CONTROLS => &mut self.cam_ctrl_sel,
            SC_SETTINGS => &mut self.settings_sel,
            SC_WELCOME => &mut self.hub_sel,
            _ => &mut self.sel,
        };
        *cur = if *cur >= len {
            if d < 0 {
                len.saturating_sub(1)
            } else {
                0
            }
        } else {
            (((*cur as i32 + d) % n + n) % n) as usize
        };
    }

    /// Why a fixed-digit section is absent from the sidebar, in the terms
    /// of `compute_visible`: a capability this machine lacks (no toggle
    /// brings it back), or the technical view being off (v does).
    pub(super) fn hidden_section_reason(&self, target: usize) -> String {
        let rgb = self.caps.rgb || self.reported_caps.rgb;
        let ir = self.caps.ir_pair || self.reported_caps.ir_pair;
        match target {
            SC_PROFILES => "no camera was found on this machine".into(),
            SC_RECOVERY if !rgb => "no camera was found on this machine".into(),
            SC_RECOVERY => "it is in Advanced view (click Advanced or press v)".into(),
            SC_CAMERAS if !rgb => "no camera was found on this machine".into(),
            SC_CAMERAS => "it is a technical tool (click Advanced or press v)".into(),
            SC_CAMERA_CONTROLS if !rgb => "no camera was found on this machine".into(),
            SC_CAMERA_CONTROLS => "it is in Advanced view (click Advanced or press v)".into(),
            SC_FINGERPRINT => "no fingerprint reader was found on this machine".into(),
            SC_KEYRING if !ir && !self.fp_present => {
                "it needs an IR camera pair or a fingerprint reader, and neither was found".into()
            }
            SC_KEYRING => "it is in Advanced view (click Advanced or press v)".into(),
            SC_SETTINGS => "it is in Advanced view (click Advanced or press v)".into(),
            _ => "it is not available in this view".into(),
        }
    }

    /// First (`last == false`) or last row of the current page's list.
    /// Pages without a selectable list (wallet, recovery, fingerprint,
    /// Login & Apps, preferences) are left alone: the Faces selection is
    /// not theirs to move.
    pub(super) fn move_sel_to_end(&mut self, last: bool) {
        if self.screen == SC_REPAIR {
            // Bring the newly selected check, and what it has open, into view.
            self.repair_reveal.set(true);
        } else if self.screen == SC_SETTINGS {
            self.settings_reveal.set(true);
        }
        let len = match self.screen {
            SC_REPAIR => self.repair.len(),
            SC_CAMERAS => self.pairs.len(),
            SC_CAMERA_CONTROLS => self.camera_controls_row_count(),
            SC_SETTINGS => self.settings_section_row_count(),
            SC_WELCOME => self.hub_rows().len(),
            SC_PROFILES => self.rows().len(),
            _ => return,
        };
        let cur = match self.screen {
            SC_REPAIR => &mut self.repair_sel,
            SC_CAMERAS => &mut self.cam_sel,
            SC_CAMERA_CONTROLS => &mut self.cam_ctrl_sel,
            SC_SETTINGS => &mut self.settings_sel,
            SC_WELCOME => &mut self.hub_sel,
            _ => &mut self.sel,
        };
        *cur = if last { len.saturating_sub(1) } else { 0 };
    }

    pub(super) fn on_action(&mut self, code: KeyCode) {
        if self.capture_blocked()
            && matches!(
                (self.screen, code),
                (_, KeyCode::Char('i'))
                    | (SC_CAMERAS, KeyCode::Char('t' | 's'))
                    | (SC_REPAIR, KeyCode::Char('l'))
                    | (SC_WELCOME | SC_PROFILES, KeyCode::Char('e'))
                    | (SC_PROFILES, KeyCode::Char('a'))
            )
        {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        match (self.screen, code) {
            // Hub: Enter opens the selected section (the summary IS the nav).
            (SC_WELCOME, KeyCode::Enter) => {
                if let Some((_, _, target)) = self.hub_rows().get(self.hub_sel).copied() {
                    self.enter_screen(target);
                }
            }
            (SC_WELCOME, KeyCode::Char('d')) => self.enter_screen(SC_REPAIR),
            // Welcome / Done: refresh the whole snapshot.
            (SC_WELCOME, KeyCode::Char('r')) | (SC_DONE, KeyCode::Char('r')) => {
                self.log('·', "refreshing status…");
                self.refresh();
            }
            // ADR-0030 §1.3: r refreshes the current page's observations on
            // every page; Diagnostics and Cameras have their own arms below.
            // Each page refreshes only the observations it shows: the light
            // status poll for the wallet/recovery/preferences facts, the
            // machine probes for fingerprint and login wiring, the app scan
            // for Login & Apps, the profile listing for Faces. Never the
            // full refresh, which would also start a TPM-backed profile load
            // the page does not need.
            (SC_PROFILES, KeyCode::Char('r')) => {
                self.log('·', "refreshing faces…");
                // Invalidate first: a load already running (the TPM-backed
                // startup load, typically) then cannot publish a reply older
                // than this key press, and a replacement is queued.
                self.freshness.cycle_mut(Worker::Profiles).invalidate();
                self.refresh_profiles();
            }
            (SC_KEYRING | SC_RECOVERY | SC_SETTINGS | SC_CAMERA_CONTROLS, KeyCode::Char('r')) => {
                self.log('·', "refreshing this page…");
                // Only the light sources these pages show; never the
                // profile source, whose reload unseals through the TPM.
                for source in [Source::Wallet, Source::Recovery, Source::Preferences] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Light).invalidate();
                self.refresh_light();
                if matches!(self.screen, SC_SETTINGS | SC_CAMERA_CONTROLS) {
                    self.freshness.cycle_mut(Worker::Settings).invalidate();
                    self.refresh_settings();
                }
                if self.screen == SC_SETTINGS {
                    self.backend.refresh(self.now(), true);
                }
                if self.screen == SC_KEYRING {
                    // The wallet page also shows the machine (TPM) row.
                    self.invalidate_source(Source::Machine);
                    self.freshness.cycle_mut(Worker::Machine).invalidate();
                    self.request_probes();
                    self.invalidate_keyring_diagnostic();
                    self.refresh_keyring_diagnostic();
                }
            }
            (SC_FINGERPRINT, KeyCode::Char('r')) => {
                self.log('·', "refreshing this page…");
                for source in [Source::Machine, Source::FingerprintReader, Source::Fingerprint] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Machine).invalidate();
                self.refresh_light();
                self.request_probes();
            }
            (SC_PAM, KeyCode::Char('r')) => {
                self.log('·', "refreshing this page…");
                // The tier explanation and the AppArmor row read Health.
                for source in [Source::Machine, Source::Apps, Source::Health] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Machine).invalidate();
                self.freshness.cycle_mut(Worker::Apps).invalidate();
                self.freshness.cycle_mut(Worker::Light).invalidate();
                self.request_probes();
                self.refresh_heavy();
                self.refresh_light();
            }
            // Welcome: start the uninstall challenge (capital U, so a stray
            // lower-case key can't begin it). The user must TYPE the word to
            // proceed, so it can never be triggered by accident.
            (SC_WELCOME, KeyCode::Char('U')) => {
                self.input = Some((
                    "Type  uninstall  to remove irlume (Esc cancels)".into(),
                    String::new(),
                    Pending::UninstallConfirm,
                ));
            }
            // Welcome quick-launch: jump to Profiles and start enrollment.
            // Gate on the CAMERA, not tab visibility: a visibility gate made
            // a camera key a silent no-op (then claim "no camera") in the
            // default essential view on a camera-equipped machine.
            (SC_WELCOME, KeyCode::Char('e')) if self.caps.rgb => {
                self.screen = SC_PROFILES;
                self.begin_enroll();
            }
            // ADR-0030 §1.3: i is Test Recognition on every page, and it
            // stays on the page it was pressed on.
            (
                SC_WELCOME | SC_PROFILES | SC_KEYRING | SC_RECOVERY | SC_FINGERPRINT | SC_PAM
                | SC_SETTINGS | SC_REPAIR | SC_CAMERAS | SC_CAMERA_CONTROLS,
                KeyCode::Char('i'),
            ) if self.caps.rgb => self.test_recognition(),
            (
                SC_PROFILES | SC_KEYRING | SC_RECOVERY | SC_FINGERPRINT | SC_PAM | SC_SETTINGS
                | SC_REPAIR | SC_CAMERAS | SC_CAMERA_CONTROLS,
                KeyCode::Char('i'),
            ) => {
                self.log('·', "current camera availability is unconfirmed; inspect Cameras or Diagnostics before face enrollment/identify");
            }
            (SC_WELCOME, KeyCode::Char('e' | 'i')) => {
                self.log('·', "current camera availability is unconfirmed; inspect Cameras or Diagnostics before face enrollment/identify");
            }
            // Cameras: switch the active pair; persists to /etc, so it's a root
            // op that suspends to `sudo irlume set-cameras`. Confirmed first:
            // an Enter on the row is easy to hit by accident (found during the
            // 0.11.0rc1 walkthrough: a mis-focused Enter ran it blind) and it
            // changes the persisted camera pin.
            // Cameras: Enter opens the details panel for the selected pair
            // (ADR-0029); it never changes state, so a stray Enter costs
            // nothing. Switching is [u], confirmed as before.
            (SC_CAMERAS, KeyCode::Enter) => {
                if self.pairs.get(self.cam_sel).is_some() {
                    self.cam_details = !self.cam_details;
                } else {
                    self.log(
                        '·',
                        "no paired Hello camera to inspect (an RGB-only device has no pair)",
                    );
                }
            }
            (SC_CAMERAS, KeyCode::Char('u')) => {
                // Use the cached pairs (clone the selected one so self stays
                // free for the log/suspend below).
                match self.pairs.get(self.cam_sel).cloned() {
                    Some(p) => {
                        let Some(choice) = self.camera_choice(&p.rgb, &p.ir) else {
                            self.set_error("Current camera connection is unavailable; wait for the live inventory and inspect the camera again.");
                            return;
                        };
                        self.camera_confirmation = Some(choice.clone());
                        self.confirm = Some((
                            format!(
                                "Always use {} ({} + {})? This writes \
                                 /etc/irlume/cameras.conf and asks for your \
                                 password.",
                                camera_row_name(&p),
                                p.rgb,
                                p.ir
                            ),
                            "Switch",
                            ConfirmAct::Sus(Suspend::SetCameras(p.rgb.clone(), p.ir.clone(),
                                irlume_common::live_camera::CameraSelection { supervisor_id: choice.supervisor, candidate: choice.candidate })),
                        ));
                    }
                    None => self.log(
                        '·',
                        "no paired Hello camera to switch to (an RGB-only device has no pair)",
                    ),
                }
            }
            // Repair: re-run checks, fix the selected issue, or run a live IR test.
            (SC_REPAIR, KeyCode::Char('r')) => {
                self.log('·', "re-running diagnostics…");
                self.refresh();
                // The camera check reads the classified pairs and their
                // privacy switches: re-list them too, superseding a listing
                // already in flight.
                self.freshness.cycle_mut(Worker::Cameras).invalidate();
                self.invalidate_source(Source::Cameras);
                self.refresh_camera_listing();
                self.refresh_keyring_diagnostic();
            }
            (SC_REPAIR, KeyCode::Char('f')) => self.apply_fix(self.repair_sel),
            // Enter opens or closes the selected check in place (ADR-0030
            // §1.1, §1.7): its full diagnosis and its fix's action row. It
            // never runs the fix; that is `f`, with its confirmation.
            (SC_REPAIR, KeyCode::Enter) => {
                if self.repair.get(self.repair_sel).is_some() {
                    self.repair_expanded = !self.repair_expanded;
                    self.repair_reveal.set(true);
                } else {
                    self.log('·', "no check is selected to show");
                }
            }
            // View the face-auth journal to see WHY a check failed. `logs debug
            // on` (a console step) adds per-stage tracing when a number is needed.
            // Key is 'g'; 'v' is the global basic/all-tabs toggle (on_key).
            (SC_REPAIR, KeyCode::Char('w')) if self.advanced => {
                self.log(
                    '→',
                    "sudo irlume logs: the daemon/PAM/keyring journal in one view",
                );
                self.log('·', "For bounded diagnostics use [T] Record Trace; review sensitive measurements before sharing.");
                self.confirm = Some((
                    "Show authentication logs as administrator? Debug logs may contain sensitive measurements. Nothing is changed.".into(),
                    "Show logs", ConfirmAct::Sus(Suspend::Logs),
                ));
            }
            // Full `irlume doctor` readout: the complete authoritative dump,
            // including the info-only lines the Repair checklist omits, for a
            // bug report. Runs as the user (no sudo prompt); root-only lines
            // say so.
            (SC_REPAIR, KeyCode::Char('a')) if self.advanced => {
                self.log('→', "irlume diag: TPM seal + PCR-drift readout (sudo adds envelope detail)");
                self.suspend = Some(Suspend::Diag);
            }
            (SC_REPAIR, KeyCode::Char('T')) if self.advanced => {
                self.confirm = Some((
                    "Record a 60-second trace? Requires administrator access and records sensitive diagnostic measurements. No frames, embeddings or credentials. Review before sharing.".into(),
                    "Record",
                    ConfirmAct::Sus(Suspend::TraceRecord),
                ));
            }
            (SC_REPAIR, KeyCode::Char('d')) if self.advanced => {
                self.log('→', "irlume doctor: the complete platform readout (it shows your account name)");
                self.suspend = Some(Suspend::Doctor);
            }
            // The same readout as root, for the checks irlumed answers only
            // to root (the TPM's firmware, lockout, storage keys and
            // endorsement key certificates).
            (SC_REPAIR, KeyCode::Char('D')) if self.advanced => {
                self.confirm = Some((
                    "Run the full diagnostics as administrator? sudo asks for your password; the TPM checks need root. Nothing is changed.".into(),
                    "Run",
                    ConfirmAct::Sus(Suspend::DoctorAsRoot),
                ));
            }
            (SC_REPAIR, KeyCode::Char('s')) => {
                self.log(
                    '→',
                    "creating a read-only support report (no camera capture)…",
                );
                self.confirm = Some((
                    "Create a support report in the current directory? No camera capture is performed. Inspect the report before sharing.".into(),
                    "Create", ConfirmAct::Sus(Suspend::SupportReport),
                ));
            }
            // IR liveness self-test: the daemon root-gates it (the raw
            // measurements are a spoof-tuning oracle), so like every other root
            // action it suspends to sudo instead of failing with a peer-uid
            // error on the direct socket call.
            (SC_REPAIR, KeyCode::Char('l')) if self.advanced => {
                self.log('→', "sudo irlume selftest liveness: fires the IR camera through the daemon and reports the liveness measurements");
                self.confirm = Some((
                    "Run the IR liveness self-test as administrator? This opens the camera and reports sensitive liveness measurements.".into(),
                    "Run test", ConfirmAct::Sus(Suspend::SelfTestLiveness),
                ));
            }
            // Cameras: IR emitter auto-setup (root; writes the persisted UVC
            // control) suspends to sudo; the [p] probe below is read-only.
            (SC_CAMERAS, KeyCode::Char('r')) => {
                self.log('·', "refreshing cameras…");
                self.freshness.cycle_mut(Worker::Cameras).invalidate();
                self.invalidate_source(Source::Cameras);
                self.refresh_camera_listing();
                // The role labels read the enrollment: refresh it too, and
                // as on Faces, a load already in flight is superseded.
                self.freshness.cycle_mut(Worker::Profiles).invalidate();
                self.refresh_profiles();
                // The configured marker reads Health and the policy status
                // reads Preferences: both are this page's too.
                for source in [Source::Health, Source::Preferences] {
                    self.invalidate_source(source);
                }
                self.freshness.cycle_mut(Worker::Light).invalidate();
                self.refresh_light();
            }
            (SC_CAMERAS, KeyCode::Char('c')) => {
                self.confirm = Some(("Inspect capture qualification? This opens camera controls when available; it does not capture frames. The result is a dated observation, not a live readiness guarantee.".into(), "Inspect", ConfirmAct::CameraQualification));
            }
            (SC_CAMERAS, KeyCode::Char('s')) => {
                self.log('→', "sudo irlume ir-setup: set up the 850nm emitter; this writes to the camera (you'll be asked for your password)");
                self.confirm = Some((
                    "Set up the IR emitter? This writes camera controls and saves the setup. Administrator approval may be requested.".into(),
                    "Set up", ConfirmAct::Sus(Suspend::IrSetup),
                ));
            }
            // Capture-mode tuning: some Hello modules starve their own RGB
            // interface when both stream, others keep the faster concurrent
            // path; only a measurement can tell which camera this is. Said
            // up front because it holds the camera for a while (#170).
            (SC_CAMERAS, KeyCode::Char('t')) => {
                // A modal, not an Activity line: the log-then-suspend shape
                // never RENDERS before the terminal leaves the alt screen (the
                // frame was drawn before the key was read, and the suspend
                // runs in the same loop iteration), so the explanation the
                // route promises would appear only after the run (#204
                // review). The confirm modal is drawn before any key can
                // schedule the suspend, which is the existing shape of every
                // other consequential route here.
                self.confirm = Some((
                    concat!(
                        "Tune capture mode? This holds the camera and fires the ",
                        "IR emitter for up to a minute. Shutdown can take longer. A completed run stores the verdict ",
                        "for this exact camera and connection context. Your password will be ",
                        "requested."
                    )
                        .into(),
                    "Tune",
                    ConfirmAct::Sus(Suspend::CameraTune),
                ));
            }
            (SC_CAMERAS, KeyCode::Char('p')) => self.start_async(
                "IR emitter units",
                OpTag::Generic,
                Request::SetupIrEmitter { dry_run: true },
                map_ok,
            ),
            (SC_CAMERAS, KeyCode::Char('o')) => self.enter_screen(SC_CAMERA_CONTROLS),
            // Camera Controls.
            (SC_CAMERA_CONTROLS, KeyCode::Char('f')) => {
                self.cam_ctrl_tab = self.cam_ctrl_tab.next();
                self.cam_ctrl_sel = 0;
                self.cam_ctrl_scroll.set(0);
            }
            (SC_CAMERA_CONTROLS, KeyCode::Char('p')) => self.open_v4l2_inspect_confirm(),
            (SC_CAMERA_CONTROLS, KeyCode::Char('R')) => self.request_setting_reset(
                ConfigResetTarget::Section(irlume_common::settings::SettingSection::Camera),
            ),
            (SC_CAMERA_CONTROLS, KeyCode::Char('x')) if self.restart_needed => {
                self.open_restart_daemon_confirm();
            }
            (SC_CAMERA_CONTROLS, KeyCode::Char(' ')) => {
                if let Some(key) = self.selected_setting_key() {
                    self.request_setting_toggle(key);
                } else if let Some(extra) = self.selected_extra_camera_observation() {
                    let msg = format!(
                        "Read-only setting ({}): reported by a newer daemon; edit via CLI",
                        extra.key
                    );
                    self.log('·', msg.clone());
                    self.show_toast_kind(msg, ToastKind::Warn);
                }
            }
            (SC_CAMERA_CONTROLS, KeyCode::Enter) => {
                self.cam_ctrl_details_expanded = !self.cam_ctrl_details_expanded;
            }
            // Profiles.
            (SC_PROFILES, KeyCode::Char('e')) => self.begin_enroll(),
            (SC_PROFILES, KeyCode::Char('a')) => match self.sel_profile() {
                Some(p) => self.start_enroll(Some(p)),
                None => self.log('·', "select a profile first (↑↓), then [a] to add scans"),
            },
            (SC_PROFILES, KeyCode::Char('n')) => self.begin_rename(),
            (SC_PROFILES, KeyCode::Char('d')) => self.begin_delete(),
            (SC_PROFILES, KeyCode::Enter) => self.toggle_face_group(),
            // Keyring: masked in-TUI entry (goes to the root daemon; no sudo).
            // An explicit measurement is a new generation: it supersedes a
            // check already running rather than reusing its answer.
            (SC_KEYRING, KeyCode::Char('d')) => {
                self.invalidate_keyring_diagnostic();
                self.refresh_keyring_diagnostic();
            }
            (SC_KEYRING, KeyCode::Char('a')) => {
                self.input = Some((
                    keyring_arm_prompt(crate::nixos::host_is_nixos()),
                    String::new(),
                    Pending::KeyringPw(None),
                ));
            }
            // Refresh the pcrlock policy (Tier-2 only): re-predict the boot
            // measurements after a firmware/Secure Boot change so the seal keeps
            // validating. It writes system policy, even when idempotent.
            (SC_KEYRING, KeyCode::Char('p'))
                if self
                    .keyring_policy
                    .as_deref()
                    .is_some_and(|p| p.contains("Tier 2")) =>
            {
                self.log('→', "sudo systemd-pcrlock make-policy: refreshes the boot-measurement policy your seal is bound to");
                self.confirm = Some((
                    "Refresh the boot-measurement policy as administrator? This rewrites the systemd-pcrlock policy for the current boot state.".into(),
                    "Refresh policy", ConfirmAct::Sus(Suspend::PcrlockMakePolicy),
                ));
            }
            // The CLI owns seal-kind recovery (token seals must not be re-armed here).
            (SC_KEYRING, KeyCode::Char('b')) if self.keyring_armed == Some(true) => {
                self.prepare_action(actions::Invocation { action: &actions::WALLET_RESEAL, values: Vec::new() });
            }
            (SC_KEYRING, KeyCode::Char('f')) => {
                // The CLI refuses a GNOME keyring token and an unreported kind;
                // irlumed decides every other request on the envelope it holds.
                self.prepare_action(actions::Invocation { action: &actions::WALLET_FORGET, values: Vec::new() });
            }
            // Recovery: masked in-TUI entry.
            (SC_RECOVERY, KeyCode::Char('s')) => {
                self.input = Some((
                    format!(
                        "New recovery passphrase, at least {} characters (OS approval follows):",
                        irlume_core::recovery::MIN_PASSPHRASE_CHARS
                    ),
                    String::new(),
                    Pending::RecoveryPw(None),
                ));
            }
            (SC_RECOVERY, KeyCode::Char('t')) => {
                self.input = Some((
                    "Recovery passphrase to restore (••):".into(),
                    String::new(),
                    Pending::RecoveryRestorePw,
                ));
            }
            (SC_RECOVERY, KeyCode::Char('f')) => {
                self.confirm = Some((
                    "Erase the recovery passphrase? OS approval follows; templates stay encrypted.".into(),
                    "Erase",
                    ConfirmAct::Daemon(Request::RecoveryForget {
                        user: self.user.clone(),
                    }),
                ));
            }
            // Fingerprint.
            (SC_FINGERPRINT, KeyCode::Char('a')) => {
                if !self.fp_known || !self.source_usable(Source::FingerprintReader) {
                    self.log('·', "current fingerprint reader observation unavailable; refresh before enrollment");
                } else if self.fp.available {
                    self.confirm = Some((
                        format!("Enroll a fingerprint for {}? The reader will capture and save a fingerprint after its prompts.", self.user),
                        "Enroll", ConfirmAct::Sus(Suspend::FingerprintAdd),
                    ));
                } else {
                    self.log('✗', "no fingerprint reader detected");
                }
            }
            // 't' not 'v': 'v' is the global basic/advanced view toggle and
            // never reaches per-screen actions (found in container E2E).
            (SC_FINGERPRINT, KeyCode::Char('t')) => {
                if !self.fp_known || !self.source_usable(Source::FingerprintReader) {
                    self.log('·', "current fingerprint reader observation unavailable; refresh before verification");
                } else if self.fp.available {
                    self.suspend = Some(Suspend::FingerprintVerify);
                } else {
                    self.log('✗', "no fingerprint reader detected");
                }
            }
            (SC_FINGERPRINT, KeyCode::Char('e')) => {
                self.log('→', "sudo irlume fingerprint enable: enable fingerprint login");
                self.confirm = Some((
                    format!("Enable fingerprint login for {}? This changes system login wiring. Face availability depends on the supported hardware and selected method; password fallback remains.", self.user),
                    "Enable", ConfirmAct::Sus(Suspend::FingerprintEnable),
                ));
            }
            (SC_FINGERPRINT, KeyCode::Char('d')) => {
                self.log('→', "sudo irlume fingerprint disable: remove fingerprint from login");
                self.confirm = Some((
                    format!("Disable fingerprint login for {}? This removes fingerprint login wiring; password fallback remains available.", self.user),
                    "Disable", ConfirmAct::Sus(Suspend::FingerprintDisable),
                ));
            }
            (SC_FINGERPRINT, KeyCode::Char('x')) => {
                self.confirm = Some((
                    "Delete ALL enrolled fingerprints from the reader?".into(),
                    "Delete",
                    ConfirmAct::Sus(Suspend::FingerprintReset),
                ));
            }
            (SC_WELCOME, KeyCode::Char('x')) if self.simple_checklist_active() => {
                self.dismiss_checklist();
            }
            (SC_WELCOME, KeyCode::Char('c')) if self.simple_checklist_recovery_visible() => {
                self.trigger_simple_recovery_action();
            }
            // Login wiring (PAM): [w] wires the login stack (root, suspends to
            // sudo) from either the wiring tab or the Done dashboard; the last
            // setup mile must not require leaving the TUI for a manual command.
            (SC_WELCOME, KeyCode::Char('w'))
            | (SC_PAM, KeyCode::Char('w'))
            | (SC_DONE, KeyCode::Char('w')) => {
                self.log('→', "sudo irlume login enable --apply: updates wiring for the current method");
                self.confirm = Some((
                    "Connect the current authentication method where supported?\n\
                     This changes system authentication settings.\n\
                     Administrator approval is required. Password fallback remains available.".into(),
                    "Wire login", ConfirmAct::Sus(Suspend::LoginEnable),
                ));
            }
            // Login wiring (PAM): show status outside the alt-screen.
            (SC_PAM, KeyCode::Char('s')) => self.suspend = Some(Suspend::LoginStatus),
            // Opt-in wiring extras; each logs the exact command then suspends,
            // so nothing needs to be copied out of the TUI to be run.
            (SC_PAM, KeyCode::Char('u')) => {
                self.log('→', "sudo irlume login enable --with-sudo --apply: updates sudo wiring for the current method");
                self.confirm = Some((
                    "Connect authentication for sudo where supported?\n\
                     This changes system PAM configuration. Password fallback remains available.".into(),
                    "Wire sudo", ConfirmAct::Sus(Suspend::LoginEnableSudo),
                ));
            }
            (SC_PAM, KeyCode::Char('p')) => {
                self.log('→', "sudo irlume login enable --with-polkit --apply: updates app approval wiring for the current method");
                self.confirm = Some((
                    "Connect authentication for app approvals where supported?\n\
                     This changes system polkit PAM configuration. Password fallback remains available.".into(),
                    "Wire prompts", ConfirmAct::Sus(Suspend::LoginEnablePolkit),
                ));
            }
            // Un-wiring is destructive-ish (face login stops working until
            // re-enabled), so it gets the y/n gate.
            (SC_PAM, KeyCode::Char('x')) => {
                self.confirm = Some((
                    "Un-wire face auth from login/lock/sudo/apps? (password logins are untouched)"
                        .into(),
                    "Un-wire",
                    ConfirmAct::Sus(Suspend::LoginDisable),
                ));
            }
            // Bitwarden app unlock: install its polkit action, only ever on
            // explicit request and only useful when the row says so.
            (SC_PAM, KeyCode::Char('b')) => match crate::bitwarden::tui_state() {
                Some(crate::bitwarden::TuiState::NeedsSetup) => {
                    self.log('→', "sudo irlume bitwarden setup --apply: installs Bitwarden's polkit action (host-side; the flatpak cannot)");
                    self.confirm = Some((
                        "Install Bitwarden's system authentication action? This changes host polkit configuration and requires administrator approval.".into(),
                        "Install", ConfirmAct::Sus(Suspend::BitwardenSetup),
                    ));
                }
                Some(crate::bitwarden::TuiState::Ready) => {
                    self.log('·', "Bitwarden's polkit action is already installed; enable \"unlock with system authentication\" in its settings")
                }
                Some(crate::bitwarden::TuiState::SnapMissing) => {
                    self.log('·', "snap install: snapd owns that file; run: sudo snap connect bitwarden:polkit")
                }
                None => self.log('·', "Bitwarden is not installed on this system"),
            },
            (SC_PAM, KeyCode::Char('a')) if self.simple_pam_wallet_visible() => {
                self.trigger_simple_wallet_action();
            }
            (SC_PAM, KeyCode::Char('c')) if self.simple_pam_recovery_visible() => {
                self.trigger_simple_recovery_action();
            }
            // Sensor selection is explicit; an unknown observation never guesses a toggle.
            (SC_SETTINGS, KeyCode::Char('o')) => {
                if !self.guard_settings_writable("face_sensor_policy") {
                    return;
                }
                use irlume_common::config::FaceSensorPolicy;
                match self.preference_state().face_sensor_policy.resolve() {
                    Ok(FaceSensorPolicy::IrOnlyExperimental) => self.confirm = Some((
                        "Restore dual-camera face authentication? This changes the machine-wide sensor policy to use RGB and IR.".into(),
                        "Restore dual", ConfirmAct::Sus(Suspend::FaceSensorPolicy(false)),
                    )),
                    Ok(FaceSensorPolicy::Dual) => self.confirm = Some((
                        format!("Enable experimental IR-only? {}", crate::sensor_policy::WARNING),
                        "Enable", ConfirmAct::Sus(Suspend::FaceSensorPolicy(true)),
                    )),
                    Err(_) => {
                        let screen = self.screen_title(SC_REPAIR);
                        self.log(
                            '·',
                            format!(
                                "Sensor policy is unavailable or invalid. Open {screen} and inspect the settings before changing it."
                            ),
                        );
                    }
                }
            }
            (SC_SETTINGS, KeyCode::Char('c')) => self.prepare_action(actions::Invocation { action: &actions::SENSOR_PREFLIGHT, values: Vec::new() }),
            (SC_SETTINGS, KeyCode::Char('s')) => match self.backend.target(self.now()) {
                Ok(target) => {
                    let button = match target {
                        Backend::Hybrid => "Restore Hybrid",
                        Backend::LiteRt => "Select LiteRT",
                    };
                    self.confirm = Some((
                        format!(
                            "{button}? This affects every account on this machine and can interrupt face sign-in.\n\n\
                             Existing enrollments stay with their own backend. Enroll again only if the profile for the selected backend is missing or invalid.\n\n\
                             Verify password sign-in and administrator recovery before proceeding."
                        ),
                        button,
                        ConfirmAct::Sus(Suspend::BackendSwitch(target)),
                    ));
                }
                Err(reason) => self.log('·', reason),
            },
            // Settings.
            (SC_SETTINGS, KeyCode::Char('p')) => {
                if !self.guard_settings_writable("privileged_face_consent") {
                    return;
                }
                if self.consent_override_active() {
                    self.log('·', "An environment override controls privileged consent; remove it before changing the saved setting.");
                    return;
                }
                match self.preference_state().privileged_face_consent {
                    Some(true) => {
                        self.confirm = Some((
                            format!("Enable hands-free privileged face authentication? {} {}", crate::consent::SCOPE, crate::consent::WARNING),
                            "Enable",
                            ConfirmAct::Sus(Suspend::PrivilegedConsent(false)),
                        ));
                    }
                    Some(false) => self.confirm = Some((
                        "Require confirmation at privileged face prompts? This disables hands-free face authentication for those prompts; the password remains available.".into(),
                        "Require", ConfirmAct::Sus(Suspend::PrivilegedConsent(true)),
                    )),
                    None => {
                        let screen = self.screen_title(SC_REPAIR);
                        self.log(
                            '·',
                            format!(
                                "Preferences are unavailable. Open {screen} to check the daemon, then refresh; no setting was changed."
                            ),
                        );
                    }
                }
            }
            // Biopolicy gate: enabling changes the security posture (restricts
            // which services a face may satisfy). Both directions need confirmation.
            (SC_SETTINGS, KeyCode::Char('b')) => {
                if !self.guard_settings_writable("enforce_biopolicy") {
                    return;
                }
                if self.preference_state().biopolicy_overridden || std::env::var_os("IRLUME_ENFORCE_BIOPOLICY").is_some() {
                    self.log('·', "An environment override controls biopolicy; remove it before changing the saved setting.");
                    return;
                }
                let Some(on) = self.preference_state().enforce_biopolicy else {
                    let screen = self.screen_title(SC_REPAIR);
                    self.log(
                        '·',
                        format!(
                            "Preferences are unavailable. Open {screen} to check the daemon, then refresh; no setting was changed."
                        ),
                    );
                    return;
                };
                if on {
                    self.log('→', "sudo irlume biopolicy off: relax back to the default (all services may verify)");
                    self.confirm = Some((
                        "Disable the biopolicy gate? This relaxes the operation-class restriction for face authentication and keyring release. Password fallback is unchanged.".into(),
                        "Disable", ConfirmAct::Sus(Suspend::Biopolicy(false)),
                    ));
                } else {
                    self.confirm = Some((
                        "Enable the biopolicy gate? Only Login/Elevation may then release the \
                         keyring; lock-screen becomes verify-only. Password stays available."
                            .into(),
                        "Enable",
                        ConfirmAct::Sus(Suspend::Biopolicy(true)),
                    ));
                }
            }
            (SC_SETTINGS, KeyCode::Char('f')) => {
                self.settings_tab = self.settings_tab.next();
                self.settings_sel = 0;
                self.settings_reveal.set(true);
            }
            (SC_SETTINGS, KeyCode::Char('R')) => self.request_setting_reset(
                ConfigResetTarget::Section(irlume_common::settings::SettingSection::Settings),
            ),
            (SC_SETTINGS, KeyCode::Char('x')) if self.restart_needed => {
                self.open_restart_daemon_confirm();
            }
            (SC_SETTINGS, KeyCode::Char(' ')) => {
                if let Some(key) = self.selected_setting_key() {
                    self.request_setting_toggle(key);
                } else if let Some(extra) = self.selected_extra_settings_observation() {
                    let msg = format!(
                        "Read-only setting ({}): reported by a newer daemon; edit via CLI",
                        extra.key
                    );
                    self.log('·', msg.clone());
                    self.show_toast_kind(msg, ToastKind::Warn);
                }
            }
            (SC_SETTINGS, KeyCode::Enter) => {
                self.settings_details_expanded = !self.settings_details_expanded;
                if self.settings_details_expanded {
                    self.settings_reveal.set(true);
                }
            }
            // Daemon debug logging toggle; deny scores land in the journal
            // while on, so remind the user to turn it back off. Reads cached
            // off-thread probe state so the UI thread never blocks on fs I/O
            // and never guesses when the drop-in directory is unreadable.
            (SC_REPAIR, KeyCode::Char('t')) if self.advanced => match self.probes.debug_tracing {
                DebugTracingState::Active => {
                    self.confirm = Some((
                        "Turn off daemon debug logging? This changes the system logging configuration."
                            .into(),
                        "Turn off",
                        ConfirmAct::Sus(Suspend::LogsDebug(false)),
                    ));
                }
                DebugTracingState::Inactive => {
                    self.log('·', "debug logging writes per-stage detail (incl. scores) to the journal; press [t] again to turn it off when done");
                    self.confirm = Some((
                        "Turn on daemon debug logging? Sensitive match and liveness measurements may be written to the system journal. Turn it off when finished."
                            .into(),
                        "Turn on",
                        ConfirmAct::Sus(Suspend::LogsDebug(true)),
                    ));
                }
                DebugTracingState::Unreadable => {
                    self.log(
                        '⚠',
                        format!(
                            "Daemon debug logging state could not be read: {}; use `sudo irlume logs debug on|off` or More actions.",
                            crate::logs::DEBUG_UNKNOWN_DETAIL
                        ),
                    );
                }
                DebugTracingState::Unprobed => {
                    self.log(
                        '·',
                        "Daemon debug logging state has not finished loading yet; refresh Diagnostics and retry.",
                    );
                }
            },
            (SC_REPAIR, KeyCode::Char('w' | 'a' | 'T' | 'd' | 'D' | 'l' | 't')) => {
                self.log(
                    '·',
                    "Developer diagnostics tools are in Advanced view (press v or click Advanced)",
                );
            }
            // Origin-aware updater, from the dashboard.
            (SC_WELCOME, KeyCode::Char('u')) => {
                self.log('→', "irlume update: checks the release feed and updates via the channel this install came from");
                self.confirm = Some((
                    "Check for and install an Irlume update? This uses the network and may change installed packages. The CLI retains its own update checks.".into(),
                    "Update", ConfirmAct::Sus(Suspend::Update),
                ));
            }
            (SC_DONE, KeyCode::Char('u')) => {
                self.log('→', "irlume update: checks the release feed and updates via the channel this install came from");
                self.confirm = Some((
                    "Check for and install an Irlume update? This uses the network and may change installed packages. The CLI retains its own update checks.".into(),
                    "Update", ConfirmAct::Sus(Suspend::Update),
                ));
            }
            _ => {}
        }
    }

    /// Enrollment (and add-scan) needs the daemon. When it's down, route
    /// straight into the Repair fix (sudo enable+start) instead of starting a
    /// doomed capture, the #1 first-run state (fresh package install, unit
    /// disabled by distro preset policy). The enroll intent is remembered and
    /// resumes automatically once the daemon answers.
    pub(super) fn daemon_gate(&mut self, resume: ResumeEnroll) -> bool {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return false;
        }
        if self.daemon_up {
            return true;
        }
        self.log(
            '✗',
            "irlumed isn't running; confirm starting it to continue enrollment",
        );
        self.recompute_visible(); // daemon down ⇒ Repair earns its tab back
        self.screen = SC_REPAIR;
        self.repair_sel = 0; // the Daemon row is always first
        self.repair_reveal.set(true);
        self.resume_enroll = Some(resume);
        self.resume_enroll_generation = self.profile_generation;
        self.confirm = Some((
            "Start Irlume and continue enrollment? This enables and restarts the daemon as administrator. Enrollment continues only if the command succeeds and the daemon answers.".into(),
            "Start", ConfirmAct::Sus(Suspend::RestartDaemon),
        ));
        false
    }

    /// Start a new-profile enrollment (prompts for a name; blank = default).
    pub(super) fn begin_enroll(&mut self) {
        if !self.daemon_gate(ResumeEnroll::New) {
            return;
        }
        if self.profiles.len() >= MAX_PROFILES {
            self.log('·', format!(
                "All {MAX_PROFILES} person slots are used. A matching face can still Improve Recognition; a new person requires deleting a profile first."
            ));
        }
        // Let the daemon recognize an existing person even at the profile cap.
        // It remains authoritative for both merge eligibility and the cap.
        self.input = Some((
            "New profile name, for a new person only (blank = automatic). A matching face will use its saved profile:".into(),
            String::new(),
            Pending::EnrollName,
        ));
        self.input_profile_generation = self.profile_generation;
    }

    /// The recognition test for the account the TUI shows (ADR-0030 §2):
    /// `IdentifyFor` that account, never the account-less `Identify`, which
    /// as root searches every account and files no attempt. The result
    /// lands in Activity, on Faces and, through the attempt record the
    /// refresh after it reloads, on Overview.
    pub(super) fn test_recognition(&mut self) {
        // The engine opens the camera before it finds nothing to compare
        // with, so an observed empty enrollment answers here.
        if self.profiles_loaded && self.profiles.is_empty() {
            self.log('·', "enroll a face first; there is nothing to recognize");
            return;
        }
        self.start_async(
            "Test Recognition (RGB)",
            OpTag::Identify,
            Request::IdentifyFor {
                user: self.user.clone(),
            },
            map_identify,
        );
    }

    /// The profile the selected Faces row belongs to: any row under a
    /// profile, its added cameras included. An added camera whose profile
    /// is no longer listed belongs to none.
    pub(super) fn sel_profile(&self) -> Option<String> {
        match self.rows().get(self.sel)? {
            Row::Profile(pi) | Row::PrimaryCamera(pi) | Row::Scan(pi, _) => {
                Some(self.profiles[*pi].name.clone())
            }
            Row::AddedCamera(gi, gpi) => {
                let name = &self.camera_groups[*gi].profiles[*gpi].profile;
                self.profiles
                    .iter()
                    .any(|profile| profile.name == *name)
                    .then(|| name.clone())
            }
        }
    }

    /// Enter on Faces opens or closes the selected profile's primary camera
    /// group (ADR-0030 §1.1): the view changes, nothing else does. A profile
    /// opens to the scans it holds, as its primary camera row does; every
    /// other row says why it opens nothing, since Enter is advertised here.
    pub(super) fn toggle_face_group(&mut self) {
        match self.rows().get(self.sel).copied() {
            Some(Row::Profile(pi) | Row::PrimaryCamera(pi)) => {
                let name = self.profiles[pi].name.clone();
                if !self.faces_expanded.remove(&name) {
                    self.faces_expanded.insert(name);
                }
            }
            Some(Row::AddedCamera(_, _)) => self.log(
                '·',
                "an added camera reports how many scans it holds, not their names",
            ),
            Some(Row::Scan(_, _)) => self.log('·', "a scan has nothing more to open"),
            None => self.log('·', "select a profile to show or hide its scans"),
        }
    }

    pub(super) fn begin_rename(&mut self) {
        match self.rows().get(self.sel).copied() {
            Some(Row::Profile(pi)) => {
                let name = self.profiles[pi].name.clone();
                self.input = Some((
                    format!("Rename profile '{name}' to:"),
                    String::new(),
                    Pending::RenameProfile(name),
                ));
            }
            Some(Row::Scan(pi, si)) => {
                let (p, s) = (
                    self.profiles[pi].name.clone(),
                    self.profiles[pi].scans[si].clone(),
                );
                self.input = Some((
                    format!("Rename scan '{s}' to:"),
                    String::new(),
                    Pending::RenameScan(p, s),
                ));
            }
            // Camera rows name nothing in profile space.
            Some(Row::PrimaryCamera(_) | Row::AddedCamera(_, _)) => self.log(
                '·',
                "a camera has no name here; select a profile or scan to rename",
            ),
            // Nothing selected (an empty profile list, or a selection left by
            // a list that shrank). [r] is advertised, so say why it did nothing.
            None => self.log('·', "select a profile or scan to rename"),
        }
    }

    pub(super) fn begin_delete(&mut self) {
        match self.rows().get(self.sel).copied() {
            Some(Row::Profile(pi)) => {
                let p = self.profiles[pi].name.clone();
                self.confirm = Some((
                    format!(
                        "Delete profile '{p}' and all its scans? OS approval is required for non-root users. Removing the last profile also erases the added cameras' scans, the template key and the recovery passphrase."
                    ),
                    "Delete",
                    ConfirmAct::Daemon(Request::DeleteProfile {
                        user: self.user.clone(),
                        profile: p,
                    }),
                ));
            }
            Some(Row::Scan(pi, si)) => {
                let (p, s) = (
                    self.profiles[pi].name.clone(),
                    self.profiles[pi].scans[si].clone(),
                );
                self.confirm = Some((
                    format!("Delete scan '{s}' from '{p}'?"),
                    "Delete",
                    ConfirmAct::Daemon(Request::DeleteScan {
                        user: self.user.clone(),
                        profile: p,
                        scan: s,
                    }),
                ));
            }
            // The primary camera's scans go with the profile, or one scan
            // at a time.
            Some(Row::PrimaryCamera(_)) => self.log(
                '·',
                "select the profile or one of its scans to delete; the primary camera stays",
            ),
            // An added camera removes the whole GROUP (its binding, scans
            // and calibration go together, ADR-0024 §4.2), for every
            // profile on it.
            Some(Row::AddedCamera(gi, _)) => {
                let group = self.camera_groups[gi].id.clone();
                self.confirm = Some((
                    format!(
                        "Remove added camera #{} for {}? Its scans are deleted; the primary camera is unchanged. OS approval is required for non-root users.",
                        gi + 1,
                        self.user
                    ),
                    "Remove",
                    ConfirmAct::Daemon(Request::RemoveCameraGroup {
                        user: self.user.clone(),
                        group,
                    }),
                ));
            }
            // Same as the rename above: an advertised key must answer.
            None => self.log('·', "select a profile or scan to delete"),
        }
    }

    pub(super) fn prepare_action(&mut self, invocation: actions::Invocation) {
        if self.capture_blocked() && invocation.uses_camera() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        if let Some(field) = invocation.action.fields.get(invocation.values.len()) {
            self.input = Some((
                field.label.into(),
                String::new(),
                Pending::ActionField(invocation),
            ));
        } else {
            let scope = if invocation.action.per_user {
                format!("Account: {}", self.user)
            } else {
                "Scope: this system or the specified file".into()
            };
            // Debug quoting makes spaces and punctuation unambiguous. This is
            // only a preview: execution passes the vector directly, no shell.
            let command = invocation
                .args(&self.user)
                .iter()
                .map(|arg| format!("{arg:?}"))
                .collect::<Vec<_>>()
                .join(" ");
            self.confirm = Some((
                format!(
                    "{}\n\n{scope}\n\n{}\n\nRun: {}irlume {command}",
                    invocation.action.label,
                    invocation.action.description,
                    if invocation.action.root { "sudo " } else { "" }
                ),
                "Run",
                ConfirmAct::Sus(Suspend::MoreAction(invocation)),
            ));
        }
    }

    pub(super) fn submit_input(&mut self) {
        self.input_reveal = false;
        let Some((_, buf, pending)) = self.input.take() else {
            return;
        };
        // Wrap the raw buffer so it (a password on the secret paths) is zeroized
        // on drop, not left in swappable heap. The trimmed copy is computed only
        // in the non-secret arms so a password never leaves a plain-String copy.
        let buf = zeroize::Zeroizing::new(buf);
        // A new name targets no saved profile. The first observation of the
        // untouched hybrid store does not invalidate that prompt.
        let new_name_learned_default = matches!(pending, Pending::EnrollName)
            && self.input_profile_generation.is_none()
            && self.profile_generation == Some([0; 16]);
        if matches!(
            pending,
            Pending::EnrollName
                | Pending::RenameProfile(_)
                | Pending::RenameScan(..)
                | Pending::RecoveryPw(_)
                | Pending::RecoveryRestorePw
        ) && self.input_profile_generation != self.profile_generation
            && !new_name_learned_default
        {
            self.set_error("the face store changed; select the profile and confirm again");
            return;
        }
        match pending {
            Pending::ActionField(mut invocation) => {
                let field = invocation.action.fields[invocation.values.len()];
                let value = buf.trim();
                if let Err(message) = field.validate(value) {
                    self.input = Some((
                        format!("{}: {message}", field.label),
                        value.into(),
                        Pending::ActionField(invocation),
                    ));
                    return;
                }
                invocation.values.push(value.into());
                self.prepare_action(invocation);
            }
            // The uninstall challenge: only the exact word proceeds; anything
            // else (including empty / Esc, which submits nothing) cancels.
            Pending::UninstallConfirm => {
                if buf.trim() == "uninstall" {
                    self.log(
                        '→',
                        "uninstall confirmed; suspending to `sudo irlume uninstall --yes` \
                         (the TUI already confirmed)",
                    );
                    self.suspend = Some(Suspend::Uninstall);
                } else {
                    self.log('·', "uninstall cancelled (word did not match)");
                }
            }
            Pending::EnrollName => {
                let v = buf.trim().to_string();
                if !v.is_empty() && self.profiles.iter().any(|p| p.name == v) {
                    self.log('✗', format!("a profile named '{v}' already exists"));
                    return;
                }
                // Always pass a concrete name so the worker can add scans to it.
                let name = if v.is_empty() {
                    self.next_profile_name()
                } else {
                    v
                };
                self.start_enroll_named(name);
            }
            Pending::RenameProfile(old) => self.rename(Request::RenameProfile {
                user: self.user.clone(),
                profile: old,
                new_name: buf.trim().to_string(),
            }),
            Pending::RenameScan(p, s) => self.rename(Request::RenameScan {
                user: self.user.clone(),
                profile: p,
                scan: s,
                new_name: buf.trim().to_string(),
            }),
            // Passwords: use the RAW buffer (never trim). Double-entry to confirm.
            Pending::KeyringPw(None) => {
                if buf.is_empty() {
                    self.set_error("empty password; aborted (nothing sealed)");
                    return;
                }
                self.input = Some((
                    "Confirm login password (••):".into(),
                    String::new(),
                    Pending::KeyringPw(Some(zeroize::Zeroizing::new((*buf).clone()))),
                ));
            }
            Pending::KeyringPw(Some(first)) => {
                if *buf != *first {
                    self.set_error("passwords don't match; aborted (nothing sealed)");
                    return;
                }
                let user = self.user.clone();
                let pw = zeroize::Zeroizing::new(buf.as_bytes().to_vec());
                // Async: the TPM seal is the slowest daemon op; don't freeze
                // the frame. A closure task rather than a mapper, because a
                // TokenSealed reply (GNOME, #250) must be followed by the
                // keyring re-key, which needs the password and user.
                self.start_async_task(
                    "Connect Password Wallet: seal its secret with the TPM and update the wallet if needed",
                    OpTag::Generic,
                    Box::new(move || {
                        // On NixOS: refuse an account that has or would
                        // get a kind other than the login password, before
                        // anything is sealed.
                        let seal = match crate::nixos::seal_kind(&user) {
                            Ok(seal) => seal,
                            Err(refusal) => return (false, refusal),
                        };
                        let (kind, wallet_salt) = match seal.request_fields(&user) {
                            Ok(fields) => fields,
                            Err(e) => return (false, format!("keyring arm failed: {e}")),
                        };
                        // On NixOS the module's rules decide (a login
                        // password). Elsewhere the daemon judges from what the
                        // user has, unless oo7 runs this session's Secret
                        // Service (it takes the login password); an armed
                        // GNOME keyring token stops the arm there before
                        // anything is sent.
                        let kind = match kind {
                            Some(kind) => Ok(Some(kind)),
                            None => crate::secrets::arm_kind_hint(&user, wallet_salt.as_ref()),
                        };
                        // Where the daemon judges, it may mint a GNOME keyring
                        // token, so this is asked before sealing, as `keyring
                        // arm` does: a token this session could never deliver
                        // is not minted. A requested login password mints no
                        // token and skips the check.
                        if matches!(kind, Ok(None)) {
                            if let Some(why) =
                                crate::gkr_session::token_arm_refusal(&user, wallet_salt.as_ref())
                            {
                                return (
                                    false,
                                    format!("keyring not armed: {why}. Nothing was changed."),
                                );
                            }
                        }
                        let reply = kind.and_then(|kind| {
                            crate::daemon_request(&Request::SealPassword {
                                kind,
                                user: user.clone(),
                                password: irlume_common::SecretBytes::new(pw.to_vec()),
                                wallet_salt,
                                wallet_salt_checked: true,
                            })
                        });
                        let armed = match reply {
                            Ok(Response::TokenSealed { token, minted }) => {
                                match crate::finish_token_arm(&user, &pw, token.expose(), minted) {
                                    Ok(()) => {
                                        let mut done = String::from(
                                            "keyring armed with a token; the login keyring was \
                                             re-keyed to it",
                                        );
                                        if let Some(notice) =
                                            crate::upgrade_notice::host_token_upgrade_notice()
                                        {
                                            done.push_str(". ");
                                            done.push_str(&notice.advice(&user));
                                        }
                                        (true, done)
                                    }
                                    Err(e) => (false, e),
                                }
                            }
                            Ok(resp) => map_sealed(resp),
                            Err(e) => (false, e),
                        };
                        with_seal_note(&user, armed)
                    }),
                );
            }
            Pending::RecoveryPw(None) => {
                // The CLI's floor and words, checked before the confirmation
                // so a passphrase irlumed would refuse is never asked twice
                // and never sent; an older irlumed does not check it.
                if let Some(what) = crate::recovery::setup_refusal(&buf) {
                    self.set_error(format!("{what}; aborted (nothing set)"));
                    return;
                }
                self.input = Some((
                    "Confirm recovery passphrase (••):".into(),
                    String::new(),
                    Pending::RecoveryPw(Some(zeroize::Zeroizing::new((*buf).clone()))),
                ));
            }
            Pending::RecoveryPw(Some(first)) => {
                if *buf != *first {
                    self.set_error("passphrases don't match; aborted");
                    return;
                }
                let req = Request::RecoverySetup {
                    user: self.user.clone(),
                    passphrase: irlume_common::SecretBytes::new(buf.as_bytes().to_vec()),
                };
                self.start_async("RecoverySetup", OpTag::Generic, req, map_ok);
            }
            Pending::RecoveryRestorePw => {
                if buf.is_empty() {
                    self.set_error("empty passphrase; aborted");
                    return;
                }
                let req = Request::RecoveryRestore {
                    user: self.user.clone(),
                    passphrase: irlume_common::SecretBytes::new(buf.as_bytes().to_vec()),
                };
                self.start_async("RecoveryRestore", OpTag::Generic, req, map_ok);
            }
        }
    }

    pub(super) fn rename(&mut self, req: Request) {
        self.start_async("Rename", OpTag::Generic, req, map_ok);
    }

    /// New-profile guided enroll with an explicit name.
    pub(super) fn start_enroll_named(&mut self, name: String) {
        if !self.daemon_gate(ResumeEnroll::Named(name.clone())) {
            return;
        }
        let user = self.user.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (st, pn) = (stop.clone(), name.clone());
        let generation = self.profile_generation;
        let viewfinder = !self.reduce_motion;
        std::thread::spawn(move || {
            enroll_worker_scoped(user, pn, None, ENROLL_SCANS, st, tx, generation, viewfinder)
        });
        self.log(
            '→',
            format!("guided enroll → '{name}' ({ENROLL_SCANS} scans)"),
        );
        self.enroll = Some(EnrollUi {
            generation,
            session_merge: None,
            rx,
            stop,
            profile: name,
            last: None,
            viewfinder: None,
            phase: EnrollmentPhase::default(),
            capture_framing: None,
            count: None,
            stalled: None,
            captured: 0,
            target: ENROLL_SCANS,
            base: 0,
            ambient_base: 0,
            improve: false,
        });
        self.enrollment_result = None;
    }

    /// Handle bracketed paste (`Event::Paste`) into active text fields while
    /// respecting overlay/flow priority, stripping control characters, and
    /// bounding length.
    pub(super) fn on_paste(&mut self, text: &str) {
        if self.error.is_some() {
            return;
        }
        if self.input.is_some() {
            self.pointer = None;
            self.dialog_lock_hint = false;
            let added = text.chars().filter(|c| !c.is_control()).count();
            let current = self
                .input
                .as_ref()
                .map_or(0, |(_, buf, _)| buf.chars().count());
            if current.saturating_add(added) > 512 {
                self.set_error(
                    "pasted text exceeds the 512-character input limit; input unchanged",
                );
                return;
            }
            if let Some((_, buf, _)) = self.input.as_mut() {
                buf.extend(text.chars().filter(|c| !c.is_control()));
            }
            return;
        }
        if self.dialog_open()
            || self.activity_history_open
            || self.sections.is_some()
            || self.enroll.is_some()
            || self.daemon_task_running()
        {
            return;
        }
        if let Some(pal) = self.palette.as_mut() {
            self.pointer = None;
            let mut changed = false;
            for c in text.chars().filter(|c| !c.is_control()) {
                if pal.query.len() + c.len_utf8() > 128 {
                    break;
                }
                pal.query.push(c);
                changed = true;
            }
            if changed {
                pal.selected = 0;
            }
            return;
        }
        let mut query_changed = false;
        if let Some((query, selected)) = self.more_actions.as_mut() {
            self.pointer = None;
            for c in text.chars().filter(|c| !c.is_control()) {
                if query.len() + c.len_utf8() > 128 {
                    break;
                }
                query.push(c);
                query_changed = true;
            }
            if query_changed {
                *selected = 0;
            }
        }
        if query_changed {
            self.action_click = None;
        }
    }

    pub(super) fn on_scroll(&mut self, col: u16, row: u16, area: Rect, direction: i32) {
        if self.activity_history_open && !self.dialog_open() {
            self.activity.scroll(if direction < 0 {
                KeyCode::Up
            } else {
                KeyCode::Down
            });
            return;
        }
        if self.sections.is_some() && !self.dialog_open() {
            if Self::sections_rect(self.modal_bounds(area)).contains((col, row).into()) {
                self.on_key(if direction < 0 {
                    KeyCode::Up
                } else {
                    KeyCode::Down
                });
            }
            return;
        }
        if self.dialog_open() {
            let (bounds, max) = self.dialog_view.get();
            if bounds.contains((col, row).into()) {
                let scroll = self.dialog_scroll.get();
                self.dialog_scroll.set(
                    if direction < 0 {
                        scroll.saturating_sub(1)
                    } else {
                        scroll.saturating_add(1)
                    }
                    .min(max),
                );
            }
            return;
        }
        if self.more_actions.is_some() {
            if Self::more_actions_rect(self.modal_bounds(area)).contains((col, row).into()) {
                self.on_key(if direction < 0 {
                    KeyCode::Up
                } else {
                    KeyCode::Down
                });
            }
            return;
        }
        if self.palette.is_some() {
            if self
                .overlay_rect
                .get()
                .is_some_and(|rect| rect.contains((col, row).into()))
            {
                self.on_key(if direction < 0 {
                    KeyCode::Up
                } else {
                    KeyCode::Down
                });
            }
            return;
        }
        if self.context_menu.is_some() {
            return;
        }
        let [_, _, body, activity, _] = self.frame_rows(area);
        if activity.contains((col, row).into()) {
            if direction < 0 {
                self.activity_open = true;
                self.act_scroll = (self.act_scroll + 1).min(self.act_max());
            } else {
                self.act_scroll = self.act_scroll.saturating_sub(1);
            }
            return;
        }
        if self.daemon_task_running() || self.enroll.is_some() {
            return;
        }
        let (_, content) = self.body_split(body);
        if !content.contains((col, row).into()) {
            return;
        }
        let (screen, bounds, scroll, max) = self.page_view.get();
        if screen == self.screen && bounds.contains((col, row).into()) {
            let next = if direction < 0 {
                scroll.saturating_sub(1)
            } else {
                scroll.saturating_add(1)
            }
            .min(max);
            self.page_view.set((screen, bounds, next, max));
            return;
        }
        // Diagnostics' rows are inside its page view, so the wheel reads
        // that page rather than moving its selection.
        let (selected, len) = match self.screen {
            SC_PROFILES => {
                let len = self.rows().len();
                (&mut self.sel, len)
            }
            SC_CAMERAS => (&mut self.cam_sel, self.pairs.len()),
            SC_CAMERA_CONTROLS => {
                let len = self.camera_controls_row_count();
                (&mut self.cam_ctrl_sel, len)
            }
            SC_WELCOME => {
                let len = self.hub_rows().len();
                (&mut self.hub_sel, len)
            }
            _ => return,
        };
        *selected = if direction < 0 {
            selected.saturating_sub(1)
        } else {
            selected.saturating_add(1)
        }
        .min(len.saturating_sub(1));
    }

    /// Map a mouse click (or touchscreen tap, delivered as the same left-click)
    /// to an action: a sidebar row jumps to that screen, a footer chip or the
    /// first-run button replays its key. Clicks while a modal/flow owns the
    /// screen are ignored.
    pub(super) fn on_click(&mut self, col: u16, row: u16, area: Rect) {
        let log_seq = self.log_seq;
        let toast_seq = self.toast_seq;
        self.on_click_inner(col, row, area);
        self.surface_hidden_activity_feedback(log_seq, toast_seq);
        self.flush_pending_toast();
    }

    fn on_click_inner(&mut self, col: u16, row: u16, area: Rect) {
        let last_click = self.repair_click.take();
        let last_action_click = self.action_click.take();
        if self.activity_history_open && !self.dialog_open() {
            let key = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(rect, click)| {
                    if rect.contains((col, row).into()) {
                        if let Click::DialogKey(key) = click {
                            return Some(*key);
                        }
                    }
                    None
                });
            if let Some(key) = key {
                self.on_key(key);
            }
            return;
        }
        // Only the top overlay registers targets; safety-locked modals never
        // dismiss or act behind the backdrop, while non-destructive overlays
        // (`?`, `F2`, `F3`, `F4`) dismiss cleanly on outside backdrop click.
        if self.dialog_open()
            || self.more_actions.is_some()
            || self.sections.is_some()
            || self.palette.is_some()
            || self.context_menu.is_some()
        {
            let target = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(r, c)| r.contains((col, row).into()).then_some(*c));
            match target {
                Some(Click::DialogKey(key)) => {
                    self.dialog_lock_hint = false;
                    self.on_key(key);
                }
                Some(Click::PaletteRow(index)) if !self.dialog_open() => {
                    let chosen = self.palette.as_ref().and_then(|p| {
                        self.palette_entries(&p.query)
                            .get(index)
                            .map(|(_, _, action)| *action)
                    });
                    if let Some(action) = chosen {
                        self.execute_palette_action(action);
                    }
                }
                Some(Click::ContextMenuItem(index)) if !self.dialog_open() => {
                    self.execute_context_menu_item(index);
                }
                Some(Click::ToggleInputReveal) => {
                    if self.input.as_ref().is_some_and(|(_, _, p)| p.masked()) {
                        self.input_reveal = !self.input_reveal;
                        self.dialog_lock_hint = false;
                    }
                }
                Some(Click::ScrollDialog(pos)) if self.dialog_open() => {
                    let (_, max) = self.dialog_view.get();
                    self.dialog_scroll.set(pos.min(max));
                    self.dialog_lock_hint = false;
                }
                Some(Click::ActionRow(index)) => {
                    let is_double_click = last_action_click.is_some_and(|(prev, at)| {
                        prev == index
                            && self.now().saturating_duration_since(at)
                                <= Duration::from_millis(DOUBLE_CLICK_MS)
                    });
                    let matches_len = self
                        .more_actions
                        .as_ref()
                        .map_or(0, |(query, _)| actions::matching(query).len());
                    if index < matches_len {
                        if let Some((_, selected)) = self.more_actions.as_mut() {
                            *selected = index;
                        }
                        if is_double_click {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.action_click = Some((index, self.now()));
                        }
                    }
                }
                Some(Click::SectionRow(index)) if !self.dialog_open() => {
                    if let Some(&screen) = self.visible.get(index) {
                        self.sections = None;
                        self.enter_screen(screen);
                    }
                }
                _ => {
                    let outside = self
                        .overlay_rect
                        .get()
                        .is_some_and(|rect| !rect.contains((col, row).into()));
                    if outside && self.dismissible_overlay_open() {
                        self.action_click = None;
                        self.on_key(KeyCode::Esc);
                    } else if outside && self.blocking_modal_open() {
                        self.dialog_lock_hint = true;
                    }
                }
            }
            return;
        }
        // Floating toast close button consumes its click before falling through
        // to page or activity controls.
        let toast_dismiss = self
            .click_targets
            .borrow()
            .iter()
            .find_map(|(r, c)| match c {
                Click::DismissToast(id) if r.contains((col, row).into()) => Some(*id),
                _ => None,
            });
        if let Some(id) = toast_dismiss {
            self.dismiss_toast(id);
            return;
        }
        // Activity remains usable while a camera/daemon operation owns normal
        // input, matching PgUp and [A]. Resolve that one safe disclosure before
        // the flow gate; it never starts, cancels, or confirms an operation.
        let activity_hit = self.click_targets.borrow().iter().find_map(|(r, c)| {
            if col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height {
                if let Click::Key(key @ (KeyCode::Char('A' | 'L') | KeyCode::F(4))) = c {
                    return Some(*key);
                }
            }
            None
        });
        if activity_hit.is_some()
            && !self.show_help
            && self.more_actions.is_none()
            && self.error.is_none()
            && self.input.is_none()
            && self.confirm.is_none()
            && self.enroll_merge.is_none()
        {
            if let Some(key) = activity_hit {
                self.on_key(key);
            }
            return;
        }
        if self.enroll.is_some() || self.daemon_task_running() {
            // Only the visible flow footer can cancel/exit. In particular,
            // normal page controls and the header never act behind a flow.
            // The footer registers Esc (cancel enrollment) or q (quit
            // during a task); nothing else is clickable behind a flow.
            let flow_control = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(rect, click)| match click {
                    Click::Key(key @ (KeyCode::Esc | KeyCode::Char('q')))
                        if rect.contains((col, row).into()) =>
                    {
                        Some(*key)
                    }
                    _ => None,
                });
            if let Some(key) = flow_control {
                self.on_key(key);
            }
            return;
        }
        if self.more_actions.is_some()
            || self.show_help
            || self.error.is_some()
            || self.input.is_some()
            || self.confirm.is_some()
            || self.enroll_merge.is_some()
        {
            return;
        }
        // Selecting a Diagnostics check moves the open check, so the second
        // click of a double click can land on another row or on a fix's
        // action row. It stays on the check the first click selected: a
        // second click is Enter, never a fix (ADR-0030 §1.1).
        let repeat = last_click
            .filter(|&(x, y, at, _)| {
                self.screen == SC_REPAIR
                    && (x, y) == (col, row)
                    && self.now().saturating_duration_since(at)
                        <= Duration::from_millis(DOUBLE_CLICK_MS)
            })
            .map(|(_, _, _, i)| Click::Select(i));
        // Content regions registered during render (footer chips, first-run
        // button). Copy out before acting so the RefCell borrow is released.
        let hit = repeat.or_else(|| {
            self.click_targets
                .borrow()
                .iter()
                .find(|(r, _)| {
                    col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height
                })
                .map(|(_, c)| *c)
        });
        if let Some(c) = hit {
            // A pointer-selected row or action owns the click. In particular,
            // an existing row's Enter must not activate a different F6 action.
            if !matches!(c, Click::Key(KeyCode::F(6))) {
                self.action_focus = None;
                self.action_reveal.set(false);
            }
            match c {
                Click::Key(kc) => self.on_key(kc),
                Click::DialogKey(_)
                | Click::ActionRow(_)
                | Click::SectionRow(_)
                | Click::PaletteRow(_)
                | Click::ContextMenuItem(_)
                | Click::ToggleInputReveal
                | Click::ScrollDialog(_) => {}
                Click::CameraTab(tab) => {
                    self.cam_ctrl_tab = tab;
                    self.cam_ctrl_sel = 0;
                    self.cam_ctrl_scroll.set(0);
                }
                Click::SettingsTab(tab) => {
                    self.settings_tab = tab;
                    self.settings_sel = 0;
                    self.settings_reveal.set(true);
                }
                Click::SettingSelect(idx) => match self.screen {
                    SC_CAMERA_CONTROLS => {
                        let len = self.camera_controls_row_count();
                        if idx < len {
                            if self.cam_ctrl_sel == idx {
                                self.cam_ctrl_details_expanded = !self.cam_ctrl_details_expanded;
                            } else {
                                self.cam_ctrl_sel = idx;
                            }
                        }
                    }
                    SC_SETTINGS => {
                        let len = self.settings_section_row_count();
                        if idx < len {
                            if self.settings_sel == idx {
                                self.settings_details_expanded = !self.settings_details_expanded;
                                if self.settings_details_expanded {
                                    self.settings_reveal.set(true);
                                }
                            } else {
                                self.settings_sel = idx;
                            }
                        }
                    }
                    _ => {}
                },
                Click::SettingToggle(key) => self.request_setting_toggle(key),
                Click::SettingSet(key, val) => self.request_setting_set(key, val),
                Click::InspectV4l2 => self.open_v4l2_inspect_confirm(),
                Click::RestartDaemonBanner => self.open_restart_daemon_confirm(),
                Click::ResetSection(section) => {
                    self.request_setting_reset(ConfigResetTarget::Section(section));
                }
                Click::DismissToast(id) => {
                    self.dismiss_toast(id);
                }
                Click::SetMode(advanced) => {
                    if self.advanced != advanced || self.advanced_session_override {
                        self.set_advanced(advanced, true);
                    }
                }
                Click::ScrollPage(pos) => {
                    let (screen, bounds, _, max) = self.page_view.get();
                    if screen == self.screen && max > 0 {
                        self.page_view.set((screen, bounds, pos.min(max), max));
                        self.action_reveal.set(false);
                    }
                }
                Click::Hub(i) => {
                    if let Some((_, _, target)) = self.hub_rows().get(i).copied() {
                        self.hub_sel = i;
                        self.enter_screen(target);
                    }
                }
                Click::Select(i) => match self.screen {
                    // A second click on the selected check is Enter: it
                    // opens or closes the check in place, never its fix
                    // (ADR-0030 §1.1; the fix stays behind `f` and its
                    // confirmation).
                    SC_REPAIR if i < self.repair.len() => {
                        if self.repair_sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.repair_sel = i;
                            self.repair_reveal.set(true);
                        }
                        self.repair_click = Some((col, row, self.now(), i));
                    }
                    SC_CAMERAS if i < self.pairs.len() => {
                        if self.cam_sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.cam_sel = i;
                        }
                    }
                    // A second click on the selected row is Enter.
                    SC_PROFILES if i < self.rows().len() => {
                        if self.sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.sel = i;
                        }
                    }
                    _ => {}
                },
            }
            return;
        }
        // Sidebar rail.
        let [_, _, body, _, _] = self.frame_rows(area);
        let (sidebar, _content) = self.body_split(body);
        let Some(sb) = sidebar else { return };
        let inner = Block::bordered().inner(sb);
        let in_inner = col >= inner.x
            && col < inner.x + inner.width
            && row >= inner.y
            && row < inner.y + inner.height;
        if !in_inner {
            return;
        }
        let idx = (row - inner.y) as usize + self.sidebar_offset(inner.height);
        if let Some(SidebarRow::Nav(s)) = self.sidebar_rows().get(idx).copied() {
            self.enter_screen(s);
        }
    }

    pub(super) fn simple_checklist_active(&self) -> bool {
        !self.advanced
            && !self.checklist_dismissed
            && self.enrolled_known() == Some(true)
            && self.login_wired_known() == Some(false)
    }

    pub(super) fn simple_checklist_recovery_visible(&self) -> bool {
        self.simple_checklist_active()
            && !self
                .recovery
                .is_some_and(|r| r.encrypted && r.recovery_set && r.key_present)
    }

    pub(super) fn simple_pam_wallet_visible(&self) -> bool {
        !self.advanced && (self.caps.ir_pair || self.reported_caps.ir_pair || self.fp_present)
    }

    pub(super) fn simple_pam_recovery_visible(&self) -> bool {
        !self.advanced && (self.caps.rgb || self.reported_caps.rgb)
    }

    pub(super) fn trigger_simple_wallet_action(&mut self) {
        self.enable_session_advanced();
        self.enter_screen(SC_KEYRING);
        if self.keyring_armed != Some(true) {
            self.on_key(KeyCode::Char('a'));
        }
    }

    pub(super) fn simple_recovery_needs_restore(&self) -> bool {
        self.recovery
            .is_some_and(|r| r.encrypted && !r.key_present && r.recovery_set)
    }

    pub(super) fn trigger_simple_recovery_action(&mut self) {
        self.enable_session_advanced();
        self.enter_screen(SC_RECOVERY);
        let key = if self.simple_recovery_needs_restore() {
            't'
        } else {
            's'
        };
        self.on_key(KeyCode::Char(key));
    }

    /// Per-screen action keys, ordered primary-first: the footer shows
    /// the first two, the [?] overlay shows them all. Every bound key of a
    /// screen belongs here; the overlay claims to be the full keymap, so a
    /// key documented only in body text is invisible once the body scrolls
    /// or the user reaches for [?].
    pub(super) fn screen_actions(&self) -> &'static [(&'static str, &'static str)] {
        match self.screen {
            SC_WELCOME => match (
                self.overview_primary().0,
                self.simple_checklist_active(),
                self.simple_checklist_recovery_visible(),
            ) {
                ("d", true, true) => &[
                    ("d", "Open Diagnostics"),
                    ("e", "Enroll Face"),
                    ("w", "Connect Login…"),
                    ("c", "Set Recovery…"),
                    ("x", "Dismiss Checklist"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                ("d", true, false) => &[
                    ("d", "Open Diagnostics"),
                    ("e", "Enroll Face"),
                    ("w", "Connect Login…"),
                    ("x", "Dismiss Checklist"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                ("d", false, _) => &[
                    ("d", "Open Diagnostics"),
                    ("e", "Enroll Face"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                ("e", _, _) => &[
                    ("e", "Enroll Face"),
                    ("i", "Test Recognition (RGB)"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                ("w", true, true) => &[
                    ("w", "Connect Login…"),
                    ("c", "Set Recovery…"),
                    ("x", "Dismiss Checklist"),
                    ("i", "Test Recognition (RGB)"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                ("w", true, false) => &[
                    ("w", "Connect Login…"),
                    ("x", "Dismiss Checklist"),
                    ("i", "Test Recognition (RGB)"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                ("w", false, _) => &[
                    ("w", "Connect Login…"),
                    ("i", "Test Recognition (RGB)"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                ("i", _, _) => &[
                    ("i", "Test Recognition (RGB)"),
                    ("e", "Enroll Face"),
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
                _ => &[
                    ("u", "Update…"),
                    ("r", "Refresh Status"),
                    ("enter", "Open Selected Section"),
                    ("U", "Uninstall…"),
                ],
            },
            SC_REPAIR if self.advanced => &[
                ("f", "Fix Selected Issue…"),
                ("r", "Recheck"),
                ("d", "Full Diagnostics"),
                ("D", "Full Diagnostics as Administrator…"),
                ("a", "TPM Diagnostics"),
                ("T", "Record Trace (60s)"),
                ("s", "Create Support Report"),
                ("l", "Test Infrared Camera"),
                ("w", "Show Logs"),
                ("t", "Toggle Debug Logs"),
                ("enter", "Show or Hide Details"),
            ],
            SC_REPAIR => &[
                ("f", "Fix Selected Issue…"),
                ("r", "Recheck"),
                ("s", "Create Support Report"),
                ("enter", "Show or Hide Details"),
            ],
            SC_CAMERAS => &[
                ("enter", "Camera Details"),
                ("u", "Use This Camera…"),
                ("r", "Refresh Cameras"),
                ("c", "Inspect Qualification"),
                ("s", "Set Up Emitter…"),
                ("p", "List Units"),
                ("t", "Tune Capture…"),
                ("o", "Camera Controls"),
            ],
            SC_CAMERA_CONTROLS if self.restart_needed => &[
                ("space", "Toggle Setting…"),
                ("f", "Filter Category"),
                ("p", "Inspect V4L2…"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("r", "Refresh"),
                ("enter", "Toggle Details"),
            ],
            SC_CAMERA_CONTROLS => &[
                ("space", "Toggle Setting…"),
                ("f", "Filter Category"),
                ("p", "Inspect V4L2…"),
                ("R", "Reset Defaults…"),
                ("r", "Refresh"),
                ("enter", "Toggle Details"),
            ],
            SC_PROFILES => &[
                ("e", "Enroll Face…"),
                ("a", "Improve Recognition"),
                ("n", "Rename…"),
                ("d", "Delete…"),
                ("i", "Test Recognition (RGB)"),
                ("enter", "Show or Hide Scans"),
            ],
            // Both [b] and [p] are guarded in the handler: [b] reseals a seal that
            // must already exist, and [p] refreshes the boot-measurement policy a
            // Tier 2 seal is bound to. Advertising either where its guard cannot
            // pass offered a key that did nothing and said nothing.
            SC_KEYRING => match (
                self.keyring_armed == Some(true),
                self.keyring_policy
                    .as_deref()
                    .is_some_and(|p| p.contains("Tier 2")),
            ) {
                (true, true) => &[
                    ("a", "Connect Wallet…"),
                    ("b", "Reseal…"),
                    ("f", "Forget…"),
                    ("p", "Refresh PCR Policy…"),
                    ("d", "Check Current PCRs"),
                ],
                (true, false) => &[
                    ("a", "Connect Wallet…"),
                    ("b", "Reseal…"),
                    ("f", "Forget…"),
                    ("d", "Check Current PCRs"),
                ],
                (false, true) => &[
                    ("a", "Connect Wallet…"),
                    ("f", "Forget…"),
                    ("p", "Refresh PCR Policy…"),
                ],
                (false, false) => &[("a", "Connect Wallet…"), ("f", "Forget…")],
            },
            SC_RECOVERY => &[("s", "Set Recovery…"), ("t", "Restore…"), ("f", "Forget…")],
            SC_FINGERPRINT => &[
                ("a", "Enroll Finger…"),
                ("t", "Test Finger"),
                ("e", "Enable Fingerprint…"),
                ("d", "Disable…"),
                ("x", "Reset…"),
            ],
            SC_PAM => match (
                self.bitwarden_setup_needed(),
                self.simple_pam_wallet_visible(),
                self.simple_pam_recovery_visible(),
            ) {
                (true, true, true) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("b", "Configure App Unlock…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Set Recovery…"),
                ],
                (true, true, false) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("b", "Configure App Unlock…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                ],
                (true, false, true) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("b", "Configure App Unlock…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                    ("c", "Set Recovery…"),
                ],
                (true, false, false) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("b", "Configure App Unlock…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                ],
                (false, true, true) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                    ("c", "Set Recovery…"),
                ],
                (false, true, false) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                    ("a", "Connect Wallet…"),
                ],
                (false, false, true) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                    ("c", "Set Recovery…"),
                ],
                (false, false, false) => &[
                    ("w", "Connect Login…"),
                    ("u", "Configure Sudo…"),
                    ("p", "Configure App Prompts…"),
                    ("x", "Disconnect…"),
                    ("s", "Show Status"),
                ],
            },
            SC_SETTINGS if self.consent_override_active() && self.restart_needed => &[
                ("o", "IR-only…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            SC_SETTINGS if self.consent_override_active() => &[
                ("o", "IR-only…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            SC_SETTINGS if self.restart_needed => &[
                ("o", "IR-only…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("x", "Restart irlumed…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            SC_SETTINGS => &[
                ("o", "IR-only…"),
                ("c", "Readiness…"),
                ("s", "Inference backend…"),
                ("p", "Privileged consent…"),
                ("b", "Biopolicy…"),
                ("f", "Filter Category"),
                ("R", "Reset Defaults…"),
                ("space", "Toggle Selected…"),
                ("enter", "Toggle Details"),
            ],
            // [w] only while wiring is OBSERVED missing: the body hides its
            // [w] line on a wired box, and a footer still offering it invites
            // a needless `sudo irlume login enable --apply` re-run. Unknown
            // state (no sweep yet) advertises nothing either way.
            SC_DONE => {
                if self.login_wired_known() == Some(false) {
                    &[
                        ("w", "Connect Login…"),
                        ("u", "Update…"),
                        ("r", "Refresh Status"),
                    ]
                } else {
                    &[("u", "Update…"), ("r", "Refresh Status")]
                }
            }
            _ => &[("r", "Refresh Status")],
        }
    }

    /// The full keymap for the [?] overlay: the global keys plus every action
    /// of the CURRENT screen (tier two of the disclosure ladder).
    pub(super) fn help_body(&self) -> String {
        let mut b = String::from(
            "Global\n               i  Test RGB recognition for this account\n          Ctrl+K  Command Palette (jump to settings, controls, or screens)\n              F2  Search more actions, including\n                  Test authentication for this account\n              F4  current daemon, camera inventory and observation age\n              F3  choose a section (click or arrows + Enter)\n              F6  focus page actions / return to page selection\n          ↑↓ + Enter/Space  choose and activate a focused action\n  Tab / \u{2190}\u{2192}  switch section       \u{2191}\u{2193} / j k  select (pages with a list)\n            0-9  section: 1 Overview 2 Faces 3 Wallet 4 Recovery 5 Login 6 Diagnostics 7 Cameras 0 Camera Controls 8 Preferences 9 Fingerprint\n            g / G  first / last row (pages with a list)\n               v  show/hide technical tools\n               r  refresh this page\n               A  expand/collapse activity history\n               L  full session history and wrapped details\n         PgUp/Dn  read page with F6 focus; otherwise Activity\n               h  Overview              q  quit\n     click / R-click  rows, toggles, segments, and setting context menu\n        Dialogs  ↑↓ / PgUp/Dn scroll long messages\n               M  release mouse (highlight/copy)\n\nThis screen\n",
        );
        for (k, d) in self.screen_actions() {
            b.push_str(&format!("  {k:<7} {d}\n"));
        }
        b
    }
}

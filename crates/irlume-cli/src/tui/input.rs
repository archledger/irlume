// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Keyboard and mouse event dispatch, screen navigation, dialogs, and screen action bindings.

use super::*;

impl App {
    /// Jump to the Welcome/Overview hub. Shared by 'h' and by Esc-with-
    /// nothing-to-close, so the reflexive "back out" key lands somewhere
    /// predictable instead of exiting the app.
    pub(super) fn go_home(&mut self) {
        self.enrollment_result = None;
        if self.visible.contains(&SC_WELCOME) && self.screen != SC_WELCOME {
            self.enter_screen(SC_WELCOME);
        }
    }

    pub(super) fn on_key(&mut self, code: KeyCode) {
        self.on_key_event(code, KeyModifiers::NONE);
    }

    pub(super) fn on_key_event(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        let log_seq = self.log_seq;
        let toast_seq = self.toast_seq;
        let prev_layer = self.top_layer();
        self.on_key_inner(code, modifiers);
        if self.top_layer() != prev_layer {
            self.cancel_active_drag();
        }
        self.surface_hidden_activity_feedback(log_seq, toast_seq);
        self.flush_pending_toast();
    }

    /// True when quitting the TUI currently requires confirmation because a
    /// foreground enrollment, daemon task, live sheet, or support report write
    /// is still active.
    pub(super) fn quit_needs_confirmation(&self) -> bool {
        self.enroll.is_some()
            || self.running_daemon_sheet_open()
            || self.daemon_task_running()
            || self.support_report_running()
    }

    /// Open a confirmation dialog when quitting while a foreground daemon task
    /// or guided enrollment is active (ADR-0030 / TUI reference).
    pub(super) fn request_quit(&mut self) {
        if self.enroll.is_some() {
            self.confirm = Some((
                "Guided enrollment is currently in progress. Quit the TUI now?\n\n\
                 Leaving stops this guided capture session; any scans already accepted by the daemon remain saved."
                    .into(),
                "Quit",
                ConfirmAct::Quit,
            ));
        } else if self.running_daemon_sheet_open() {
            self.confirm = Some((
                "A live camera diagnostic or authentication test is currently running. Quit the TUI now?\n\n\
                 Leaving requests cancellation of the active camera session and closes this window."
                    .into(),
                "Quit",
                ConfirmAct::Quit,
            ));
        } else if self.daemon_task_running() {
            self.confirm = Some((
                "A daemon task is currently running. Quit the TUI now?\n\n\
                 Leaving closes only this window; the daemon task continues running in the background."
                    .into(),
                "Quit",
                ConfirmAct::Quit,
            ));
        } else if self.support_report_running() {
            self.confirm = Some((
                "A read-only support report is still being written. Quit the TUI now?\n\n\
                 Leaving closes this window before the saved path is shown; wait a moment to confirm the report finished."
                    .into(),
                "Quit",
                ConfirmAct::Quit,
            ));
        } else {
            self.quit = true;
        }
    }

    /// Handle dialog reading keys (`Up`/`Down`/`PgUp`/`PgDn`/`Home`/`End`)
    /// for the active scrollable modal layer. Returns `true` when consumed.
    fn handle_dialog_scroll_key(
        &self,
        layer: TopLayer,
        code: KeyCode,
        ctrl: bool,
        alt: bool,
        consume_when_zero: bool,
    ) -> bool {
        if ctrl || alt {
            return false;
        }
        let (bounds, max) = self.dialog_view.get();
        let step = match code {
            KeyCode::Up => Some(-1),
            KeyCode::Down => Some(1),
            KeyCode::PageUp => Some(-i32::from(bounds.height.saturating_sub(4).max(1))),
            KeyCode::PageDown => Some(i32::from(bounds.height.saturating_sub(4).max(1))),
            KeyCode::Home if max > 0 => Some(-i32::from(max)),
            KeyCode::End if max > 0 => Some(i32::from(max)),
            _ => None,
        };
        let Some(step) = step.filter(|_| max > 0 || consume_when_zero) else {
            return false;
        };
        self.sync_dialog_scroll_layer(layer);
        let next = (i32::from(self.dialog_scroll.get()) + step).clamp(0, i32::from(max)) as u16;
        self.dialog_scroll.set(next);
        if layer == TopLayer::Help {
            self.help_scroll.set(next);
        }
        true
    }

    fn on_key_inner(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        // A key between two clicks ends a double click and clears pointer hover.
        self.repair_click = None;
        self.action_click = None;
        self.split_divider_click = None;
        self.pointer = None;
        self.dialog_lock_hint = false;

        let ctrl = modifiers.contains(KeyModifiers::CONTROL);
        let alt = modifiers.contains(KeyModifiers::ALT);
        let shift = modifiers.contains(KeyModifiers::SHIFT);

        // Resolve the single topmost layer once so blocking dialogs own every
        // key exclusively and read-only overlays (Help, F2, F3, F4) cannot
        // intercept or leak behind them.
        let top = self.top_layer();

        // ---- Blocking modal tier (exclusive ownership) ---------------------
        match top {
            TopLayer::Error => {
                if self.handle_dialog_scroll_key(top, code, ctrl, alt, false) {
                    return;
                }
                self.error = None;
                return;
            }
            TopLayer::Input => {
                let mut hit_limit = false;
                if !ctrl && !alt && self.dialog_view.get().1 > 0 {
                    match code {
                        KeyCode::Up => {
                            self.sync_dialog_scroll_layer(TopLayer::Input);
                            let cur = self.dialog_scroll.get();
                            self.dialog_scroll.set(cur.saturating_sub(1));
                            self.dialog_lock_hint = false;
                            return;
                        }
                        KeyCode::Down => {
                            self.sync_dialog_scroll_layer(TopLayer::Input);
                            let max = self.dialog_view.get().1;
                            let cur = self.dialog_scroll.get();
                            self.dialog_scroll.set(cur.saturating_add(1).min(max));
                            self.dialog_lock_hint = false;
                            return;
                        }
                        KeyCode::PageUp => {
                            self.sync_dialog_scroll_layer(TopLayer::Input);
                            let step = self.dialog_view.get().0.height.saturating_sub(6).max(3);
                            let cur = self.dialog_scroll.get();
                            self.dialog_scroll.set(cur.saturating_sub(step));
                            self.dialog_lock_hint = false;
                            return;
                        }
                        KeyCode::PageDown => {
                            self.sync_dialog_scroll_layer(TopLayer::Input);
                            let (rect, max) = self.dialog_view.get();
                            let step = rect.height.saturating_sub(6).max(3);
                            let cur = self.dialog_scroll.get();
                            self.dialog_scroll.set(cur.saturating_add(step).min(max));
                            self.dialog_lock_hint = false;
                            return;
                        }
                        _ => {}
                    }
                }
                if let Some((_, buf, pending)) = self.input.as_mut() {
                    match code {
                        KeyCode::Esc if !ctrl && !alt => {
                            // Wipe a half-typed password/passphrase on cancel.
                            if pending.masked() {
                                use zeroize::Zeroize;
                                buf.zeroize();
                            }
                            self.input_reveal = false;
                            self.input_cursor.set(TextCursor::default());
                            self.input = None;
                            self.pending_repair_label = None;
                        }
                        KeyCode::Tab if !ctrl && !alt && pending.masked() => {
                            self.input_reveal = !self.input_reveal;
                        }
                        KeyCode::Enter if !ctrl && !alt => {
                            self.input_reveal = false;
                            self.input_cursor.set(TextCursor::default());
                            self.submit_input();
                        }
                        _ => {
                            let mut cursor = self.input_cursor.get();
                            let outcome = cursor.handle_key(buf, code, modifiers, 512);
                            self.input_cursor.set(cursor);
                            if outcome == widgets::text_input::EditOutcome::LimitReached {
                                hit_limit = true;
                            }
                        }
                    }
                }
                if hit_limit {
                    self.set_error(
                        "input reached the 512-byte limit; extra characters were not added",
                    );
                }
                return;
            }
            TopLayer::Confirm => {
                if self.handle_dialog_scroll_key(top, code, ctrl, alt, true) {
                    return;
                }
                if matches!(self.confirm, Some((_, _, ConfirmAct::Quit))) {
                    match code {
                        KeyCode::Char('y' | 'Y') if !ctrl && !alt => {
                            self.confirm = None;
                            if let Some(e) = &self.enroll {
                                e.stop.store(true, Ordering::Relaxed);
                            }
                            self.close_active_sheets();
                            self.invalidate_v4l2_inspect();
                            self.quit = true;
                        }
                        KeyCode::Char('n' | 'N') | KeyCode::Esc if !ctrl && !alt => {
                            self.confirm = None;
                            self.pending_repair_label = None;
                            self.configured_pair_confirmation = None;
                        }
                        _ => {}
                    }
                    return;
                }
                match code {
                    KeyCode::Char('y') | KeyCode::Char('Y') if !ctrl && !alt => {
                        let Some((_, _, act)) = self.confirm.take() else {
                            return;
                        };
                        let confirmed_repair_label = self.pending_repair_label.take();
                        let confirmed_pair_snap = self.configured_pair_confirmation.take();
                        if Self::is_configured_pair_confirm_act(&act)
                            && confirmed_pair_snap.as_ref().is_some_and(|snap| {
                                self.current_configured_pair_identity() != snap.target
                            })
                        {
                            self.camera_confirmation = None;
                            self.set_error("The daemon's configured camera pair changed or expired while the confirmation was open. Review the target camera and try again.");
                            return;
                        }
                        if matches!(
                            &act,
                            ConfirmAct::Sus(
                                Suspend::SetCameras(..) | Suspend::EnrollAddCamera { .. }
                            )
                        ) && !self
                            .camera_confirmation
                            .as_ref()
                            .is_some_and(|choice| self.camera_choice_current(choice))
                        {
                            self.camera_confirmation = None;
                            self.set_error("Current camera connection could not be confirmed. Select the camera again.");
                            return;
                        }
                        if let ConfirmAct::Sus(Suspend::EnrollAddCamera {
                            profile: Some(name),
                            ..
                        }) = &act
                        {
                            if self.profiles_loaded
                                && !self.profiles.iter().any(|p| p.name == *name)
                            {
                                self.camera_confirmation = None;
                                self.set_error("The face profile list changed before confirmation; choose the camera and profile again.");
                                return;
                            }
                        }
                        self.camera_confirmation = None;
                        let blocks_capture = match &act {
                            ConfirmAct::CameraQualification
                            | ConfirmAct::CameraDiagnostics
                            | ConfirmAct::AuthTest
                            | ConfirmAct::InspectV4l2
                            | ConfirmAct::Sus(
                                Suspend::EnrollAddCamera { .. }
                                | Suspend::CameraTune
                                | Suspend::IrSetup
                                | Suspend::SelfTestLiveness,
                            )
                            | ConfirmAct::ImproveProfile { .. }
                            | ConfirmAct::TestRecognition => true,
                            ConfirmAct::Sus(Suspend::MoreAction(inv)) => inv.uses_camera(),
                            _ => false,
                        };
                        if self.capture_blocked() && blocks_capture {
                            self.set_error(crate::CAPTURE_BLOCKED);
                            return;
                        }
                        match act {
                            ConfirmAct::Quit => {}
                            ConfirmAct::Daemon(req) => {
                                let is_refresh_scan = matches!(
                                    &req,
                                    Request::RefreshScan { .. }
                                        | Request::BackendProfileMutation {
                                            mutation:
                                                irlume_common::BackendProfileMutation::RefreshScan { .. },
                                            ..
                                        }
                                );
                                if is_refresh_scan && self.capture_blocked() {
                                    self.set_error(crate::CAPTURE_BLOCKED);
                                    return;
                                }
                                if let Some(label) = confirmed_repair_label {
                                    self.arm_repair_recheck(label);
                                }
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
                                } else if is_refresh_scan {
                                    self.start_async_observed(
                                        "Refresh Scans",
                                        OpTag::Generic,
                                        req,
                                        map_refresh_scan,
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
                            ConfirmAct::Sus(Suspend::BackendSwitch(target))
                                if self.backend.target(self.now()) != Ok(target) =>
                            {
                                self.log('·', "Backend status changed or expired. Check it before confirming again.");
                            }
                            ConfirmAct::Sus(s) => {
                                if let Some(label) = confirmed_repair_label {
                                    self.suspended_repair_label = Some(label.clone());
                                    self.arm_repair_recheck(label);
                                }
                                self.suspend = Some(s);
                            }
                            ConfirmAct::CameraQualification => {
                                if let Some(label) = confirmed_repair_label {
                                    self.arm_repair_recheck(label);
                                }
                                self.refresh_qualification();
                            }
                            ConfirmAct::InspectV4l2 => {
                                if let Some(label) = confirmed_repair_label {
                                    self.arm_repair_recheck(label);
                                }
                                self.start_v4l2_inspect();
                            }
                            ConfirmAct::ImproveProfile {
                                profile,
                                generation,
                            } => {
                                if generation != self.profile_generation {
                                    self.set_error(
                                        "The face store changed while the confirmation was open. Refresh Faces and try again.",
                                    );
                                } else {
                                    if let Some(label) = confirmed_repair_label {
                                        self.arm_repair_recheck(label);
                                    }
                                    self.start_enroll(Some(profile));
                                }
                            }
                            ConfirmAct::TestRecognition => {
                                if let Some(label) = confirmed_repair_label {
                                    self.arm_repair_recheck(label);
                                }
                                self.test_recognition();
                            }
                            ConfirmAct::CameraDiagnostics => {
                                if let Some(label) = confirmed_repair_label {
                                    self.arm_repair_recheck(label);
                                }
                                self.start_camera_diag_sheet();
                            }
                            ConfirmAct::SupportReport => {
                                if let Some(label) = confirmed_repair_label {
                                    self.arm_repair_recheck(label);
                                }
                                self.start_support_report_sheet();
                            }
                            ConfirmAct::AuthTest => {
                                if let Some(label) = confirmed_repair_label {
                                    self.arm_repair_recheck(label);
                                }
                                self.start_auth_test_sheet();
                            }
                        }
                    }
                    KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc if !ctrl && !alt => {
                        self.confirm = None;
                        self.pending_repair_label = None;
                        self.camera_confirmation = None;
                        self.configured_pair_confirmation = None;
                        self.cancel_parked_enrollment(None);
                    }
                    _ => {} // ignore stray keys
                }
                return;
            }
            TopLayer::SessionMerge => {
                if self.handle_dialog_scroll_key(top, code, ctrl, alt, true) {
                    return;
                }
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
            TopLayer::EnrollMerge => {
                if self.handle_dialog_scroll_key(top, code, ctrl, alt, true) {
                    return;
                }
                match code {
                    KeyCode::Char('y') | KeyCode::Char('Y') if !ctrl && !alt => {
                        if let Some(mc) = self.enroll_merge.take() {
                            self.confirm_enroll_merge(mc);
                        }
                    }
                    KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc if !ctrl && !alt => {
                        if let Some(mc) = self.enroll_merge.take() {
                            self.cancel_enroll_merge(mc);
                        }
                    }
                    _ => {}
                }
                return;
            }
            _ => {}
        }

        // ---- Global shortcuts when no blocking modal is open ---------------
        // Global Ctrl+Q quit shortcut (opens Quit confirmation on top of any
        // dismissible overlay when a background task or support report runs).
        if ctrl && !alt && matches!(code, KeyCode::Char('q' | 'Q')) {
            self.request_quit();
            return;
        }

        // Global Ctrl+K Command Palette toggle (not while Help, F4, History,
        // sheets, enrollment, or an active daemon flow owns the screen).
        if ctrl
            && !alt
            && matches!(code, KeyCode::Char('k' | 'K'))
            && !self.show_help
            && !self.show_live
            && !self.activity_history_open
            && !self.active_sheet_open()
            && !self.daemon_task_running()
            && self.enroll.is_none()
            && !(self.enrollment_result.is_some() && self.enrollment_result_is_exposed())
        {
            if self.confirm.is_none() && self.suspend.is_none() {
                self.cancel_parked_enrollment(Some(
                    "paused enrollment cancelled: opened Command Palette",
                ));
            }
            self.more_actions = None;
            self.sections = None;
            self.page_context_menu = None;
            self.toggle_command_palette();
            if let Some(pal) = &self.palette {
                self.palette_cursor.set(TextCursor::end_of(&pal.query));
            }
            return;
        }

        // ---- Non-blocking overlay tier (sole input owner while open) -------
        match top {
            TopLayer::Sections => {
                if let Some(selected) = self.sections {
                    match code {
                        KeyCode::Esc | KeyCode::F(3) => self.sections = None,
                        KeyCode::Up => self.sections = Some(selected.saturating_sub(1)),
                        KeyCode::Down => {
                            self.sections =
                                Some((selected + 1).min(self.visible.len().saturating_sub(1)))
                        }
                        KeyCode::Home => self.sections = Some(0),
                        KeyCode::End => self.sections = Some(self.visible.len().saturating_sub(1)),
                        KeyCode::Enter | KeyCode::Char(' ') => {
                            self.sections = None;
                            if let Some(&screen) = self.visible.get(selected) {
                                self.enter_screen(screen);
                            }
                        }
                        _ => {}
                    }
                }
                return;
            }
            TopLayer::Help => {
                if self.handle_dialog_scroll_key(top, code, ctrl, alt, true) {
                    return;
                }
                if !ctrl && !alt {
                    match code {
                        KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q') => {
                            self.show_help = false;
                            self.help_scroll.set(0);
                            self.clear_dialog_scroll_layer();
                        }
                        KeyCode::Char('M') => {
                            self.toggle_mouse();
                        }
                        _ => {}
                    }
                }
                return;
            }
            TopLayer::LiveOverlay => {
                if self.handle_dialog_scroll_key(top, code, ctrl, alt, true) {
                    return;
                }
                if !ctrl && !alt && matches!(code, KeyCode::Esc | KeyCode::F(4)) {
                    self.show_live = false;
                    self.clear_dialog_scroll_layer();
                }
                return;
            }
            TopLayer::MoreActions => {
                if let Some((query, selected)) = self.more_actions.as_mut() {
                    let matches_len = actions::matching(query).len();
                    let page_step = self.more_actions_page_h.get().max(1);
                    let mut cursor = self.more_actions_cursor.get();
                    match code {
                        KeyCode::Esc | KeyCode::F(2) if !ctrl && !alt => {
                            self.more_actions = None;
                            self.more_actions_scroll.set(0);
                            self.more_actions_desc_scroll.set(0);
                            return;
                        }
                        KeyCode::Up if alt && !ctrl => {
                            let cur = self.more_actions_desc_scroll.get();
                            self.more_actions_desc_scroll.set(cur.saturating_sub(1));
                            return;
                        }
                        KeyCode::Down if alt && !ctrl => {
                            let cur = self.more_actions_desc_scroll.get();
                            let max = self.more_actions_desc_max.get();
                            self.more_actions_desc_scroll
                                .set(cur.saturating_add(1).min(max));
                            return;
                        }
                        KeyCode::Up if !ctrl && !alt => {
                            *selected = selected.saturating_sub(1);
                            self.more_actions_desc_scroll.set(0);
                            return;
                        }
                        KeyCode::Down if !ctrl && !alt => {
                            *selected = (*selected + 1).min(matches_len.saturating_sub(1));
                            self.more_actions_desc_scroll.set(0);
                            return;
                        }
                        KeyCode::PageUp if !ctrl && !alt => {
                            *selected = selected.saturating_sub(page_step);
                            self.more_actions_desc_scroll.set(0);
                            return;
                        }
                        KeyCode::PageDown if !ctrl && !alt => {
                            *selected = selected
                                .saturating_add(page_step)
                                .min(matches_len.saturating_sub(1));
                            self.more_actions_desc_scroll.set(0);
                            return;
                        }
                        KeyCode::Home
                            if !ctrl
                                && !alt
                                && (query.is_empty() || cursor.byte_pos(query) == 0) =>
                        {
                            *selected = 0;
                            self.more_actions_desc_scroll.set(0);
                            return;
                        }
                        KeyCode::End
                            if !ctrl
                                && !alt
                                && (query.is_empty() || cursor.byte_pos(query) == query.len()) =>
                        {
                            *selected = matches_len.saturating_sub(1);
                            self.more_actions_desc_scroll.set(0);
                            return;
                        }
                        KeyCode::Enter if !ctrl && !alt => {
                            let chosen = actions::matching(query).get(*selected).copied();
                            if let Some(action) = chosen {
                                self.more_actions = None;
                                self.more_actions_scroll.set(0);
                                self.more_actions_desc_scroll.set(0);
                                self.prepare_action(actions::Invocation {
                                    action,
                                    values: Vec::new(),
                                });
                            }
                            return;
                        }
                        _ => {
                            let outcome = cursor.handle_key(query, code, modifiers, 128);
                            self.more_actions_cursor.set(cursor);
                            if outcome == widgets::text_input::EditOutcome::Changed {
                                *selected = 0;
                                self.more_actions_scroll.set(0);
                                self.more_actions_desc_scroll.set(0);
                            }
                        }
                    }
                }
                return;
            }
            TopLayer::Palette => {
                self.handle_palette_key(code, modifiers);
                return;
            }
            TopLayer::ContextMenu => {
                match code {
                    KeyCode::Esc => self.context_menu = None,
                    KeyCode::Up | KeyCode::Char('k') => {
                        if let Some(menu) = self.context_menu.as_mut() {
                            menu.selected = menu.selected.saturating_sub(1);
                        }
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if let Some(menu) = self.context_menu.as_mut() {
                            let max_idx = Self::context_menu_item_count(menu.key).saturating_sub(1);
                            menu.selected = (menu.selected + 1).min(max_idx);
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
            TopLayer::PageContextMenu => {
                let count = self.page_context_menu.as_ref().map_or(0, |m| m.items.len());
                match code {
                    KeyCode::Esc => self.page_context_menu = None,
                    KeyCode::Up | KeyCode::Char('k') => {
                        if let Some(menu) = self.page_context_menu.as_mut() {
                            menu.selected = menu.selected.saturating_sub(1);
                        }
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if let Some(menu) = self.page_context_menu.as_mut() {
                            menu.selected = (menu.selected + 1).min(count.saturating_sub(1));
                        }
                    }
                    KeyCode::Enter | KeyCode::Char(' ') => {
                        if let Some(selected) = self.page_context_menu.as_ref().map(|m| m.selected)
                        {
                            self.execute_page_context_menu_item(selected);
                        }
                    }
                    _ => {}
                }
                return;
            }
            TopLayer::DoctorSheet => {
                self.handle_doctor_sheet_key(code, modifiers);
                return;
            }
            TopLayer::CameraDiagSheet => {
                if !ctrl && !alt {
                    self.handle_camera_diag_sheet_key(code);
                }
                return;
            }
            TopLayer::SupportReportSheet => {
                if !ctrl && !alt {
                    self.handle_support_report_sheet_key(code);
                }
                return;
            }
            TopLayer::LogsDrawer => {
                self.handle_logs_drawer_key(code, modifiers);
                return;
            }
            TopLayer::AuthTestSheet => {
                if !ctrl && !alt {
                    self.handle_auth_test_sheet_key(code);
                }
                return;
            }
            TopLayer::ActivityHistory => {
                if code == KeyCode::F(4) && !ctrl && !alt {
                    if self.confirm.is_none() && self.suspend.is_none() {
                        self.cancel_parked_enrollment(Some(
                            "paused enrollment cancelled: opened live status details",
                        ));
                    }
                    self.show_live = true;
                    return;
                }
                if ctrl && !alt && matches!(code, KeyCode::Char('l' | 'L')) {
                    self.activity_history_open = false;
                    return;
                }
                match code {
                    KeyCode::Esc | KeyCode::Char('L') if !ctrl && !alt => {
                        self.activity_history_open = false;
                    }
                    key if !ctrl && !alt => self.activity.scroll(key),
                    _ => {}
                }
                return;
            }
            TopLayer::Page
            | TopLayer::Error
            | TopLayer::Input
            | TopLayer::Confirm
            | TopLayer::SessionMerge
            | TopLayer::EnrollMerge => {}
        }

        // ---- Page tier -----------------------------------------------------
        if matches!(code, KeyCode::Enter | KeyCode::Esc)
            && !ctrl
            && !alt
            && self.enrollment_result_is_exposed()
            && self.enrollment_result.take().is_some()
        {
            return;
        }
        if code == KeyCode::F(4) && !ctrl && !alt {
            if self.confirm.is_none() && self.suspend.is_none() {
                self.cancel_parked_enrollment(Some(
                    "paused enrollment cancelled: opened live status details",
                ));
            }
            self.show_live = true;
            return;
        }
        // Keyboard scrolling for wide master-detail InspectorPane (`Alt+Up`/`Alt+Down`).
        // Start from the clamped rendered offset and keep `inspector_view`
        // in sync so consecutive key/wheel events before redraw accumulate.
        if alt && !ctrl && matches!(code, KeyCode::Up | KeyCode::Down) {
            let (screen, bounds, scroll, max) = self.inspector_view.get();
            if screen == self.screen && max > 0 {
                let next = if code == KeyCode::Up {
                    scroll.saturating_sub(1)
                } else {
                    scroll.saturating_add(1).min(max)
                };
                self.inspector_scroll = next;
                self.inspector_view.set((screen, bounds, next, max));
                return;
            }
        }
        // Explicit page focus owns page reading. Without it, keep Activity's
        // established PgUp/PgDn contract, including during a running operation.
        if self.focused_action().is_some()
            && self.op.is_none()
            && self.enroll.is_none()
            && !self.filter_bar_editing()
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
        // Activity history scroll works on the page even mid-enroll and mid-op,
        // when lines stream fastest, as long as an inline filter isn't editing.
        if !self.filter_bar_editing() {
            if ctrl && !alt && matches!(code, KeyCode::Char('l' | 'L')) {
                if self.confirm.is_none() && self.suspend.is_none() {
                    self.cancel_parked_enrollment(Some(
                        "paused enrollment cancelled: opened activity history",
                    ));
                }
                self.activity_history_open = true;
                self.activity.follow();
                return;
            }
            if !ctrl && !alt {
                match code {
                    KeyCode::Char('L') => {
                        if self.confirm.is_none() && self.suspend.is_none() {
                            self.cancel_parked_enrollment(Some(
                                "paused enrollment cancelled: opened activity history",
                            ));
                        }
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
        }
        // Guided enroll: Esc cancels immediately; q asks for quit confirmation.
        if let Some(e) = &self.enroll {
            if matches!(code, KeyCode::Esc) && !ctrl && !alt {
                e.stop.store(true, Ordering::Relaxed);
                self.enrollment_result = Some(e.result_view("Cancellation requested"));
                self.enroll = None;
                self.log(
                    '·',
                    "enrollment cancellation requested; refreshing saved profiles",
                );
                self.refresh_profiles();
            } else if matches!(code, KeyCode::Char('q')) && !ctrl && !alt {
                self.request_quit();
            }
            return;
        }
        if self.daemon_task_running() {
            // An op (Identify / IR self-test / V4L2 inspect) otherwise eats every
            // key until the worker returns, up to the daemon budget. Keep a quit
            // escape hatch behind confirmation so a stalled probe can never trap
            // the user while clarifying that the daemon task keeps running.
            if code == KeyCode::Char('q') && !ctrl && !alt {
                self.request_quit();
            } else if code == KeyCode::Esc && !ctrl && !alt {
                self.log('·', "a task is running; q quits, other keys wait for it");
            }
            return;
        }
        // Explicit input state while an enrollment result occupies the Faces
        // content pane: dismissal (Enter/Esc), Activity/history (L/A/PgUp/PgDn),
        // F4, and Ctrl+Q were already handled above; allow navigation, section
        // switching, view/mouse toggles, help, and quit while suppressing all
        // underlying Faces page actions (such as `a` starting another capture).
        if self.enrollment_result.is_some() && self.enrollment_result_is_exposed() {
            if alt && !ctrl {
                match code {
                    KeyCode::Left => self.navigate_back(),
                    KeyCode::Right => self.navigate_forward(),
                    _ => {}
                }
                return;
            }
            if ctrl {
                return;
            }
            if shift && code == KeyCode::Tab {
                self.step(-1);
                return;
            }
            match code {
                KeyCode::Char('q') => self.request_quit(),
                KeyCode::Char('h') if self.visible.contains(&SC_WELCOME) => self.go_home(),
                KeyCode::Tab | KeyCode::Right => self.step(1),
                KeyCode::BackTab | KeyCode::Left => self.step(-1),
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
                KeyCode::F(3) => {
                    self.sections = Some(
                        self.visible
                            .iter()
                            .position(|&s| s == self.screen)
                            .unwrap_or(0),
                    );
                }
                KeyCode::Char('?') => self.show_help = true,
                KeyCode::Char('M') => self.toggle_mouse(),
                KeyCode::Char('v') => self.set_advanced(!self.advanced, true),
                KeyCode::Home => self.act_scroll = self.act_max(),
                KeyCode::End => self.act_scroll = 0,
                _ => {}
            }
            return;
        }
        // Active inline `/` / `Ctrl+F` filter bar editing mode: typing edits
        // the filter query, Up/Down move through filtered matches live, Enter
        // exits typing while keeping the filter active, Esc clears and closes.
        if self.filter_bar_editing() {
            match code {
                KeyCode::Esc if !ctrl && !alt => {
                    self.clear_filter_bar();
                    return;
                }
                KeyCode::Enter if !ctrl && !alt => {
                    if let Some(fb) = self.filter_bar.as_mut() {
                        if fb.input.is_empty() {
                            self.filter_bar = None;
                            self.settings_filter_anchor = None;
                        } else {
                            fb.editing = false;
                        }
                    }
                    return;
                }
                KeyCode::Up if !ctrl && !alt => {
                    self.move_sel(-1);
                    return;
                }
                KeyCode::Down if !ctrl && !alt => {
                    self.move_sel(1);
                    return;
                }
                _ => {
                    let prev_setting = self.selected_setting_row_id();
                    let changed = if let Some(fb) = self.filter_bar.as_mut() {
                        fb.input.handle_key(code, modifiers)
                            == widgets::text_input::EditOutcome::Changed
                    } else {
                        false
                    };
                    if changed {
                        if matches!(self.screen, SC_SETTINGS | SC_CAMERA_CONTROLS) {
                            self.restore_setting_selection(prev_setting, false);
                        } else {
                            self.clamp_selection_to_filter();
                        }
                    }
                    return;
                }
            }
        }

        // Modifier-aware desktop shortcuts when no modal/editor owns keys.
        if ctrl && !alt {
            match code {
                KeyCode::Char('f' | 'F') => self.open_filter_bar(),
                KeyCode::Char('r' | 'R') => self.on_action(KeyCode::Char('r')),
                _ => {}
            }
            return;
        }
        if alt && !ctrl {
            match code {
                KeyCode::Left => self.navigate_back(),
                KeyCode::Right => self.navigate_forward(),
                KeyCode::Enter => self.open_context_menu_for_selection(),
                _ => {}
            }
            return;
        }
        if (shift && code == KeyCode::F(10)) || (!ctrl && !alt && code == KeyCode::Menu) {
            self.open_context_menu_for_selection();
            return;
        }
        if shift && code == KeyCode::Tab {
            self.step(-1);
            return;
        }

        match code {
            // 'q' is the ONLY plain global quit. Esc deliberately does not quit:
            // users press it reflexively to "back out", and at 0.11.0rc1 it
            // silently exited the whole TUI (verified on two hosts). Esc with
            // nothing to close lands on Overview instead — a harmless "back".
            KeyCode::Char('q') => self.request_quit(),
            // Clear an active inline filter bar before closing inline panels or going home.
            KeyCode::Esc
                if self
                    .filter_bar
                    .as_ref()
                    .is_some_and(|fb| fb.screen == self.screen) =>
            {
                self.clear_filter_bar();
            }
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
                self.inspector_scroll = 0;
            }
            KeyCode::Esc if self.screen == SC_SETTINGS && self.settings_details_expanded => {
                self.settings_details_expanded = false;
                self.inspector_scroll = 0;
            }
            KeyCode::Esc => self.go_home(),
            KeyCode::Char('/') => {
                if self.confirm.is_none() && self.suspend.is_none() {
                    self.cancel_parked_enrollment(Some(
                        "paused enrollment cancelled: started filtering",
                    ));
                }
                self.open_filter_bar();
            }
            KeyCode::Char('?') => {
                if self.confirm.is_none() && self.suspend.is_none() {
                    self.cancel_parked_enrollment(Some("paused enrollment cancelled: opened help"));
                }
                self.show_help = true;
            }
            KeyCode::F(2) => {
                if self.confirm.is_none() && self.suspend.is_none() {
                    self.cancel_parked_enrollment(Some(
                        "paused enrollment cancelled: opened More Actions",
                    ));
                }
                self.more_actions = Some((String::new(), 0));
                self.more_actions_cursor.set(TextCursor::default());
                self.more_actions_scroll.set(0);
            }
            KeyCode::F(3) => {
                if self.confirm.is_none() && self.suspend.is_none() {
                    self.cancel_parked_enrollment(Some(
                        "paused enrollment cancelled: opened section chooser",
                    ));
                }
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
                    if matches!(
                        target,
                        SC_PROFILES | SC_KEYRING | SC_RECOVERY | SC_FINGERPRINT
                    ) && !self.launch_prereqs_observed(target)
                    {
                        self.launch_destination = Some((self.screen, target));
                        self.log(
                            '·',
                            format!(
                                "Checking hardware availability for {}…",
                                self.screen_title(target)
                            ),
                        );
                    } else {
                        self.enter_screen(target);
                    }
                } else if matches!(
                    target,
                    SC_PROFILES | SC_KEYRING | SC_RECOVERY | SC_FINGERPRINT
                ) && !self.launch_prereqs_observed(target)
                    && (self.advanced || !Self::is_advanced_only_screen(target))
                {
                    self.launch_destination = Some((self.screen, target));
                    self.log(
                        '·',
                        format!(
                            "Checking hardware availability for {}…",
                            self.screen_title(target)
                        ),
                    );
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
                    // Restore focus only if the dispatched key kept us on the
                    // same screen.
                    let origin_screen = self.screen;
                    let focus = self.action_focus.take();
                    self.on_key(key);
                    if self.screen == origin_screen {
                        self.action_focus = focus;
                    }
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            // Activity jump-to-oldest/newest (PgUp/PgDn are handled at the top
            // of on_key so they also work mid-op and mid-enroll).
            KeyCode::Home => self.act_scroll = self.act_max(),
            KeyCode::End => self.act_scroll = 0,
            _ => {
                if code != KeyCode::Char('r') && self.confirm.is_none() && self.suspend.is_none() {
                    self.cancel_parked_enrollment(Some(
                        "paused enrollment cancelled: started another interaction",
                    ));
                }
                self.on_action(code);
                if self.input.is_some() {
                    self.input_profile_generation = self.profile_generation;
                    if let Some((_, buf, _)) = &self.input {
                        self.input_cursor.set(TextCursor::end_of(buf));
                    }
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
    /// per-screen refresh the step-walk did. Records back-history for `Alt+Left`.
    pub(super) fn enter_screen(&mut self, screen: usize) {
        self.enter_screen_impl(screen, true);
    }

    fn enter_screen_impl(&mut self, screen: usize, record_history: bool) {
        if Self::is_advanced_only_screen(screen) && !self.advanced {
            self.enable_session_advanced();
        }
        if record_history && self.screen != screen {
            if self.nav_back.last().copied() != Some(self.screen) {
                self.nav_back.push(self.screen);
                if self.nav_back.len() > NAV_HISTORY_MAX {
                    self.nav_back.remove(0);
                }
            }
            self.nav_forward.clear();
        }
        self.cancel_parked_enrollment(Some("paused enrollment cancelled: moved to another page"));
        self.enrollment_result = None;
        self.action_focus = None;
        self.action_reveal.set(false);
        self.context_menu = None;
        self.page_context_menu = None;
        self.palette = None;
        self.close_active_sheets();
        self.filter_bar = None;
        self.filter_bar_scroll.set(0);
        self.settings_filter_anchor = None;
        self.cancel_active_drag();
        self.inspector_scroll = 0;
        self.camera_refresh_requested = false;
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
            self.settings_reveal.set(true);
        }
        if self.screen == SC_CAMERA_CONTROLS {
            self.refresh_settings();
        }
        if self.screen == SC_PAM {
            self.refresh_pam_plan();
        }
        if self.screen == SC_REPAIR {
            self.repair_reveal.set(true);
        }
    }

    /// Navigate backward in screen history (`Alt+Left`), skipping hidden screens.
    pub(super) fn navigate_back(&mut self) {
        while let Some(target) = self.nav_back.pop() {
            if target != self.screen && self.visible.contains(&target) {
                let current = self.screen;
                if self.nav_forward.last().copied() != Some(current) {
                    self.nav_forward.push(current);
                    if self.nav_forward.len() > NAV_HISTORY_MAX {
                        self.nav_forward.remove(0);
                    }
                }
                self.enter_screen_impl(target, false);
                return;
            }
        }
    }

    /// Navigate forward in screen history (`Alt+Right`), skipping hidden screens.
    pub(super) fn navigate_forward(&mut self) {
        while let Some(target) = self.nav_forward.pop() {
            if target != self.screen && self.visible.contains(&target) {
                let current = self.screen;
                if self.nav_back.last().copied() != Some(current) {
                    self.nav_back.push(current);
                    if self.nav_back.len() > NAV_HISTORY_MAX {
                        self.nav_back.remove(0);
                    }
                }
                self.enter_screen_impl(target, false);
                return;
            }
        }
    }

    /// True for screens that support the inline `/` / `Ctrl+F` filter bar.
    pub(super) fn is_filterable_screen(screen: usize) -> bool {
        matches!(
            screen,
            SC_REPAIR | SC_CAMERAS | SC_PROFILES | SC_CAMERA_CONTROLS | SC_SETTINGS
        )
    }

    /// True while keystrokes are actively editing the inline `/` filter bar.
    pub(super) fn filter_bar_editing(&self) -> bool {
        self.filter_bar
            .as_ref()
            .is_some_and(|fb| fb.screen == self.screen && fb.editing)
    }

    /// Active non-empty inline filter query for the current screen.
    pub(super) fn active_filter_query(&self) -> Option<&str> {
        self.filter_bar
            .as_ref()
            .filter(|fb| fb.screen == self.screen && !fb.input.is_empty())
            .map(|fb| fb.input.value())
    }

    /// Case-insensitive multi-word substring match shared by inline filters.
    pub(super) fn filter_matches(query: &str, haystack: &str) -> bool {
        let lower = haystack.to_lowercase();
        query
            .split_whitespace()
            .all(|word| lower.contains(&word.to_lowercase()))
    }

    /// Open or focus the inline `/` / `Ctrl+F` filter bar on supported screens.
    pub(super) fn open_filter_bar(&mut self) {
        if self.confirm.is_none() && self.suspend.is_none() {
            self.cancel_parked_enrollment(Some("paused enrollment cancelled: started filtering"));
        }
        if !Self::is_filterable_screen(self.screen) {
            self.log(
                '·',
                "filter (/) is available on Diagnostics, Cameras, Faces, Camera Controls, and Preferences",
            );
            return;
        }
        self.action_focus = None;
        if let Some(fb) = self.filter_bar.as_mut() {
            if fb.screen == self.screen {
                fb.editing = true;
                return;
            }
        }
        self.filter_bar = Some(FilterBarState {
            screen: self.screen,
            editing: true,
            input: TextInput::new(),
        });
        self.filter_bar_scroll.set(0);
    }

    /// Clear and dismiss the inline filter bar, restoring selection from an
    /// empty-filter sentinel back to the first row when items exist.
    pub(super) fn clear_filter_bar(&mut self) {
        let prev_setting = self.selected_setting_row_id();
        if let Some(mut fb) = self.filter_bar.take() {
            fb.input.clear();
        }
        self.filter_bar_scroll.set(0);
        match self.screen {
            SC_REPAIR => {
                self.clamp_selection_to_filter();
            }
            SC_CAMERAS if self.cam_sel >= self.pairs.len() && !self.pairs.is_empty() => {
                self.cam_sel = 0;
            }
            SC_PROFILES => {
                let len = self.rows().len();
                if self.sel >= len && len > 0 {
                    self.sel = 0;
                }
            }
            SC_SETTINGS | SC_CAMERA_CONTROLS => {
                self.restore_setting_selection(prev_setting, true);
            }
            _ => {}
        }
    }

    /// Matching underlying indices into `self.repair` under the active category
    /// tab (`self.repair_tab`) and any inline `/` / `Ctrl+F` filter query.
    pub(super) fn filtered_repair_indices(&self) -> Vec<usize> {
        let query = self
            .active_filter_query()
            .filter(|_| self.screen == SC_REPAIR);
        self.repair
            .iter()
            .enumerate()
            .filter(|(_, check)| {
                self.repair_tab.matches(self.effective_check_sev(check))
                    && query.is_none_or(|q| {
                        Self::filter_matches(q, &format!("{} {}", check.label, check.detail))
                    })
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Number of selectable rows on Login & Apps (`SC_PAM`): one per installed
    /// PAM surface plus one collapsible disclosure row when uninstalled
    /// surfaces exist.
    pub(super) fn pam_selectable_row_count(&self) -> usize {
        let installed = self
            .pam_cache
            .rows
            .iter()
            .filter(|(_, present, _)| *present)
            .count();
        let has_uninstalled = self.pam_cache.rows.iter().any(|(_, present, _)| !*present);
        installed + usize::from(has_uninstalled)
    }

    /// Matching underlying indices into `self.pairs` under the active filter.
    pub(super) fn filtered_camera_indices(&self) -> Vec<usize> {
        let Some(query) = self
            .active_filter_query()
            .filter(|_| self.screen == SC_CAMERAS)
        else {
            return (0..self.pairs.len()).collect();
        };
        self.pairs
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                let role = self.camera_role(p).label();
                let hay = format!("{} {} {} {role}", camera_row_name(p), p.rgb, p.ir);
                Self::filter_matches(query, &hay)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Matching underlying indices into `self.rows()` on Faces under the active filter.
    pub(super) fn filtered_face_row_indices(&self) -> Vec<usize> {
        let rows = self.rows();
        let Some(query) = self
            .active_filter_query()
            .filter(|_| self.screen == SC_PROFILES)
        else {
            return (0..rows.len()).collect();
        };
        rows.iter()
            .enumerate()
            .filter(|(_, &row)| {
                let hay = match row {
                    Row::Profile(pi) => self.profiles[pi].name.clone(),
                    Row::PrimaryCamera(pi) => {
                        format!("{} primary camera", self.profiles[pi].name)
                    }
                    Row::Scan(pi, si) => {
                        format!("{} {}", self.profiles[pi].name, self.profiles[pi].scans[si])
                    }
                    Row::AddedCamera(gi, gpi) => format!(
                        "added camera #{} {}",
                        gi + 1,
                        self.camera_groups[gi].profiles[gpi].profile
                    ),
                };
                Self::filter_matches(query, &hay)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    /// `(shown, total)` item counts for the inline filter bar badge.
    pub(super) fn filter_match_counts(&self) -> (usize, usize) {
        match self.screen {
            SC_REPAIR => (self.filtered_repair_indices().len(), self.repair.len()),
            SC_CAMERAS => {
                if !self.has_usable_camera_pairs() {
                    if let Some(inv) = self
                        .current_inventory()
                        .filter(|i| !i.candidates.is_empty())
                    {
                        (
                            self.filtered_camera_candidate_labels().len(),
                            inv.candidates.len(),
                        )
                    } else {
                        (0, 0)
                    }
                } else {
                    (self.filtered_camera_indices().len(), self.pairs.len())
                }
            }
            SC_PROFILES => (self.filtered_face_row_indices().len(), self.rows().len()),
            SC_CAMERA_CONTROLS => {
                let shown = self.camera_controls_row_count();
                let total = irlume_common::settings::ALL_SETTINGS
                    .iter()
                    .filter(|def| {
                        def.section() == irlume_common::settings::SettingSection::Camera
                            && self.cam_ctrl_tab.matches(def.category)
                    })
                    .count()
                    + self.settings_snapshot.as_ref().map_or(0, |snap| {
                        snap.settings
                            .iter()
                            .filter(|obs| {
                                obs.section == irlume_common::settings::SettingSection::Camera
                                    && obs.setting_key().is_none()
                                    && (self.cam_ctrl_tab == CameraControlsTab::All
                                        || self.cam_ctrl_tab.matches(obs.category))
                            })
                            .count()
                    });
                (shown, total)
            }
            SC_SETTINGS => {
                let shown = self.settings_section_row_count();
                let total = irlume_common::settings::ALL_SETTINGS
                    .iter()
                    .filter(|def| {
                        def.section() == irlume_common::settings::SettingSection::Settings
                            && self.settings_tab.matches(def.category)
                    })
                    .count()
                    + self.settings_snapshot.as_ref().map_or(0, |snap| {
                        snap.settings
                            .iter()
                            .filter(|obs| {
                                obs.section == irlume_common::settings::SettingSection::Settings
                                    && obs.setting_key().is_none()
                                    && (self.settings_tab == SettingsControlsTab::All
                                        || self.settings_tab.matches(obs.category))
                            })
                            .count()
                    });
                (shown, total)
            }
            _ => (0, 0),
        }
    }

    /// Step one position through filtered `visible` indices without wrapping
    /// (used by mouse wheel scrolling). Returns `None` when `visible` is empty.
    fn step_in_visible(visible: &[usize], current: usize, direction: i32) -> Option<usize> {
        if visible.is_empty() {
            return None;
        }
        let pos = visible.iter().position(|&idx| idx == current);
        let next = match pos {
            Some(p) if direction < 0 => p.saturating_sub(1),
            Some(p) => p.saturating_add(1).min(visible.len().saturating_sub(1)),
            None if direction < 0 => visible.len().saturating_sub(1),
            None => 0,
        };
        Some(visible[next])
    }

    /// Keep the active selection pointing to a visible row after the inline
    /// filter query or backing list changes, parking at the unselected sentinel
    /// when zero rows match so hidden rows can never be targeted.
    pub(super) fn clamp_selection_to_filter(&mut self) {
        match self.screen {
            SC_REPAIR => {
                let visible = self.filtered_repair_indices();
                if !visible.contains(&self.repair_sel) {
                    let new_sel = visible.first().copied().unwrap_or(self.repair.len());
                    if self.repair_sel != new_sel {
                        self.repair_sel = new_sel;
                        self.repair_reveal.set(true);
                    }
                }
            }
            SC_CAMERAS => {
                let visible = self.filtered_camera_indices();
                if !visible.contains(&self.cam_sel) {
                    self.cam_sel = visible.first().copied().unwrap_or(self.pairs.len());
                }
            }
            SC_PROFILES => {
                let visible = self.filtered_face_row_indices();
                if !visible.contains(&self.sel) {
                    self.sel = visible
                        .first()
                        .copied()
                        .unwrap_or_else(|| self.rows().len());
                }
            }
            SC_CAMERA_CONTROLS => {
                let len = self.camera_controls_row_count();
                self.cam_ctrl_sel = if len == 0 {
                    0
                } else {
                    self.cam_ctrl_sel.min(len.saturating_sub(1))
                };
                self.cam_ctrl_scroll.set(0);
                self.inspector_scroll = 0;
            }
            SC_SETTINGS => {
                let len = self.settings_section_row_count();
                self.settings_sel = if len == 0 {
                    0
                } else {
                    self.settings_sel.min(len.saturating_sub(1))
                };
                self.settings_reveal.set(true);
                self.inspector_scroll = 0;
            }
            _ => {}
        }
    }

    /// Move the current page's selection; pages without a selectable list
    /// are left alone (the Faces selection is not theirs to move).
    pub(super) fn move_sel(&mut self, d: i32) {
        if self.scroll_camera_candidates_by(d) {
            return;
        }
        if self.screen == SC_REPAIR {
            // Bring the newly selected check, and what it has open, into view.
            self.repair_reveal.set(true);
        } else if self.screen == SC_SETTINGS {
            self.settings_reveal.set(true);
        } else if self.screen == SC_PAM {
            self.pam_reveal.set(true);
        }
        // When an inline filter (or Diagnostics category tab) is active on
        // Diagnostics, Cameras, or Faces, step through the visible filtered
        // underlying indices directly.
        if (self.screen == SC_REPAIR && self.repair_tab != DiagnosticsTab::All)
            || (self.active_filter_query().is_some()
                && matches!(self.screen, SC_REPAIR | SC_CAMERAS | SC_PROFILES))
        {
            let visible = match self.screen {
                SC_REPAIR => self.filtered_repair_indices(),
                SC_CAMERAS => self.filtered_camera_indices(),
                _ => self.filtered_face_row_indices(),
            };
            if visible.is_empty() {
                return;
            }
            let cur = match self.screen {
                SC_REPAIR => &mut self.repair_sel,
                SC_CAMERAS => &mut self.cam_sel,
                _ => &mut self.sel,
            };
            let n = visible.len() as i32;
            let pos = visible.iter().position(|&idx| idx == *cur);
            let next_pos = match pos {
                Some(p) => (((p as i32 + d) % n + n) % n) as usize,
                None if d < 0 => visible.len().saturating_sub(1),
                None => 0,
            };
            *cur = visible[next_pos];
            self.inspector_scroll = 0;
            return;
        }
        let len = match self.screen {
            SC_REPAIR => self.repair.len(),
            SC_CAMERAS => self.pairs.len(),
            SC_CAMERA_CONTROLS => self.camera_controls_row_count(),
            SC_SETTINGS => self.settings_section_row_count(),
            SC_WELCOME => self.hub_rows().len(),
            SC_PROFILES => self.rows().len(),
            SC_PAM => self.pam_selectable_row_count(),
            _ => return,
        };
        let n = len.max(1) as i32;
        let cur = match self.screen {
            SC_REPAIR => &mut self.repair_sel,
            SC_CAMERAS => &mut self.cam_sel,
            SC_CAMERA_CONTROLS => &mut self.cam_ctrl_sel,
            SC_SETTINGS => &mut self.settings_sel,
            SC_WELCOME => &mut self.hub_sel,
            SC_PAM => &mut self.pam_sel,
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
        if matches!(self.screen, SC_CAMERA_CONTROLS | SC_SETTINGS) {
            self.settings_filter_anchor = None;
        }
        self.inspector_scroll = 0;
    }

    /// Why a fixed-digit section is absent from the sidebar, in the terms
    /// of `compute_visible`: a capability this machine lacks (no toggle
    /// brings it back), or the technical view being off (v does).
    pub(super) fn hidden_section_reason(&self, target: usize) -> String {
        let rgb = self.caps.rgb || self.reported_caps.rgb;
        let ir = self.caps.ir_pair || self.reported_caps.ir_pair;
        match target {
            SC_PROFILES => "no camera was found and no saved face profiles are loaded (use F2 -> profiles to list or delete existing enrollments)".into(),
            SC_RECOVERY if !rgb => "no camera was found and no encrypted recovery state is loaded (use F2 -> recovery to manage existing backups)".into(),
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
    /// Pages without a selectable list (wallet, recovery, fingerprint)
    /// are left alone: the Faces selection is not theirs to move.
    pub(super) fn move_sel_to_end(&mut self, last: bool) {
        if self.scroll_camera_candidates_to_end(last) {
            return;
        }
        if self.screen == SC_REPAIR {
            // Bring the newly selected check, and what it has open, into view.
            self.repair_reveal.set(true);
        } else if self.screen == SC_SETTINGS {
            self.settings_reveal.set(true);
        } else if self.screen == SC_PAM {
            self.pam_reveal.set(true);
        }
        if (self.screen == SC_REPAIR && self.repair_tab != DiagnosticsTab::All)
            || (self.active_filter_query().is_some()
                && matches!(self.screen, SC_REPAIR | SC_CAMERAS | SC_PROFILES))
        {
            let visible = match self.screen {
                SC_REPAIR => self.filtered_repair_indices(),
                SC_CAMERAS => self.filtered_camera_indices(),
                _ => self.filtered_face_row_indices(),
            };
            let target = if last {
                visible.last()
            } else {
                visible.first()
            }
            .copied();
            if let Some(target) = target {
                match self.screen {
                    SC_REPAIR => self.repair_sel = target,
                    SC_CAMERAS => self.cam_sel = target,
                    _ => self.sel = target,
                }
                self.inspector_scroll = 0;
            }
            return;
        }
        let len = match self.screen {
            SC_REPAIR => self.repair.len(),
            SC_CAMERAS => self.pairs.len(),
            SC_CAMERA_CONTROLS => self.camera_controls_row_count(),
            SC_SETTINGS => self.settings_section_row_count(),
            SC_WELCOME => self.hub_rows().len(),
            SC_PROFILES => self.rows().len(),
            SC_PAM => self.pam_selectable_row_count(),
            _ => return,
        };
        let cur = match self.screen {
            SC_REPAIR => &mut self.repair_sel,
            SC_CAMERAS => &mut self.cam_sel,
            SC_CAMERA_CONTROLS => &mut self.cam_ctrl_sel,
            SC_SETTINGS => &mut self.settings_sel,
            SC_WELCOME => &mut self.hub_sel,
            SC_PAM => &mut self.pam_sel,
            _ => &mut self.sel,
        };
        *cur = if last { len.saturating_sub(1) } else { 0 };
        if matches!(self.screen, SC_CAMERA_CONTROLS | SC_SETTINGS) {
            self.settings_filter_anchor = None;
        }
        self.inspector_scroll = 0;
    }

    pub(super) fn on_action(&mut self, code: KeyCode) {
        if self.capture_blocked()
            && matches!(
                (self.screen, code),
                (_, KeyCode::Char('i'))
                    | (SC_CAMERAS, KeyCode::Char('c' | 't' | 's' | 'a' | 'd'))
                    | (SC_REPAIR, KeyCode::Char('l'))
                    | (SC_WELCOME | SC_PROFILES, KeyCode::Char('e'))
                    | (SC_PROFILES, KeyCode::Char('a' | 'R' | 't'))
            )
        {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        match (self.screen, code) {
            // Hub: Enter opens the selected section (the summary IS the nav).
            (SC_WELCOME, KeyCode::Enter) => {
                if let Some((_, _, target)) = self.hub_rows().get(self.hub_sel).copied() {
                    if target == SC_REPAIR {
                        self.open_diagnostics_for_overview_problem();
                    } else {
                        self.enter_screen(target);
                    }
                }
            }
            (SC_WELCOME, KeyCode::Char('d')) => self.open_diagnostics_for_overview_problem(),
            // Overview: refresh the whole snapshot.
            (SC_WELCOME, KeyCode::Char('r')) => {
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
                self.freshness.cycle_mut(Worker::PamPlan).invalidate();
                self.request_probes();
                self.refresh_heavy();
                self.refresh_light();
                self.refresh_pam_plan();
            }
            // Tier-aware live authentication test overlay on Faces (also
            // reachable from any screen via Ctrl+K or F2; honors dual RGB+IR
            // and IR-only sensor policy).
            (SC_PROFILES, KeyCode::Char('t')) if self.caps.rgb => {
                self.prompt_auth_test();
            }
            (SC_PROFILES, KeyCode::Char('t')) => {
                self.set_error("No face camera is available on this system.");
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
                let no_uvc = self
                    .health
                    .as_ref()
                    .is_some_and(|h| h.rgb_dev.is_none() && h.ir_dev.is_none())
                    && self
                        .current_inventory()
                        .is_some_and(|inv| inv.candidates.is_empty());
                if no_uvc {
                    self.log(
                        '·',
                        "No configured camera; passive inventory found no UVC candidates.",
                    );
                } else {
                    self.log('·', "current camera availability is unconfirmed; inspect Cameras or Diagnostics before face enrollment/identify");
                }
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
                let visible = self.active_filter_query().is_none()
                    || self.filtered_camera_indices().contains(&self.cam_sel);
                if visible && self.pairs.get(self.cam_sel).is_some() {
                    self.cam_details = !self.cam_details;
                } else if self.active_filter_query().is_some() && !self.pairs.is_empty() {
                    self.log(
                        '·',
                        "no matching camera pair is selected (press Esc to clear filter)",
                    );
                } else {
                    self.log(
                        '·',
                        "no paired Hello camera to inspect (an RGB-only device has no pair)",
                    );
                }
            }
            (SC_CAMERAS, KeyCode::Char('u')) => {
                if self.active_filter_query().is_some()
                    && !self.filtered_camera_indices().contains(&self.cam_sel)
                {
                    self.log('·', "no matching camera pair is selected to switch to");
                    return;
                }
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
            (SC_REPAIR, KeyCode::Char('y')) => self.copy_selected_diagnostic_command(),
            (SC_REPAIR, KeyCode::Char('c')) => {
                self.repair_tab = self.repair_tab.next();
                let visible = self.filtered_repair_indices();
                self.repair_sel = visible.first().copied().unwrap_or(self.repair.len());
                self.repair_reveal.set(true);
                self.inspector_scroll = 0;
            }
            // Enter opens or closes the selected check in place (ADR-0030
            // §1.1, §1.7): its full diagnosis and its fix's action row. It
            // never runs the fix; that is `f`, with its confirmation.
            (SC_REPAIR, KeyCode::Enter) => {
                let visible = (self.active_filter_query().is_none()
                    && self.repair_tab == DiagnosticsTab::All)
                    || self.filtered_repair_indices().contains(&self.repair_sel);
                if visible && self.repair.get(self.repair_sel).is_some() {
                    self.repair_expanded = !self.repair_expanded;
                    self.repair_reveal.set(true);
                } else {
                    self.log('·', "no check is selected to show");
                }
            }
            // View the face-auth journal in-TUI via LogsDrawer (streaming journalctl
            // off-thread with level/text filters and graceful confirmed sudo handoff
            // only if the system journal reports permission denied).
            (SC_REPAIR, KeyCode::Char('w')) if self.advanced => {
                self.open_logs_drawer();
            }
            // Full `irlume doctor` readout: elevated into the in-TUI interactive
            // DoctorSheet (runs off-thread via doctor_report::Mode::Collect).
            (SC_REPAIR, KeyCode::Char('a')) if self.advanced => {
                self.log('→', "irlume diag: TPM seal + PCR-drift readout (sudo adds envelope detail)");
                self.suspend = Some(Suspend::Diag);
            }
            (SC_REPAIR, KeyCode::Char('T')) if self.advanced => {
                self.confirm = Some((
                    "Record a 60-second diagnostic trace? Requires administrator access and writes a root-owned 0600 file containing sensitive measurements (no frames, embeddings, or credentials). Keep the raw trace file local and private; only share a reviewed `sudo irlume trace summary`.".into(),
                    "Record",
                    ConfirmAct::Sus(Suspend::TraceRecord),
                ));
            }
            (SC_REPAIR, KeyCode::Char('d')) if self.advanced => {
                self.open_doctor_sheet();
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
                if self.support_report_bg.is_some() {
                    self.start_support_report_sheet();
                } else {
                    self.log(
                        '→',
                        "creating a read-only support report (no camera capture)…",
                    );
                    self.confirm = Some((
                        "Create a support report in the current directory? No camera capture is performed. Inspect the report before sharing.".into(),
                        "Create", ConfirmAct::SupportReport,
                    ));
                }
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
                let target_note = match self.configured_pair_safe_name() {
                    Some(name) => format!("Target: configured pair ({name}). "),
                    None => "Target: the daemon's configured pair. ".into(),
                };
                self.snapshot_configured_pair_confirmation();
                self.confirm = Some((
                    format!(
                        "Inspect configured pair qualification? {target_note}This inspects the daemon's configured pair without changing camera selection (use [u] to switch pairs). It opens camera controls when available and does not capture frames. The result is a dated observation, not a live readiness guarantee."
                    ),
                    "Inspect",
                    ConfirmAct::CameraQualification,
                ));
            }
            (SC_CAMERAS, KeyCode::Char('d')) => {
                self.prompt_camera_diagnostics();
            }
            (SC_CAMERAS, KeyCode::Char('s')) => {
                if !self.has_ir_emitter_target() {
                    self.log(
                        '·',
                        "no candidate or configured IR camera pair is present; attach a UVC RGB+IR camera and refresh Cameras first",
                    );
                    self.show_toast("No IR camera pair present for emitter setup", false);
                    return;
                }
                self.log('→', "sudo irlume ir-setup: set up the 850nm emitter; this writes to the camera (you'll be asked for your password)");
                self.snapshot_configured_pair_confirmation();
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
                let target_note = match self.configured_pair_safe_name() {
                    Some(name) => format!("Target: configured pair ({name}). "),
                    None => "Target: the daemon's configured pair. ".into(),
                };
                self.snapshot_configured_pair_confirmation();
                self.confirm = Some((
                    format!(
                        "Tune configured pair capture mode? {target_note}This tunes the daemon's configured pair without switching camera selection (use [u] first to switch pairs). It holds the camera and fires the IR emitter for up to a minute. Shutdown can take longer. A completed run stores the verdict for this exact camera and connection context. Your password will be requested."
                    ),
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
            (SC_CAMERAS, KeyCode::Char('a')) => self.begin_add_secondary_camera(),
            (SC_CAMERAS, KeyCode::Char('o')) => self.enter_screen(SC_CAMERA_CONTROLS),
            // Camera Controls.
            (SC_CAMERA_CONTROLS, KeyCode::Char('f')) => {
                let prev = self.selected_setting_row_id();
                self.cam_ctrl_tab = self.cam_ctrl_tab.next();
                self.restore_setting_selection(prev, true);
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
                } else {
                    self.log(
                        '·',
                        "No matching camera control selected (press Esc to clear filter or f to change category)",
                    );
                    self.show_toast("No matching camera control selected", false);
                }
            }
            (SC_CAMERA_CONTROLS, KeyCode::Enter) => {
                self.cam_ctrl_details_expanded = !self.cam_ctrl_details_expanded;
                self.inspector_scroll = if self.cam_ctrl_details_expanded {
                    u16::MAX
                } else {
                    0
                };
            }
            // Profiles.
            (SC_PROFILES, KeyCode::Char('e')) => self.begin_enroll(),
            (SC_PROFILES, KeyCode::Char('a')) => match self.sel_profile() {
                Some(p) => self.start_enroll(Some(p)),
                None => self.log('·', "select a profile first (↑↓), then [a] to add scans"),
            },
            (SC_PROFILES, KeyCode::Char('R')) => self.begin_refresh_scans(),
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
                // Explain GNOME keyring token delivery prerequisites BEFORE
                // asking the user to type their password (`R2-PARITY-033`).
                if !self.is_nixos && self.source_usable(Source::Machine) {
                    if let Some(why) = self.probes.token_arm_refusal.as_deref() {
                        let msg = format!("Cannot arm GNOME keyring token yet: {why}");
                        self.log('⚠', &msg);
                        self.show_toast_kind(msg, ToastKind::Warn);
                        return;
                    }
                    if self.probes_landed
                        && !self.probes.login_wired
                        && self.keyring_kind
                            == Some(irlume_common::KeyringSecretKind::GnomeKeyringToken)
                    {
                        let msg = "GNOME keyring token unlock requires a wired login screen so PAM can deliver the token at sign-in. Open Login & Apps (5) and run Connect Login (`sudo irlume login enable --apply`) before arming Password Wallet.";
                        self.log('⚠', msg);
                        self.show_toast_kind(msg, ToastKind::Warn);
                        return;
                    }
                }
                self.input = Some((
                    keyring_arm_prompt(self.is_nixos),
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
            // The CLI owns seal-kind recovery; GNOME keyring tokens cannot be
            // rebound by `irlume reseal` (`R2-PARITY-009`). Unreported kinds still
            // delegate to `irlume reseal`, which inspects the envelope safely.
            (SC_KEYRING, KeyCode::Char('b')) if self.keyring_armed == Some(true) => {
                match self.keyring_kind {
                    Some(irlume_common::KeyringSecretKind::GnomeKeyringToken) => {
                        let msg = "GNOME keyring tokens cannot be rebound with reseal. Sign in once with your typed password on a wired login screen (keeping the existing envelope), then check PCRs.";
                        self.log('⚠', msg);
                        self.show_toast_kind(msg, ToastKind::Warn);
                    }
                    Some(
                        irlume_common::KeyringSecretKind::LoginPassword
                        | irlume_common::KeyringSecretKind::KdeWalletKey,
                    )
                    | None => {
                        self.prepare_action(actions::Invocation {
                            action: &actions::WALLET_RESEAL,
                            values: Vec::new(),
                        });
                    }
                }
            }
            (SC_KEYRING, KeyCode::Char('f')) => {
                // The CLI refuses a GNOME keyring token and an unreported kind;
                // irlumed decides every other request on the envelope it holds.
                self.prepare_action(actions::Invocation { action: &actions::WALLET_FORGET, values: Vec::new() });
            }
            // Recovery: masked in-TUI entry, guarded by observed prerequisites (`R2-PARITY-011`).
            (SC_RECOVERY, KeyCode::Char('s')) => {
                if let Some(blocker) = self.recovery_setup_blocker() {
                    self.log('⚠', blocker);
                    self.show_toast_kind(blocker, ToastKind::Warn);
                    return;
                }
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
            // sudo) from Overview or Login & Apps. Disabled on NixOS (`R2-PARITY-017`).
            (SC_WELCOME, KeyCode::Char('w')) | (SC_PAM, KeyCode::Char('w')) => {
                if self.pam_writes_disabled_nixos() {
                    let msg = format!(
                        "NixOS manages PAM declaratively; local PAM edits are disabled. {}",
                        crate::nixos::PAM_POINTER
                    );
                    self.log('⚠', &msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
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
                if self.pam_writes_disabled_nixos() {
                    let msg = format!(
                        "NixOS manages PAM declaratively; local sudo PAM edits are disabled. {}",
                        crate::nixos::PAM_POINTER
                    );
                    self.log('⚠', &msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
                self.log('→', "sudo irlume login enable --with-sudo --apply: updates sudo wiring for the current method");
                self.confirm = Some((
                    "Connect authentication for sudo where supported?\n\
                     This changes system PAM configuration. Password fallback remains available.".into(),
                    "Wire sudo", ConfirmAct::Sus(Suspend::LoginEnableSudo),
                ));
            }
            (SC_PAM, KeyCode::Char('p')) => {
                if self.pam_writes_disabled_nixos() {
                    let msg = format!(
                        "NixOS manages PAM declaratively; local polkit PAM edits are disabled. {}",
                        crate::nixos::PAM_POINTER
                    );
                    self.log('⚠', &msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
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
                if self.pam_writes_disabled_nixos() {
                    let msg = format!(
                        "NixOS manages PAM declaratively; local PAM disconnect is disabled. {}",
                        crate::nixos::PAM_POINTER
                    );
                    self.log('⚠', &msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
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
                Ok(Some(crate::bitwarden::TuiState::NeedsSetup)) => {
                    self.log('→', "sudo irlume bitwarden setup --apply: installs Bitwarden's polkit action (host-side; the flatpak cannot)");
                    self.confirm = Some((
                        "Install Bitwarden's system authentication action? This changes host polkit configuration and requires administrator approval.".into(),
                        "Install", ConfirmAct::Sus(Suspend::BitwardenSetup),
                    ));
                }
                Ok(Some(crate::bitwarden::TuiState::Ready)) => {
                    self.log('·', "Bitwarden's polkit action is already installed; enable \"unlock with system authentication\" in its settings")
                }
                Ok(Some(crate::bitwarden::TuiState::SnapMissing)) => {
                    self.log('·', "snap install: snapd owns that file; run: sudo snap connect bitwarden:polkit")
                }
                Ok(None) => self.log('·', "Bitwarden is not installed on this system"),
                Err(err) => self.log('!', format!("cannot read Bitwarden polkit policy: {err}")),
            },
            (SC_PAM, KeyCode::Enter | KeyCode::Char(' ')) => {
                let installed = self
                    .pam_cache
                    .rows
                    .iter()
                    .filter(|(_, present, _)| *present)
                    .count();
                let has_uninstalled = self.pam_cache.rows.iter().any(|(_, present, _)| !*present);
                let total = self.pam_selectable_row_count();
                let clamped = self.pam_sel.min(total.saturating_sub(1));
                if has_uninstalled && clamped == installed {
                    self.pam_sel = clamped;
                    self.pam_show_uninstalled = !self.pam_show_uninstalled;
                    self.pam_reveal.set(true);
                }
            }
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
                if self.biopolicy_override_active() {
                    self.log(
                        '·',
                        "An environment override controls biopolicy; remove it before changing the saved setting.",
                    );
                    self.show_toast_kind(
                        "Environment override controls biopolicy; remove it first",
                        ToastKind::Warn,
                    );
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
                    self.log('→', "sudo irlume biopolicy off: relax the service-class gate (separate RGB-only login and polkit limits still apply)");
                    self.confirm = Some((
                        "Disable the biopolicy gate? This relaxes the full service-class gate; separate RGB-only login and polkit service limits still apply. Password fallback is unchanged.".into(),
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
            (SC_SETTINGS, KeyCode::Char('e')) if self.settings_grace_ms_selected() => {
                self.open_custom_grace_ms_prompt();
            }
            (SC_SETTINGS, KeyCode::Char('f')) => {
                let prev = self.selected_setting_row_id();
                self.settings_tab = self.settings_tab.next();
                self.restore_setting_selection(prev, true);
            }
            (SC_SETTINGS, KeyCode::Char('R')) => self.request_setting_reset(
                ConfigResetTarget::Section(irlume_common::settings::SettingSection::Settings),
            ),
            (SC_SETTINGS, KeyCode::Char('x')) if self.restart_needed => {
                self.open_restart_daemon_confirm();
            }
            (SC_SETTINGS, KeyCode::Char(' ')) => {
                self.handle_settings_space();
            }
            (SC_SETTINGS, KeyCode::Enter) => {
                self.settings_details_expanded = !self.settings_details_expanded;
                self.inspector_scroll = if self.settings_details_expanded {
                    u16::MAX
                } else {
                    0
                };
                if self.settings_details_expanded {
                    self.settings_reveal.set(true);
                }
            }
            // Daemon debug logging toggle; deny scores land in the journal
            // while on, so remind the user to turn it back off. Uses the single
            // combined drop-in + live daemon state table so an absent drop-in
            // with an actively logging daemon never reports OFF or offers to
            // turn debug logging on.
            (SC_REPAIR, KeyCode::Char('t')) if self.advanced => match self.effective_debug_tracing()
            {
                EffectiveDebugTracing::ActiveManaged => {
                    self.confirm = Some((
                        "Turn off daemon debug logging? This removes the managed drop-in and restarts the daemon."
                            .into(),
                        "Turn off",
                        ConfirmAct::Sus(Suspend::LogsDebug(false)),
                    ));
                }
                EffectiveDebugTracing::ActiveRuntimeOnly { dropin_unreadable } => {
                    let prefix = if dropin_unreadable {
                        "The running daemon has debug logging active right now (the systemd drop-in directory could not be read)."
                    } else {
                        "The running daemon still has debug logging active even though the managed drop-in is absent."
                    };
                    self.confirm = Some((
                        format!(
                            "Turn off daemon debug logging? {prefix} Running `sudo irlume logs debug off` removes any managed drop-in and restarts the daemon; if an external environment override keeps debug logging on, remove that override too."
                        ),
                        "Turn off",
                        ConfirmAct::Sus(Suspend::LogsDebug(false)),
                    ));
                }
                EffectiveDebugTracing::PendingDropin => {
                    self.confirm = Some((
                        "Turn off daemon debug logging? A persistent debug drop-in is present (activates on next daemon start), although the running daemon currently reports debug logging inactive. This removes the drop-in and restarts the daemon."
                            .into(),
                        "Turn off",
                        ConfirmAct::Sus(Suspend::LogsDebug(false)),
                    ));
                }
                EffectiveDebugTracing::Inactive => {
                    self.log('·', "debug logging writes per-stage detail (incl. scores) to the journal; press [t] again to turn it off when done");
                    self.confirm = Some((
                        "Turn on daemon debug logging? Sensitive match and liveness measurements may be written to the system journal. Turn it off when finished."
                            .into(),
                        "Turn on",
                        ConfirmAct::Sus(Suspend::LogsDebug(true)),
                    ));
                }
                EffectiveDebugTracing::Unknown => {
                    let dropin = match self.debug_tracing_state() {
                        DebugTracingState::Active => Some(true),
                        DebugTracingState::Inactive => Some(false),
                        DebugTracingState::Unreadable | DebugTracingState::Unprobed => None,
                    };
                    let daemon = self.daemon_debug_observation();
                    let detail = crate::logs::assess_debug_tracing(dropin, daemon)
                        .1
                        .unwrap_or_else(|| crate::logs::DEBUG_UNKNOWN_DETAIL.to_owned());
                    let prefix = if self.debug_tracing_state() == DebugTracingState::Unreadable {
                        "Daemon debug logging state could not be read"
                    } else {
                        "Daemon debug logging state is unconfirmed"
                    };
                    self.log(
                        '⚠',
                        format!(
                            "{prefix}: {detail}; use `sudo irlume logs debug on|off` or More actions."
                        ),
                    );
                }
                EffectiveDebugTracing::Unprobed => {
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
        if self.screen == SC_PROFILES
            && self.active_filter_query().is_some()
            && !self.filtered_face_row_indices().contains(&self.sel)
        {
            return None;
        }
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
        if self.active_filter_query().is_some()
            && !self.filtered_face_row_indices().contains(&self.sel)
        {
            self.log('·', "no matching profile is selected");
            return;
        }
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
        if self.active_filter_query().is_some()
            && !self.filtered_face_row_indices().contains(&self.sel)
        {
            self.log('·', "no matching profile or scan is selected to rename");
            return;
        }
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

    /// Confirmed generational scan refresh (`Request::RefreshScan`) on Faces.
    /// Restricted to the primary profile on the primary camera (`R2-PARITY-018`):
    /// appends while under the 30-scan cap, or replaces the oldest eligible scans
    /// while keeping the protected baseline. Warns about secondary-camera group
    /// invalidation when active groups exist (`R2-PARITY-019`).
    pub(super) fn begin_refresh_scans(&mut self) {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        if matches!(self.rows().get(self.sel), Some(Row::AddedCamera(..))) {
            let msg = "Generational scan refresh applies to the primary camera's primary profile only; added cameras cannot be refreshed with [R]. Remove and re-add the secondary camera group instead.";
            self.log('·', msg);
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        let Some(profile_name) = self.sel_profile() else {
            self.log(
                '·',
                "select the primary profile first (↑↓), then [R] to refresh its scans",
            );
            return;
        };
        if self.profiles.len() > 1 {
            if let Some(primary) = self.profiles.first() {
                if primary.name != profile_name {
                    let msg = format!(
                        "Generational scan refresh applies only to the primary profile ('{}'); '{}' is not eligible.",
                        primary.name, profile_name
                    );
                    self.log('·', &msg);
                    self.show_toast_kind(msg, ToastKind::Warn);
                    return;
                }
            }
        }
        let (active_count, total_count, at_limit) = self
            .profiles
            .iter()
            .find(|p| p.name == profile_name)
            .map_or((0, 0, false), |p| {
                (
                    views::faces::profile_recognizer_scan_count(p),
                    p.scans.len(),
                    views::faces::profile_at_scan_limit(p),
                )
            });
        let cap_note = if at_limit {
            if total_count != active_count {
                format!(
                    "Primary profile '{profile_name}' is at the {MAX_SCANS_PER_PROFILE}-scan limit for the loaded recognizer ({active_count} active; {total_count} stored total). Refreshing replaces the oldest eligible scans while keeping the protected baseline."
                )
            } else {
                format!(
                    "Primary profile '{profile_name}' is at the {MAX_SCANS_PER_PROFILE}-scan limit ({active_count} scans). Refreshing replaces the oldest eligible scans while keeping the protected baseline."
                )
            }
        } else if total_count != active_count {
            format!(
                "Primary profile '{profile_name}' currently holds {active_count} / {MAX_SCANS_PER_PROFILE} scans for the loaded recognizer ({total_count} stored total). New scans append while under the cap; once full, oldest eligible scans are replaced while keeping the protected baseline."
            )
        } else {
            format!(
                "Primary profile '{profile_name}' currently holds {active_count} / {MAX_SCANS_PER_PROFILE} scans. New scans append while under the cap; once full, oldest eligible scans are replaced while keeping the protected baseline."
            )
        };
        let secondary_note = if self.camera_groups.iter().any(|g| !g.stale) {
            "\n\nSecondary cameras: updating the primary profile may invalidate active added-camera groups; any stale group must be removed on Faces ([d] or `irlume profiles remove-camera --group <ID>`) before re-adding."
        } else {
            ""
        };
        self.confirm = Some((
            format!(
                "Refresh scans on primary profile '{profile_name}'?\n\n\
                 {cap_note} This engages the primary camera to capture up to {ADD_SCANS} fresh scans. OS approval is required for non-root users.{secondary_note}\n\n\
                 After replacing scans, keep using an irlumed build that supports --refresh for future profile edits."
            ),
            "Refresh scans",
            ConfirmAct::Daemon(Request::RefreshScan {
                user: self.user.clone(),
                profile: profile_name,
                scans: Some(ADD_SCANS),
                report_enrollment: true,
            }),
        ));
    }

    /// Confirmed secondary camera pair enrollment (`irlume enroll --add-camera`)
    /// from the Cameras screen. Always requires explicit confirmation and a
    /// current live camera choice before suspending to interactive capture.
    /// Blocks on retained stale groups (`R2-PARITY-019`) and prompts for the
    /// target profile name when 2+ profiles exist (`R2-PARITY-034`).
    pub(super) fn begin_add_secondary_camera(&mut self) {
        if self.capture_blocked() {
            self.set_error(crate::CAPTURE_BLOCKED);
            return;
        }
        if self.active_filter_query().is_some()
            && !self.filtered_camera_indices().contains(&self.cam_sel)
        {
            self.log('·', "no matching camera pair is selected to add");
            return;
        }
        let Some(p) = self.pairs.get(self.cam_sel).cloned() else {
            self.log(
                '·',
                "select a paired camera first (↑↓), then [a] to add it as a secondary camera",
            );
            return;
        };
        if self.enrolled_known() == Some(false) {
            self.log(
                '·',
                "enroll a primary face profile on Faces before adding a secondary camera",
            );
            return;
        }
        let stale_count = self.camera_groups.iter().filter(|g| g.stale).count();
        if stale_count > 0 {
            let msg = format!(
                "Remove {stale_count} retained stale secondary camera group(s) before adding a camera: open Faces (2) and press [d] on each stale added camera, or run `irlume profiles remove-camera --group <ID>`, then add this pair again."
            );
            self.log('⚠', &msg);
            self.show_toast_kind(msg, ToastKind::Warn);
            return;
        }
        let role = self.camera_role(&p);
        if role == CameraRole::Primary {
            self.log(
                '·',
                "this pair is already your primary enrolled camera; select a different pair to add a secondary camera",
            );
            return;
        }
        let Some(choice) = self.camera_choice(&p.rgb, &p.ir) else {
            self.set_error("Current camera connection is unavailable; wait for the live inventory and inspect the camera again.");
            return;
        };
        let enroll_choice = irlume_common::live_camera::EnrollmentCameraChoice {
            rgb: p.rgb.clone(),
            ir: p.ir.clone(),
            expected: irlume_common::live_camera::CameraSelection {
                supervisor_id: choice.supervisor.clone(),
                candidate: choice.candidate.clone(),
            },
        };
        let pair_name = camera_row_name(&p);
        let status_note = match role {
            CameraRole::Secondary(n) => format!(
                "This pair is already added as active secondary camera #{n}; running --add-camera updates its secondary camera enrollment."
            ),
            _ => "This pair is not yet enrolled as a secondary camera.".into(),
        };
        self.camera_confirmation = Some(choice);
        if self.profiles.len() >= 2 {
            let names: Vec<String> = self
                .profiles
                .iter()
                .map(|prof| printable(&prof.name))
                .collect();
            self.input_profile_generation = self.profile_generation;
            self.input = Some((
                format!(
                    "Profile name for secondary camera {pair_name} (available: {}):",
                    names.join(", ")
                ),
                self.profiles
                    .first()
                    .map(|prof| prof.name.clone())
                    .unwrap_or_default(),
                Pending::SecondaryCameraProfile {
                    pair_name,
                    choice: enroll_choice,
                    status_note,
                },
            ));
            return;
        }
        let target_profile = self.profiles.first().map(|prof| prof.name.clone());
        let profile_clause = match &target_profile {
            Some(name) => format!(" for profile '{}' ({})", printable(name), self.user),
            None => format!(" for {}", self.user),
        };
        self.confirm = Some((
            format!(
                "Enroll {pair_name} ({} + {}) as a secondary camera{profile_clause}?\n\n\
                 {status_note} This engages the camera, measures an unmeasured pair if needed, and requests OS approval. Your primary camera enrollment is unchanged.",
                p.rgb,
                p.ir,
            ),
            "Add camera",
            ConfirmAct::Sus(Suspend::EnrollAddCamera {
                choice: enroll_choice,
                profile: target_profile,
            }),
        ));
    }

    pub(super) fn begin_delete(&mut self) {
        if self.active_filter_query().is_some()
            && !self.filtered_face_row_indices().contains(&self.sel)
        {
            self.log('·', "no matching profile or scan is selected to delete");
            return;
        }
        match self.rows().get(self.sel).copied() {
            Some(Row::Profile(pi)) => {
                let p = self.profiles[pi].name.clone();
                self.confirm = Some((
                    format!(
                        "Delete profile '{p}' and all its scans? OS approval is required for non-root users. Removing the last profile also retires the template key, recovery passphrase, and added cameras' scans. Account password, password wallet, and retry state stay untouched."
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
        // Elevate default human-facing F2 authentication test and single-run
        // camera diagnostics into their confirmed in-TUI Wave 3 sheets while
        // keeping `--concurrent` and `--compare-formats` CLI routes intact.
        if invocation.values.is_empty() {
            if invocation.action.args == ["auth", "test", "--events=jsonl", "--guidance=detailed"] {
                self.prompt_auth_test();
                return;
            }
            if invocation.action.args == ["camera", "diagnostics"]
                && invocation.action.fields.is_empty()
            {
                self.prompt_camera_diagnostics();
                return;
            }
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
                "Target: This computer (or the specified file)".into()
            };
            let extra_note = if invocation.action.args == ["profiles", "delete"]
                && invocation.values.get(1).is_none_or(|v| v.trim().is_empty())
            {
                "\n\nWhole-profile deletion: removing the last profile also retires the template key, recovery passphrase, and added cameras' scans. Account password, password wallet, and retry state stay untouched."
            } else {
                ""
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
                    "{}\n\n{scope}\n\n{}{extra_note}\n\nRun: {}irlume {command}",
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
                | Pending::SecondaryCameraProfile { .. }
                | Pending::RecoveryPw(_)
                | Pending::RecoveryRestorePw
        ) && self.input_profile_generation != self.profile_generation
            && !new_name_learned_default
        {
            self.camera_confirmation = None;
            self.set_error("the face store changed; select the profile and confirm again");
            return;
        }
        match pending {
            Pending::ActionField(mut invocation) => {
                let field = invocation.action.fields[invocation.values.len()];
                let value = buf.trim();
                let normalized =
                    match field.validate_and_normalize_for(Some(invocation.action), value) {
                        Ok(v) => v,
                        Err(message) => {
                            self.input = Some((
                                format!("{}: {message}", field.label),
                                value.into(),
                                Pending::ActionField(invocation),
                            ));
                            return;
                        }
                    };
                invocation.values.push(normalized);
                self.prepare_action(invocation);
                if self.confirm.is_none() && self.input.is_none() {
                    self.pending_repair_label = None;
                }
            }
            Pending::GraceMs => {
                let trimmed = buf.trim();
                if trimmed.is_empty() {
                    self.request_setting_set(irlume_common::settings::SettingKey::GraceMs, "");
                    return;
                }
                match trimmed.parse::<u32>() {
                    Ok(ms) if ms <= 60_000 => {
                        self.request_setting_set(
                            irlume_common::settings::SettingKey::GraceMs,
                            &ms.to_string(),
                        );
                    }
                    _ => {
                        self.input = Some((
                            "Auth grace window in milliseconds (0..=60000; 0 = single attempt, blank = default): Enter a whole number from 0 to 60000.".into(),
                            trimmed.into(),
                            Pending::GraceMs,
                        ));
                    }
                }
            }
            Pending::SecondaryCameraProfile {
                pair_name,
                choice,
                status_note,
            } => {
                let trimmed = buf.trim();
                let Some(live_choice) = self.camera_choice(&choice.rgb, &choice.ir) else {
                    self.camera_confirmation = None;
                    self.set_error("Current camera connection could not be confirmed. Select the camera again.");
                    return;
                };
                if live_choice.supervisor != choice.expected.supervisor_id
                    || live_choice.candidate != choice.expected.candidate
                {
                    self.camera_confirmation = None;
                    self.set_error("Camera connection changed before profile selection. Select the camera again.");
                    return;
                }
                if self.profiles.iter().any(|p| p.name == trimmed) {
                    self.camera_confirmation = Some(live_choice);
                    let rgb = choice.rgb.clone();
                    let ir = choice.ir.clone();
                    let selected_profile = trimmed.to_string();
                    self.confirm = Some((
                        format!(
                            "Enroll {pair_name} ({rgb} + {ir}) as a secondary camera for profile '{}' ({})?\n\n\
                             {status_note} This engages the camera, measures an unmeasured pair if needed, and requests OS approval. Your primary camera enrollment is unchanged.",
                            printable(&selected_profile),
                            self.user
                        ),
                        "Add camera",
                        ConfirmAct::Sus(Suspend::EnrollAddCamera {
                            choice,
                            profile: Some(selected_profile),
                        }),
                    ));
                } else {
                    let names: Vec<String> = self
                        .profiles
                        .iter()
                        .map(|prof| printable(&prof.name))
                        .collect();
                    self.input = Some((
                        format!(
                            "Choose an existing profile name for {pair_name} (available: {}):",
                            names.join(", ")
                        ),
                        trimmed.into(),
                        Pending::SecondaryCameraProfile {
                            pair_name,
                            choice,
                            status_note,
                        },
                    ));
                }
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
            capture_started_at: None,
            saw_capture_framing: false,
            camera_pair_at_start: self.enroll_camera_pair(),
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
    /// respecting exclusive top-layer ownership, stripping control/bidi
    /// characters, and bounding length.
    pub(super) fn on_paste(&mut self, text: &str) {
        match self.top_layer() {
            TopLayer::Input => {
                const INPUT_MAX_BYTES: usize = 512;
                self.pointer = None;
                self.dialog_lock_hint = false;
                let added_bytes: usize = text
                    .chars()
                    .filter(|&c| !widgets::text_input::is_disallowed_input_char(c))
                    .map(char::len_utf8)
                    .sum();
                let current_bytes = self.input.as_ref().map_or(0, |(_, buf, _)| buf.len());
                if current_bytes.saturating_add(added_bytes) > INPUT_MAX_BYTES {
                    self.set_error("pasted text exceeds the 512-byte input limit; input unchanged");
                    return;
                }
                if let Some((_, buf, _)) = self.input.as_mut() {
                    let mut cursor = self.input_cursor.get();
                    let _ = cursor.paste(buf, text, INPUT_MAX_BYTES);
                    self.input_cursor.set(cursor);
                }
            }
            TopLayer::LogsDrawer => {
                if self.enroll.is_some() || self.daemon_task_running() {
                    return;
                }
                if let Some(drawer) = self.logs_drawer.as_mut() {
                    if drawer.filter_active {
                        self.pointer = None;
                        drawer.paste_filter(text);
                    }
                }
            }
            TopLayer::Palette => {
                if self.enroll.is_some() || self.daemon_task_running() {
                    return;
                }
                self.pointer = None;
                self.paste_palette(text);
            }
            TopLayer::MoreActions => {
                if self.enroll.is_some() || self.daemon_task_running() {
                    return;
                }
                if let Some((query, selected)) = self.more_actions.as_mut() {
                    self.pointer = None;
                    let mut cursor = self.more_actions_cursor.get();
                    let query_changed = cursor.paste(query, text, 128);
                    if query_changed {
                        *selected = 0;
                        self.more_actions_scroll.set(0);
                        self.more_actions_desc_scroll.set(0);
                    }
                    self.more_actions_cursor.set(cursor);
                    if query_changed {
                        self.action_click = None;
                    }
                }
            }
            TopLayer::Page => {
                if self.enroll.is_some() || self.daemon_task_running() {
                    return;
                }
                if self.filter_bar_editing() {
                    self.pointer = None;
                    let prev_setting = self.selected_setting_row_id();
                    let changed = self
                        .filter_bar
                        .as_mut()
                        .is_some_and(|fb| fb.input.paste(text));
                    if changed {
                        if matches!(self.screen, SC_SETTINGS | SC_CAMERA_CONTROLS) {
                            self.restore_setting_selection(prev_setting, false);
                        } else {
                            self.clamp_selection_to_filter();
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn on_scroll(&mut self, col: u16, row: u16, area: Rect, direction: i32) {
        let top = self.top_layer();
        match top {
            TopLayer::ActivityHistory => {
                self.activity.scroll(if direction < 0 {
                    KeyCode::Up
                } else {
                    KeyCode::Down
                });
                return;
            }
            TopLayer::Sections => {
                if Self::sections_rect(self.modal_bounds(area)).contains((col, row).into()) {
                    self.on_key(if direction < 0 {
                        KeyCode::Up
                    } else {
                        KeyCode::Down
                    });
                }
                return;
            }
            TopLayer::Error
            | TopLayer::Input
            | TopLayer::Confirm
            | TopLayer::SessionMerge
            | TopLayer::EnrollMerge
            | TopLayer::Help
            | TopLayer::LiveOverlay => {
                let (bounds, max) = self.dialog_view.get();
                if bounds.contains((col, row).into()) {
                    self.sync_dialog_scroll_layer(top);
                    let scroll = self.dialog_scroll.get();
                    let next = if direction < 0 {
                        scroll.saturating_sub(1)
                    } else {
                        scroll.saturating_add(1)
                    }
                    .min(max);
                    self.dialog_scroll.set(next);
                    if top == TopLayer::Help {
                        self.help_scroll.set(next);
                    }
                }
                return;
            }
            TopLayer::ContextMenu | TopLayer::PageContextMenu | TopLayer::AuthTestSheet => return,
            TopLayer::MoreActions => {
                if self.more_actions_desc_max.get() > 0
                    && self
                        .more_actions_desc_rect
                        .get()
                        .contains((col, row).into())
                {
                    let cur = self.more_actions_desc_scroll.get();
                    let max = self.more_actions_desc_max.get();
                    let next = if direction < 0 {
                        cur.saturating_sub(1)
                    } else {
                        cur.saturating_add(1).min(max)
                    };
                    self.more_actions_desc_scroll.set(next);
                } else if Self::more_actions_rect(self.modal_bounds(area))
                    .contains((col, row).into())
                {
                    self.on_key(if direction < 0 {
                        KeyCode::Up
                    } else {
                        KeyCode::Down
                    });
                }
                return;
            }
            TopLayer::Palette => {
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
            TopLayer::DoctorSheet => {
                if self
                    .overlay_rect
                    .get()
                    .is_some_and(|r| r.contains((col, row).into()))
                {
                    if let Some(sheet) = self.doctor_sheet.as_mut() {
                        let step = if direction < 0 { -1 } else { 1 };
                        if sheet.detail_rect.get().contains((col, row).into()) {
                            if sheet.detail_max_scroll.get() > 0 {
                                sheet.scroll_detail_by(step);
                            }
                        } else {
                            sheet.scroll_by(step);
                        }
                    }
                }
                return;
            }
            TopLayer::CameraDiagSheet => {
                if self
                    .overlay_rect
                    .get()
                    .is_some_and(|r| r.contains((col, row).into()))
                {
                    if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                        sheet.scroll_by(if direction < 0 { -1 } else { 1 });
                    }
                }
                return;
            }
            TopLayer::SupportReportSheet => {
                if self
                    .overlay_rect
                    .get()
                    .is_some_and(|r| r.contains((col, row).into()))
                {
                    if let Some(sheet) = self.support_report_sheet.as_mut() {
                        sheet.scroll_by(if direction < 0 { -1 } else { 1 });
                    }
                }
                return;
            }
            TopLayer::LogsDrawer => {
                if self
                    .overlay_rect
                    .get()
                    .is_some_and(|r| r.contains((col, row).into()))
                {
                    if let Some(drawer) = self.logs_drawer.as_mut() {
                        drawer.scroll_by(if direction < 0 { -1 } else { 1 });
                    }
                }
                return;
            }
            TopLayer::Page => {}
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
        if self.daemon_task_running()
            || self.enroll.is_some()
            || (self.enrollment_result.is_some() && self.enrollment_result_is_exposed())
        {
            return;
        }
        let (_, content) = self.body_split(body);
        if !content.contains((col, row).into()) {
            return;
        }
        // Pane-local wheel ownership: resolve inspector containment BEFORE
        // checking overflow so wheel over a fitting inspector (or a fixed
        // bottom V4L2 subpanel) never falls through to move the left list.
        let (insp_screen, insp_bounds, insp_scroll, insp_max) = self.inspector_view.get();
        if insp_screen == self.screen && insp_bounds.contains((col, row).into()) {
            if insp_max > 0 {
                let next = if direction < 0 {
                    insp_scroll.saturating_sub(1)
                } else {
                    insp_scroll.saturating_add(1)
                }
                .min(insp_max);
                self.inspector_scroll = next;
                self.inspector_view
                    .set((insp_screen, insp_bounds, next, insp_max));
            }
            return;
        }
        let (pane_screen, pane_bounds) = self.inspector_pane_rect.get();
        if pane_screen == self.screen && pane_bounds.contains((col, row).into()) {
            return;
        }
        let (cand_bounds, cand_max) = self.cam_candidate_view.get();
        if self.screen == SC_CAMERAS
            && cand_max > 0
            && cand_bounds.contains((col, row).into())
            && self.scroll_camera_candidates_by(direction)
        {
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
        if self.screen == SC_CAMERAS && self.scroll_camera_candidates_by(direction) {
            return;
        }
        // Diagnostics' rows are inside its page view, so the wheel reads
        // that page rather than moving its selection.
        match self.screen {
            SC_PROFILES if self.active_filter_query().is_some() => {
                let visible = self.filtered_face_row_indices();
                if let Some(next) = Self::step_in_visible(&visible, self.sel, direction) {
                    if self.sel != next {
                        self.sel = next;
                        self.inspector_scroll = 0;
                    }
                }
                return;
            }
            SC_CAMERAS if self.active_filter_query().is_some() => {
                let visible = self.filtered_camera_indices();
                if let Some(next) = Self::step_in_visible(&visible, self.cam_sel, direction) {
                    if self.cam_sel != next {
                        self.cam_sel = next;
                        self.inspector_scroll = 0;
                    }
                }
                return;
            }
            _ => {}
        }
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
        let prev = *selected;
        *selected = if direction < 0 {
            selected.saturating_sub(1)
        } else {
            selected.saturating_add(1)
        }
        .min(len.saturating_sub(1));
        if *selected != prev {
            self.inspector_scroll = 0;
        }
    }

    /// Current scroll position corresponding to `kind` for thumb-grab anchoring.
    fn scrollbar_current_pos(&self, kind: ScrollbarKind) -> usize {
        match kind {
            ScrollbarKind::Page => usize::from(self.page_view.get().2),
            ScrollbarKind::Dialog => usize::from(self.dialog_scroll.get()),
            ScrollbarKind::MoreActions => self.more_actions_scroll.get(),
            ScrollbarKind::ActivityHistory => self.activity.scroll_metrics().0,
            ScrollbarKind::CameraControls => self.cam_ctrl_scroll.get(),
            ScrollbarKind::CamerasList => {
                if !self.has_usable_camera_pairs() && self.cam_candidate_view.get().1 > 0 {
                    self.cam_candidate_scroll.get()
                } else {
                    self.filtered_camera_indices()
                        .iter()
                        .position(|&idx| idx == self.cam_sel)
                        .unwrap_or(0)
                }
            }
            ScrollbarKind::FacesList => self
                .filtered_face_row_indices()
                .iter()
                .position(|&idx| idx == self.sel)
                .unwrap_or(0),
            ScrollbarKind::Inspector => usize::from(self.inspector_view.get().2),
            ScrollbarKind::DoctorSheet => self.doctor_sheet.as_ref().map_or(0, |s| {
                s.sync_scroll_for_height(s.filtered_indices().len(), s.list_height.get())
            }),
            ScrollbarKind::DoctorDetail => self
                .doctor_sheet
                .as_ref()
                .map_or(0, |s| usize::from(s.detail_scroll)),
            ScrollbarKind::CameraDiagSheet => self
                .camera_diag_sheet
                .as_ref()
                .map_or(0, |s| usize::from(s.scroll)),
            ScrollbarKind::SupportReportSheet => self
                .support_report_sheet
                .as_ref()
                .map_or(0, |s| usize::from(s.scroll)),
            ScrollbarKind::LogsDrawer => self.logs_drawer.as_ref().map_or(0, |d| {
                d.sync_scroll_for_height(d.filtered_len(), d.list_height.get())
            }),
            ScrollbarKind::CommandPalette => self.palette_scroll.get(),
        }
    }

    /// Resolve the painted thumb interval `(thumb_start_rel, thumb_len)` for
    /// `track`, preferring the exact cell scan captured during `draw()` and
    /// falling back to `ratatui-widgets`'s rounding formula when drawn directly.
    fn scrollbar_thumb_for(&self, kind: ScrollbarKind, track: Rect, max: usize) -> (usize, usize) {
        if let Some((_, start_rel, len)) = self
            .drag_thumbs
            .borrow()
            .iter()
            .rev()
            .find(|(rect, _, _)| *rect == track)
            .copied()
        {
            return (start_rel, len);
        }
        render::ratatui_scrollbar_thumb(
            usize::from(track.height),
            self.scrollbar_current_pos(kind),
            max,
        )
    }

    /// Map a pointer drag `row` relative to a grab-anchored scrollbar thumb so
    /// grabbing any thumb cell preserves `anchor.start_pos` without jumping,
    /// dragging maps monotonically over thumb travel, and both `0` and `max`
    /// endpoints stay reachable inside the track.
    pub(super) fn anchored_scrollbar_pos(
        anchor: ScrollbarDragAnchor,
        track: Rect,
        row: u16,
    ) -> usize {
        if anchor.max == 0 || track.height <= 1 {
            return anchor.start_pos.min(anchor.max);
        }
        let delta = i32::from(row) - i32::from(anchor.grab_row);
        if delta == 0 {
            return anchor.start_pos.min(anchor.max);
        }
        let track_len = usize::from(track.height);
        let thumb_travel = track_len.saturating_sub(anchor.thumb_len);
        if thumb_travel == 0 {
            return anchor.start_pos.min(anchor.max);
        }
        let rounding_divide = |num: usize, den: usize| (num + den / 2) / den;
        let start = anchor.start_pos.min(anchor.max);
        if delta > 0 {
            let remain_travel = thumb_travel.saturating_sub(anchor.thumb_start_rel);
            if remain_travel == 0 {
                return anchor.max;
            }
            let step = (delta as usize).min(remain_travel);
            let remain_pos = anchor.max.saturating_sub(start);
            start
                .saturating_add(rounding_divide(
                    step.saturating_mul(remain_pos),
                    remain_travel,
                ))
                .min(anchor.max)
        } else {
            let remain_travel = anchor.thumb_start_rel;
            if remain_travel == 0 {
                return 0;
            }
            let step = (delta.unsigned_abs() as usize).min(remain_travel);
            start.saturating_sub(rounding_divide(step.saturating_mul(start), remain_travel))
        }
    }

    /// True when `target` belongs to the currently active top interaction
    /// layer so stale drag geometry from a covered page or retired modal can
    /// never be mutated after an asynchronous layer change.
    fn drag_target_matches_top_layer(&self, target: DragTarget) -> bool {
        let top = self.top_layer();
        match target {
            DragTarget::SplitDivider { .. } => top == TopLayer::Page,
            DragTarget::PageScrollbar { kind, .. } | DragTarget::ModalScrollbar { kind, .. } => {
                match kind {
                    ScrollbarKind::Page
                    | ScrollbarKind::CameraControls
                    | ScrollbarKind::CamerasList
                    | ScrollbarKind::FacesList
                    | ScrollbarKind::Inspector => top == TopLayer::Page,
                    ScrollbarKind::Dialog => matches!(
                        top,
                        TopLayer::Error
                            | TopLayer::Input
                            | TopLayer::Confirm
                            | TopLayer::SessionMerge
                            | TopLayer::EnrollMerge
                            | TopLayer::Help
                            | TopLayer::LiveOverlay
                    ),
                    ScrollbarKind::MoreActions => top == TopLayer::MoreActions,
                    ScrollbarKind::ActivityHistory => top == TopLayer::ActivityHistory,
                    ScrollbarKind::DoctorSheet | ScrollbarKind::DoctorDetail => {
                        top == TopLayer::DoctorSheet
                    }
                    ScrollbarKind::CameraDiagSheet => top == TopLayer::CameraDiagSheet,
                    ScrollbarKind::SupportReportSheet => top == TopLayer::SupportReportSheet,
                    ScrollbarKind::LogsDrawer => top == TopLayer::LogsDrawer,
                    ScrollbarKind::CommandPalette => top == TopLayer::Palette,
                }
            }
        }
    }

    /// Floating toast hitbox covering `(col, row)` when `TopLayer::Page` is active.
    pub(super) fn toast_hit_at(&self, col: u16, row: u16) -> Option<u64> {
        if self.top_layer() != TopLayer::Page {
            return None;
        }
        self.click_targets
            .borrow()
            .iter()
            .rev()
            .find_map(|(rect, click)| match *click {
                Click::DismissToast(id) if rect.contains((col, row).into()) => Some(id),
                _ => None,
            })
    }

    /// Begin a left-button drag on a scrollbar track or wide split divider, or
    /// fall through to an ordinary click. Floating toasts take hit priority over
    /// scrollbar tracks underneath them (`R2-TUI-BUG-010`).
    pub(super) fn on_mouse_down(&mut self, col: u16, row: u16, area: Rect) {
        if self.mouse_select {
            self.cancel_active_drag();
            return;
        }
        let log_seq = self.log_seq;
        let toast_seq = self.toast_seq;
        if let Some(toast_id) = self.toast_hit_at(col, row) {
            self.cancel_active_drag();
            self.dismiss_toast(toast_id);
            self.surface_hidden_activity_feedback(log_seq, toast_seq);
            self.flush_pending_toast();
            return;
        }
        let drag_hit = self
            .drag_regions
            .borrow()
            .iter()
            .rev()
            .find(|(rect, target)| {
                rect.contains((col, row).into()) && self.drag_target_matches_top_layer(*target)
            })
            .map(|(_, target)| *target);
        if let Some(target) = drag_hit {
            match target {
                DragTarget::SplitDivider { .. } => {
                    let is_double = self.split_divider_click.take().is_some_and(|(x, y, at)| {
                        x.abs_diff(col) <= 1
                            && y.abs_diff(row) <= 1
                            && self.now().saturating_duration_since(at)
                                <= Duration::from_millis(DOUBLE_CLICK_MS)
                    });
                    if is_double {
                        self.split_ratio_pct = None;
                        self.cancel_active_drag();
                        self.persist_split_layout(Some("Split pane reset to default width"));
                        self.surface_hidden_activity_feedback(log_seq, toast_seq);
                        self.flush_pending_toast();
                        return;
                    }
                    self.split_divider_click = Some((col, row, self.now()));
                    self.active_drag = Some(target);
                    self.active_drag_anchor = None;
                    self.split_drag_moved = false;
                    return;
                }
                DragTarget::PageScrollbar { kind, track, max }
                | DragTarget::ModalScrollbar { kind, track, max } => {
                    if max == 0 || track.height == 0 {
                        self.active_drag = None;
                        self.active_drag_anchor = None;
                        return;
                    }
                    let (thumb_start_rel, thumb_len) = self.scrollbar_thumb_for(kind, track, max);
                    let thumb_top = track.y.saturating_add(thumb_start_rel as u16);
                    let thumb_bottom = thumb_top.saturating_add(thumb_len as u16);
                    let current_pos = self.scrollbar_current_pos(kind).min(max);
                    if row >= thumb_top && row < thumb_bottom {
                        // Pressing directly on the painted thumb anchors the
                        // drag without jumping the viewport.
                        self.active_drag = Some(target);
                        self.active_drag_anchor = Some(ScrollbarDragAnchor {
                            grab_row: row,
                            start_pos: current_pos,
                            thumb_start_rel,
                            thumb_len,
                            max,
                        });
                    } else {
                        // Clicking the track outside the thumb jumps cleanly
                        // to the clicked position and anchors any follow-up drag.
                        let clamped_row = row.clamp(track.y, track.bottom().saturating_sub(1));
                        let rel = usize::from(clamped_row.saturating_sub(track.y));
                        let span = usize::from(track.height.saturating_sub(1));
                        let pos = rel
                            .saturating_mul(max)
                            .checked_div(span)
                            .unwrap_or(0)
                            .min(max);
                        self.apply_scrollbar_position(kind, pos, max);
                        let (new_thumb_start, new_thumb_len) =
                            render::ratatui_scrollbar_thumb(usize::from(track.height), pos, max);
                        self.active_drag = Some(target);
                        self.active_drag_anchor = Some(ScrollbarDragAnchor {
                            grab_row: clamped_row,
                            start_pos: pos,
                            thumb_start_rel: new_thumb_start,
                            thumb_len: new_thumb_len,
                            max,
                        });
                    }
                    self.surface_hidden_activity_feedback(log_seq, toast_seq);
                    self.flush_pending_toast();
                    return;
                }
            }
        }
        self.active_drag = None;
        self.active_drag_anchor = None;
        self.split_drag_moved = false;
        self.on_click(col, row, area);
    }

    /// Continue an active scrollbar or split-divider drag gesture.
    pub(super) fn on_mouse_drag(&mut self, col: u16, row: u16, _area: Rect) {
        if self.mouse_select {
            self.cancel_active_drag();
            return;
        }
        if let Some(target) = self.active_drag {
            if !self.drag_target_matches_top_layer(target) {
                self.cancel_active_drag();
                return;
            }
            self.apply_drag_position(target, col, row);
        }
    }

    /// Complete an active drag gesture, persisting split-pane ratio changes.
    pub(super) fn on_mouse_up(&mut self, _col: u16, _row: u16, _area: Rect) {
        let moved = self.split_drag_moved;
        self.active_drag_anchor = None;
        self.split_drag_moved = false;
        if let Some(target) = self.active_drag.take() {
            if moved
                && matches!(target, DragTarget::SplitDivider { .. })
                && self.drag_target_matches_top_layer(target)
            {
                let log_seq = self.log_seq;
                let toast_seq = self.toast_seq;
                self.persist_split_layout(None);
                self.surface_hidden_activity_feedback(log_seq, toast_seq);
                self.flush_pending_toast();
            }
        }
    }

    fn apply_drag_position(&mut self, target: DragTarget, col: u16, row: u16) {
        match target {
            DragTarget::PageScrollbar { kind, track, max }
            | DragTarget::ModalScrollbar { kind, track, max } => {
                if max == 0 || track.height == 0 {
                    return;
                }
                let pos = if let Some(anchor) = self.active_drag_anchor {
                    Self::anchored_scrollbar_pos(anchor, track, row)
                } else {
                    let clamped_row = row.clamp(track.y, track.bottom().saturating_sub(1));
                    let rel = usize::from(clamped_row.saturating_sub(track.y));
                    let span = usize::from(track.height.saturating_sub(1));
                    rel.saturating_mul(max)
                        .checked_div(span)
                        .unwrap_or(0)
                        .min(max)
                };
                // Zero-delta / horizontal thumb drags must not retarget list
                // selection (`R2-TUI-BUG-002`).
                if self.active_drag_anchor.is_some()
                    && pos == self.scrollbar_current_pos(kind).min(max)
                {
                    return;
                }
                self.apply_scrollbar_position(kind, pos, max);
            }
            DragTarget::SplitDivider { container, .. } => {
                if container.width < 20 {
                    return;
                }
                let rel = col.saturating_sub(container.x);
                let pct = ((u32::from(rel) * 100) / u32::from(container.width)).clamp(
                    u32::from(ui_prefs::SPLIT_RATIO_MIN_PCT),
                    u32::from(ui_prefs::SPLIT_RATIO_MAX_PCT),
                ) as u8;
                self.split_ratio_pct = Some(pct);
                self.split_drag_moved = true;
            }
        }
    }

    fn apply_scrollbar_position(&mut self, kind: ScrollbarKind, pos: usize, max: usize) {
        let pos = pos.min(max);
        match kind {
            ScrollbarKind::Page => {
                let (screen, bounds, _, page_max) = self.page_view.get();
                if screen == self.screen && page_max > 0 {
                    let next = u16::try_from(pos).unwrap_or(u16::MAX).min(page_max);
                    self.page_view.set((screen, bounds, next, page_max));
                    self.action_reveal.set(false);
                }
            }
            ScrollbarKind::Dialog => {
                let (_, dialog_max) = self.dialog_view.get();
                let top = self.top_layer();
                self.sync_dialog_scroll_layer(top);
                let next = u16::try_from(pos).unwrap_or(u16::MAX).min(dialog_max);
                self.dialog_scroll.set(next);
                if top == TopLayer::Help {
                    self.help_scroll.set(next);
                }
                self.dialog_lock_hint = false;
            }
            ScrollbarKind::MoreActions => {
                if let Some((query, selected)) = self.more_actions.as_mut() {
                    let len = actions::matching(query).len();
                    if len > 0 {
                        let page_h = self.more_actions_page_h.get().max(1);
                        let max_off = len.saturating_sub(page_h);
                        let off = pos.min(max_off);
                        self.more_actions_scroll.set(off);
                        // Preserve in-view selection; clamp only when scrolled out (`R2-TUI-BUG-002`).
                        let prev = *selected;
                        if *selected < off {
                            *selected = off.min(len.saturating_sub(1));
                        } else if *selected >= off.saturating_add(page_h) {
                            *selected = off
                                .saturating_add(page_h)
                                .saturating_sub(1)
                                .min(len.saturating_sub(1));
                        }
                        if *selected != prev {
                            self.more_actions_desc_scroll.set(0);
                        }
                    }
                }
            }
            ScrollbarKind::ActivityHistory => {
                self.activity.scroll_to(pos);
            }
            ScrollbarKind::CameraControls => {
                let total = self.camera_controls_row_count();
                if total > 0 {
                    let page_h = self.cam_ctrl_page_h.get().max(1);
                    let off = pos.min(max).min(total.saturating_sub(1));
                    self.cam_ctrl_scroll.set(off);
                    let prev = self.cam_ctrl_sel;
                    if self.cam_ctrl_sel < off {
                        self.cam_ctrl_sel = off;
                    } else if self.cam_ctrl_sel >= off.saturating_add(page_h) {
                        self.cam_ctrl_sel = off
                            .saturating_add(page_h)
                            .saturating_sub(1)
                            .min(total.saturating_sub(1));
                    }
                    if self.cam_ctrl_sel != prev {
                        self.settings_filter_anchor = None;
                        self.inspector_scroll = 0;
                    }
                }
            }
            ScrollbarKind::CamerasList => {
                if self.scroll_camera_candidates_to(pos) {
                    return;
                }
                let visible = self.filtered_camera_indices();
                if let Some(&real) = visible.get(pos.min(visible.len().saturating_sub(1))) {
                    if self.cam_sel != real {
                        self.cam_sel = real;
                        self.inspector_scroll = 0;
                    }
                }
            }
            ScrollbarKind::FacesList => {
                let visible = self.filtered_face_row_indices();
                if let Some(&real) = visible.get(pos.min(visible.len().saturating_sub(1))) {
                    if self.sel != real {
                        self.sel = real;
                        self.inspector_scroll = 0;
                    }
                }
            }
            ScrollbarKind::Inspector => {
                let (screen, bounds, _, insp_max) = self.inspector_view.get();
                if screen == self.screen {
                    let next = u16::try_from(pos).unwrap_or(u16::MAX).min(insp_max);
                    self.inspector_scroll = next;
                    self.inspector_view.set((screen, bounds, next, insp_max));
                }
            }
            ScrollbarKind::DoctorSheet => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    let len = sheet.filtered_indices().len();
                    if len > 0 {
                        let h = sheet.list_height.get().max(1);
                        let prev = sheet.selected;
                        let prev_scroll = sheet.scroll.get();
                        let prev_id = sheet.selected_check_id();
                        let off = pos.min(max).min(len.saturating_sub(h));
                        sheet.scroll.set(off);
                        if sheet.selected < off {
                            sheet.selected = off;
                        } else if sheet.selected >= off.saturating_add(h) {
                            sheet.selected = off
                                .saturating_add(h)
                                .saturating_sub(1)
                                .min(len.saturating_sub(1));
                        }
                        sheet.clamp_selection();
                        if sheet.selected != prev {
                            sheet.detail_scroll = 0;
                        }
                        if off != prev_scroll
                            || sheet.selected != prev
                            || sheet.selected_check_id() != prev_id
                        {
                            sheet.feedback = None;
                        }
                    }
                }
            }
            ScrollbarKind::DoctorDetail => {
                if let Some(sheet) = self.doctor_sheet.as_mut() {
                    sheet.feedback = None;
                    sheet.detail_scroll = u16::try_from(pos)
                        .unwrap_or(u16::MAX)
                        .min(sheet.detail_max_scroll.get());
                }
            }
            ScrollbarKind::CameraDiagSheet => {
                if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                    sheet.scroll = u16::try_from(pos)
                        .unwrap_or(u16::MAX)
                        .min(sheet.max_scroll.get());
                }
            }
            ScrollbarKind::SupportReportSheet => {
                if let Some(sheet) = self.support_report_sheet.as_mut() {
                    sheet.feedback = None;
                    sheet.scroll = u16::try_from(pos)
                        .unwrap_or(u16::MAX)
                        .min(sheet.max_scroll.get());
                }
            }
            ScrollbarKind::LogsDrawer => {
                if let Some(drawer) = self.logs_drawer.as_mut() {
                    let len = drawer.filtered_len();
                    let h = drawer.list_height.get().max(1);
                    let prev_scroll = drawer.scroll;
                    let prev_following = drawer.following;
                    let prev_seq = drawer.selected_entry_seq();
                    let off = pos.min(max).min(len.saturating_sub(h));
                    drawer.following = pos >= max;
                    drawer.scroll = off;
                    if drawer.following {
                        drawer.selected = len.saturating_sub(1);
                    } else if drawer.selected < off {
                        drawer.selected = off.min(len.saturating_sub(1));
                    } else if drawer.selected >= off.saturating_add(h) {
                        drawer.selected = off
                            .saturating_add(h)
                            .saturating_sub(1)
                            .min(len.saturating_sub(1));
                    }
                    drawer.clamp_view();
                    if drawer.scroll != prev_scroll
                        || drawer.following != prev_following
                        || drawer.selected_entry_seq() != prev_seq
                    {
                        drawer.feedback = None;
                    }
                }
            }
            ScrollbarKind::CommandPalette => {
                self.scroll_command_palette_to(pos.min(max));
            }
        }
    }

    /// Place cursor in an inline text field from a left click inside its rect.
    fn handle_text_field_click(
        &mut self,
        kind: TextFieldKind,
        origin_x: u16,
        scroll_cols: usize,
        painted_caret_col: Option<usize>,
        col: u16,
    ) {
        let rel_col = usize::from(col.saturating_sub(origin_x));
        match kind {
            TextFieldKind::ModalInput => {
                if let Some((_, buf, pending)) = &self.input {
                    let masked = pending.masked() && !self.input_reveal;
                    let mut cursor = self.input_cursor.get();
                    cursor.click_to_place_with_caret(
                        buf,
                        masked,
                        scroll_cols,
                        painted_caret_col,
                        rel_col,
                    );
                    self.input_cursor.set(cursor);
                }
            }
            TextFieldKind::MoreActions => {
                if let Some((query, _)) = &self.more_actions {
                    let mut cursor = self.more_actions_cursor.get();
                    cursor.click_to_place_with_caret(
                        query,
                        false,
                        scroll_cols,
                        painted_caret_col,
                        rel_col,
                    );
                    self.more_actions_cursor.set(cursor);
                }
            }
            TextFieldKind::Palette => {
                if let Some(pal) = &self.palette {
                    let mut cursor = self.palette_cursor.get();
                    cursor.click_to_place_with_caret(
                        &pal.query,
                        false,
                        scroll_cols,
                        painted_caret_col,
                        rel_col,
                    );
                    self.palette_cursor.set(cursor);
                }
            }
            TextFieldKind::FilterBar => {
                if let Some(fb) = self.filter_bar.as_mut() {
                    fb.editing = true;
                    fb.input
                        .click_to_place_with_caret(scroll_cols, painted_caret_col, rel_col);
                }
            }
            TextFieldKind::LogsFilter => {
                if let Some(drawer) = self.logs_drawer.as_mut() {
                    drawer.filter_active = true;
                    drawer.feedback = None;
                    let mut cur = drawer.filter_cursor.get();
                    cur.click_to_place_with_caret(
                        &drawer.filter_query,
                        false,
                        scroll_cols,
                        painted_caret_col,
                        rel_col,
                    );
                    drawer.filter_cursor.set(cur);
                }
            }
        }
    }

    /// Open a keyboard-triggered (`Shift+F10`) context popover for the active
    /// screen's selected item.
    pub(super) fn open_context_menu_for_selection(&mut self) {
        if self.dialog_open()
            || self.palette.is_some()
            || self.more_actions.is_some()
            || self.sections.is_some()
            || self.activity_history_open
            || self.active_sheet_open()
            || self.enroll.is_some()
            || self.daemon_task_running()
        {
            return;
        }
        let anchor = self
            .window_area
            .get()
            .map_or((12, 8), |a| (a.x + a.width / 3, a.y + a.height / 3));
        match self.screen {
            SC_CAMERA_CONTROLS | SC_SETTINGS => {
                if let Some(key) = self.selected_setting_key() {
                    self.prepare_settings_row_context_menu(key, None, anchor.0, anchor.1);
                }
            }
            SC_PROFILES => {
                if self.filtered_face_row_indices().contains(&self.sel) {
                    self.open_page_context_menu(PageRowHit::FaceRow(self.sel), anchor.0, anchor.1);
                }
            }
            SC_CAMERAS => {
                if self.filtered_camera_indices().contains(&self.cam_sel) {
                    self.open_page_context_menu(
                        PageRowHit::CameraPair(self.cam_sel),
                        anchor.0,
                        anchor.1,
                    );
                }
            }
            SC_REPAIR => {
                if self.filtered_repair_indices().contains(&self.repair_sel) {
                    self.open_page_context_menu(
                        PageRowHit::DiagnosticCheck(self.repair_sel),
                        anchor.0,
                        anchor.1,
                    );
                }
            }
            SC_PAM => {
                self.open_page_context_menu(PageRowHit::LoginService, anchor.0, anchor.1);
            }
            _ => {}
        }
    }

    /// Right-click fallback for non-settings pages (Faces, Cameras, Diagnostics,
    /// Login & Apps).
    pub(super) fn on_page_right_click(&mut self, col: u16, row: u16) {
        let hit = self
            .page_row_hits
            .borrow()
            .iter()
            .find(|(rect, _)| rect.contains((col, row).into()))
            .map(|&(_, hit)| hit);
        let Some(hit) = hit else {
            self.page_context_menu = None;
            return;
        };
        self.open_page_context_menu(hit, col, row);
    }

    /// Build and open an elevated [`PageContextMenu`] anchored near `(anchor_x, anchor_y)`.
    /// Every mutating, root, or camera-opening entry delegates to its existing
    /// confirmation/input route and never mutates directly.
    pub(super) fn open_page_context_menu(&mut self, hit: PageRowHit, anchor_x: u16, anchor_y: u16) {
        if self.confirm.is_none() && self.suspend.is_none() {
            self.cancel_parked_enrollment(Some("paused enrollment cancelled: opened context menu"));
        }
        self.action_focus = None;
        self.action_reveal.set(false);
        self.context_menu = None;
        if let Some(fb) = self.filter_bar.as_mut() {
            fb.editing = false;
        }
        let quoted_user = crate::enroll_cmd::shell_single_quote(&self.user);
        let menu = match hit {
            PageRowHit::FaceRow(idx) => {
                let rows = self.rows();
                let Some(&row_kind) = rows.get(idx) else {
                    return;
                };
                if self.sel != idx {
                    self.sel = idx;
                    self.inspector_scroll = 0;
                }
                match row_kind {
                    Row::Profile(pi) | Row::PrimaryCamera(pi) => {
                        let name = self.profiles[pi].name.clone();
                        let full = views::faces::profile_at_scan_limit(&self.profiles[pi]);
                        let mut items = vec![
                            PageContextMenuItem::details("Show or Hide Scans"),
                            PageContextMenuItem::confirm_improve(
                                name.clone(),
                                self.profile_generation,
                            ),
                            PageContextMenuItem::key(
                                if full {
                                    "Refresh Oldest Scans (at 30-scan cap)…"
                                } else {
                                    "Refresh Oldest Scans…"
                                },
                                "R",
                                'R',
                            ),
                            PageContextMenuItem::confirm_test_rgb(),
                        ];
                        if matches!(row_kind, Row::Profile(_)) {
                            items.push(PageContextMenuItem::key("Rename Profile…", "n", 'n'));
                            items.push(PageContextMenuItem::key("Delete Profile…", "d", 'd'));
                        }
                        items.push(PageContextMenuItem::copy_cli(format!(
                            "irlume profiles list --user {quoted_user}"
                        )));
                        PageContextMenu {
                            title: format!("Face: {name}"),
                            anchor_x,
                            anchor_y,
                            selected: 0,
                            items,
                        }
                    }
                    Row::Scan(pi, si) => {
                        let scan = self.profiles[pi].scans[si].clone();
                        PageContextMenu {
                            title: format!("Scan: {scan}"),
                            anchor_x,
                            anchor_y,
                            selected: 0,
                            items: vec![
                                PageContextMenuItem::key("Rename Scan…", "n", 'n'),
                                PageContextMenuItem::key("Delete Scan…", "d", 'd'),
                                PageContextMenuItem::copy_cli(format!(
                                    "irlume profiles list --user {quoted_user}"
                                )),
                            ],
                        }
                    }
                    Row::AddedCamera(gi, _) => PageContextMenu {
                        title: format!("Added camera #{}", gi + 1),
                        anchor_x,
                        anchor_y,
                        selected: 0,
                        items: vec![
                            PageContextMenuItem::key("Remove Added Camera…", "d", 'd'),
                            PageContextMenuItem::copy_cli(format!(
                                "irlume profiles list --user {quoted_user}"
                            )),
                        ],
                    },
                }
            }
            PageRowHit::CameraPair(idx) => {
                let Some(pair) = self.pairs.get(idx).cloned() else {
                    return;
                };
                if self.cam_sel != idx {
                    self.cam_sel = idx;
                    self.inspector_scroll = 0;
                }
                let role = self.camera_role(&pair);
                let configured = self.is_configured_camera_pair(&pair);
                let mut items = vec![
                    PageContextMenuItem::details("Camera Details"),
                    PageContextMenuItem::key("Use This Camera Pair…", "u", 'u'),
                ];
                if role != CameraRole::Primary {
                    items.push(PageContextMenuItem::key(
                        "Add as Secondary Camera…",
                        "a",
                        'a',
                    ));
                }
                if configured {
                    items.push(PageContextMenuItem::key("Tune Capture Mode…", "t", 't'));
                    items.push(PageContextMenuItem::key("Inspect Qualification…", "c", 'c'));
                }
                items.push(PageContextMenuItem::copy_cli(format!(
                    "sudo irlume set-cameras {} {}",
                    crate::enroll_cmd::shell_single_quote(&pair.rgb),
                    crate::enroll_cmd::shell_single_quote(&pair.ir),
                )));
                PageContextMenu {
                    title: camera_row_name(&pair),
                    anchor_x,
                    anchor_y,
                    selected: 0,
                    items,
                }
            }
            PageRowHit::DiagnosticCheck(idx) => {
                let Some(check) = self.repair.get(idx).cloned() else {
                    return;
                };
                if self.repair_sel != idx {
                    self.repair_sel = idx;
                    self.inspector_scroll = 0;
                }
                self.repair_reveal.set(true);
                let fix_id = diagnostic_fix_id(&check.fix);
                let mut items = vec![PageContextMenuItem::diagnostic_details(
                    "Show or Hide Details",
                    check.label.clone(),
                    fix_id.clone(),
                )];
                if !matches!(check.fix, Fix::None) {
                    items.push(PageContextMenuItem::diagnostic_fix(
                        check.label.clone(),
                        fix_id,
                    ));
                }
                items.push(PageContextMenuItem::key("Recheck Diagnostics", "r", 'r'));
                items.push(PageContextMenuItem::key("Create Support Report…", "s", 's'));
                if self.advanced {
                    items.push(PageContextMenuItem::key("Record 60s Trace…", "T", 'T'));
                }
                items.push(PageContextMenuItem::copy_cli(format!(
                    "irlume doctor --user {quoted_user}"
                )));
                PageContextMenu {
                    title: check.label,
                    anchor_x,
                    anchor_y,
                    selected: 0,
                    items,
                }
            }
            PageRowHit::LoginService => {
                let mut items = vec![
                    PageContextMenuItem::key("Connect Login…", "w", 'w'),
                    PageContextMenuItem::key("Configure Sudo…", "u", 'u'),
                    PageContextMenuItem::key("Configure App Prompts…", "p", 'p'),
                    PageContextMenuItem::key("Show Login Status", "s", 's'),
                    PageContextMenuItem::key("Disconnect Login…", "x", 'x'),
                    PageContextMenuItem::copy_cli("irlume login status"),
                ];
                if self.bitwarden_setup_needed() {
                    items.insert(
                        3,
                        PageContextMenuItem::key("Configure Bitwarden…", "b", 'b'),
                    );
                }
                PageContextMenu {
                    title: "Login & Apps".into(),
                    anchor_x,
                    anchor_y,
                    selected: 0,
                    items,
                }
            }
        };
        self.page_context_menu = Some(menu);
    }

    /// Execute one selected item from [`Self::page_context_menu`].
    pub(super) fn execute_page_context_menu_item(&mut self, index: usize) {
        let Some(menu) = self.page_context_menu.take() else {
            return;
        };
        let Some(item) = menu.items.get(index) else {
            return;
        };
        self.action_focus = None;
        if let Some(fb) = self.filter_bar.as_mut() {
            fb.editing = false;
        }
        match &item.action {
            PageContextAction::TriggerKey(ch) => self.on_key(KeyCode::Char(*ch)),
            PageContextAction::OpenDetails => self.on_key(KeyCode::Enter),
            PageContextAction::OpenDiagnosticDetails { label, fix_id } => {
                let matching_idx = self.filtered_repair_indices().into_iter().find(|&idx| {
                    self.repair
                        .get(idx)
                        .is_some_and(|c| c.label == *label && diagnostic_fix_id(&c.fix) == *fix_id)
                });
                if let Some(idx) = matching_idx {
                    self.repair_sel = idx;
                    self.repair_expanded = !self.repair_expanded;
                    self.repair_reveal.set(true);
                } else {
                    self.log(
                        '·',
                        "diagnostics changed while the menu was open; re-select the check",
                    );
                }
            }
            PageContextAction::FixDiagnosticCheck { label, fix_id } => {
                let matching_idx = self.filtered_repair_indices().into_iter().find(|&idx| {
                    self.repair
                        .get(idx)
                        .is_some_and(|c| c.label == *label && diagnostic_fix_id(&c.fix) == *fix_id)
                });
                if let Some(idx) = matching_idx {
                    self.repair_sel = idx;
                    self.repair_reveal.set(true);
                    self.apply_fix(idx);
                } else {
                    self.log(
                        '·',
                        "diagnostics changed while the menu was open; re-select the check before fixing",
                    );
                    self.show_toast_kind(
                        "Check changed after refresh; re-open menu to fix",
                        ToastKind::Warn,
                    );
                }
            }
            PageContextAction::ConfirmImproveProfile {
                profile,
                generation,
            } => {
                if *generation != self.profile_generation {
                    self.set_error(
                        "The face store changed while the menu was open. Refresh Faces and try again.",
                    );
                    return;
                }
                if self.capture_blocked() {
                    self.set_error(crate::CAPTURE_BLOCKED);
                    return;
                }
                self.confirm = Some((
                    format!(
                        "Add scans to improve recognition for '{profile}'?\n\n\
                         This engages the camera to capture up to {ADD_SCANS} additional scans for this profile. OS approval is required for non-root users."
                    ),
                    "Add scans",
                    ConfirmAct::ImproveProfile {
                        profile: profile.clone(),
                        generation: *generation,
                    },
                ));
            }
            PageContextAction::ConfirmTestRecognition => {
                if self.capture_blocked() {
                    self.set_error(crate::CAPTURE_BLOCKED);
                    return;
                }
                if !self.caps.rgb {
                    self.log('·', "current camera availability is unconfirmed; inspect Cameras or Diagnostics before face enrollment/identify");
                    return;
                }
                if self.profiles_loaded && self.profiles.is_empty() {
                    self.log('·', "enroll a face first; there is nothing to recognize");
                    return;
                }
                self.confirm = Some((
                    format!(
                        "Test RGB face recognition for '{}'?\n\n\
                         This opens the camera for one RGB recognition check without unlocking anything.",
                        self.user
                    ),
                    "Test",
                    ConfirmAct::TestRecognition,
                ));
            }
            PageContextAction::CopyCliCommand(cmd) => {
                let _ = self.copy_cli_command_osc52(cmd);
            }
        }
    }

    /// Copy a share-safe CLI command via gated OSC 52 with Activity/toast fallback.
    pub(super) fn copy_cli_command_osc52(
        &mut self,
        command: &str,
    ) -> widgets::context_menu::CopyOutcome {
        let emitted = widgets::context_menu::copy_via_osc52(command);
        #[cfg(test)]
        if let Some(ref seq) = emitted {
            self.clipboard_output.extend_from_slice(seq.as_bytes());
        }
        if emitted.is_some() {
            self.log(
                '✓',
                format!("clipboard request sent (CLI command): {command}"),
            );
            self.show_toast("Clipboard request sent (CLI command)", false);
            widgets::context_menu::CopyOutcome::SentToClipboard
        } else {
            self.log('·', format!("CLI command: {command}"));
            self.show_toast(format!("CLI: {command}"), false);
            widgets::context_menu::CopyOutcome::FallbackLogged
        }
    }

    /// Copy text (e.g. a saved report path or log line) via gated OSC 52.
    /// When `echo_on_fallback` is false (used for raw journal log lines), a
    /// clipboard fallback logs a short non-sensitive note rather than echoing
    /// the raw line into Session Activity.
    pub(super) fn copy_text_osc52(
        &mut self,
        label: &str,
        text: &str,
        echo_on_fallback: bool,
    ) -> widgets::context_menu::CopyOutcome {
        let emitted = widgets::context_menu::copy_via_osc52(text);
        #[cfg(test)]
        if let Some(ref seq) = emitted {
            self.clipboard_output.extend_from_slice(seq.as_bytes());
        }
        if emitted.is_some() {
            self.log('✓', format!("clipboard request sent ({label})"));
            self.show_toast(format!("Clipboard request sent ({label})"), false);
            widgets::context_menu::CopyOutcome::SentToClipboard
        } else if echo_on_fallback {
            self.log('·', format!("{label}: {text}"));
            self.show_toast(format!("Clipboard unavailable ({label} logged)"), false);
            widgets::context_menu::CopyOutcome::FallbackLogged
        } else {
            self.log(
                '·',
                format!(
                    "clipboard unavailable; could not copy {label} (OSC 52 unsupported or > 512 B)"
                ),
            );
            self.show_toast(
                format!("Clipboard unavailable for {label} (OSC 52 unsupported or > 512 B)"),
                false,
            );
            widgets::context_menu::CopyOutcome::Unavailable
        }
    }

    /// Map a mouse click (or touchscreen tap, delivered as the same left-click)
    /// to an action: a sidebar row jumps to that screen, a footer chip or the
    /// first-run button replays its key. Clicks while a modal/flow owns the
    /// screen are ignored.
    pub(super) fn on_click(&mut self, col: u16, row: u16, area: Rect) {
        let log_seq = self.log_seq;
        let toast_seq = self.toast_seq;
        let prev_layer = self.top_layer();
        self.on_click_inner(col, row, area);
        if self.top_layer() != prev_layer {
            self.cancel_active_drag();
        }
        self.surface_hidden_activity_feedback(log_seq, toast_seq);
        self.flush_pending_toast();
    }

    fn on_click_inner(&mut self, col: u16, row: u16, area: Rect) {
        let last_click = self.repair_click.take();
        let last_action_click = self.action_click.take();
        let top = self.top_layer();
        if top == TopLayer::ActivityHistory {
            let hit = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(rect, click)| rect.contains((col, row).into()).then_some(*click));
            match hit {
                Some(Click::DialogKey(key)) => self.on_key(key),
                Some(Click::ScrollActivityHistory(pos)) => self.activity.scroll_to(pos),
                _ => {}
            }
            return;
        }
        // Blocking modals own pointer clicks exclusively: never fire underlying
        // overlay actions and never dismiss on outside clicks.
        if self.blocking_modal_open() {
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
                Some(Click::TextField {
                    kind: TextFieldKind::ModalInput,
                    origin_x,
                    scroll_cols,
                    painted_caret_col,
                }) if top == TopLayer::Input => {
                    self.dialog_lock_hint = false;
                    self.handle_text_field_click(
                        TextFieldKind::ModalInput,
                        origin_x,
                        scroll_cols,
                        painted_caret_col,
                        col,
                    );
                }
                Some(Click::ToggleInputReveal) if top == TopLayer::Input => {
                    if self.input.as_ref().is_some_and(|(_, _, p)| p.masked()) {
                        self.input_reveal = !self.input_reveal;
                        self.dialog_lock_hint = false;
                    }
                }
                Some(Click::ScrollDialog(pos)) => {
                    let (_, max) = self.dialog_view.get();
                    self.sync_dialog_scroll_layer(top);
                    self.dialog_scroll.set(pos.min(max));
                    self.dialog_lock_hint = false;
                }
                _ => {
                    let outside = self
                        .overlay_rect
                        .get()
                        .is_some_and(|rect| !rect.contains((col, row).into()));
                    if outside {
                        self.dialog_lock_hint = true;
                    }
                }
            }
            return;
        }
        // Non-blocking overlay tier: only the single top overlay owns clicks.
        if top != TopLayer::Page {
            let target = self
                .click_targets
                .borrow()
                .iter()
                .find_map(|(r, c)| r.contains((col, row).into()).then_some(*c));
            match target {
                Some(Click::CloseSheet)
                    if !self.dialog_open() && !self.running_daemon_sheet_open() =>
                {
                    if self.palette.is_some() {
                        self.palette = None;
                    } else {
                        self.close_active_sheets();
                    }
                }
                Some(Click::DoctorFilter(filter)) if top == TopLayer::DoctorSheet => {
                    if let Some(sheet) = self.doctor_sheet.as_mut() {
                        sheet.feedback = None;
                        sheet.set_filter(filter);
                    }
                }
                Some(Click::DoctorRow(idx)) if top == TopLayer::DoctorSheet => {
                    if let Some(sheet) = self.doctor_sheet.as_mut() {
                        sheet.feedback = None;
                        if sheet.selected == idx {
                            sheet.toggle_expanded();
                        } else {
                            sheet.selected = idx;
                            sheet.detail_scroll = 0;
                            sheet.clamp_selection();
                        }
                    }
                }
                Some(Click::ScrollDoctorSheet(pos)) if top == TopLayer::DoctorSheet => {
                    if let Some(sheet) = self.doctor_sheet.as_mut() {
                        sheet.feedback = None;
                        let prev = sheet.selected;
                        sheet.scroll.set(pos);
                        sheet.selected = pos;
                        sheet.clamp_selection();
                        if sheet.selected != prev {
                            sheet.detail_scroll = 0;
                        }
                    }
                }
                Some(Click::ScrollDoctorDetail(pos)) if top == TopLayer::DoctorSheet => {
                    if let Some(sheet) = self.doctor_sheet.as_mut() {
                        sheet.feedback = None;
                        sheet.detail_scroll = pos.min(sheet.detail_max_scroll.get());
                    }
                }
                Some(Click::ScrollCameraDiagSheet(pos)) if top == TopLayer::CameraDiagSheet => {
                    if let Some(sheet) = self.camera_diag_sheet.as_mut() {
                        sheet.scroll = pos.min(sheet.max_scroll.get());
                    }
                }
                Some(Click::ScrollSupportReportSheet(pos))
                    if top == TopLayer::SupportReportSheet =>
                {
                    if let Some(sheet) = self.support_report_sheet.as_mut() {
                        sheet.feedback = None;
                        sheet.scroll = pos.min(sheet.max_scroll.get());
                    }
                }
                Some(Click::SupportReportCopyPath) if top == TopLayer::SupportReportSheet => {
                    self.handle_support_report_sheet_key(KeyCode::Char('y'));
                }
                Some(Click::LogsLevel(level)) if top == TopLayer::LogsDrawer => {
                    if let Some(drawer) = self.logs_drawer.as_mut() {
                        drawer.feedback = None;
                        drawer.set_level_filter(level);
                    }
                }
                Some(Click::LogsRow(idx)) if top == TopLayer::LogsDrawer => {
                    if let Some(drawer) = self.logs_drawer.as_mut() {
                        drawer.feedback = None;
                        drawer.following = false;
                        drawer.selected = idx;
                        drawer.clamp_view();
                    }
                }
                Some(Click::LogsToggleFollow) if top == TopLayer::LogsDrawer => {
                    if let Some(drawer) = self.logs_drawer.as_mut() {
                        drawer.feedback = None;
                        drawer.toggle_follow();
                    }
                }
                Some(Click::LogsToggleSource) if top == TopLayer::LogsDrawer => {
                    if let Some(drawer) = self.logs_drawer.as_mut() {
                        drawer.toggle_source();
                    }
                }
                Some(Click::LogsSudoHandoff) if top == TopLayer::LogsDrawer => {
                    self.prompt_sudo_logs_handoff();
                }
                Some(Click::ScrollLogsDrawer(pos)) if top == TopLayer::LogsDrawer => {
                    if let Some(drawer) = self.logs_drawer.as_mut() {
                        drawer.feedback = None;
                        drawer.following = false;
                        drawer.scroll = pos;
                        drawer.selected = pos;
                        drawer.clamp_view();
                    }
                }
                Some(Click::ScrollCommandPalette(pos)) if top == TopLayer::Palette => {
                    self.scroll_command_palette_to(pos);
                }
                Some(Click::DialogKey(key)) => {
                    self.dialog_lock_hint = false;
                    self.on_key(key);
                }
                Some(Click::TextField {
                    kind,
                    origin_x,
                    scroll_cols,
                    painted_caret_col,
                }) => {
                    self.dialog_lock_hint = false;
                    self.handle_text_field_click(
                        kind,
                        origin_x,
                        scroll_cols,
                        painted_caret_col,
                        col,
                    );
                }
                Some(Click::PaletteRow(index)) if top == TopLayer::Palette => {
                    let chosen = self.palette.as_ref().and_then(|p| {
                        self.palette_entries(&p.query)
                            .get(index)
                            .map(|(_, _, action)| *action)
                    });
                    if let Some(action) = chosen {
                        self.execute_palette_action(action);
                    }
                }
                Some(Click::ContextMenuItem(index)) if top == TopLayer::ContextMenu => {
                    self.execute_context_menu_item(index);
                }
                Some(Click::PageContextMenuItem(index)) if top == TopLayer::PageContextMenu => {
                    self.execute_page_context_menu_item(index);
                }
                Some(Click::ScrollDialog(pos))
                    if matches!(top, TopLayer::Help | TopLayer::LiveOverlay) =>
                {
                    let (_, max) = self.dialog_view.get();
                    let next = pos.min(max);
                    self.sync_dialog_scroll_layer(top);
                    self.dialog_scroll.set(next);
                    if top == TopLayer::Help {
                        self.help_scroll.set(next);
                    }
                    self.dialog_lock_hint = false;
                }
                Some(Click::ScrollMoreActions(pos)) if top == TopLayer::MoreActions => {
                    if let Some((query, selected)) = self.more_actions.as_mut() {
                        let len = actions::matching(query).len();
                        if len > 0 {
                            let page_h = self.more_actions_page_h.get().max(1);
                            let off = pos.min(len.saturating_sub(page_h));
                            self.more_actions_scroll.set(off);
                            let next = off.min(len.saturating_sub(1));
                            if *selected != next {
                                *selected = next;
                                self.more_actions_desc_scroll.set(0);
                            }
                        }
                    }
                }
                Some(Click::ActionRow(index)) if top == TopLayer::MoreActions => {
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
                            if *selected != index {
                                self.more_actions_desc_scroll.set(0);
                            }
                            *selected = index;
                        }
                        if is_double_click {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.action_click = Some((index, self.now()));
                        }
                    }
                }
                Some(Click::SectionRow(index)) if top == TopLayer::Sections => {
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
                // End inline filter editing before dispatching Activity clicks,
                // using the same rule as other pointer-selected actions so
                // clicking [A] or [L] toggles Activity instead of typing into
                // the filter input.
                if self.filter_bar_editing() {
                    if let Some(fb) = self.filter_bar.as_mut() {
                        if fb.input.is_empty() {
                            self.filter_bar = None;
                        } else {
                            fb.editing = false;
                        }
                    }
                    self.clamp_selection_to_filter();
                }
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
            // End inline filter editing before dispatching pointer-selected
            // page actions so letter hotkeys execute instead of typing into
            // the filter box, while preserving the active filter query and
            // keeping filter text-field clicks and clearing separate.
            if self.filter_bar_editing()
                && !matches!(
                    c,
                    Click::TextField {
                        kind: TextFieldKind::FilterBar,
                        ..
                    } | Click::ClearFilter
                )
            {
                if let Some(fb) = self.filter_bar.as_mut() {
                    if fb.input.is_empty() {
                        self.filter_bar = None;
                    } else {
                        fb.editing = false;
                    }
                }
                self.clamp_selection_to_filter();
            }
            match c {
                Click::Key(kc) => self.on_key(kc),
                Click::DialogKey(_)
                | Click::ActionRow(_)
                | Click::SectionRow(_)
                | Click::PaletteRow(_)
                | Click::ContextMenuItem(_)
                | Click::PageContextMenuItem(_)
                | Click::ToggleInputReveal
                | Click::ScrollDialog(_)
                | Click::ScrollMoreActions(_)
                | Click::ScrollActivityHistory(_)
                | Click::CloseSheet
                | Click::DoctorFilter(_)
                | Click::DoctorRow(_)
                | Click::ScrollDoctorSheet(_)
                | Click::ScrollDoctorDetail(_)
                | Click::ScrollCameraDiagSheet(_)
                | Click::ScrollSupportReportSheet(_)
                | Click::SupportReportCopyPath
                | Click::LogsLevel(_)
                | Click::LogsRow(_)
                | Click::LogsToggleFollow
                | Click::LogsToggleSource
                | Click::LogsSudoHandoff
                | Click::ScrollLogsDrawer(_)
                | Click::ScrollCommandPalette(_) => {}
                Click::ScrollInspector(pos) => {
                    let (screen, bounds, _, max) = self.inspector_view.get();
                    if screen == self.screen {
                        let next = pos.min(max);
                        self.inspector_scroll = next;
                        self.inspector_view.set((screen, bounds, next, max));
                    }
                }
                Click::ScrollCameraControls(pos) => {
                    let total = self.camera_controls_row_count();
                    if total > 0 {
                        let next = pos.min(total.saturating_sub(1));
                        self.cam_ctrl_scroll.set(pos);
                        if self.cam_ctrl_sel != next {
                            self.cam_ctrl_sel = next;
                            self.settings_filter_anchor = None;
                            self.inspector_scroll = 0;
                        }
                    }
                }
                Click::TextField {
                    kind,
                    origin_x,
                    scroll_cols,
                    painted_caret_col,
                } => {
                    self.handle_text_field_click(
                        kind,
                        origin_x,
                        scroll_cols,
                        painted_caret_col,
                        col,
                    );
                }
                Click::ClearFilter => {
                    self.clear_filter_bar();
                }
                Click::DiagnosticsTab(tab) => {
                    self.repair_tab = tab;
                    let visible = self.filtered_repair_indices();
                    self.repair_sel = visible.first().copied().unwrap_or(self.repair.len());
                    self.repair_reveal.set(true);
                    self.inspector_scroll = 0;
                }
                Click::FixCheck(idx) => {
                    let visible = !self.diagnostics_filtered()
                        || self.filtered_repair_indices().contains(&idx);
                    if idx < self.repair.len() && visible {
                        self.repair_sel = idx;
                        self.inspector_scroll = 0;
                        self.apply_fix(idx);
                    }
                }
                Click::PamRow(idx) => {
                    let count = self.pam_selectable_row_count();
                    if idx < count {
                        self.pam_sel = idx;
                        self.pam_reveal.set(true);
                    }
                }
                Click::TogglePamUninstalled => {
                    let installed = self
                        .pam_cache
                        .rows
                        .iter()
                        .filter(|(_, present, _)| *present)
                        .count();
                    if self.pam_cache.rows.iter().any(|(_, present, _)| !*present) {
                        self.pam_sel = installed;
                        self.pam_show_uninstalled = !self.pam_show_uninstalled;
                        self.pam_reveal.set(true);
                    }
                }
                Click::CameraTab(tab) => {
                    let prev = self.selected_setting_row_id();
                    self.cam_ctrl_tab = tab;
                    self.restore_setting_selection(prev, true);
                }
                Click::SettingsTab(tab) => {
                    let prev = self.selected_setting_row_id();
                    self.settings_tab = tab;
                    self.restore_setting_selection(prev, true);
                }
                Click::SettingSelect(idx) => {
                    self.settings_filter_anchor = None;
                    match self.screen {
                        SC_CAMERA_CONTROLS => {
                            let len = self.camera_controls_row_count();
                            if idx < len {
                                if self.cam_ctrl_sel == idx {
                                    self.cam_ctrl_details_expanded =
                                        !self.cam_ctrl_details_expanded;
                                    self.inspector_scroll = if self.cam_ctrl_details_expanded {
                                        u16::MAX
                                    } else {
                                        0
                                    };
                                } else {
                                    self.cam_ctrl_sel = idx;
                                    self.inspector_scroll = 0;
                                }
                            }
                        }
                        SC_SETTINGS => {
                            let len = self.settings_section_row_count();
                            if idx < len {
                                if self.settings_sel == idx {
                                    self.settings_details_expanded =
                                        !self.settings_details_expanded;
                                    self.inspector_scroll = if self.settings_details_expanded {
                                        u16::MAX
                                    } else {
                                        0
                                    };
                                    if self.settings_details_expanded {
                                        self.settings_reveal.set(true);
                                    }
                                } else {
                                    self.settings_sel = idx;
                                    self.inspector_scroll = 0;
                                }
                            }
                        }
                        _ => {}
                    }
                }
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
                        if target == SC_REPAIR {
                            self.open_diagnostics_for_overview_problem();
                        } else {
                            self.enter_screen(target);
                        }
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
                            self.inspector_scroll = 0;
                            self.repair_reveal.set(true);
                        }
                        self.repair_click = Some((col, row, self.now(), i));
                    }
                    SC_CAMERAS if i < self.pairs.len() => {
                        if self.cam_sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.cam_sel = i;
                            self.inspector_scroll = 0;
                        }
                    }
                    // A second click on the selected row is Enter.
                    SC_PROFILES if i < self.rows().len() => {
                        if self.sel == i {
                            self.on_key(KeyCode::Enter);
                        } else {
                            self.sel = i;
                            self.inspector_scroll = 0;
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
            SC_WELCOME => self.welcome_screen_actions(),
            SC_REPAIR => self.repair_screen_actions(),
            SC_CAMERAS => self.cameras_screen_actions(),
            SC_CAMERA_CONTROLS => self.camera_controls_screen_actions(),
            SC_PROFILES => {
                let camera_observed_absent = !self.caps.rgb
                    && !self.reported_caps.rgb
                    && (self.probes_landed || self.health.is_some());
                if camera_observed_absent {
                    &[
                        ("n", "Rename…"),
                        ("d", "Delete…"),
                        ("enter", "Show or Hide Scans"),
                    ]
                } else {
                    &[
                        ("e", "Enroll Face…"),
                        ("a", "Improve Recognition"),
                        ("R", "Refresh Scans…"),
                        ("n", "Rename…"),
                        ("d", "Delete…"),
                        ("t", "Test Auth…"),
                        ("i", "Test Recognition (RGB)"),
                        ("enter", "Show or Hide Scans"),
                    ]
                }
            }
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
            SC_RECOVERY => {
                if self.recovery_setup_blocker().is_some() {
                    &[("t", "Restore…"), ("f", "Forget…")]
                } else {
                    &[("s", "Set Recovery…"), ("t", "Restore…"), ("f", "Forget…")]
                }
            }
            SC_FINGERPRINT => &[
                ("a", "Enroll Finger…"),
                ("t", "Test Finger"),
                ("e", "Enable Fingerprint…"),
                ("d", "Disable…"),
                ("x", "Reset…"),
            ],
            SC_PAM => self.pam_screen_actions(),
            SC_SETTINGS => self.settings_screen_actions(),
            _ => &[("r", "Refresh Status")],
        }
    }

    /// The full keymap for the [?] overlay: the global keys plus every action
    /// of the CURRENT screen (tier two of the disclosure ladder).
    pub(super) fn help_body(&self) -> String {
        let mut b = String::from(
            "Global\n\
             \x20              i  Test RGB recognition (F2: Test authentication)\n\
             \x20         Ctrl+K  Command Palette (settings, controls, screens)\n\
             \x20     / / Ctrl+F  Filter current list (Esc clears filter)\n\
             \x20             F2  More actions (PgUp/Dn, Home/End, search)\n\
             \x20             F4  Daemon, camera inventory and observation age\n\
             \x20             F3  Choose a section (click or arrows + Enter)\n\
             \x20             F6  Focus page actions / return to page list\n\
             \x20      Shift+F10  Open context menu (also Alt+Enter / Menu)\n\
             \x20 ↑↓ + Enter/Spc  Choose and activate a focused action\n\
             \x20Tab / Shift+Tab  Switch section forward / backward (or ←→)\n\
             \x20  Alt+← / Alt+→  Back / forward in navigation history\n\
             \x20            0-9  Jump to section:\n\
             \x20                   1 Overview  2 Faces  3 Wallet  4 Recovery\n\
             \x20                   5 Login  6 Diagnostics  7 Cameras\n\
             \x20                   8 Preferences  9 Fingerprint  0 Controls\n\
             \x20          g / G  First / last row (pages with a list)\n\
             \x20              v  Show / hide technical tools\n\
             \x20     Ctrl+R / r  refresh this page\n\
             \x20              A  Expand / collapse activity panel\n\
             Shift+L / Ctrl+L  Full session history and wrapped details\n\
             \x20    PgUp / PgDn  Read page with F6 focus; otherwise Activity\n\
             \x20     Home / End  Oldest / newest Activity (or modal top/end)\n\
             \x20            Esc  dismiss overlay, filter, or panel (never quits)\n\
             \x20              h  Overview        q / Ctrl+Q  Quit\n\
             \x20Click / R-click  Rows, toggles, scrollbars, split divider, menus\n\
             \x20        Dialogs  ↑↓ / PgUp/Dn / Home/End scroll long text\n\
             \x20              M  Release mouse (highlight / copy)\n\n\
             This screen\n",
        );
        for (k, d) in self.screen_actions() {
            b.push_str(&format!("  {k:<7} {d}\n"));
        }
        b
    }
}

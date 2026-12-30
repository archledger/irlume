// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Regression tests for mouse-first GUI ergonomics:
// hover highlights, inline toggle switches, More actions double-click, overlay
// close buttons and safe backdrop rules, vertical scrollbars, bracketed paste,
// masked input show/hide, and timed toast notifications.

#[test]
fn pointer_hover_highlights_sidebar_and_clears_on_key_without_cancelling_launch() {
    use ratatui::crossterm::event::{KeyModifiers, MouseEvent, MouseEventKind};

    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.recompute_visible();
    app.profiles = vec![profile("Alex", &["front"])];
    app.profiles_loaded = true;
    app.launch_destination = Some((SC_WELCOME, SC_PROFILES));

    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_window(f)).unwrap();

    // Locate the inactive "Faces" row inside the sidebar and move the pointer over it.
    let buf_before = term.backend().buffer().clone();
    let [_, _, body, _, _] = app.frame_rows(area);
    let (sidebar, _) = app.body_split(body);
    let sb = sidebar.expect("120-col terminal renders sidebar");
    let inner = Block::bordered().inner(sb);
    let faces_idx = app
        .sidebar_rows()
        .iter()
        .position(|r| matches!(r, SidebarRow::Nav(s) if *s == SC_PROFILES))
        .expect("Faces row present in sidebar");
    let hover_col = inner.x + 4;
    let hover_row = inner.y + faces_idx as u16;

    app.on_window_event(
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Moved,
            column: hover_col,
            row: hover_row,
            modifiers: KeyModifiers::NONE,
        }),
        area,
    );
    assert_eq!(app.pointer, Some((hover_col, hover_row)));
    assert_eq!(
        app.launch_destination,
        Some((SC_WELCOME, SC_PROFILES)),
        "passive pointer motion must not cancel a pending KCM/CLI launch deep link"
    );

    term.draw(|f| app.draw_window(f)).unwrap();
    let hovered_cell = &term.backend().buffer()[(hover_col, hover_row)];
    assert!(
        hovered_cell.modifier.contains(Modifier::UNDERLINED),
        "hovered sidebar nav row must carry ANSI-safe underline highlight"
    );
    assert!(
        !buf_before[(hover_col, hover_row)]
            .modifier
            .contains(Modifier::UNDERLINED),
        "unhovered sidebar row starts without underline"
    );

    // Keyboard input clears the stale hover state.
    app.on_key(KeyCode::Down);
    assert_eq!(app.pointer, None);
    term.draw(|f| app.draw_window(f)).unwrap();
    let cleared_cell = &term.backend().buffer()[(hover_col, hover_row)];
    assert!(!cleared_cell.modifier.contains(Modifier::UNDERLINED));
}

#[test]
fn inline_preference_and_pam_switches_open_confirmation_without_mutating() {
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    app.preferences = Some(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
        privileged_face_consent: Some(true),
        enforce_biopolicy: Some(false),
        consent_overridden: false,
        biopolicy_overridden: false,
        forbid_external_cameras: None,
    });
    app.mark_fixture_observations_fresh(app.now());

    // Clicking the inline `IR-only` segment on Face Sensor Policy opens the confirmation modal.
    let area = Rect::new(0, 0, 120, 45);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("[ Dual | IR-only ]") && text.contains("[ ○ OFF ]"),
        "Preferences renders inline segmented and toggle controls: {text}"
    );
    let ir_switch = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            matches!(
                click,
                Click::SettingSet(
                    irlume_common::settings::SettingKey::FaceSensorPolicy,
                    "ir-only-experimental"
                )
            )
            .then_some(*rect)
        })
        .expect("IR-only inline segment must register a click target");
    app.on_click(ir_switch.x, ir_switch.y, area);
    assert!(
        app.confirm.is_some(),
        "clicking inline IR-only switch must open confirmation modal"
    );
    assert!(
        app.suspend.is_none(),
        "clicking switch must never execute sudo without explicit confirmation"
    );

    // Clicking an unwired sudo badge on Login & Apps opens the sudo wiring confirmation.
    let mut pam_app = test_app();
    pam_app.screen = SC_PAM;
    pam_app.pam_cache.rows = vec![("sudo".into(), true, false)];
    term.draw(|f| pam_app.draw(f)).unwrap();
    let sudo_switch = pam_app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            (matches!(click, Click::Key(KeyCode::Char('u'))) && rect.width <= 18).then_some(*rect)
        })
        .expect("unwired sudo badge registers a switch click target");
    pam_app.on_click(sudo_switch.x, sudo_switch.y, area);
    assert!(
        pam_app.confirm.is_some(),
        "clicking unwired sudo switch opens confirmation modal"
    );
    assert!(pam_app.suspend.is_none());
}

#[test]
fn more_actions_single_click_selects_and_double_click_opens() {
    let mut app = test_app();
    let base = Instant::now();
    app.clock_override = Some(base);
    app.more_actions = Some((String::new(), 0));

    let area = Rect::new(0, 0, 120, 50);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let row1 = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::ActionRow(1)).then_some(*rect))
        .expect("ActionRow(1) click target present");

    // First click selects and previews without executing.
    app.on_click(row1.x, row1.y, area);
    assert_eq!(app.more_actions.as_ref().unwrap().1, 1);
    assert!(app.input.is_none(), "single click only selects");

    // Second click within DOUBLE_CLICK_MS executes Open (same as Enter).
    app.clock_override = Some(base + Duration::from_millis(120));
    term.draw(|f| app.draw(f)).unwrap();
    app.on_click(row1.x, row1.y, area);
    assert!(app.more_actions.is_none(), "double-click runs Open");
    assert!(app.input.is_some(), "opened action enters its guided flow");
}

#[test]
fn dismissible_overlays_close_on_corner_button_and_outside_click() {
    let area = Rect::new(0, 0, 120, 50);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();

    // 1. Help overlay: top-right `[×]` closes it.
    let mut app = test_app();
    app.show_help = true;
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(text.contains("[×]"), "dismissible help renders [×]: {text}");
    let modal_rect = app.overlay_rect.get().expect("help records overlay_rect");
    let corner = App::corner_close_rect(modal_rect).unwrap();
    app.on_click(corner.x + 1, corner.y, area);
    assert!(!app.show_help, "clicking [×] closes help overlay");

    // 2. Help overlay: clicking outside dimmed backdrop closes it safely.
    app.show_help = true;
    term.draw(|f| app.draw(f)).unwrap();
    app.on_click(0, 0, area);
    assert!(!app.show_help, "outside click dismisses read-only help");

    // 3. More actions (`F2`): clicking outside dismisses it cleanly.
    app.more_actions = Some((String::new(), 0));
    term.draw(|f| app.draw(f)).unwrap();
    app.on_click(0, 0, area);
    assert!(
        app.more_actions.is_none(),
        "outside click dismisses More actions palette"
    );

    // 4. Sections (`F3`): clicking outside dismisses it cleanly.
    app.sections = Some(0);
    term.draw(|f| app.draw(f)).unwrap();
    app.on_click(0, 0, area);
    assert!(
        app.sections.is_none(),
        "outside click dismisses Sections menu"
    );

    // 5. F4 observation details: clicking outside dismisses it cleanly.
    app.show_live = true;
    term.draw(|f| app.draw(f)).unwrap();
    app.on_click(0, 0, area);
    assert!(
        !app.show_live,
        "outside click dismisses F4 details overlay"
    );
}

#[test]
fn blocking_modals_reject_outside_clicks_and_show_safety_hint() {
    let area = Rect::new(0, 0, 120, 50);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    app.confirm = Some((
        "Enable hands-free?".into(),
        "Enable",
        ConfirmAct::Sus(Suspend::PrivilegedConsent(false)),
    ));
    term.draw(|f| app.draw(f)).unwrap();
    assert!(
        !rendered(&term).contains("[×]"),
        "safety-locked confirmation modal omits casual corner close"
    );
    app.on_click(0, 0, area);
    assert!(
        app.confirm.is_some(),
        "outside click must NEVER dismiss a confirmation modal (ADR-0030)"
    );
    assert!(app.dialog_lock_hint);
    term.draw(|f| app.draw(f)).unwrap();
    assert!(
        rendered(&term).contains("background clicks locked"),
        "safety-locked modal explains why outside click was ignored"
    );
    assert!(app.suspend.is_none());
}

#[test]
fn overflowing_page_and_dialog_render_interactive_vertical_scrollbar() {
    // 1. Overflowing page (Preferences on compact 24-row terminal).
    let area = Rect::new(0, 0, 100, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    term.draw(|f| app.draw(f)).unwrap();
    let max_scroll = app.page_view.get().3;
    assert!(max_scroll > 0, "Preferences overflows at 24 rows");
    let bottom_track = app
        .click_targets
        .borrow()
        .iter()
        .rev()
        .find_map(|(rect, click)| match click {
            Click::ScrollPage(pos) if *pos > 0 => Some((*rect, *pos)),
            _ => None,
        })
        .expect("overflowing page registers ScrollPage scrollbar targets");
    app.on_click(bottom_track.0.x, bottom_track.0.y, area);
    assert_eq!(app.page_view.get().2, bottom_track.1);

    // 2. Overflowing modal dialog.
    let mut err_app = test_app();
    err_app.error = Some("Long line for dialog scrollbar.\n".repeat(30));
    let small = Rect::new(0, 0, 50, 14);
    let mut small_term = Terminal::new(TestBackend::new(small.width, small.height)).unwrap();
    small_term.draw(|f| err_app.draw(f)).unwrap();
    let dialog_track = err_app
        .click_targets
        .borrow()
        .iter()
        .rev()
        .find_map(|(rect, click)| match click {
            Click::ScrollDialog(pos) if *pos > 0 => Some((*rect, *pos)),
            _ => None,
        })
        .expect("overflowing dialog registers ScrollDialog targets");
    err_app.on_click(dialog_track.0.x, dialog_track.0.y, small);
    assert_eq!(err_app.dialog_scroll.get(), dialog_track.1);
}

#[test]
fn bracketed_paste_sanitizes_controls_and_masked_input_supports_show_hide() {
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    app.input = Some((
        "Enter recovery passphrase:".into(),
        String::new(),
        Pending::RecoveryPw(None),
    ));

    // Bracketed paste strips newlines/control sequences safely.
    app.on_paste("correct-horse\nbattery\x1b[31m-staple");
    let pasted = &app.input.as_ref().unwrap().1;
    assert_eq!(pasted, "correct-horsebattery[31m-staple");

    // Masked by default; `[Tab] Show` button reveals text, clicking again hides it.
    term.draw(|f| app.draw(f)).unwrap();
    let masked_text = rendered(&term);
    assert!(masked_text.contains("[Tab] Show"), "{masked_text}");
    assert!(
        !masked_text.contains("correct-horse"),
        "secret stays masked by default"
    );

    let show_btn = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::ToggleInputReveal).then_some(*rect))
        .expect("masked prompt exposes ToggleInputReveal button");
    app.on_click(show_btn.x, show_btn.y, area);
    assert!(app.input_reveal);
    term.draw(|f| app.draw(f)).unwrap();
    let shown_text = rendered(&term);
    assert!(shown_text.contains("[Tab] Hide"), "{shown_text}");
    assert!(
        shown_text.contains("correct-horse"),
        "secret visible after explicit Show click"
    );

    // Cancelling resets reveal state and clears buffer.
    app.on_key(KeyCode::Esc);
    assert!(!app.input_reveal);
    assert!(app.input.is_none());
}

#[test]
fn toast_shows_dismisses_by_click_and_auto_expires() {
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    let t0 = Instant::now();
    app.clock_override = Some(t0);
    app.show_toast("Support report saved", false);

    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(text.contains("Support report saved"), "{text}");

    // Clicking the toast dismisses it cleanly.
    let toast_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::DismissToast(_)).then_some(*rect))
        .expect("toast registers DismissToast target");
    app.on_click(toast_rect.x, toast_rect.y, area);
    assert!(app.toasts.is_empty());

    // Auto-expires once TOAST_DURATION_MS elapses.
    app.show_toast("Refreshed", false);
    app.clock_override = Some(t0 + Duration::from_millis(TOAST_DURATION_MS + 10));
    assert!(app.active_toast().is_none());
    term.draw(|f| app.draw(f)).unwrap();
    assert!(!rendered(&term).contains("Refreshed"));
}

#[test]
fn review_regressions_wrapped_toggle_paste_layering_and_double_click_reset() {
    // 1. Wrapped IR-only toggle switch stays clickable on a 90-column terminal.
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_SETTINGS;
    let mut prefs = preference_fixture(false);
    prefs.face_sensor_policy = irlume_common::config::FaceSensorPolicyObservation::Explicit(
        irlume_common::config::FaceSensorPolicy::IrOnlyExperimental,
    );
    app.preferences = Some(prefs);
    let area90 = Rect::new(0, 0, 90, 40);
    let mut term90 = Terminal::new(TestBackend::new(area90.width, area90.height)).unwrap();
    term90.draw(|f| app.draw(f)).unwrap();
    let ir_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            matches!(click, Click::Key(KeyCode::Char('o'))).then_some(*rect)
        })
        .expect("wrapped IR-only toggle still registers click target at 90 cols");
    assert!(ir_rect.width >= 8, "toggle badge hitbox intact: {ir_rect:?}");

    // 2. Error modal above an input modal blocks bracketed paste.
    let mut paste_app = test_app();
    paste_app.input = Some((
        "Enter recovery passphrase:".into(),
        "keep".into(),
        Pending::RecoveryPw(None),
    ));
    paste_app.error = Some("blocking error".into());
    paste_app.on_paste("injected");
    assert_eq!(paste_app.input.as_ref().unwrap().1, "keep");

    // 3. Clicking non-row space inside More actions resets pending double-click.
    let mut menu_app = test_app();
    let base = Instant::now();
    menu_app.clock_override = Some(base);
    menu_app.more_actions = Some((String::new(), 0));
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| menu_app.draw(f)).unwrap();
    let row1 = menu_app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::ActionRow(1)).then_some(*rect))
        .expect("ActionRow(1) target");
    let overlay = menu_app.overlay_rect.get().unwrap();
    menu_app.on_click(row1.x, row1.y, area);
    menu_app.clock_override = Some(base + Duration::from_millis(50));
    // Click inside overlay border/whitespace (not a row or close button).
    menu_app.on_click(overlay.x + 1, overlay.y + 1, area);
    assert!(menu_app.action_click.is_none());
    menu_app.clock_override = Some(base + Duration::from_millis(100));
    menu_app.on_click(row1.x, row1.y, area);
    assert!(
        menu_app.more_actions.is_some(),
        "intervening non-row click prevents accidental double-click execution"
    );

    // 4. Three-button masked prompt highlights only the final primary action.
    assert_ne!(dialog_button_style(1, 3), selected_style());
    assert_eq!(dialog_button_style(2, 3), selected_style());
}

#[test]
fn paste_input_accepts_512_chars_and_rejects_513_without_truncating() {
    let mut app = test_app();
    app.input = Some((
        "Enter recovery passphrase:".into(),
        String::new(),
        Pending::RecoveryPw(None),
    ));

    // Exactly 512 printable chars (plus stripped control chars) is accepted.
    let exact_512 = format!("{}\r\n", "a".repeat(512));
    app.on_paste(&exact_512);
    assert!(app.error.is_none());
    assert_eq!(app.input.as_ref().unwrap().1.chars().count(), 512);

    // Pasting 1 more char onto a 512-char buffer is rejected without modifying it.
    app.on_paste("b");
    assert!(app.error.as_deref().is_some_and(|e| e.contains("512")));
    assert_eq!(app.input.as_ref().unwrap().1.chars().count(), 512);

    // Pasting 513 chars into a fresh buffer leaves it empty and raises an error.
    let mut fresh = test_app();
    fresh.input = Some((
        "Enter recovery passphrase:".into(),
        "keep".into(),
        Pending::RecoveryPw(None),
    ));
    let over_513 = "z".repeat(513);
    fresh.on_paste(&over_513);
    assert!(fresh.error.as_deref().is_some_and(|e| e.contains("512")));
    assert_eq!(
        fresh.input.as_ref().unwrap().1,
        "keep",
        "overflowing paste must not mutate or silently truncate the buffer"
    );
}

#[test]
fn paste_query_change_clears_pending_more_actions_double_click() {
    let mut app = test_app();
    let base = Instant::now();
    app.clock_override = Some(base);
    app.more_actions = Some((String::new(), 0));
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    let row0 = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::ActionRow(0)).then_some(*rect))
        .expect("ActionRow(0) target");

    // Click row 0, then paste a new filter query within DOUBLE_CLICK_MS.
    app.on_click(row0.x, row0.y, area);
    assert!(app.action_click.is_some());
    app.clock_override = Some(base + Duration::from_millis(50));
    app.on_paste("retry");
    assert!(
        app.action_click.is_none(),
        "changing More actions query via paste must clear pending double-click"
    );

    // Redraw filtered results and click the new row 0 within DOUBLE_CLICK_MS.
    term.draw(|f| app.draw(f)).unwrap();
    let new_row0 = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::ActionRow(0)).then_some(*rect))
        .expect("filtered ActionRow(0) target");
    app.clock_override = Some(base + Duration::from_millis(100));
    app.on_click(new_row0.x, new_row0.y, area);
    assert!(
        app.more_actions.is_some(),
        "first click on a newly filtered result must select, not double-click open"
    );
}

#[test]
fn p0_wheel_over_fitting_inspector_never_moves_left_selection() {
    let area = Rect::new(0, 0, 160, 45);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();

    // 1. Faces, Cameras, Overview: fitting inspector (max_scroll == 0) consumes
    //    wheel events in both F6 off and F6 on states.
    for screen in [SC_PROFILES, SC_CAMERAS, SC_WELCOME] {
        for focus_actions in [false, true] {
            let mut app = live_test_app();
            app.advanced = true;
            app.daemon_up = true;
            app.caps = irlume_camera::Caps {
                ir_pair: true,
                rgb: true,
            };
            app.reported_caps = app.caps;
            app.profiles = vec![profile("Alice", &["s1"]), profile("Bob", &["s1"])];
            app.profiles_loaded = true;
            let mut pair_a = live_test_pair();
            pair_a.rgb = "/dev/video0".into();
            pair_a.ir = "/dev/video2".into();
            pair_a.name = Some("Cam A".into());
            let mut pair_b = live_test_pair();
            pair_b.rgb = "/dev/video4".into();
            pair_b.ir = "/dev/video6".into();
            pair_b.name = Some("Cam B".into());
            app.pairs = vec![pair_a, pair_b];
            app.pairs_known = true;
            app.recompute_visible();
            app.screen = screen;
            app.sel = 0;
            app.cam_sel = 0;
            app.hub_sel = 0;
            if focus_actions {
                app.on_key(KeyCode::F(6));
            }
            let prev_focus = app.action_focus;

            term.draw(|f| app.draw(f)).unwrap();
            let (insp_sc, insp_bounds, _, insp_max) = app.inspector_view.get();
            assert_eq!(insp_sc, screen, "wide screen {screen} must draw inspector");
            assert!(insp_bounds.width > 0 && insp_bounds.height > 0);
            assert_eq!(insp_max, 0, "160x45 fixture inspector should fit");

            let col = insp_bounds.x + 2;
            let row = insp_bounds.y + 1;
            app.on_scroll(col, row, area, 1);
            app.on_scroll(col, row, area, -1);

            assert_eq!(app.sel, 0, "screen {screen}: Faces selection must not move");
            assert_eq!(
                app.cam_sel, 0,
                "screen {screen}: Cameras selection must not move"
            );
            assert_eq!(
                app.hub_sel, 0,
                "screen {screen}: Overview selection must not move"
            );
            assert_eq!(
                app.action_focus, prev_focus,
                "screen {screen}: wheel in inspector must not steal keyboard focus"
            );
        }
    }

    // 2. Camera Controls (VM-VIS-002): wheel over BOTH the fitting top inspector
    //    AND the lower fixed Live RGB V4L2 panel keeps cam_ctrl_sel unchanged so
    //    Space targets the original setting.
    let mut cam_ctrl = test_app();
    cam_ctrl.advanced = true;
    cam_ctrl.daemon_up = true;
    cam_ctrl.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    cam_ctrl.reported_caps = cam_ctrl.caps;
    cam_ctrl.settings_snapshot = Some(synthetic_settings_snapshot());
    cam_ctrl.recompute_visible();
    cam_ctrl.screen = SC_CAMERA_CONTROLS;
    cam_ctrl.cam_ctrl_sel = 0;

    term.draw(|f| cam_ctrl.draw(f)).unwrap();
    let (_, top_insp, _, _) = cam_ctrl.inspector_view.get();
    let (pane_sc, full_pane) = cam_ctrl.inspector_pane_rect.get();
    assert_eq!(pane_sc, SC_CAMERA_CONTROLS);
    assert!(full_pane.bottom() >= top_insp.bottom());

    // Wheel inside top inspector subregion AND lower fixed V4L2 subpanel.
    cam_ctrl.on_scroll(top_insp.x + 2, top_insp.y + 1, area, 1);
    cam_ctrl.on_scroll(full_pane.x + 2, full_pane.bottom().saturating_sub(1), area, 1);
    assert_eq!(
        cam_ctrl.cam_ctrl_sel, 0,
        "wheel inside Camera Controls inspector or V4L2 subpanel must not move left selection"
    );

    // 3. Overflowing inspector scrolls to both ends without spilling to the list.
    let narrow_wide = Rect::new(0, 0, 120, 24);
    let mut small_term =
        Terminal::new(TestBackend::new(narrow_wide.width, narrow_wide.height)).unwrap();
    let mut diag = live_test_app();
    diag.advanced = true;
    diag.recompute_visible();
    diag.screen = SC_REPAIR;
    diag.repair = vec![
        Check {
            label: "Long diagnostic check".into(),
            sev: Sev::Fail,
            detail: "Detailed diagnosis line. ".repeat(40),
            fix: Fix::Manual("sudo irlume doctor --user testuser".into()),
        },
        Check {
            label: "Second check".into(),
            sev: Sev::Ok,
            detail: "ok".into(),
            fix: Fix::None,
        },
    ];
    diag.repair_sel = 0;
    small_term.draw(|f| diag.draw(f)).unwrap();
    let (_, bounds, _, max_s) = diag.inspector_view.get();
    assert!(max_s > 0, "short Diagnostics inspector must overflow");
    for _ in 0..usize::from(max_s) + 5 {
        diag.on_scroll(bounds.x + 2, bounds.y + 1, narrow_wide, 1);
    }
    assert_eq!(diag.inspector_scroll, max_s);
    assert_eq!(diag.repair_sel, 0);
    for _ in 0..usize::from(max_s) + 5 {
        diag.on_scroll(bounds.x + 2, bounds.y + 1, narrow_wide, -1);
    }
    assert_eq!(diag.inspector_scroll, 0);
    assert_eq!(diag.repair_sel, 0);
}

#[test]
fn p0_scrollbar_thumb_grab_anchors_without_jumping_across_surfaces() {
    // 1. Page scrollbar (Preferences at 80x24: TUI-BUG-005 exact scenario).
    let area = Rect::new(0, 0, 80, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    term.draw(|f| app.draw(f)).unwrap();

    let (track, max_scroll) = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, t)| match *t {
            DragTarget::PageScrollbar {
                kind: ScrollbarKind::Page,
                max,
                ..
            } => Some((*r, max)),
            _ => None,
        })
        .expect("80x24 Preferences must render Page scrollbar");
    let (thumb_start, thumb_len) = app
        .drag_thumbs
        .borrow()
        .iter()
        .find_map(|&(r, s, l)| (r == track).then_some((s, l)))
        .expect("painted thumb interval must be recorded");
    assert!(thumb_len >= 2, "Preferences thumb must span multiple cells");

    // Pressing on EVERY painted thumb cell (including the bottom cell!) must
    // preserve scroll offset 0 without jumping.
    for rel in thumb_start..(thumb_start + thumb_len) {
        let y = track.y + rel as u16;
        app.on_mouse_down(track.x, y, area);
        assert_eq!(
            app.page_view.get().2,
            0,
            "grabbing painted thumb cell rel={rel} must not jump viewport"
        );
        app.on_mouse_up(track.x, y, area);
    }

    // Grab the bottom cell of the thumb and drag down to the bottom of the
    // track: scroll advances smoothly and reaches exact max_scroll, then back
    // to exact 0 on drag up.
    let grab_y = track.y + (thumb_start + thumb_len - 1) as u16;
    app.on_mouse_down(track.x, grab_y, area);
    assert_eq!(app.page_view.get().2, 0);
    app.on_mouse_drag(track.x, grab_y + 1, area);
    let step1 = app.page_view.get().2;
    assert!(step1 > 0 && usize::from(step1) < max_scroll);
    app.on_mouse_drag(track.x, track.bottom() - 1, area);
    assert_eq!(usize::from(app.page_view.get().2), max_scroll);
    app.on_mouse_drag(track.x, grab_y, area);
    assert_eq!(app.page_view.get().2, 0);
    app.on_mouse_up(track.x, grab_y, area);

    // Clicking on the track OUTSIDE the thumb still jumps cleanly.
    let track_below = track.bottom() - 1;
    assert!(track_below >= track.y + (thumb_start + thumb_len) as u16);
    app.on_mouse_down(track.x, track_below, area);
    assert_eq!(
        usize::from(app.page_view.get().2),
        max_scroll,
        "clicking track outside thumb must jump to track position"
    );
    app.on_mouse_up(track.x, track_below, area);

    // 2. Dialog (Help), ActivityHistory, and CommandPalette scrollbars also
    //    preserve offset when pressing the bottom cell of their painted thumb.
    app.show_help = true;
    term.draw(|f| app.draw(f)).unwrap();
    let help_track = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, t)| {
            matches!(
                *t,
                DragTarget::ModalScrollbar {
                    kind: ScrollbarKind::Dialog,
                    ..
                }
            )
            .then_some(*r)
        })
        .expect("80x24 Help must register Dialog scrollbar");
    let (hs, hl) = app
        .drag_thumbs
        .borrow()
        .iter()
        .find_map(|&(r, s, l)| (r == help_track).then_some((s, l)))
        .expect("Help thumb interval");
    app.on_mouse_down(help_track.x, help_track.y + (hs + hl - 1) as u16, area);
    assert_eq!(
        app.dialog_scroll.get(),
        0,
        "grabbing Help thumb must not jump"
    );
    app.on_mouse_up(help_track.x, help_track.y, area);
    app.show_help = false;

    // 2b. ActivityHistory scrollbar thumb grab preserves scroll position.
    for i in 0..40 {
        app.log('·', format!("history line {i:02}"));
    }
    app.activity_history_open = true;
    app.activity.scroll(KeyCode::Home);
    term.draw(|f| app.draw(f)).unwrap();
    let hist_track = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, t)| {
            matches!(
                *t,
                DragTarget::ModalScrollbar {
                    kind: ScrollbarKind::ActivityHistory,
                    ..
                }
            )
            .then_some(*r)
        })
        .expect("overflowing ActivityHistory must register scrollbar");
    let (as_, al) = app
        .drag_thumbs
        .borrow()
        .iter()
        .find_map(|&(r, s, l)| (r == hist_track).then_some((s, l)))
        .expect("ActivityHistory thumb interval");
    let before_hist = app.activity.scroll_metrics().0;
    app.on_mouse_down(hist_track.x, hist_track.y + (as_ + al - 1) as u16, area);
    assert_eq!(
        app.activity.scroll_metrics().0,
        before_hist,
        "grabbing ActivityHistory thumb must not jump"
    );
    app.on_mouse_up(hist_track.x, hist_track.y, area);
    app.activity_history_open = false;

    // 2c. CommandPalette scrollbar thumb grab preserves scroll position.
    app.toggle_command_palette();
    term.draw(|f| app.draw(f)).unwrap();
    let pal_track = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, t)| {
            matches!(
                *t,
                DragTarget::ModalScrollbar {
                    kind: ScrollbarKind::CommandPalette,
                    ..
                }
            )
            .then_some(*r)
        })
        .expect("overflowing CommandPalette must register scrollbar");
    let (ps, pl) = app
        .drag_thumbs
        .borrow()
        .iter()
        .find_map(|&(r, s, l)| (r == pal_track).then_some((s, l)))
        .expect("CommandPalette thumb interval");
    let before_pal = app.palette_scroll.get();
    app.on_mouse_down(pal_track.x, pal_track.y + (ps + pl - 1) as u16, area);
    assert_eq!(
        app.palette_scroll.get(),
        before_pal,
        "grabbing CommandPalette thumb must not jump"
    );
    app.on_mouse_up(pal_track.x, pal_track.y, area);
    app.palette = None;

    // 2d. Inspector scrollbar thumb grab preserves inspector_scroll.
    let wide = Rect::new(0, 0, 120, 24);
    let mut wide_term = Terminal::new(TestBackend::new(wide.width, wide.height)).unwrap();
    let mut insp_app = live_test_app();
    insp_app.advanced = true;
    insp_app.recompute_visible();
    insp_app.screen = SC_REPAIR;
    insp_app.repair = vec![Check {
        label: "Long diagnostic".into(),
        sev: Sev::Fail,
        detail: "Detailed explanation line. ".repeat(40),
        fix: Fix::Manual("sudo irlume doctor --user testuser".into()),
    }];
    insp_app.repair_sel = 0;
    wide_term.draw(|f| insp_app.draw(f)).unwrap();
    let insp_track = insp_app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, t)| {
            matches!(
                *t,
                DragTarget::PageScrollbar {
                    kind: ScrollbarKind::Inspector,
                    ..
                }
            )
            .then_some(*r)
        })
        .expect("overflowing Inspector must register scrollbar");
    let (is_, il) = insp_app
        .drag_thumbs
        .borrow()
        .iter()
        .find_map(|&(r, s, l)| (r == insp_track).then_some((s, l)))
        .expect("Inspector thumb interval");
    insp_app.on_mouse_down(insp_track.x, insp_track.y + (is_ + il - 1) as u16, wide);
    assert_eq!(
        insp_app.inspector_scroll, 0,
        "grabbing Inspector thumb must not jump"
    );
    insp_app.on_mouse_up(insp_track.x, insp_track.y, wide);

    // 3. 1-cell track never panics or jumps.
    let tiny_track = Rect::new(10, 5, 1, 1);
    let tiny_anchor = ScrollbarDragAnchor {
        grab_row: 5,
        start_pos: 3,
        thumb_start_rel: 0,
        thumb_len: 1,
        max: 10,
    };
    assert_eq!(App::anchored_scrollbar_pos(tiny_anchor, tiny_track, 5), 3);
    assert_eq!(App::anchored_scrollbar_pos(tiny_anchor, tiny_track, 6), 3);
}

#[test]
fn p0_drag_cancels_cleanly_on_mouse_release_focus_loss_resize_and_overlay() {
    use ratatui::crossterm::event::{KeyEvent, KeyModifiers};
    let _sock = dead_socket();

    let area = Rect::new(0, 0, 120, 30);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let setup_drag = |term: &mut Terminal<TestBackend>| {
        let mut app = test_app();
        inert_workers(&mut app);
        app.advanced = true;
        app.recompute_visible();
        app.screen = SC_REPAIR;
        app.repair = vec![Check {
            label: "Daemon".into(),
            sev: Sev::Ok,
            detail: "running".into(),
            fix: Fix::None,
        }];
        term.draw(|f| app.draw_window(f)).unwrap();
        let div = app
            .drag_regions
            .borrow()
            .iter()
            .find_map(|(r, t)| matches!(*t, DragTarget::SplitDivider { .. }).then_some(*r))
            .expect("split divider");
        app.on_mouse_down(div.x, div.y, area);
        assert!(matches!(app.active_drag, Some(DragTarget::SplitDivider { .. })));
        assert!(app.split_divider_click.is_some());
        (app, div)
    };

    // 1. Pressing M releases mouse capture and clears active_drag + double-click.
    let (mut app, div) = setup_drag(&mut term);
    app.on_key(KeyCode::Char('M'));
    assert!(app.mouse_select);
    assert!(
        app.active_drag.is_none(),
        "mouse_select=true and active_drag=Some must never coexist"
    );
    assert!(app.split_divider_click.is_none());
    // Re-enabling capture without mouse-up must not resurrect the stale drag.
    app.on_key(KeyCode::Char('M'));
    assert!(!app.mouse_select);
    assert!(app.active_drag.is_none());
    app.on_mouse_drag(div.x + 5, div.y, area);
    assert!(app.split_ratio_pct.is_none());

    // 2. FocusLost cancels active drag and pending double-click.
    let (mut app, _) = setup_drag(&mut term);
    app.on_window_event(Event::FocusLost, area);
    assert!(app.active_drag.is_none());
    assert!(app.split_divider_click.is_none());

    // 3. Resize cancels active drag and pending double-click.
    let (mut app, _) = setup_drag(&mut term);
    app.on_window_event(Event::Resize(100, 30), area);
    assert!(app.active_drag.is_none());
    assert!(app.split_divider_click.is_none());

    // 4. Opening an overlay cancels active drag.
    let (mut app, _) = setup_drag(&mut term);
    app.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE)),
        area,
    );
    assert!(app.show_help);
    assert!(app.active_drag.is_none());

    // 5. Async overlay transitions inside poll() cancel active drag:
    //    (a) a background op failing and raising TopLayer::Error;
    //    (b) retiring an obsolete ConfirmAct::Quit mid-drag.
    let (mut app, _) = setup_drag(&mut term);
    let (op_tx, op_rx) = mpsc::channel();
    app.op = Some(Op {
        label: "Test".into(),
        tag: OpTag::Generic,
        rx: op_rx,
    });
    let _ = op_tx.send((false, "synthetic async error".into()));
    app.poll();
    assert_eq!(app.top_layer(), TopLayer::Error);
    assert!(
        app.active_drag.is_none(),
        "poll() raising Error overlay must cancel active drag"
    );
    wait_live_done(&mut app);

    let (mut app, _) = setup_drag(&mut term);
    app.confirm = Some((
        "Quit while running?".into(),
        "Quit",
        ConfirmAct::Quit,
    ));
    let (_, quit_rx) = mpsc::channel();
    app.support_report_bg = Some((Instant::now(), quit_rx));
    term.draw(|f| app.draw_window(f)).unwrap();
    app.active_drag = Some(DragTarget::ModalScrollbar {
        kind: ScrollbarKind::Dialog,
        track: Rect::new(50, 5, 1, 10),
        max: 4,
    });
    // Drop background job so poll() retires the obsolete Quit confirmation.
    app.support_report_bg = None;
    app.poll();
    assert_eq!(app.top_layer(), TopLayer::Page);
    assert!(
        app.active_drag.is_none(),
        "poll() retiring ConfirmAct::Quit must cancel active dialog drag"
    );
    wait_live_done(&mut app);

    // 6. Stale drag_regions from before an overlay opened cannot be dragged or
    //    re-grabbed via on_mouse_drag / on_mouse_down.
    let (mut app, div) = setup_drag(&mut term);
    app.error = Some("Blocking error before next draw".into());
    app.on_mouse_drag(div.x + 8, div.y, area);
    assert!(
        app.active_drag.is_none(),
        "on_mouse_drag must cancel stale split drag when top layer changed"
    );
    assert!(
        app.split_ratio_pct.is_none(),
        "stale split drag must not mutate split_ratio_pct behind blocking modal"
    );
    app.on_mouse_down(div.x, div.y, area);
    assert!(
        app.active_drag.is_none(),
        "on_mouse_down must ignore stale page drag_regions behind blocking modal"
    );
}

#[test]
fn p0_overflowing_input_modal_scrolls_via_wheel_track_click_and_thumb_drag() {
    let mut app = test_app();
    let long_prompt = (0..22)
        .map(|i| format!("Prompt guidance line {i:02}: read carefully before entering."))
        .collect::<Vec<_>>()
        .join("\n");
    app.input = Some((long_prompt, "alice".into(), Pending::EnrollName));
    app.input_cursor.set(TextCursor::end_of("alice"));

    let area = Rect::new(0, 0, 80, 16);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    assert_eq!(app.top_layer(), TopLayer::Input);

    let (bounds, max_scroll) = app.dialog_view.get();
    assert!(
        max_scroll >= 6,
        "overflowing Input prompt must have positive scroll range, got {max_scroll}"
    );
    let (track, track_max) = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(_, t)| match *t {
            DragTarget::ModalScrollbar {
                kind: ScrollbarKind::Dialog,
                track,
                max,
            } => Some((track, max)),
            _ => None,
        })
        .expect("overflowing Input modal must register Dialog scrollbar");
    assert_eq!(track_max, usize::from(max_scroll));

    // 1. Wheel scrolling updates dialog_scroll and survives redraw without resetting to 0.
    app.on_scroll(bounds.x + 2, bounds.y + 2, area, 1);
    app.on_scroll(bounds.x + 2, bounds.y + 2, area, 1);
    assert_eq!(app.dialog_scroll.get(), 2);
    term.draw(|f| app.draw(f)).unwrap();
    assert_eq!(
        app.dialog_scroll.get(),
        2,
        "redrawing overflowing Input modal must preserve dialog_scroll"
    );
    app.on_scroll(bounds.x + 2, bounds.y + 2, area, -1);
    term.draw(|f| app.draw(f)).unwrap();
    assert_eq!(app.dialog_scroll.get(), 1);

    // 2. Track click outside the painted thumb jumps to bottom and survives redraw.
    let bottom_row = track.bottom().saturating_sub(1);
    app.on_mouse_down(track.x, bottom_row, area);
    app.on_mouse_up(track.x, bottom_row, area);
    assert_eq!(app.dialog_scroll.get(), max_scroll);
    term.draw(|f| app.draw(f)).unwrap();
    assert_eq!(
        app.dialog_scroll.get(),
        max_scroll,
        "track-click scroll on Input modal must persist across redraw"
    );

    // 3. Grabbing the painted thumb anchors without jumping, and dragging moves smoothly.
    let (thumb_start, thumb_len) = app
        .drag_thumbs
        .borrow()
        .iter()
        .rev()
        .find_map(|(r, start, len)| (*r == track).then_some((*start, *len)))
        .expect("painted Dialog scrollbar thumb recorded for Input modal");
    let grab_row = track.y + thumb_start as u16;
    assert!(thumb_len >= 1);
    app.on_mouse_down(track.x, grab_row, area);
    assert_eq!(
        app.dialog_scroll.get(),
        max_scroll,
        "grabbing Input modal scrollbar thumb must not jump"
    );
    app.on_mouse_drag(track.x, track.y, area);
    app.on_mouse_up(track.x, track.y, area);
    let after_drag = app.dialog_scroll.get();
    assert!(
        after_drag < max_scroll,
        "dragging Input modal scrollbar thumb up must scroll toward top (got {after_drag}/{max_scroll})"
    );
    term.draw(|f| app.draw(f)).unwrap();
    assert_eq!(
        app.dialog_scroll.get(),
        after_drag,
        "thumb-drag scroll on Input modal must persist across redraw"
    );

    // 4. Direct Click::ScrollDialog also works, while keyboard typing still owns text input.
    app.on_click(track.x, bottom_row, area);
    term.draw(|f| app.draw(f)).unwrap();
    assert_eq!(app.dialog_scroll.get(), max_scroll);

    app.on_key(KeyCode::Char('!'));
    assert_eq!(
        app.input.as_ref().map(|(_, buf, _)| buf.as_str()),
        Some("alice!"),
        "keyboard entry on Input modal must remain owned by text field"
    );
}

#[test]
fn p0_session_history_f4_hit_target_covers_only_label_not_blank_border() {
    let mut app = test_app();
    app.activity_history_open = true;

    for area in [Rect::new(0, 0, 160, 40), Rect::new(0, 0, 80, 24)] {
        let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();

        let f4_rect = app
            .click_targets
            .borrow()
            .iter()
            .find_map(|(r, c)| matches!(c, Click::DialogKey(KeyCode::F(4))).then_some(*r))
            .expect("[F4] Current status hitbox");
        let close_rect = app
            .click_targets
            .borrow()
            .iter()
            .find_map(|(r, c)| {
                (matches!(c, Click::DialogKey(KeyCode::Esc)) && r.y == 0).then_some(*r)
            })
            .expect("top-right [×] close hitbox");

        // Exact label width: "[F4] Current status" is 19 cells; never spans
        // across blank border cells at 160 columns.
        assert_eq!(f4_rect.width, 19);
        assert!(f4_rect.right() <= close_rect.x);

        // Blank border cell to the right of `[F4] Current status` must be inert.
        let blank_x = f4_rect.right() + 2;
        assert!(blank_x < close_rect.x);
        app.on_click(blank_x, 0, area);
        assert!(
            !app.show_live,
            "clicking blank top border at x={blank_x} (width={}) must not open F4",
            area.width
        );

        // First and last cell of `[F4] Current status` open Current observations.
        app.on_click(f4_rect.x, f4_rect.y, area);
        assert!(app.show_live);
        app.show_live = false;
        term.draw(|f| app.draw(f)).unwrap();
        app.on_click(f4_rect.right() - 1, f4_rect.y, area);
        assert!(app.show_live);
        app.show_live = false;
    }

    // Close button still closes Session history independently.
    let area = Rect::new(0, 0, 120, 30);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let close_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(r, c)| {
            (matches!(c, Click::DialogKey(KeyCode::Esc)) && r.y == 0).then_some(*r)
        })
        .expect("close rect");
    app.on_click(close_rect.x, close_rect.y, area);
    assert!(!app.activity_history_open);
}

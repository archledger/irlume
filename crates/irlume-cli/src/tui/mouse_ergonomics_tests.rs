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

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Wave 2 (GUI Wave B + CLI Parity P1 + Audit P2) tests.

#[test]
fn wave2_text_input_cursor_editing_utf8_words_scroll_paste_and_click() {
    use widgets::text_input::{is_disallowed_input_char, EditOutcome, TextInput};

    assert!(is_disallowed_input_char('\x1b'));
    assert!(is_disallowed_input_char('\n'));
    assert!(is_disallowed_input_char('\t'));
    assert!(is_disallowed_input_char('\u{202e}'));
    assert!(!is_disallowed_input_char('é'));
    assert!(!is_disallowed_input_char('日'));

    let mut input = TextInput::with_value("hello café world");
    assert_eq!(input.cursor_pos(), "hello café world".len());

    // Ctrl+Left moves by word boundaries safely over multi-byte UTF-8.
    assert_eq!(
        input.handle_key(KeyCode::Left, KeyModifiers::CONTROL),
        EditOutcome::Moved
    );
    assert_eq!(input.cursor_pos(), "hello café ".len());
    assert_eq!(
        input.handle_key(KeyCode::Left, KeyModifiers::CONTROL),
        EditOutcome::Moved
    );
    assert_eq!(input.cursor_pos(), "hello ".len());

    // Insert mid-string and delete forward.
    assert_eq!(
        input.handle_key(KeyCode::Char('★'), KeyModifiers::NONE),
        EditOutcome::Changed
    );
    assert_eq!(input.value(), "hello ★café world");
    assert_eq!(
        input.handle_key(KeyCode::Delete, KeyModifiers::NONE),
        EditOutcome::Changed
    );
    assert_eq!(input.value(), "hello ★afé world");

    // Home / End / Ctrl+E / Ctrl+A / Ctrl+W / Ctrl+U.
    assert_eq!(
        input.handle_key(KeyCode::Home, KeyModifiers::NONE),
        EditOutcome::Moved
    );
    assert_eq!(input.cursor_pos(), 0);
    assert_eq!(
        input.handle_key(KeyCode::Char('e'), KeyModifiers::CONTROL),
        EditOutcome::Moved
    );
    assert_eq!(input.cursor_pos(), input.value().len());
    assert_eq!(
        input.handle_key(KeyCode::Char('w'), KeyModifiers::CONTROL),
        EditOutcome::Changed
    );
    assert_eq!(input.value(), "hello ★afé ");
    assert_eq!(
        input.handle_key(KeyCode::Char('a'), KeyModifiers::CONTROL),
        EditOutcome::Moved
    );
    assert_eq!(input.cursor_pos(), 0);
    assert_eq!(
        input.handle_key(KeyCode::Right, KeyModifiers::CONTROL),
        EditOutcome::Moved
    );
    assert_eq!(input.cursor_pos(), "hello".len());
    assert_eq!(
        input.handle_key(KeyCode::Char('u'), KeyModifiers::CONTROL),
        EditOutcome::Changed
    );
    assert_eq!(input.value(), " ★afé ");

    // Bracketed paste strips control and bidi chars.
    assert!(input.paste("ok\x1b[31m\n\u{202e}123"));
    assert_eq!(input.value(), "ok[31m123 ★afé ");

    // Horizontal scrolling and click-to-place cursor.
    let mut long = TextInput::with_value("abcdefghijklmnopqrstuvwxyz0123456789");
    let rendered = long.render_line(12, Style::default(), Style::new().fg(Color::Cyan));
    assert!(
        rendered.scroll_cols > 0,
        "long input must scroll horizontally when cursor is at end"
    );
    assert!(rendered.caret_col < 12);
    let saved_scroll = rendered.scroll_cols;
    long.click_to_place(saved_scroll, 2);
    assert_eq!(long.cursor_pos(), saved_scroll + 2);
}

#[test]
fn wave2_modal_text_input_preserves_masked_toggle_and_paste() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.input = Some((
        "Enter wallet password:".into(),
        String::new(),
        Pending::KeyringPw(None),
    ));
    app.input_cursor.set(widgets::text_input::TextCursor::default());
    assert!(!app.input_reveal);

    // Bracketed paste strips newlines and control chars.
    app.on_paste("sec\n\x1bret");
    assert_eq!(app.input.as_ref().unwrap().1, "secret");

    // Left + mid-string edit preserves cursor editing.
    app.on_key_event(KeyCode::Left, KeyModifiers::NONE);
    app.on_key_event(KeyCode::Char('!'), KeyModifiers::NONE);
    assert_eq!(app.input.as_ref().unwrap().1, "secre!t");

    // Masked by default; Tab reveals plaintext.
    let masked = draw_text_at(&app, 100, 30);
    assert!(
        !masked.contains("secre!t"),
        "masked modal leaked secret:\n{masked}"
    );
    assert!(
        masked.contains("••••••▏•"),
        "expected masked bullets with inline caret:\n{masked}"
    );
    app.on_key_event(KeyCode::Tab, KeyModifiers::NONE);
    assert!(app.input_reveal);
    let revealed = draw_text_at(&app, 100, 30);
    assert!(
        revealed.contains("secre!▏t"),
        "revealed modal must show secret with inline caret:\n{revealed}"
    );

    // Esc closes cleanly without mutating or quitting.
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);
    assert!(app.input.is_none());
    assert!(!app.quit);
}

#[test]
fn wave2_kitty_and_osc52_environment_gating() {
    use widgets::context_menu::{format_osc52_sequence, osc52_supported_env};

    assert!(!kitty_keyboard_allowed_env(
        Some("xterm-kitty"),
        None,
        None,
        false
    ));
    assert!(!kitty_keyboard_allowed_env(Some("dumb"), None, None, true));
    assert!(!kitty_keyboard_allowed_env(Some("linux"), None, None, true));
    assert!(!kitty_keyboard_allowed_env(Some("vt220"), None, None, true));
    assert!(!kitty_keyboard_allowed_env(
        Some("xterm-kitty"),
        Some("/tmp/tmux-1000/default,123,0"),
        None,
        true
    ));
    assert!(!kitty_keyboard_allowed_env(
        Some("xterm-kitty"),
        None,
        Some("1234.pts-0"),
        true
    ));
    assert!(!kitty_keyboard_allowed_env(None, None, None, true));
    assert!(kitty_keyboard_allowed_env(
        Some("xterm-kitty"),
        None,
        None,
        true
    ));

    assert!(!osc52_supported_env(Some("dumb"), None, None));
    assert!(!osc52_supported_env(Some("linux"), None, None));
    assert!(!osc52_supported_env(Some("vt100"), None, None));
    assert!(!osc52_supported_env(None, None, None));
    assert!(!osc52_supported_env(
        Some("xterm-256color"),
        Some("/tmp/tmux-1000/default"),
        None
    ));
    assert!(!osc52_supported_env(
        Some("xterm-256color"),
        None,
        Some("1234.pts-0")
    ));
    assert!(osc52_supported_env(Some("xterm-256color"), None, None));

    let plain = format_osc52_sequence("irlume doctor").expect("valid command");
    assert!(plain.starts_with("\x1b]52;c;") && plain.ends_with('\x07'));
    assert!(
        format_osc52_sequence("irlume\nrm -rf").is_none(),
        "control characters must be rejected from OSC 52 payload"
    );
    let huge = "a".repeat(2048);
    assert!(
        format_osc52_sequence(&huge).is_none(),
        "oversized OSC 52 payload must be rejected"
    );
}

#[test]
fn wave2_focus_events_dim_border_and_trigger_refresh_on_gain() {
    let _sock = dead_socket();
    let mut app = test_app();
    assert!(app.window_focused);

    let focused_style = app.focus_border_style();
    app.on_window_event(Event::FocusLost, Rect::new(0, 0, 100, 30));
    assert!(!app.window_focused);
    let unfocused_style = app.focus_border_style();
    assert!(
        unfocused_style.add_modifier.contains(Modifier::DIM),
        "FocusLost should subtly dim active focus border"
    );
    assert_ne!(focused_style, unfocused_style);

    // Under NO_COLOR=1, dimmed border must emit zero ANSI color attributes.
    let mono = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::Monochrome,
        false,
    );
    theme::with_test_theme(mono, || {
        let mono_unfocused = app.focus_border_style();
        assert_eq!(mono_unfocused.fg, None);
        assert_eq!(mono_unfocused.bg, None);
        assert!(mono_unfocused.add_modifier.contains(Modifier::DIM));
    });

    // FocusGained restores focus and starts a lightweight LiveStatus refresh when idle.
    assert!(app.live_load.is_none());
    app.on_window_event(Event::FocusGained, Rect::new(0, 0, 100, 30));
    assert!(app.window_focused);
    assert!(
        app.live_load.is_some(),
        "FocusGained while idle must trigger a lightweight LiveStatus refresh"
    );
    drain_loads(&mut app);
}

#[test]
fn wave2_modifier_shortcuts_filter_nav_history_refresh_history_quit_and_shifttab() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.advanced = true;
    app.recompute_visible();

    // Navigation history stack (Alt+Left / Alt+Right), bounded and skipping hidden screens.
    app.enter_screen(SC_PROFILES);
    app.enter_screen(SC_REPAIR);
    app.enter_screen(SC_CAMERAS);
    app.on_key_event(KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(app.screen, SC_REPAIR);
    app.on_key_event(KeyCode::Left, KeyModifiers::ALT);
    assert_eq!(app.screen, SC_PROFILES);
    app.on_key_event(KeyCode::Right, KeyModifiers::ALT);
    assert_eq!(app.screen, SC_REPAIR);

    // Switching back to Simple hides SC_CAMERAS; Alt+Right skips it cleanly.
    app.advanced = false;
    app.recompute_visible();
    app.on_key_event(KeyCode::Right, KeyModifiers::ALT);
    assert!(
        app.visible.contains(&app.screen),
        "Alt+Right must never land on a hidden screen"
    );

    // History stack stays bounded to 32 entries.
    app.advanced = true;
    app.recompute_visible();
    for i in 0..48 {
        app.enter_screen(if i % 2 == 0 { SC_PROFILES } else { SC_REPAIR });
    }
    assert!(app.nav_back.len() <= 32, "nav_back must stay bounded to 32");

    // Shift+Tab (both BackTab and Tab+SHIFT) reverses section stepping.
    app.enter_screen(SC_PROFILES);
    app.on_key_event(KeyCode::Tab, KeyModifiers::SHIFT);
    assert_eq!(app.screen, SC_WELCOME);
    app.enter_screen(SC_PROFILES);
    app.on_key_event(KeyCode::BackTab, KeyModifiers::NONE);
    assert_eq!(app.screen, SC_WELCOME);

    // Inline filter bar via `/` and `Ctrl+F` on all 5 filterable screens.
    app.repair = vec![
        Check {
            label: "Daemon".into(),
            sev: Sev::Ok,
            detail: "running".into(),
            fix: Fix::None,
        },
        Check {
            label: "Camera profiles".into(),
            sev: Sev::Warn,
            detail: "1 malformed profile".into(),
            fix: Fix::None,
        },
    ];
    app.enter_screen(SC_REPAIR);
    app.on_key_event(KeyCode::Char('/'), KeyModifiers::NONE);
    assert!(app.filter_bar.as_ref().is_some_and(|b| b.editing));
    for ch in "profiles".chars() {
        app.on_key_event(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    assert_eq!(app.filtered_repair_indices(), vec![1]);
    let filtered_view = draw_text_at(&app, 110, 30);
    assert!(filtered_view.contains("1/2"), "{filtered_view}");
    // Esc closes filter bar cleanly and never quits.
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);
    assert!(app.filter_bar.is_none());
    assert!(!app.quit);
    assert_eq!(app.filtered_repair_indices().len(), 2);

    // Ctrl+F works on Cameras, Faces, Camera Controls, and Preferences.
    for screen in [SC_CAMERAS, SC_PROFILES, SC_CAMERA_CONTROLS, SC_SETTINGS] {
        app.enter_screen(screen);
        app.on_key_event(KeyCode::Char('f'), KeyModifiers::CONTROL);
        assert!(
            app.filter_bar
                .as_ref()
                .is_some_and(|b| b.screen == screen && b.editing),
            "Ctrl+F must open inline filter bar on screen {screen}"
        );
        app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.filter_bar.is_none());
    }

    // Ctrl+L opens full session history; Esc closes it.
    app.on_key_event(KeyCode::Char('l'), KeyModifiers::CONTROL);
    assert!(app.activity_history_open);
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);
    assert!(!app.activity_history_open);

    // Ctrl+R refreshes current screen.
    app.enter_screen(SC_WELCOME);
    let log_before = app.activity.len();
    app.on_key_event(KeyCode::Char('r'), KeyModifiers::CONTROL);
    assert!(app.activity.len() > log_before);

    // Ctrl+Q quits cleanly when idle.
    assert!(!app.quit);
    app.on_key_event(KeyCode::Char('q'), KeyModifiers::CONTROL);
    assert!(app.quit);
    drain_loads(&mut app);
}

#[test]
fn wave2_quit_while_running_op_or_enroll_opens_confirmation_modal() {
    let _sock = dead_socket();
    let mut app = test_app();

    // 1. Daemon task in flight: q and Ctrl+Q open ConfirmAct::Quit instead of exiting.
    let (_tx, rx) = std::sync::mpsc::channel();
    app.op = Some(Op {
        label: "Testing recognition".into(),
        tag: OpTag::Identify,
        rx,
    });
    assert!(app.daemon_task_running());
    app.on_key_event(KeyCode::Char('q'), KeyModifiers::NONE);
    assert!(!app.quit);
    assert!(
        matches!(app.confirm, Some((ref msg, _, ConfirmAct::Quit)) if msg.contains("continues running in the background")),
        "expected ConfirmAct::Quit while daemon task is running"
    );
    // Declining stays open.
    app.on_key_event(KeyCode::Char('n'), KeyModifiers::NONE);
    assert!(app.confirm.is_none());
    assert!(!app.quit);

    // Ctrl+Q also confirms; confirming exits.
    app.on_key_event(KeyCode::Char('q'), KeyModifiers::CONTROL);
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
    app.on_key_event(KeyCode::Char('y'), KeyModifiers::NONE);
    assert!(app.quit);

    // 2. Active enrollment: q opens ConfirmAct::Quit mentioning stopping capture.
    let mut app2 = test_app();
    let (_etx, erx) = std::sync::mpsc::channel();
    let enroll_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    app2.enroll = Some(EnrollUi {
        generation: None,
        session_merge: None,
        rx: erx,
        stop: enroll_stop.clone(),
        profile: "main".into(),
        last: None,
        viewfinder: None,
        phase: EnrollmentPhase::Framing,
        capture_started_at: None,
        saw_capture_framing: false,
        camera_pair_at_start: None,
        capture_framing: None,
        count: None,
        stalled: None,
        captured: 2,
        target: 5,
        base: 0,
        ambient_base: 0,
        improve: false,
    });
    app2.on_key_event(KeyCode::Char('q'), KeyModifiers::NONE);
    assert!(!app2.quit);
    assert!(
        matches!(app2.confirm, Some((ref msg, _, ConfirmAct::Quit)) if msg.contains("enrollment")),
        "expected ConfirmAct::Quit mentioning enrollment"
    );
    app2.on_key_event(KeyCode::Char('y'), KeyModifiers::NONE);
    assert!(app2.quit);
    assert!(enroll_stop.load(Ordering::Relaxed));
}

#[test]
fn wave2_non_blocking_reconnect_worker_and_adaptive_event_poll_interval() {
    let _sock = dead_socket();
    let mut app = test_app();
    let t0 = Instant::now();
    app.clock_override = Some(t0);

    // Idle event poll interval is relaxed (250ms).
    assert_eq!(app.event_poll_interval(), Duration::from_millis(250));

    // Start non-blocking post-suspend reconnect (never blocks UI thread).
    app.begin_daemon_reconnect();
    assert!(app.daemon_reconnecting());
    assert_eq!(app.event_poll_interval(), Duration::from_millis(66));

    // REDUCE_MOTION uses 150ms active cadence instead of 66ms.
    app.reduce_motion = true;
    assert_eq!(app.event_poll_interval(), Duration::from_millis(150));
    app.reduce_motion = false;

    // Indicator renders non-blockingly in the frame while navigation stays responsive.
    let frame = draw_text_at(&app, 100, 30);
    assert!(
        frame.contains("Reconnecting to irlumed"),
        "reconnecting status must be visible:\n{frame}"
    );
    app.on_key_event(KeyCode::Char('6'), KeyModifiers::NONE);
    assert_eq!(app.screen, SC_REPAIR);

    // Injecting an answered Ping completes reconnect immediately and clears state.
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = tx.send(true);
    app.reconnect_load = Some(rx);
    app.poll_reconnect(t0 + Duration::from_millis(50));
    assert!(!app.daemon_reconnecting());
    assert!(app.daemon_up);
    drain_loads(&mut app);

    // Deadline expiry clears gracefully when daemon never answers.
    app.begin_daemon_reconnect();
    let t_expired = t0 + Duration::from_secs(12);
    app.clock_override = Some(t_expired);
    app.reconnect_load = None;
    app.poll_reconnect(t_expired);
    assert!(!app.daemon_reconnecting());
    drain_loads(&mut app);
}

#[test]
fn wave2_draggable_scrollbars_and_persisted_split_divider_with_double_click_reset() {
    let _sock = dead_socket();

    // 1. ui_prefs round-trip and clamping for split_ratio_pct.
    let dir = std::env::temp_dir().join(format!(
        "irlume-tui-split-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg = dir.join("tui.toml");
    let prefs = ui_prefs::UiPrefs {
        advanced: true,
        checklist_dismissed: false,
        high_contrast: false,
        split_ratio_pct: Some(48),
    };
    ui_prefs::save(&cfg, prefs).expect("save split_ratio_pct");
    assert_eq!(ui_prefs::load(&cfg), prefs);

    // Out-of-bounds values clamp into 35..=70.
    std::fs::write(&cfg, "mode = \"advanced\"\nsplit_ratio_pct = 99\n").unwrap();
    assert_eq!(ui_prefs::load(&cfg).split_ratio_pct, Some(70));
    std::fs::write(&cfg, "mode = \"advanced\"\nsplit_ratio_pct = 10\n").unwrap();
    assert_eq!(ui_prefs::load(&cfg).split_ratio_pct, Some(35));
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Live draggable SplitDivider on Diagnostics at 120x30 + double-click reset.
    let mut app = test_app();
    let t0 = Instant::now();
    app.clock_override = Some(t0);
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![Check {
        label: "Daemon".into(),
        sev: Sev::Ok,
        detail: "running".into(),
        fix: Fix::None,
    }];
    let area = Rect::new(0, 0, 120, 30);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    let (div_rect, container) = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, target)| match *target {
            DragTarget::SplitDivider { container, .. } => Some((*r, container)),
            _ => None,
        })
        .expect("wide Diagnostics split must register a draggable SplitDivider");
    app.on_mouse_down(div_rect.x, div_rect.y, area);
    assert!(matches!(
        app.active_drag,
        Some(DragTarget::SplitDivider { .. })
    ));
    // Drag left to ~40% of container width.
    let drag_x = container.x + (container.width * 40) / 100;
    app.on_mouse_drag(drag_x, div_rect.y, area);
    app.on_mouse_up(drag_x, div_rect.y, area);
    assert!(app.active_drag.is_none());
    let dragged_pct = app
        .split_ratio_pct
        .expect("drag must persist split_ratio_pct");
    assert!((35..=70).contains(&dragged_pct), "got {dragged_pct}");

    // Re-draw and double-click the new divider position to reset to default.
    term.draw(|f| app.draw(f)).unwrap();
    let new_div = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, target)| matches!(*target, DragTarget::SplitDivider { .. }).then_some(*r))
        .expect("split divider after drag");
    app.clock_override = Some(t0 + Duration::from_secs(2));
    app.on_mouse_down(new_div.x, new_div.y, area);
    app.on_mouse_up(new_div.x, new_div.y, area);
    app.clock_override = Some(t0 + Duration::from_millis(2150));
    app.on_mouse_down(new_div.x, new_div.y, area);
    assert_eq!(
        app.split_ratio_pct, None,
        "double-click must reset split divider"
    );

    // 3. Draggable modal scrollbar on F2 More actions.
    app.more_actions = Some((String::new(), 0));
    term.draw(|f| app.draw(f)).unwrap();
    let sb_rect = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, target)| match *target {
            DragTarget::ModalScrollbar {
                kind: ScrollbarKind::MoreActions,
                ..
            } => Some(*r),
            _ => None,
        })
        .expect("F2 More actions must register a draggable modal scrollbar");
    let bottom_y = sb_rect.bottom().saturating_sub(1);
    app.on_mouse_down(sb_rect.x, sb_rect.y, area);
    app.on_mouse_drag(sb_rect.x, bottom_y, area);
    app.on_mouse_up(sb_rect.x, bottom_y, area);
    assert!(
        app.more_actions.as_ref().unwrap().1 > 0,
        "dragging More actions scrollbar down must advance selection/scroll"
    );
}

#[test]
fn wave2_page_context_menus_route_all_mutations_through_confirm() {
    let _sock = dead_socket();
    let area = Rect::new(0, 0, 120, 32);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();

    // 1. Faces: Shift+F10 opens context menu; selecting Delete opens ConfirmAct (no direct delete).
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("main", &["s1", "s2"])];
    app.sel = 0;
    app.on_key_event(KeyCode::F(10), KeyModifiers::SHIFT);
    assert!(app.page_context_menu.is_some());
    let menu_text = draw_text_at(&app, 120, 32);
    assert!(menu_text.contains("Delete Profile"), "{menu_text}");
    assert!(menu_text.contains("Refresh Oldest Scans"), "{menu_text}");
    assert!(menu_text.contains("Copy CLI command"), "{menu_text}");

    let del_idx = app
        .page_context_menu
        .as_ref()
        .unwrap()
        .items
        .iter()
        .position(|it| it.label.contains("Delete"))
        .expect("Delete item");
    app.page_context_menu.as_mut().unwrap().selected = del_idx;
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    assert!(app.page_context_menu.is_none());
    assert!(
        matches!(
            app.confirm,
            Some((_, _, ConfirmAct::Daemon(Request::DeleteProfile { .. })))
        ),
        "Delete from context menu must route through ConfirmAct"
    );
    assert!(app.op.is_none(), "must not dispatch before confirmation");
    app.confirm = None;

    // 2. Cameras: Right-click opens context menu; "Add as secondary camera" routes through ConfirmAct.
    let cam_now = app.now();
    let mut cam_snap = live_test_snapshot();
    cam_snap.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    let mut second = cam_snap.cameras.candidates[0].clone();
    second.instance_id = "44444444444444444444444444444444".into();
    second.endpoint_paths = vec!["/dev/video4".into(), "/dev/video6".into()];
    cam_snap.cameras.candidates.push(second);
    app.apply_live_snapshot(cam_snap, cam_now);
    app.screen = SC_CAMERAS;
    app.health = Some(live_test_health());
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, cam_now);
    app.pairs = vec![
        irlume_common::CameraPairInfo {
            rgb: "/dev/video0".into(),
            ir: "/dev/video2".into(),
            id: Some("3277:0059".into()),
            fixed: true,
            privacy: false,
            name: Some("Built-in Camera".into()),
            identity: Some("3277:0059".into()),
            serial_present: false,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
        irlume_common::CameraPairInfo {
            rgb: "/dev/video4".into(),
            ir: "/dev/video6".into(),
            id: Some("3443:c803".into()),
            fixed: false,
            privacy: false,
            name: Some("External USB".into()),
            identity: Some("3443:c803:sn0042".into()),
            serial_present: true,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
    ];
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("3277:0059".into()),
        ir: Some("3277:0059".into()),
        connected_handle: None,
    });
    app.cam_sel = 1;
    term.draw(|f| app.draw(f)).unwrap();
    let cam_row = app
        .page_row_hits
        .borrow()
        .iter()
        .find_map(|(r, h)| (*h == PageRowHit::CameraPair(1)).then_some(*r))
        .expect("Cameras row hitbox");
    app.on_page_right_click(cam_row.x, cam_row.y);
    assert!(app.page_context_menu.is_some());
    let add_idx = app
        .page_context_menu
        .as_ref()
        .unwrap()
        .items
        .iter()
        .position(|it| it.label.to_ascii_lowercase().contains("secondary camera"))
        .expect("Add secondary camera item");
    app.page_context_menu.as_mut().unwrap().selected = add_idx;
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::EnrollAddCamera { .. })))
    ));
    assert!(app.suspend.is_none(), "must not suspend before confirmation");
    app.confirm = None;

    // 3. Diagnostics & Login & Apps context menus open cleanly via Shift+F10 and route mutations safely.
    app.screen = SC_REPAIR;
    app.repair = vec![Check {
        label: "Daemon".into(),
        sev: Sev::Ok,
        detail: "running".into(),
        fix: Fix::None,
    }];
    app.on_key_event(KeyCode::F(10), KeyModifiers::SHIFT);
    assert!(app.page_context_menu.is_some());
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);
    assert!(app.page_context_menu.is_none());

    app.screen = SC_PAM;
    app.on_key_event(KeyCode::F(10), KeyModifiers::SHIFT);
    assert!(app.page_context_menu.is_some());
    let disc_idx = app
        .page_context_menu
        .as_ref()
        .unwrap()
        .items
        .iter()
        .position(|it| it.label.contains("Disconnect"))
        .expect("Disconnect item");
    app.page_context_menu.as_mut().unwrap().selected = disc_idx;
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::LoginDisable)))
    ));
}

#[test]
fn wave2_more_actions_pagination_counter_and_p1_parity_entries() {
    let _sock = dead_socket();
    let mut app = test_app();
    let all = actions::matching("");
    let total = all.len();

    let find_args = |needle: &[&str]| all.iter().copied().find(|a| a.args == needle);

    let diag = find_args(&["camera", "diagnostics"])
        .expect("F2 must run human camera diagnostics, not --json");
    assert!(
        !all.iter()
            .any(|a| a.args == ["camera", "diagnostics", "--json"]),
        "raw --json camera diagnostics entry must be replaced by human output"
    );
    assert!(actions::Invocation {
        action: diag,
        values: Vec::new(),
    }
    .uses_camera());
    assert!(find_args(&["camera", "diagnostics", "--concurrent"]).is_some());
    assert!(find_args(&["camera", "diagnostics", "--compare-formats"]).is_some());
    assert!(find_args(&["enroll", "--improve", "--refresh"]).is_some());
    assert!(find_args(&["profiles", "add-scan", "--refresh"]).is_some());
    assert!(find_args(&["enroll", "--add-camera"]).is_some());
    assert!(find_args(&["auth", "backend", "status"]).is_some());
    assert!(find_args(&["auth", "backend", "preflight", "litert"]).is_some());
    assert!(find_args(&["trace", "summary"]).is_some());
    assert!(find_args(&["trace", "analyze"]).is_some());

    let split_list = find_args(&["split", "list"]).expect("split list entry");
    assert!(!split_list.root, "split list does not require root");
    let split_status = find_args(&["split", "status"]).expect("split status entry");
    assert!(split_status.root, "split status requires root");

    let delete_all = find_args(&["profiles", "delete", "--all"]).expect("profiles delete --all");
    // Selecting profiles delete --all in F2 MUST route through explicit confirmation, never suspend directly.
    app.more_actions = Some((delete_all.label.into(), 0));
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::MoreAction(ref inv)))) if inv.action.args == ["profiles", "delete", "--all"]),
        "profiles delete --all must require explicit confirmation"
    );
    assert!(app.suspend.is_none());
    app.confirm = None;

    // Live N / M counter + PgDn / PgUp / Home / End navigation in F2 modal.
    app.more_actions = Some((String::new(), 0));
    let rendered = draw_text_at(&app, 100, 28);
    assert!(
        rendered.contains(&format!("{total} / {total}")),
        "F2 header must show live N / M count:\n{rendered}"
    );
    app.on_key_event(KeyCode::PageDown, KeyModifiers::NONE);
    assert!(app.more_actions.as_ref().unwrap().1 > 0);
    app.on_key_event(KeyCode::End, KeyModifiers::NONE);
    assert_eq!(app.more_actions.as_ref().unwrap().1, total - 1);
    app.on_key_event(KeyCode::Home, KeyModifiers::NONE);
    assert_eq!(app.more_actions.as_ref().unwrap().1, 0);
}

#[test]
fn wave2_diagnostics_passive_probes_profiles_smbios_mipi_and_action_rows() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.health = Some(live_test_health());

    // 1. Camera profiles passive check: malformed ignored profile -> Sev::Warn.
    app.probes.camera_profiles = Some((
        crate::doctor_report::State::Warn,
        "1 v1, 1 v2 (1 ignored: broken.toml); IRLUME_PROFILE_RGB_FORMAT=0".into(),
    ));
    // 2. SMBIOS Lenovo mechanical privacy shutter advice on active privacy switch.
    app.probes.smbios_shutter = Some(irlume_camera::SmbiosCameraShutter::Mechanical);
    let now = app.now();
    app.freshness
        .observation_mut(Source::CameraPrivacy)
        .record(true, now);
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("3277:0059".into()),
        fixed: true,
        privacy: true,
        name: Some("Integrated Camera".into()),
        identity: Some("3277:0059".into()),
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    // 3. Passive MIPI/ISP/IPU advisory when UVC inventory is empty.
    app.probes.mipi_advisories = vec![
        "Intel IPU camera pipeline detected in sysfs; passive UVC inventory covers USB/UVC cameras only."
            .into(),
    ];
    app.probes.debug_tracing = observations::DebugTracingState::Active;
    app.run_checks();

    let profiles_check = app
        .repair
        .iter()
        .find(|c| c.label == "Camera profiles")
        .expect("Camera profiles passive check");
    assert_eq!(profiles_check.sev, Sev::Warn);
    assert!(
        profiles_check.detail.contains("broken.toml")
            && profiles_check.detail.contains("IRLUME_PROFILE_RGB_FORMAT=0"),
        "{}",
        profiles_check.detail
    );

    let cameras_check = app
        .repair
        .iter()
        .find(|c| c.label == "Cameras")
        .expect("Cameras check");
    assert_eq!(cameras_check.sev, Sev::Warn);
    assert!(
        cameras_check.detail.contains("sliding") || cameras_check.detail.contains("shutter"),
        "expected SMBIOS mechanical shutter hint: {}",
        cameras_check.detail
    );

    // Cameras screen shows SMBIOS shutter hint in details.
    app.screen = SC_CAMERAS;
    app.cam_sel = 0;
    app.cam_details = true;
    let cam_detail_text = draw_text_at(&app, 110, 32);
    assert!(
        cam_detail_text.contains("sliding") || cam_detail_text.contains("mechanical"),
        "Cameras details must show SMBIOS privacy hint:\n{cam_detail_text}"
    );

    // With empty UVC inventory, Diagnostics shows MIPI/ISP check and Cameras shows MIPI advisory.
    let mut empty_snap = live_test_snapshot();
    empty_snap.cameras.candidates.clear();
    app.apply_live_snapshot(empty_snap, now);
    app.run_checks();
    let mipi_check = app
        .repair
        .iter()
        .find(|c| c.label == "MIPI / ISP camera")
        .expect("MIPI/ISP passive check");
    assert_eq!(mipi_check.sev, Sev::Warn);
    assert!(
        mipi_check.detail.contains("Intel IPU"),
        "{}",
        mipi_check.detail
    );
    app.cam_details = false;
    app.pairs.clear();
    let cam_empty_text = draw_text_at(&app, 110, 32);
    assert!(
        cam_empty_text.contains("Intel IPU"),
        "Cameras must show MIPI/ISP advisory when UVC inventory is empty:\n{cam_empty_text}"
    );

    // Diagnostics on-page action rows surface [a], [T], and [t] with live debug ON/OFF state.
    app.screen = SC_REPAIR;
    let repair_text = draw_text_at(&app, 120, 48);
    assert!(
        repair_text.contains("[a] TPM Diagnostics"),
        "{repair_text}"
    );
    assert!(
        repair_text.contains("[T] Record 60s Trace"),
        "{repair_text}"
    );
    assert!(
        repair_text.contains("[t] Debug Logs (ON)"),
        "expected live debug ON state on Diagnostics:\n{repair_text}"
    );
    app.probes.debug_tracing = observations::DebugTracingState::Inactive;
    let repair_off = draw_text_at(&app, 120, 48);
    assert!(
        repair_off.contains("[t] Debug Logs (OFF)"),
        "expected live debug OFF state on Diagnostics:\n{repair_off}"
    );
}

#[test]
fn wave2_faces_refresh_scans_and_cameras_add_secondary_confirmations() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();

    // Faces [R] on a full 30-scan profile opens ConfirmAct::Daemon(Request::RefreshScan).
    let scans: Vec<String> = (1..=MAX_SCANS_PER_PROFILE)
        .map(|i| format!("scan-{i}"))
        .collect();
    let scan_refs: Vec<&str> = scans.iter().map(String::as_str).collect();
    app.profiles = vec![profile("main", &scan_refs)];
    app.screen = SC_PROFILES;
    app.sel = 0;

    let faces_text = draw_text_at(&app, 110, 32);
    assert!(
        faces_text.contains("[R] Refresh Scans") && faces_text.contains("at 30-scan limit"),
        "Faces must advertise [R] Refresh Scans and 30-scan limit:\n{faces_text}"
    );
    app.on_key_event(KeyCode::Char('R'), KeyModifiers::NONE);
    assert!(
        matches!(
            app.confirm,
            Some((
                ref msg,
                _,
                ConfirmAct::Daemon(Request::RefreshScan { ref profile, .. })
            )) if profile == "main" && msg.contains("30-scan limit")
        ),
        "Faces [R] must open confirmed Request::RefreshScan modal"
    );
    let req = Request::RefreshScan {
        user: "alice".into(),
        profile: "main".into(),
        scans: Some(3),
        report_enrollment: true,
    };
    assert!(request_effect(&req).contains("oldest"));
    let (ok, msg) = map_refresh_scan(Response::Error("bad request".into()));
    assert!(!ok);
    assert!(
        msg.contains("newer irlumed"),
        "older daemon bad request must report upgrade guidance: {msg}"
    );
    app.confirm = None;

    // Cameras [a] refuses when selected pair is already primary, and confirms for unenrolled pair.
    let cam_now = app.now();
    let mut cam_snap = live_test_snapshot();
    cam_snap.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    let mut second = cam_snap.cameras.candidates[0].clone();
    second.instance_id = "44444444444444444444444444444444".into();
    second.endpoint_paths = vec!["/dev/video4".into(), "/dev/video6".into()];
    cam_snap.cameras.candidates.push(second);
    app.apply_live_snapshot(cam_snap, cam_now);
    app.screen = SC_CAMERAS;
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("3277:0059".into()),
        ir: Some("3277:0059".into()),
        connected_handle: None,
    });
    app.pairs = vec![
        irlume_common::CameraPairInfo {
            rgb: "/dev/video0".into(),
            ir: "/dev/video2".into(),
            id: Some("3277:0059".into()),
            fixed: true,
            privacy: false,
            name: Some("Built-in".into()),
            identity: Some("3277:0059".into()),
            serial_present: false,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
        irlume_common::CameraPairInfo {
            rgb: "/dev/video4".into(),
            ir: "/dev/video6".into(),
            id: Some("3443:c803".into()),
            fixed: false,
            privacy: false,
            name: Some("External".into()),
            identity: Some("3443:c803:sn99".into()),
            serial_present: true,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
    ];
    app.cam_sel = 0;
    app.on_key_event(KeyCode::Char('a'), KeyModifiers::NONE);
    assert!(
        app.confirm.is_none(),
        "must not confirm adding primary camera as secondary"
    );

    app.cam_sel = 1;
    app.on_key_event(KeyCode::Char('a'), KeyModifiers::NONE);
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::EnrollAddCamera { .. })))
    ));
}

#[test]
fn wave2_help_overlay_shortcuts_and_clean_section_wrapping() {
    let _sock = dead_socket();
    let app = test_app();
    let help = app.help_body();
    for needle in [
        "Ctrl+K",
        "/ / Ctrl+F",
        "Shift+F10",
        "Tab / Shift+Tab",
        "Alt+← / Alt+→",
        "Ctrl+R / r  refresh this page",
        "Shift+L / Ctrl+L",
        "Home / End",
        "Esc  dismiss overlay",
        "q / Ctrl+Q",
    ] {
        assert!(
            help.contains(needle),
            "help overlay missing '{needle}':\n{help}"
        );
    }
    // Every global help line fits within 68 inner columns so 0-9 never breaks mid-label.
    for line in help.lines() {
        let w = Line::raw(line).width();
        assert!(
            w <= 68,
            "help line exceeds 68 cols ({w} cols), risking mid-label wrap: '{line}'"
        );
    }
}

#[test]
fn wave2_review_f2_improve_refresh_passes_enroll_improve_parser() {
    let action = actions::matching("")
        .into_iter()
        .find(|a| a.args == ["enroll", "--improve", "--refresh"])
        .expect("F2 improve --refresh action");
    let inv = actions::Invocation {
        action,
        values: vec!["main".into(), "4".into()],
    };
    let argv = inv.args("alice");
    assert!(
        argv.iter().any(|a| a == "--profile") && !argv.iter().any(|a| a == "--name"),
        "improve --refresh must emit --profile, never --name: {argv:?}"
    );
    let parsed = crate::enroll_cmd::parse_enroll_improve_args(&argv)
        .expect("F2 argv must pass parse_enroll_improve_args")
        .expect("must parse as ImproveArgs");
    assert_eq!(parsed.profile.as_deref(), Some("main"));
    assert_eq!(parsed.scans, 4);
    assert!(parsed.refresh);
}

#[test]
fn wave2_review_inline_filter_zero_matches_wheel_and_reload_never_target_hidden_rows() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    let now = app.now();
    let area = Rect::new(0, 0, 120, 32);

    // 1. Faces: 0-match filter parks at sentinel; destructive/row actions & Shift+F10 do nothing.
    app.profiles = vec![profile("alice", &["s1"]), profile("bob", &["s2"])];
    app.screen = SC_PROFILES;
    app.sel = 0;
    app.on_key_event(KeyCode::Char('/'), KeyModifiers::NONE);
    for ch in "zzzzzz".chars() {
        app.on_key_event(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE); // finish editing, keep filter active
    assert_eq!(app.sel, app.rows().len(), "0 matches must park at sentinel");
    for key in [
        KeyCode::Char('d'),
        KeyCode::Char('R'),
        KeyCode::Char('a'),
        KeyCode::Char('n'),
        KeyCode::Enter,
    ] {
        app.on_key_event(key, KeyModifiers::NONE);
        assert!(app.confirm.is_none(), "key {key:?} acted on hidden face");
        assert!(app.input.is_none(), "key {key:?} opened input on hidden face");
        assert!(app.enroll.is_none(), "key {key:?} started enroll on hidden face");
    }
    app.on_key_event(KeyCode::F(10), KeyModifiers::SHIFT);
    assert!(
        app.page_context_menu.is_none(),
        "Shift+F10 must not open context menu on 0 matches"
    );
    // Wheel scroll on 0 matches keeps sentinel; clearing restores to 0.
    app.on_scroll(40, 8, area, 1);
    assert_eq!(app.sel, app.rows().len());
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);
    assert!(app.filter_bar.is_none());
    assert_eq!(app.sel, 0, "clearing filter restores selection to 0");

    // Wheel scroll with non-empty filter stays strictly on matching rows.
    app.on_key_event(KeyCode::Char('/'), KeyModifiers::NONE);
    for ch in "bob".chars() {
        app.on_key_event(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    let visible_faces = app.filtered_face_row_indices();
    assert!(!visible_faces.is_empty());
    let first_match = visible_faces[0];
    assert_eq!(app.sel, first_match);
    app.on_scroll(40, 8, area, -1);
    assert!(visible_faces.contains(&app.sel));
    app.on_scroll(40, 8, area, 1);
    assert!(visible_faces.contains(&app.sel));
    app.clear_filter_bar();

    // 2. Cameras: 0-match filter hides wide details column & blocks u/a/Enter/Shift+F10.
    let mut snap = live_test_snapshot();
    snap.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    app.apply_live_snapshot(snap, now);
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("3277:0059".into()),
        fixed: true,
        privacy: false,
        name: Some("Integrated Camera".into()),
        identity: Some("3277:0059".into()),
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    app.screen = SC_CAMERAS;
    app.cam_sel = 0;
    app.on_key_event(KeyCode::Char('/'), KeyModifiers::NONE);
    for ch in "nomatch".chars() {
        app.on_key_event(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    assert_eq!(app.cam_sel, app.pairs.len());
    let wide_cam = draw_text_at(&app, 148, 30);
    assert!(
        wide_cam.contains("select a camera to see its details")
            && !wide_cam.contains("3277:0059"),
        "wide Cameras details pane must not display hidden pair:\n{wide_cam}"
    );
    app.on_key_event(KeyCode::Char('u'), KeyModifiers::NONE);
    app.on_key_event(KeyCode::Char('a'), KeyModifiers::NONE);
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    app.on_key_event(KeyCode::F(10), KeyModifiers::SHIFT);
    assert!(app.confirm.is_none());
    assert!(!app.cam_details);
    assert!(app.page_context_menu.is_none());
    app.clear_filter_bar();
    assert_eq!(app.cam_sel, 0);

    // 3. Diagnostics: 0-match filter hides wide details column & blocks f/Enter/Shift+F10,
    // and run_checks() preserves sentinel clamping under active filter.
    app.screen = SC_REPAIR;
    app.run_checks();
    assert!(!app.repair.is_empty());
    app.on_key_event(KeyCode::Char('/'), KeyModifiers::NONE);
    for ch in "no-such-check-xyz".chars() {
        app.on_key_event(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    assert_eq!(app.repair_sel, app.repair.len());
    app.run_checks();
    assert_eq!(
        app.repair_sel,
        app.repair.len(),
        "run_checks must keep 0-match sentinel instead of snapping back to hidden row 0"
    );
    let wide_diag = draw_text_at(&app, 128, 30);
    assert!(
        wide_diag.contains("no check selected"),
        "wide Diagnostics details pane must not display hidden check:\n{wide_diag}"
    );
    app.on_key_event(KeyCode::Char('f'), KeyModifiers::NONE);
    app.on_key_event(KeyCode::Enter, KeyModifiers::NONE);
    app.on_key_event(KeyCode::F(10), KeyModifiers::SHIFT);
    assert!(app.confirm.is_none());
    assert!(!app.repair_expanded);
    assert!(app.page_context_menu.is_none());
}

#[test]
fn wave2_review_terminal_modes_env_gating_and_kitty_short_circuit() {
    assert!(!terminal_modes_allowed_env(None));
    assert!(!terminal_modes_allowed_env(Some("")));
    assert!(!terminal_modes_allowed_env(Some("dumb")));
    assert!(!terminal_modes_allowed_env(Some("linux")));
    assert!(!terminal_modes_allowed_env(Some("vt100")));
    assert!(!terminal_modes_allowed_env(Some("VT220")));
    assert!(terminal_modes_allowed_env(Some("xterm-256color")));

    assert!(!kitty_keyboard_env_eligible(Some("dumb"), None, None));
    assert!(!kitty_keyboard_env_eligible(
        Some("xterm-kitty"),
        Some("/tmp/tmux"),
        None
    ));
    assert!(!kitty_keyboard_env_eligible(
        Some("xterm-kitty"),
        None,
        Some("1234.pts")
    ));
    assert!(kitty_keyboard_env_eligible(
        Some("xterm-kitty"),
        None,
        None
    ));

    // Under a disallowed terminal (`TERM=dumb`) or non-TTY runner,
    // TerminalModes must not enable any escape mode and leave() must cleanly
    // no-op without emitting unexpected disables (and without leaking escape
    // sequences when tests run inside a real PTY with TERM=xterm-256color).
    let mut modes = {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = EnvRestoreGuard::capture(&["TERM"]);
        std::env::set_var("TERM", "dumb");
        TerminalModes::enter(true)
    };
    assert!(!modes.modes_allowed);
    assert!(!modes.bracketed_paste);
    assert!(!modes.focus_change);
    assert!(!modes.mouse_capture);
    assert!(!modes.kitty_keyboard);
    let mut non_tty_out = Vec::new();
    modes.sync_mouse_capture_to(&mut non_tty_out, true);
    assert!(
        non_tty_out.is_empty() && !modes.mouse_capture,
        "disallowed/non-TTY modes must never emit mouse escapes on toggle"
    );
    modes.leave();
    assert!(!modes.active);

    // Simulate resuming from suspend with mouse released (mouse_capture=false),
    // then recapturing via [M] (sync_mouse_capture_to(true)): leave_to() must
    // emit DisableMouseCapture so mouse reporting never leaks to the shell.
    use ratatui::crossterm::Command;
    let mut enable_seq = String::new();
    ratatui::crossterm::event::EnableMouseCapture
        .write_ansi(&mut enable_seq)
        .unwrap();
    let mut disable_seq = String::new();
    ratatui::crossterm::event::DisableMouseCapture
        .write_ansi(&mut disable_seq)
        .unwrap();

    let mut tty_modes = TerminalModes {
        active: true,
        modes_allowed: true,
        bracketed_paste: false,
        focus_change: false,
        mouse_capture: false,
        kitty_keyboard: false,
    };
    let mut buf = Vec::new();
    tty_modes.sync_mouse_capture_to(&mut buf, true);
    assert!(tty_modes.mouse_capture);
    assert_eq!(buf, enable_seq.as_bytes());
    buf.clear();
    tty_modes.leave_to(&mut buf);
    assert!(!tty_modes.mouse_capture && !tty_modes.active);
    assert_eq!(
        buf,
        disable_seq.as_bytes(),
        "leave_to must emit DisableMouseCapture after post-suspend mouse recapture"
    );
}

#[test]
fn wave2_review_reconnect_after_live_daemon_restart_and_reentrant_cycle() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    let t0 = app.now();
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.restart_needed = true;
    use std::os::unix::process::ExitStatusExt;
    app.mock_sudo_status = Some(Box::new(|_| Ok(std::process::ExitStatus::from_raw(0))));

    // Restarting an already-running daemon clears daemon_up so post-suspend
    // reconnect actually triggers instead of being skipped.
    app.run_suspended_action(Suspend::RestartDaemonOnly);
    assert!(!app.restart_needed);
    assert!(
        !app.daemon_up && app.daemon_reach == crate::commands::DaemonReach::Starting,
        "RestartDaemonOnly must clear daemon_up so reconnect sweep runs"
    );

    // Re-entrant begin_daemon_reconnect() uses abort() so the next poll_reconnect
    // begins a fresh generation and accepts its Pong reply.
    app.begin_daemon_reconnect();
    app.poll_reconnect(t0);
    assert!(app.reconnect_load.is_some());
    // Interrupt and re-begin while probe 1 is in flight.
    app.begin_daemon_reconnect();
    assert!(app.reconnect_load.is_none());
    app.poll_reconnect(t0 + Duration::from_millis(10));
    assert!(app.reconnect_load.is_some());
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = tx.send(true);
    app.reconnect_load = Some(rx);
    app.poll_reconnect(t0 + Duration::from_millis(20));
    assert!(
        !app.daemon_reconnecting() && app.daemon_up,
        "re-entrant reconnect must accept the replacement cycle's Pong reply"
    );
    drain_loads(&mut app);
}

#[test]
fn wave2_review_cameras_add_secondary_capture_blocked_missing_choice_and_hotplug() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    let now = app.now();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_CAMERAS;
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("3277:0059".into()),
        ir: Some("3277:0059".into()),
        connected_handle: None,
    });
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video4".into(),
        ir: "/dev/video6".into(),
        id: Some("3443:c803".into()),
        fixed: false,
        privacy: false,
        name: Some("External USB".into()),
        identity: Some("3443:c803:sn99".into()),
        serial_present: true,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    app.cam_sel = 0;

    // 1. Missing live candidate in inventory -> refused with error, no confirm modal.
    app.on_key_event(KeyCode::Char('a'), KeyModifiers::NONE);
    assert!(app.confirm.is_none());
    assert!(
        app.error
            .as_deref()
            .is_some_and(|e| e.contains("Current camera connection is unavailable")),
        "missing camera choice must refuse: {:?}",
        app.error
    );
    app.error = None;

    // 2. Capture blocked -> refused up front.
    let mut snap = live_test_snapshot();
    snap.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video4".into(), "/dev/video6".into()];
    app.apply_live_snapshot(snap.clone(), now);
    app.capture_blocked = true;
    app.on_key_event(KeyCode::Char('a'), KeyModifiers::NONE);
    assert!(app.confirm.is_none());
    assert_eq!(app.error.as_deref(), Some(crate::CAPTURE_BLOCKED));
    app.error = None;
    app.capture_blocked = false;

    // 3. Unblocked with live candidate -> confirms and arms camera_confirmation;
    // hotplug invalidates the open modal via check_camera_confirmation().
    app.on_key_event(KeyCode::Char('a'), KeyModifiers::NONE);
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::EnrollAddCamera { .. })))
    ));
    assert!(app.camera_confirmation.is_some());
    snap.cameras.candidates[0].generation += 1;
    snap.state_revision += 1;
    app.apply_live_snapshot(snap, now + Duration::from_secs(1));
    assert!(
        app.confirm.is_none(),
        "hotplug must invalidate an open EnrollAddCamera confirmation"
    );
    assert!(app.error.is_some());
}

#[test]
fn wave2_review_faces_refresh_scans_capture_blocked_upfront_and_on_confirm() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("main", &["s1", "s2"])];
    app.sel = 0;

    // Blocked up front.
    app.capture_blocked = true;
    app.on_key_event(KeyCode::Char('R'), KeyModifiers::NONE);
    assert!(app.confirm.is_none());
    assert_eq!(app.error.as_deref(), Some(crate::CAPTURE_BLOCKED));
    app.error = None;
    app.capture_blocked = false;

    // Opens confirm when unblocked, then refuses on [y] if capture_blocked flips mid-confirm.
    app.on_key_event(KeyCode::Char('R'), KeyModifiers::NONE);
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Daemon(Request::RefreshScan { .. })))
    ));
    app.capture_blocked = true;
    app.on_key_event(KeyCode::Char('y'), KeyModifiers::NONE);
    assert!(app.op.is_none(), "blocked RefreshScan must not dispatch");
    assert_eq!(app.error.as_deref(), Some(crate::CAPTURE_BLOCKED));
}

#[test]
fn wave2_review_faces_context_menu_confirms_camera_ops_and_clears_f6_and_filter_editing() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("main", &["s1", "s2"])];
    app.sel = 0;

    // Arm F6 action focus AND active filter editing before opening context menu.
    app.action_focus = Some((SC_PROFILES, "d"));
    app.open_filter_bar();
    assert!(app.filter_bar_editing());

    app.open_page_context_menu(PageRowHit::FaceRow(0), 20, 10);
    assert!(app.any_overlay_open(), "any_overlay_open must include page_context_menu");
    assert!(app.action_focus.is_none(), "opening menu must clear F6 focus");
    assert!(!app.filter_bar_editing(), "opening menu must exit filter editing");

    // Item 0 ("Show or Hide Scans") toggles scan tree rather than firing F6 'd'.
    app.execute_page_context_menu_item(0);
    assert!(app.faces_expanded.contains("main"));
    assert!(app.confirm.is_none());

    // "Improve Recognition (add scans)…" routes through ConfirmAct::ImproveProfile
    // bound to the observed profile_generation.
    app.profile_generation = Some([3; 16]);
    app.open_page_context_menu(PageRowHit::FaceRow(0), 20, 10);
    let improve_idx = app
        .page_context_menu
        .as_ref()
        .unwrap()
        .items
        .iter()
        .position(|i| {
            matches!(
                i.action,
                widgets::context_menu::PageContextAction::ConfirmImproveProfile { .. }
            )
        })
        .expect("ConfirmImproveProfile menu item");
    app.execute_page_context_menu_item(improve_idx);
    assert!(
        app.enroll.is_none(),
        "context menu must not open camera before confirmation"
    );
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::ImproveProfile { ref profile, generation }))
            if profile == "main" && generation == Some([3; 16])
    ));

    // If profile_generation shifts before confirming [y], refuse without starting enroll.
    app.profile_generation = Some([4; 16]);
    app.on_key(KeyCode::Char('y'));
    assert!(
        app.enroll.is_none(),
        "stale profile_generation at confirm time must not start enrollment"
    );
    assert!(
        app.error
            .as_deref()
            .is_some_and(|e| e.contains("face store changed")),
        "expected stale face store error, got {:?}",
        app.error
    );
    app.error = None;

    // If profile_generation shifts while the context menu itself is open, refuse
    // before opening the confirmation modal.
    app.open_page_context_menu(PageRowHit::FaceRow(0), 20, 10);
    app.profile_generation = Some([5; 16]);
    app.execute_page_context_menu_item(improve_idx);
    assert!(
        app.confirm.is_none() && app.enroll.is_none(),
        "stale profile_generation while context menu open must not open confirm or enroll"
    );
    assert!(
        app.error
            .as_deref()
            .is_some_and(|e| e.contains("face store changed")),
        "expected stale face store error, got {:?}",
        app.error
    );
    app.error = None;

    // "Test Recognition (RGB)…" routes through ConfirmAct::TestRecognition.
    app.open_page_context_menu(PageRowHit::FaceRow(0), 20, 10);
    let test_idx = app
        .page_context_menu
        .as_ref()
        .unwrap()
        .items
        .iter()
        .position(|i| matches!(i.action, widgets::context_menu::PageContextAction::ConfirmTestRecognition))
        .expect("ConfirmTestRecognition menu item");
    app.execute_page_context_menu_item(test_idx);
    assert!(app.op.is_none(), "context menu must not start IdentifyFor before confirmation");
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::TestRecognition))));
}

#[test]
fn wave2_review_preferences_palette_jump_clears_filter_and_empty_filter_messages() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.advanced = true;
    app.recompute_visible();

    // 1. Camera Controls empty filter shows explicit empty message.
    app.enter_screen(SC_CAMERA_CONTROLS);
    app.on_key_event(KeyCode::Char('/'), KeyModifiers::NONE);
    for ch in "zzz-no-setting".chars() {
        app.on_key_event(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    let cc_text = draw_text_at(&app, 110, 30);
    assert!(
        cc_text.contains("No settings match the active filter"),
        "expected empty filter message on Camera Controls:\n{cc_text}"
    );

    // 2. Preferences empty filter hides non-matching top sections and shows empty message.
    app.enter_screen(SC_SETTINGS);
    app.on_key_event(KeyCode::Char('/'), KeyModifiers::NONE);
    for ch in "zzz-no-pref".chars() {
        app.on_key_event(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    let pref_text = draw_text_at(&app, 110, 34);
    assert!(
        pref_text.contains("No preferences match the active filter")
            && !pref_text.contains("Face sensor policy")
            && !pref_text.contains("Biopolicy operation-class gate"),
        "non-matching top sections must hide under active filter:\n{pref_text}"
    );

    // 3. Command Palette JumpSetting clears active filter BEFORE resolving target index.
    app.execute_palette_action(PaletteAction::JumpSetting(
        irlume_common::settings::SettingKey::GraceMs,
    ));
    assert!(app.filter_bar.is_none());
    assert_eq!(app.screen, SC_SETTINGS);
    assert_eq!(
        app.selected_setting_key(),
        Some(irlume_common::settings::SettingKey::GraceMs)
    );
    drain_loads(&mut app);
}

#[test]
fn wave2_review_wrapped_column_rects_covers_wide_cjk_continuation_cells() {
    let items = [
        ("a", "日本語"),
        ("b", "確認項目"),
    ];
    let (mut lines, mut targets) = (Vec::new(), Vec::new());
    push_action_row(&mut lines, &mut targets, &items, 24);
    let app = test_app();
    // Draw narrower (16 cols) so the shared action row wraps with double-width CJK glyphs.
    let mut term = Terminal::new(TestBackend::new(16, 6)).unwrap();
    term.draw(|f| app.draw_page_paragraph(f, f.area(), lines, &targets, None))
        .unwrap();
    // In "  [a] 日本語": "[a] " is cols 2..6, '日' is cols 6..8, '本' is cols 8..10, '語' is cols 10..12.
    // Every leading AND trailing continuation cell of '日', '本', '語' must map to 'a'.
    for col in 6..12 {
        assert_eq!(
            key_at(&app, col, 0),
            Some(KeyCode::Char('a')),
            "wide CJK cell at col {col} must stay clickable"
        );
    }
}

#[test]
fn wave2_review_on_paste_context_menu_gate_more_actions_return_and_byte_limit() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.open_filter_bar();
    assert!(app.filter_bar_editing());

    // 1. Context menu open blocks paste into filter bar underneath.
    app.page_context_menu = Some(widgets::context_menu::PageContextMenu {
        title: "Test".into(),
        anchor_x: 10,
        anchor_y: 5,
        selected: 0,
        items: vec![widgets::context_menu::PageContextMenuItem::copy_cli(
            "irlume doctor",
        )],
    });
    app.on_paste("leaked");
    assert!(
        app.filter_bar.as_ref().unwrap().input.is_empty(),
        "paste must be gated while page_context_menu is open"
    );
    app.page_context_menu = None;

    // 2. More actions open with control-only paste returns instead of falling through to filter bar.
    app.more_actions = Some((String::new(), 0));
    app.on_paste("\n\x1b");
    assert!(
        app.filter_bar.as_ref().unwrap().input.is_empty(),
        "more_actions must consume paste even when control-only paste made no change"
    );
    app.more_actions = None;

    // 3. Modal input enforces unified 512-byte limit on multi-byte UTF-8 pastes.
    app.input = Some(("Name:".into(), "é".repeat(200), Pending::EnrollName)); // 400 bytes
    app.on_paste(&"日".repeat(40)); // +120 bytes => 520 bytes > 512
    assert_eq!(app.input.as_ref().unwrap().1.len(), 400);
    assert!(
        app.error.as_deref().is_some_and(|e| e.contains("512-byte")),
        "expected 512-byte limit error: {:?}",
        app.error
    );
}

#[test]
fn wave2_review_rgb_dev_change_invalidates_machine_probes_and_mipi_when_daemon_down() {
    let _sock = dead_socket();
    let mut app = test_app();
    let now = app.now();
    // Mark Machine cycle as already completed once before Health arrives.
    app.freshness.cycle_mut(Worker::Machine).begin();
    app.freshness.cycle_mut(Worker::Machine).finish(now);
    assert!(!app.freshness.cycle(Worker::Machine).pending());

    // When Health arrives with rgb_dev transitioning None -> Some("/dev/video0"),
    // Worker::Machine is invalidated so camera-profiles probes with the live node.
    let light = LightState {
        capture_blocked: Some(false),
        observed_at: [Some(now), None, None, None],
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        health: Some(live_test_health()),
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    };
    app.apply_light(light);
    assert!(
        app.freshness.cycle(Worker::Machine).pending(),
        "health.rgb_dev transition must invalidate Worker::Machine"
    );

    // When daemon is down (health == None) and no local UVC nodes exist,
    // Diagnostics still surfaces passive MIPI/ISP/IPU advisories.
    let mut down = test_app();
    down.health = None;
    down.nodes.clear();
    down.probes.mipi_advisories = vec!["AMD ISP4 camera pipeline detected in sysfs.".into()];
    down.run_checks();
    assert!(
        down.repair
            .iter()
            .any(|c| c.label == "MIPI / ISP camera" && c.detail.contains("AMD ISP4")),
        "MIPI advisory must surface even when daemon is down"
    );
    drain_loads(&mut app);
}

#[test]
fn wave2_review_text_cursor_click_right_of_caret_no_input_corner_close_and_cli_quoting() {
    use widgets::text_input::TextCursor;

    // 1. Clicking left, on, and strictly right of the mid-string `▏` caret.
    let text = "abcdef";
    let mut cursor = TextCursor::end_of(text);
    // Place caret at index 2 -> rendered as "ab▏cdef" (a=0, b=1, ▏=2, c=3, d=4, e=5, f=6).
    cursor.click_to_place(text, false, 0, 2);
    assert_eq!(cursor.byte_pos(text), 2);
    // Click on 'd' (visual col 4, strictly right of caret col 2) -> lands before 'd' (index 3).
    cursor.click_to_place(text, false, 0, 4);
    assert_eq!(cursor.byte_pos(text), 3);
    // Reset to index 2 and click on 'b' (visual col 1, left of caret col 2) -> lands at index 1.
    cursor.click_to_place(text, false, 0, 2);
    cursor.click_to_place(text, false, 0, 1);
    assert_eq!(cursor.byte_pos(text), 1);

    // 2. draw_input_modal must NOT draw a `[×]` corner close button.
    let _sock = dead_socket();
    let mut app = test_app();
    app.input = Some(("Enter name:".into(), "alice".into(), Pending::EnrollName));
    let modal = draw_text_at(&app, 100, 30);
    assert!(
        !modal.contains("[×]"),
        "safety-locked input modal must omit [×] corner close button:\n{modal}"
    );
    app.input = None;

    // 3. PageContextMenu Copy CLI shell-quotes dynamic values and omits scan comments.
    app.user = "o'brien;id".into();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("main", &["scan\n1"])];
    app.faces_expanded.insert("main".into());
    let scan_idx = app
        .rows()
        .iter()
        .position(|r| matches!(r, Row::Scan(_, _)))
        .expect("scan row");
    app.open_page_context_menu(PageRowHit::FaceRow(scan_idx), 10, 10);
    let copied_cmd = app
        .page_context_menu
        .as_ref()
        .unwrap()
        .items
        .iter()
        .find_map(|i| match &i.action {
            widgets::context_menu::PageContextAction::CopyCliCommand(cmd) => Some(cmd.clone()),
            _ => None,
        })
        .expect("Copy CLI item");
    assert!(
        copied_cmd == format!("irlume profiles list --user {}", crate::enroll_cmd::shell_single_quote("o'brien;id"))
            && !copied_cmd.contains('#'),
        "CLI command must shell-quote user and omit raw scan comment: {copied_cmd}"
    );
    assert!(
        widgets::context_menu::format_osc52_sequence(&copied_cmd).is_some(),
        "sanitized shell-quoted command must pass OSC 52 control-char check"
    );
}

#[test]
fn wave2_qa_page_context_menu_clamps_above_activity_and_footer_at_90x24() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_PAM;
    let area = Rect::new(0, 0, 90, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    // Right-click in the lower half of Login & Apps at 90x24 (row 14).
    app.on_page_right_click(45, 14);
    assert!(app.page_context_menu.is_some());
    term.draw(|f| app.draw(f)).unwrap();

    let rect = app
        .overlay_rect
        .get()
        .expect("page context menu must record overlay_rect");
    let bounds = app.modal_bounds(area);
    let [_, _, _, act_area, footer_area] = app.frame_rows(area);
    assert!(rect.x >= bounds.x && rect.y >= bounds.y, "rect={rect:?} bounds={bounds:?}");
    assert!(
        rect.right().saturating_add(2) <= bounds.right(),
        "popover + 2-col right shadow must stay inside bounds: rect={rect:?} bounds={bounds:?}"
    );
    assert!(
        rect.bottom().saturating_add(1) <= bounds.bottom(),
        "popover + 1-row bottom shadow must stay inside bounds: rect={rect:?} bounds={bounds:?}"
    );
    assert!(
        rect.bottom().saturating_add(1) <= act_area.y,
        "popover + shadow must never overlap Session activity: rect={rect:?} act={act_area:?}"
    );
    assert!(
        rect.bottom().saturating_add(1) <= footer_area.y,
        "popover + shadow must never overlap footer: rect={rect:?} footer={footer_area:?}"
    );
}

#[test]
fn wave2_qa_cameras_mipi_advisory_wraps_without_clipping_at_80x24_and_140x38() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    let mut snap = live_test_snapshot();
    snap.cameras.candidates.clear();
    let now = app.now();
    app.apply_live_snapshot(snap, now);
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.pairs.clear();
    app.probes.mipi_advisories = vec![
        "Intel IPU6 MIPI/ISP camera pipeline detected (not a standard UVC webcam; irlume requires a UVC V4L2 camera pair)".into(),
    ];
    app.screen = SC_CAMERAS;

    for (w, h) in [(80, 24), (90, 24), (140, 38)] {
        let rendered = draw_text_at(&app, w, h);
        let flat: String = rendered
            .lines()
            .map(|line| line.split_once("││").map_or(line, |(_, pane)| pane))
            .flat_map(str::split_whitespace)
            .filter(|word| !matches!(*word, "│" | "█"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            flat.contains("Intel IPU6 MIPI/ISP camera pipeline detected")
                && flat.contains("UVC V4L2 camera pair)"),
            "MIPI advisory clipped at {w}x{h}:\n{rendered}"
        );
    }
}

#[test]
fn wave2_qa_osc11_skipped_under_tmux_and_screen() {
    use std::ffi::OsStr;

    assert!(theme::is_multiplexer_session(
        Some(OsStr::new("/tmp/tmux-1000/default,1,0")),
        None
    ));
    assert!(theme::is_multiplexer_session(
        None,
        Some(OsStr::new("1234.pts-0"))
    ));
    assert!(!theme::should_probe_osc11(
        false,
        false,
        Some("xterm-256color"),
        theme::ColorDepth::TrueColor,
        true,
        false,
        true
    ));
}

#[test]
fn wave2_qa_alt_enter_and_menu_key_open_context_menu_and_appear_in_help() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.profiles = vec![profile("main", &["s1"])];

    // Alt+Enter opens context menu on Faces without mutating.
    app.enter_screen(SC_PROFILES);
    app.sel = 0;
    app.on_key_event(KeyCode::Enter, KeyModifiers::ALT);
    assert!(app.page_context_menu.is_some());
    assert!(app.confirm.is_none() && app.suspend.is_none());
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);
    assert!(app.page_context_menu.is_none());

    // KeyCode::Menu opens context menu on Login & Apps and Preferences.
    app.enter_screen(SC_PAM);
    app.on_key_event(KeyCode::Menu, KeyModifiers::NONE);
    assert!(app.page_context_menu.is_some());
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);

    app.enter_screen(SC_SETTINGS);
    app.on_key_event(KeyCode::Enter, KeyModifiers::ALT);
    assert!(app.context_menu.is_some());
    app.on_key_event(KeyCode::Esc, KeyModifiers::NONE);

    let help = app.help_body();
    assert!(
        help.contains("Shift+F10") && help.contains("Alt+Enter") && help.contains("Menu"),
        "help overlay must advertise Alt+Enter and Menu:\n{help}"
    );
    for line in help.lines() {
        assert!(
            Line::raw(line).width() <= 68,
            "help line exceeds 68 cols: '{line}'"
        );
    }
    drain_loads(&mut app);
}

#[test]
fn wave2_qa_diagnostics_left_pane_keeps_1col_gutter_before_split_divider() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![
        Check {
            label: "Daemon (irlumed)".into(),
            sev: Sev::Ok,
            detail: "very long diagnostic message that definitely overflows the fifty column left pane width".into(),
            fix: Fix::None,
        },
        Check {
            label: "Camera profiles".into(),
            sev: Sev::Warn,
            detail: "another very long diagnostic message that should never sit flush against the vertical split divider".into(),
            fix: Fix::Manual("irlume doctor".into()),
        },
    ];
    let mut term = Terminal::new(TestBackend::new(120, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let (_, details_rect) = diagnostics_rects(&app, 120, 30);
    let details_rect = details_rect.expect("120-col Diagnostics must render wide split");
    let gutter_x = details_rect.x.saturating_sub(1);
    let buf = term.backend().buffer();
    for y in details_rect.y..details_rect.bottom() {
        let divider_sym = buf[(details_rect.x, y)].symbol();
        assert_eq!(divider_sym, "│", "expected split divider at ({}, {y})", details_rect.x);
        let gutter_sym = buf[(gutter_x, y)].symbol();
        assert_eq!(
            gutter_sym, " ",
            "left pane must keep 1-col blank gutter before divider at ({gutter_x}, {y}), got '{gutter_sym}'"
        );
    }
}

#[test]
fn stale_live_ready_reply_across_daemon_restart_does_not_finish_reconnect() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    let t0 = app.now();
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.resume_enroll = Some(ResumeEnroll::New);

    // Pre-restart Worker::Live request is already in flight before terminal handoff.
    assert!(app.freshness.cycle_mut(Worker::Live).begin());
    let (stale_tx, stale_rx) = std::sync::mpsc::channel();
    app.live_load = Some(stale_rx);

    use std::os::unix::process::ExitStatusExt;
    app.mock_sudo_status = Some(Box::new(|_| Ok(std::process::ExitStatus::from_raw(0))));
    app.run_suspended_action(Suspend::RestartDaemonOnly);
    app.begin_daemon_reconnect();
    assert!(app.daemon_reconnecting());
    assert!(!app.daemon_up);
    assert!(app.live.is_none(), "pre-restart live snapshot must be cleared");

    // A delayed pre-restart Ready snapshot lands on the old receiver.
    let mut stale_ready = live_test_snapshot();
    stale_ready.stage = irlume_common::live::LiveStage::Ready;
    stale_tx.send(Ok(stale_ready)).unwrap();
    app.poll();

    assert!(
        !app.daemon_up,
        "stale pre-restart Ready snapshot must not mark daemon_up"
    );
    assert!(
        app.daemon_reconnecting(),
        "stale pre-restart Ready snapshot must not terminate reconnect sweep"
    );
    assert!(
        app.resume_enroll.is_some(),
        "stale pre-restart Ready snapshot must not prematurely resume parked enrollment"
    );
    assert!(
        app.freshness.cycle(Worker::Live).pending(),
        "discarded stale live cycle must queue a replacement poll"
    );

    // A fresh post-restart live poll delivers current Starting state and is accepted.
    assert!(app.freshness.cycle_mut(Worker::Live).begin());
    let (fresh_tx, fresh_rx) = std::sync::mpsc::channel();
    app.live_load = Some(fresh_rx);
    let mut current_starting = live_test_snapshot();
    current_starting.daemon_instance =
        serde_json::from_value(serde_json::json!("66666666666666666666666666666666")).unwrap();
    current_starting.stage = irlume_common::live::LiveStage::Starting;
    fresh_tx.send(Ok(current_starting)).unwrap();
    app.clock_override = Some(t0 + Duration::from_millis(50));
    app.poll();

    assert!(!app.daemon_up, "Starting stage must keep daemon_up false");
    assert_eq!(app.daemon_reach, crate::commands::DaemonReach::Starting);
    assert!(app.daemon_reconnecting());
    assert_eq!(
        app.live.as_ref().map(|s| s.stage),
        Some(irlume_common::live::LiveStage::Starting)
    );
    drain_loads(&mut app);
}

#[test]
fn restart_daemon_enable_failure_is_not_masked_by_successful_restart() {
    use std::os::unix::process::ExitStatusExt;
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.restart_needed = true;
    app.daemon_up = true;
    app.resume_enroll = Some(ResumeEnroll::New);

    let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
    let rec = std::sync::Arc::clone(&recorded);
    app.mock_sudo_status = Some(Box::new(move |cmd| {
        let mut argv = vec![cmd.get_program().to_string_lossy().into_owned()];
        argv.extend(cmd.get_args().map(|a| a.to_string_lossy().into_owned()));
        let is_enable = argv.iter().any(|a| a == "enable");
        rec.lock().unwrap().push(argv);
        if is_enable {
            Ok(std::process::ExitStatus::from_raw(1 << 8))
        } else {
            Ok(std::process::ExitStatus::from_raw(0))
        }
    }));

    app.run_suspended_action(Suspend::RestartDaemon);

    let calls = recorded.lock().unwrap().clone();
    assert_eq!(
        calls.len(),
        2,
        "RestartDaemon must run systemctl enable and systemctl restart separately: {calls:?}"
    );
    assert!(
        calls.iter().all(|argv| !argv.iter().any(|a| a == "sh" || a == "-c")),
        "RestartDaemon must never invoke sh -c: {calls:?}"
    );
    assert!(
        calls[0].windows(3).any(|w| {
            let p = std::path::Path::new(&w[0]);
            p.is_absolute()
                && p.file_name() == Some(std::ffi::OsStr::new("systemctl"))
                && w[1] == "enable"
                && w[2] == "irlumed"
        }),
        "first step must be fixed-path systemctl enable irlumed: {:?}",
        calls[0]
    );
    assert!(
        calls[1].windows(3).any(|w| {
            let p = std::path::Path::new(&w[0]);
            p.is_absolute()
                && p.file_name() == Some(std::ffi::OsStr::new("systemctl"))
                && w[1] == "restart"
                && w[2] == "irlumed"
        }),
        "second step must be fixed-path systemctl restart irlumed: {:?}",
        calls[1]
    );
    let err = app
        .error
        .as_deref()
        .expect("failed enable with successful restart must raise an error banner");
    assert!(
        err.contains("systemctl restart irlumed succeeded")
            && err.contains("systemctl enable irlumed did not complete"),
        "partial failure message must report both outcomes: {err}"
    );
    assert!(
        app.resume_enroll.is_none(),
        "failed enable must drop parked enrollment"
    );
    assert!(
        !app.daemon_up && app.daemon_reach == crate::commands::DaemonReach::Starting,
        "successful restart must still reset daemon_up for reconnection"
    );
    assert!(
        !app.activity
            .iter()
            .any(|(_, msg)| msg == "enable + start irlumed: done"),
        "must not log success when enable failed"
    );

    // Also verify RestartFprintd invokes fixed-path systemctl then pkill without sh -c.
    let fp_calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
    let fp_rec = std::sync::Arc::clone(&fp_calls);
    app.error = None;
    app.mock_sudo_status = Some(Box::new(move |cmd| {
        let mut argv = vec![cmd.get_program().to_string_lossy().into_owned()];
        argv.extend(cmd.get_args().map(|a| a.to_string_lossy().into_owned()));
        let is_systemctl = argv.iter().any(|a| a.ends_with("/systemctl"));
        fp_rec.lock().unwrap().push(argv);
        if is_systemctl {
            Ok(std::process::ExitStatus::from_raw(1 << 8))
        } else {
            Ok(std::process::ExitStatus::from_raw(0))
        }
    }));
    app.run_suspended_action(Suspend::RestartFprintd);
    let fp_calls = fp_calls.lock().unwrap().clone();
    assert_eq!(fp_calls.len(), 2, "expected systemctl then pkill: {fp_calls:?}");
    assert!(
        fp_calls
            .iter()
            .all(|argv| !argv.iter().any(|a| a == "sh" || a == "-c")),
        "RestartFprintd must never invoke sh -c: {fp_calls:?}"
    );
    assert!(
        fp_calls[1].windows(2).any(|w| {
            let p = std::path::Path::new(&w[0]);
            p.is_absolute()
                && p.file_name() == Some(std::ffi::OsStr::new("pkill"))
                && w[1] == "fprintd"
        }),
        "fallback must be fixed-path pkill fprintd: {:?}",
        fp_calls[1]
    );
    assert!(app.error.is_none());
    drain_loads(&mut app);
}

#[test]
fn visible_error_banner_takes_priority_over_confirm_quit_on_async_task_failure() {
    let _sock = dead_socket();

    // Case 1: op fails while ConfirmAct::Quit is open -> obsolete quit confirm is retired,
    // Problem banner is visible, and 'y' must NOT quit.
    let mut app = test_app();
    let (tx, rx) = std::sync::mpsc::channel();
    app.op = Some(Op {
        label: "Disarming keyring".into(),
        tag: OpTag::Generic,
        rx,
    });
    app.on_key(KeyCode::Char('q'));
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
    tx.send((false, "daemon refused request".into())).unwrap();
    app.poll();
    assert!(app.error.is_some(), "op failure must raise Problem banner");
    assert!(
        app.confirm.is_none(),
        "obsolete ConfirmAct::Quit must clear once no task is running"
    );
    let view = draw_text(&app);
    assert!(view.contains("Problem"), "{view}");
    app.on_key(KeyCode::Char('y'));
    assert!(!app.quit, "'y' on visible Problem banner must not quit");
    assert!(app.error.is_none(), "'y' dismisses the Problem banner");
    drain_loads(&mut app);

    // Case 2: Another active task keeps ConfirmAct::Quit alive behind a visible Problem banner ->
    // 'y' must NOT quit, and Esc must dismiss the visible Problem banner FIRST.
    let mut app2 = test_app();
    let (_etx, erx) = std::sync::mpsc::channel();
    app2.enroll = Some(EnrollUi {
        generation: None,
        session_merge: None,
        rx: erx,
        stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        profile: "main".into(),
        last: None,
        viewfinder: None,
        phase: EnrollmentPhase::Framing,
        capture_started_at: None,
        saw_capture_framing: false,
        camera_pair_at_start: None,
        capture_framing: None,
        count: None,
        stalled: None,
        captured: 1,
        target: 5,
        base: 0,
        ambient_base: 0,
        improve: false,
    });
    app2.on_key(KeyCode::Char('q'));
    assert!(matches!(app2.confirm, Some((_, _, ConfirmAct::Quit))));
    app2.set_error("camera temporarily unavailable");
    assert!(matches!(app2.confirm, Some((_, _, ConfirmAct::Quit))));
    let view2 = draw_text(&app2);
    assert!(view2.contains("Problem"), "{view2}");

    // 'y' dismisses the visible Problem banner without quitting.
    app2.on_key(KeyCode::Char('y'));
    assert!(!app2.quit, "'y' must not act on hidden ConfirmAct::Quit");
    assert!(app2.error.is_none());
    assert!(matches!(app2.confirm, Some((_, _, ConfirmAct::Quit))));

    // Re-raise error: Esc dismisses the visible error FIRST, leaving ConfirmAct::Quit intact.
    app2.set_error("second failure");
    app2.on_key(KeyCode::Esc);
    assert!(app2.error.is_none(), "Esc must dismiss visible error first");
    assert!(
        matches!(app2.confirm, Some((_, _, ConfirmAct::Quit))),
        "ConfirmAct::Quit remains open underneath until the next keypress"
    );
    app2.on_key(KeyCode::Esc);
    assert!(app2.confirm.is_none());
}

#[test]
fn drain_loads_waits_for_live_and_qualification_workers() {
    let _sock = dead_socket();
    let mut app = test_app();

    let (live_tx, live_rx) = std::sync::mpsc::channel();
    app.live_load = Some(live_rx);
    let (qual_tx, qual_rx) = std::sync::mpsc::channel();
    app.qualification_load = Some(qual_rx);

    let sender = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        let _ = live_tx.send(Err("offline".into()));
        let _ = qual_tx.send(None);
    });

    drain_loads(&mut app);
    sender.join().unwrap();
    assert!(app.live_load.is_none());
    assert!(app.qualification_load.is_none());
}

#[test]
fn diagnostics_refresh_dispatches_camera_listing_after_live_snapshot_arrives() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.screen = SC_REPAIR;
    app.classified_epoch = app.camera_epoch.clone();
    assert!(!app.camera_refresh_requested);

    // Pressing `r` on Diagnostics invalidates Source::Live (clearing
    // current_inventory()) and Worker::Cameras, so refresh_camera_listing()
    // defers until the replacement live snapshot arrives.
    app.on_key(KeyCode::Char('r'));
    assert!(app.current_inventory().is_none());
    assert!(
        app.camera_load.is_none(),
        "camera listing waits until fresh live inventory arrives"
    );
    assert!(
        app.camera_refresh_requested,
        "Diagnostics refresh must remember the deferred camera listing"
    );
    // Drain the background loads started by `r` against the dead socket.
    drain_loads(&mut app);
    assert!(app.camera_load.is_none());
    assert!(
        app.camera_refresh_requested,
        "deferred camera refresh must survive dead-socket poll until live arrives"
    );

    // Once Source::Live arrives with an idle Ready daemon, refresh_due()
    // dispatches the deferred camera listing on SC_REPAIR and clears the flag.
    let now = app.now();
    app.apply_live_snapshot(live_test_snapshot(), now);
    assert!(
        app.cameras_refresh_due(true),
        "Diagnostics camera listing must become due once live inventory arrives"
    );
    app.refresh_due(now);
    assert!(
        app.camera_load.is_some(),
        "refresh_due() must dispatch the deferred camera listing on Diagnostics"
    );
    assert!(
        !app.camera_refresh_requested,
        "spawning camera_load must clear camera_refresh_requested"
    );
    drain_loads(&mut app);

    // Leaving Diagnostics before Source::Live arrives must cancel a pending
    // Diagnostics camera refresh rather than listing cameras on another screen.
    app.on_key(KeyCode::Char('r'));
    assert!(app.camera_refresh_requested);
    drain_loads(&mut app);
    app.enter_screen(SC_WELCOME);
    assert!(!app.camera_refresh_requested);
    let later = app.now();
    app.apply_live_snapshot(live_test_snapshot(), later);
    assert!(
        !app.cameras_refresh_due(true),
        "leaving Diagnostics cancels the deferred camera listing"
    );
    drain_loads(&mut app);
}

#[test]
fn p0_split_layout_persistence_reports_io_failure_and_keeps_session_layout() {
    let _sock = dead_socket();
    let dir = std::env::temp_dir().join(format!(
        "irlume-tui-split-fail-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    // Place a regular file where the parent directory would be so saving
    // `<file>/tui.toml` fails cleanly with a real I/O error while leaving
    // existing content untouched.
    let blocking_file = dir.join("not-a-dir");
    std::fs::write(&blocking_file, "keep-existing-data").expect("write blocking file");
    let failing_cfg = blocking_file.join("tui.toml");

    let mut app = test_app();
    let t0 = Instant::now();
    app.clock_override = Some(t0);
    app.advanced = true;
    app.ui_prefs_path = Some(failing_cfg);
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![Check {
        label: "Daemon".into(),
        sev: Sev::Ok,
        detail: "running".into(),
        fix: Fix::None,
    }];
    let area = Rect::new(0, 0, 120, 30);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    let (div_rect, container) = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, t)| match *t {
            DragTarget::SplitDivider { container, .. } => Some((*r, container)),
            _ => None,
        })
        .expect("split divider");

    // 1. Dragging the split divider keeps the new session ratio and reports
    //    the non-blocking save-failure notice.
    let drag_x = container.x + (container.width * 45) / 100;
    app.on_mouse_down(div_rect.x, div_rect.y, area);
    app.on_mouse_drag(drag_x, div_rect.y, area);
    app.on_mouse_up(drag_x, div_rect.y, area);
    assert!(app.split_ratio_pct.is_some());
    assert!(
        app.visible_toasts()
            .iter()
            .any(|t| t.message == "Layout changed for this session. Could not save preferences."),
        "failed split drag save must surface non-blocking feedback"
    );
    assert_eq!(
        std::fs::read_to_string(&blocking_file).unwrap(),
        "keep-existing-data",
        "existing file must stay intact on failed save"
    );

    // 2. Double-clicking to reset also reports the save failure while resetting
    //    for this session.
    app.toasts.clear();
    term.draw(|f| app.draw(f)).unwrap();
    let new_div = app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(r, t)| matches!(*t, DragTarget::SplitDivider { .. }).then_some(*r))
        .expect("split divider after drag");
    app.clock_override = Some(t0 + Duration::from_secs(2));
    app.on_mouse_down(new_div.x, new_div.y, area);
    app.on_mouse_up(new_div.x, new_div.y, area);
    app.clock_override = Some(t0 + Duration::from_millis(2150));
    app.on_mouse_down(new_div.x, new_div.y, area);
    assert_eq!(app.split_ratio_pct, None);
    assert!(
        app.visible_toasts()
            .iter()
            .any(|t| t.message == "Layout changed for this session. Could not save preferences."),
        "failed split reset save must surface non-blocking feedback"
    );

    // 3. Command palette `ResetSplitRatio` also reports save failure while
    //    resetting the session split ratio.
    app.split_ratio_pct = Some(48);
    app.toasts.clear();
    app.execute_palette_action(PaletteAction::ResetSplitRatio);
    assert_eq!(app.split_ratio_pct, None);
    assert!(
        app.visible_toasts()
            .iter()
            .any(|t| t.message == "Layout changed for this session. Could not save preferences."),
        "failed PaletteAction::ResetSplitRatio save must surface non-blocking feedback"
    );
    assert!(
        !app.visible_toasts()
            .iter()
            .any(|t| t.message == "Split layout reset to default"),
        "failed palette reset must not claim default save succeeded"
    );

    // 4. Session-only config (`ui_prefs_path = None`) emits no error notice.
    app.ui_prefs_path = None;
    app.toasts.clear();
    app.on_mouse_down(new_div.x, new_div.y, area);
    app.on_mouse_drag(drag_x, new_div.y, area);
    app.on_mouse_up(drag_x, new_div.y, area);
    assert!(
        !app.visible_toasts()
            .iter()
            .any(|t| t.message.contains("Could not save preferences")),
        "session-only config must not report a save error"
    );
    app.toasts.clear();
    app.execute_palette_action(PaletteAction::ResetSplitRatio);
    assert_eq!(app.split_ratio_pct, None);
    assert!(
        app.visible_toasts()
            .iter()
            .any(|t| t.message == "Split layout reset to default"),
        "session-only palette reset should show success toast"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

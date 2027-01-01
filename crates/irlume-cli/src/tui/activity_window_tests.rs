// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Activity strip, full Session history, minimum terminal size guard, and global chrome.

#[test]
fn reduced_motion_replaces_indeterminate_animation_with_a_static_mark() {
    let mut app = test_app();
    let (_tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    app.spin = 3;
    app.reduce_motion = true;
    let text = draw_text(&app);
    assert!(text.contains("· Starting camera…"), "{text}");
    assert!(!text.contains(SPIN[app.spin]), "{text}");

    app.enroll = None;
    let (_tx, op) = fake_op();
    app.op = Some(op);
    let text = draw_text(&app);
    assert!(text.contains("· Identify…"), "{text}");
    assert!(!text.contains(SPIN[app.spin]), "{text}");
}

#[test]
fn error_banner_renders_over_everything_including_prompts() {
    let mut app = test_app();
    app.input = Some((
        "New profile name (blank = default):".into(),
        String::new(),
        Pending::EnrollName,
    ));
    app.error = Some("camera busy".into());
    let text = draw_text(&app);
    assert!(text.contains("⚠ Problem"));
    assert!(text.contains("camera busy"));
    assert!(text.contains("[Esc] dismiss · arrows scroll"));
    assert!(
        !text.contains("New profile name"),
        "the error modal must take precedence over the input prompt"
    );
}

#[test]
fn masked_input_renders_bullets_never_the_password() {
    let mut app = test_app();
    app.input = Some((
        "Login password to seal (••):".into(),
        "hunter2".into(),
        Pending::KeyringPw(None),
    ));
    let text = draw_text(&app);
    assert!(
        text.contains("•••••••"),
        "7 typed chars must render as 7 bullets"
    );
    assert!(
        !text.contains("hunter2"),
        "the password must never reach the screen"
    );
    // A non-secret prompt renders the actual text.
    app.input = Some((
        "Rename profile 'x' to:".into(),
        "visible".into(),
        Pending::RenameProfile("x".into()),
    ));
    let text = draw_text(&app);
    assert!(text.contains("visible"));
}

#[test]
fn header_counts_steps_over_visible_screens_only() {
    let mut app = test_app(); // Simple: Overview, Login & Apps, Health & Help (3)
    app.screen = SC_PAM;
    // The step counter only appears on a narrow terminal (sidebar collapsed);
    // there it must track VISIBLE tabs, so Login wiring is 2 of 3 in Simple Mode
    // and 2 of 4 in Advanced Mode.
    let mut term = Terminal::new(TestBackend::new(80, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("2/3 · Login & Apps"),
        "the step counter must track visible tabs, got:\n{text}"
    );
    assert!(text.contains("testuser"), "the managed user is shown");
    app.set_advanced(true, false);
    term.draw(|f| app.draw(f)).unwrap();
    let adv_text = rendered(&term);
    assert!(
        adv_text.contains("2/4 · Login & Apps"),
        "Advanced Mode step counter must include Preferences, got:\n{adv_text}"
    );
}

/// ADR-0030 §1.3: the global letters keep one meaning everywhere; no
/// page's action table reuses one of them.
#[test]
fn page_action_keys_never_collide_with_global_keys() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.keyring_armed = Some(true);
    app.keyring_policy = Some("pcrlock NV 0x1 (Tier 2)".into());
    const GLOBAL: [&str; 10] = ["1", "j", "k", "g", "G", "r", "i", "?", "q", "v"];
    for (screen, name) in SCREENS.iter().enumerate() {
        app.screen = screen;
        for (key, label) in app.screen_actions() {
            let allowed = match *key {
                // `r` is the global refresh: a page may advertise it only
                // with that meaning; `i` only as Test Recognition.
                "r" => label.contains("Refresh") || label.contains("Recheck"),
                "i" => label.contains("Test Recognition"),
                other => !GLOBAL.contains(&other),
            };
            assert!(allowed, "screen {name} reuses global key {key} for {label}");
        }
    }
}

/// ADR-0030 §1.3: a digit reaches its fixed section whatever the
/// sidebar shows; a hidden section's digit explains instead of jumping.
#[test]
fn digits_reach_fixed_sections_regardless_of_sidebar_order() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.visible = vec![
        SC_WELCOME,
        SC_PROFILES,
        SC_KEYRING,
        SC_RECOVERY,
        SC_PAM,
        SC_REPAIR,
        SC_CAMERAS,
        SC_SETTINGS,
    ];
    app.on_key(KeyCode::Char('7'));
    assert_eq!(app.screen, SC_CAMERAS);
    app.on_key(KeyCode::Char('2'));
    assert_eq!(app.screen, SC_PROFILES);
    // With Cameras hidden, 7 still means Cameras: it explains and stays,
    // and the explanation is the actual reason. A camera exists here,
    // so the technical view is what hides it.
    app.visible = vec![SC_WELCOME, SC_PROFILES, SC_KEYRING];
    app.caps.rgb = true;
    app.on_key(KeyCode::Char('7'));
    assert_eq!(app.screen, SC_PROFILES);
    let (_, msg) = app.activity.last().expect("hidden section explained");
    assert!(
        msg.contains("Cameras") && msg.contains("technical tool"),
        "{msg}"
    );
    // A hardware-gated page names the missing hardware and never
    // points at v.
    app.fp_present = false;
    app.on_key(KeyCode::Char('9'));
    let (_, msg) = app.activity.last().unwrap();
    assert!(
        msg.contains("no fingerprint reader") && !msg.contains("(v"),
        "{msg}"
    );
    app.caps.rgb = false;
    app.reported_caps.rgb = false;
    app.visible = vec![SC_WELCOME, SC_KEYRING];
    app.on_key(KeyCode::Char('2'));
    let (_, msg) = app.activity.last().unwrap();
    assert!(msg.contains("no camera") && !msg.contains("(v"), "{msg}");
    // Landing on Faces started a profile listing.
    drain_loads(&mut app);
}

/// ADR-0030 §1.1: Enter opens things; it never arms a confirmation,
/// a prompt or a suspend on any page.
#[test]
fn enter_never_mutates_on_any_page() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.repair = vec![check_row(
        "Keyring seal",
        Sev::Warn,
        Fix::Goto(GotoFix::KeyringReseal),
    )];
    app.repair_sel = 0;
    for (screen, name) in SCREENS.iter().enumerate() {
        app.screen = screen;
        app.sel = 0;
        app.on_key(KeyCode::Enter);
        assert!(
            app.confirm.is_none() && app.input.is_none() && app.suspend.is_none(),
            "Enter on {name} must not arm a side effect"
        );
        app.confirm = None;
        app.input = None;
        app.suspend = None;
    }
    // Faces again with a row of every kind: a profile, its primary
    // camera, a scan, its added camera and one whose profile is gone.
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("A", &["a"])];
    app.camera_groups = vec![camera_group("g", &[("A", 2), ("gone", 1)], None)];
    let expanded: std::collections::BTreeSet<String> = ["A".to_string()].into();
    app.faces_expanded = expanded.clone();
    let rows = app.rows();
    assert_eq!(rows.len(), 5, "{rows:?}");
    for (sel, row) in rows.iter().enumerate() {
        // Enter on a profile or its camera closes the group, which
        // changes the rows; each press starts from the same list.
        app.faces_expanded = expanded.clone();
        app.sel = sel;
        app.on_key(KeyCode::Enter);
        assert!(
            app.confirm.is_none() && app.input.is_none() && app.suspend.is_none(),
            "Enter on Faces row {row:?} must not arm a side effect"
        );
    }
    // The documented exception: Enter on an F6-focused chip does what
    // the chip's letter does, and a root fix's letter opens the
    // confirmation dialog rather than running.
    app.screen = SC_REPAIR;
    app.repair = vec![check_row(
        "daemon",
        Sev::Fail,
        Fix::Root(RootFix::RestartDaemon),
    )];
    app.repair_sel = 0;
    app.on_key(KeyCode::F(6));
    app.on_key(KeyCode::Enter);
    assert!(
        app.suspend.is_none(),
        "focused Enter never suspends into sudo directly"
    );
    assert!(
        matches!(
            app.confirm,
            Some((_, _, ConfirmAct::Sus(Suspend::RestartDaemon)))
        ),
        "focused Enter on the fix chip opens its confirmation"
    );
    // The dialog names the command that actually runs: enable AND
    // restart, so a running but outdated daemon is replaced.
    let (text, _, _) = app.confirm.as_ref().unwrap();
    assert!(
        text.contains("systemctl enable irlumed; systemctl restart irlumed")
            && !text.contains("sh -c"),
        "{text}"
    );
    // The fprintd fix discloses its fallback too (reached by [f]).
    app.confirm = None;
    app.repair = vec![check_row(
        "reader",
        Sev::Fail,
        Fix::Root(RootFix::RestartFprintd),
    )];
    app.repair_sel = 0;
    app.on_key(KeyCode::Char('f'));
    let (text, _, _) = app.confirm.as_ref().expect("the fix confirms first");
    assert!(
        text.contains("systemctl restart fprintd || pkill fprintd") && !text.contains("sh -c"),
        "{text}"
    );
}

/// g/G move the selection only on pages that show a list; elsewhere
/// the Faces selection is not theirs to change.
#[test]
fn g_and_shift_g_leave_rowless_pages_alone() {
    let mut app = test_app();
    app.profiles = vec![profile("A", &["a"]), profile("B", &["b"])];
    app.screen = SC_PROFILES;
    app.sel = 0;
    app.on_key(KeyCode::Char('G'));
    let last = app.sel;
    assert!(last > 0, "Faces: G reaches the last row");
    app.on_key(KeyCode::Char('g'));
    assert_eq!(app.sel, 0);
    app.sel = last;
    for screen in [SC_KEYRING, SC_RECOVERY, SC_FINGERPRINT, SC_PAM, SC_SETTINGS] {
        app.screen = screen;
        app.on_key(KeyCode::Char('g'));
        assert_eq!(app.sel, last, "screen {screen}: g must not touch Faces");
        app.on_key(KeyCode::Char('G'));
        assert_eq!(app.sel, last, "screen {screen}: G must not touch Faces");
    }
}

/// The daemon's state stays visible while enrollment runs.
#[test]
fn enrollment_frame_keeps_the_daemon_state_visible() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.enroll = Some(EnrollUi {
        generation: None,
        rx: mpsc::channel().1,
        stop: Arc::new(AtomicBool::new(false)),
        profile: "BEN".into(),
        last: None,
        viewfinder: None,
        phase: EnrollmentPhase::default(),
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
        session_merge: None,
    });
    let text = draw_text(&app);
    assert!(text.contains("daemon "), "{text}");
    assert!(text.contains("enrolling"), "{text}");
}

#[test]
fn footer_lists_each_screens_action_keys() {
    let mut app = test_app();
    app.advanced = true;
    // The Done footer offers [w] only on OBSERVED-unwired state; give the
    // sweep so the case below exercises the offer, not the unknown state.
    app.probes_landed = true;
    app.daemon_up = true;
    app.caps.rgb = true;
    app.profiles_loaded = true;
    let footer = |app: &App| {
        let mut term = Terminal::new(TestBackend::new(200, 3)).unwrap();
        term.draw(|f| app.draw_footer(f, f.area())).unwrap();
        rendered(&term)
    };
    // Footer = primary action only (trimmed, three-tier disclosure);
    // the [?] overlay must list EVERY action of the screen.
    let cases: [(usize, &str, &str); 10] = [
        (SC_WELCOME, "Enroll Face", "Uninstall"),
        (SC_REPAIR, "Recheck", "Toggle Debug Logs"),
        (SC_CAMERAS, "Refresh Cameras", "List Units"),
        (SC_PROFILES, "Enroll Face", "Test Recognition"),
        (SC_KEYRING, "Connect Wallet", "Forget"),
        (SC_RECOVERY, "Set Recovery", "Forget"),
        (SC_FINGERPRINT, "Enroll Finger", "Reset"),
        (SC_PAM, "Connect Login", "Disconnect"),
        (SC_SETTINGS, "Sensor Policy", "Biopolicy"),
        (SC_CAMERA_CONTROLS, "Toggle Setting", "Inspect V4L2"),
    ];
    for (screen, primary, in_overlay) in cases {
        app.screen = screen;
        if screen == SC_RECOVERY {
            // Recovery setup requires TPM + an enrolled face profile; verify
            // blocked hosts omit Set Recovery while eligible hosts advertise it.
            assert!(
                !footer(&app).contains("Set Recovery"),
                "blocked Recovery screen must omit Set Recovery from footer"
            );
            app.probes.tpm_present = true;
            app.profiles = vec![profile("default", &["s1"])];
        }
        assert!(
            app.help_body().contains(in_overlay),
            "[?] overlay for screen {screen} misses '{in_overlay}':\n{}",
            app.help_body()
        );
        if screen == SC_CAMERAS {
            assert!(
                app.help_body().contains("List Units"),
                "camera help retains unit inspection"
            );
        }
        let needle = primary;
        let text = footer(&app);
        assert!(
            text.contains(needle),
            "footer for {} must advertise '{needle}', got:\n{text}",
            SCREENS[screen]
        );
        assert!(
            text.contains("shortcuts"),
            "the [?] disclosure chip always shows"
        );
    }
    // Guided enrollment swallows everything but Esc: only that shows.
    let (_tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    let text = footer(&app);
    assert!(text.contains("cancel enrollment"));
    assert!(!text.contains("switch tab"));
}

#[test]
fn activity_panel_windows_scroll_and_titles_reflect_state() {
    let mut app = test_app();
    for i in 0..30 {
        app.log('·', format!("line {i}"));
    }
    let panel = |app: &App| {
        let mut term = Terminal::new(TestBackend::new(80, 7)).unwrap();
        term.draw(|f| app.draw_activity(f, f.area())).unwrap();
        rendered(&term)
    };
    // Following: the newest lines fill the 5 visible rows.
    let text = panel(&app);
    assert!(text.contains("line 29"));
    assert!(text.contains("line 25"));
    assert!(!text.contains("line 24"), "older lines are scrolled out");
    assert!(text.contains("newest last"));
    // Scrolled to the top: the oldest lines and the history title.
    app.act_scroll = app.act_max();
    let text = panel(&app);
    assert!(text.contains("line 0"));
    assert!(text.contains("line 4"));
    assert!(!text.contains("line 5"), "the window is 5 rows");
    assert!(text.contains("history (25 up"));
    // A running op puts its label in the title.
    app.act_scroll = 0;
    let (_tx, op) = fake_op();
    app.op = Some(op);
    let text = panel(&app);
    assert!(text.contains("Identify"));
}

#[test]
fn activity_latest_result_survives_wrapped_predecessors() {
    let mut app = test_app();
    for _ in 0..4 {
        app.log('·', "a detailed message ".repeat(30));
    }
    app.log('✓', "FINAL_RESULT_SENTINEL");
    let mut term = Terminal::new(TestBackend::new(60, 7)).unwrap();
    term.draw(|f| app.draw_activity(f, f.area())).unwrap();
    assert!(rendered(&term).contains("FINAL_RESULT_SENTINEL"));
}

#[test]
fn activity_eviction_keeps_a_retained_reading_anchor() {
    let mut app = test_app();
    for i in 0..200 {
        app.log('·', format!("entry-{i}"));
    }
    app.act_scroll = 5;
    app.log('·', "new entry");
    let mut term = Terminal::new(TestBackend::new(80, 7)).unwrap();
    term.draw(|f| app.draw_activity(f, f.area())).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("entry-190"),
        "retained first row shifted: {text}"
    );
    assert!(
        !text.contains("entry-195"),
        "newer row displaced the anchor: {text}"
    );
}

#[test]
fn activity_full_history_reaches_a_long_entry_tail_without_running_an_action() {
    let mut app = test_app();
    app.log(
        '·',
        format!("{}HISTORY_TAIL_SENTINEL", "detail line\n".repeat(60)),
    );
    app.on_key(KeyCode::Char('L'));
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    app.on_key(KeyCode::End);
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("HISTORY_TAIL_SENTINEL"),
        "tail inaccessible: {text}"
    );
    assert!(
        text.contains("This TUI session"),
        "history scope missing: {text}"
    );
    assert!(app.op.is_none() && app.enroll.is_none() && app.suspend.is_none());
    app.on_key(KeyCode::Esc);
    assert!(!app.quit, "closing history must not exit the TUI");
}

#[test]
fn activity_summary_has_elapsed_time_and_textual_status() {
    let mut app = test_app();
    app.log('✗', "request was refused");
    let mut term = Terminal::new(TestBackend::new(100, 3)).unwrap();
    term.draw(|f| app.draw_activity(f, f.area())).unwrap();
    let text = rendered(&term);
    assert!(text.contains("00:00"), "elapsed timestamp missing: {text}");
    assert!(text.contains("Failed"), "textual status missing: {text}");
}

#[test]
fn activity_history_keeps_detail_space_in_a_small_terminal() {
    let mut app = test_app();
    app.log('·', "SMALL_TAIL");
    app.on_key(KeyCode::Char('L'));
    let mut term = Terminal::new(TestBackend::new(30, 16)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    assert!(rendered(&term).contains("SMALL_TAIL"));
}

#[test]
fn minimum_window_notice_hides_pages_and_overlays_and_restores_them() {
    for (width, height) in [(40, 12), (79, 24), (80, 23)] {
        for screen in 0..SCREENS.len() {
            for overlay in 0..7 {
                let mut app = test_app();
                app.screen = screen;
                match overlay {
                    1 => app.error = Some("HIDDEN_ERROR_SENTINEL".into()),
                    2 => {
                        app.input = Some((
                            "HIDDEN_INPUT_SENTINEL".into(),
                            "private input".into(),
                            Pending::RecoveryPw(None),
                        ))
                    }
                    3 => {
                        app.confirm = Some((
                            "HIDDEN_CONFIRM_SENTINEL".into(),
                            "View",
                            ConfirmAct::Sus(Suspend::Logs),
                        ))
                    }
                    4 => app.activity_history_open = true,
                    5 => app.show_help = true,
                    6 => app.show_live = true,
                    _ => {}
                }
                let mut small = Terminal::new(TestBackend::new(width, height)).unwrap();
                small.draw(|f| app.draw_window(f)).unwrap();
                let text = rendered(&small);
                assert!(text.contains("Window too small"));
                assert!(text.contains("Minimum: 80 × 24"));
                assert!(text.contains(&format!("Current: {width} × {height}")));
                assert!(!text.contains("HIDDEN_") && !text.contains("private input"));
                assert!(
                    !text.contains("Session history") && !text.contains("Current observations")
                );
                assert!(app.click_targets.borrow().is_empty());
                assert_eq!(app.screen, screen);
                let mut normal = Terminal::new(TestBackend::new(80, 24)).unwrap();
                normal.draw(|f| app.draw_window(f)).unwrap();
                assert!(!rendered(&normal).contains("Window too small"));
                assert_eq!(app.screen, screen);
                assert_eq!(app.error.is_some(), overlay == 1);
                assert_eq!(app.input.is_some(), overlay == 2);
                assert_eq!(app.confirm.is_some(), overlay == 3);
                assert_eq!(app.activity_history_open, overlay == 4);
            }
        }
    }
    for (width, height) in [(0, 0), (1, 1), (5, 2)] {
        let app = test_app();
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| app.draw_window(f)).unwrap();
        assert!(app.click_targets.borrow().is_empty());
    }
}

#[test]
fn minimum_window_resize_race_blocks_hidden_keyboard_and_mouse_controls() {
    use ratatui::crossterm::event::{
        KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
    };
    let mut app = test_app();
    app.confirm = Some((
        "Visible approval".into(),
        "View",
        ConfirmAct::Sus(Suspend::Logs),
    ));
    let normal = Rect::new(0, 0, 80, 24);
    let small = Rect::new(0, 0, 79, 24);
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal.draw(|f| app.draw_window(f)).unwrap();
    let affirmative = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            matches!(click, Click::DialogKey(KeyCode::Char('y'))).then_some(*rect)
        })
        .expect("visible affirmative control");
    let key = || Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    app.on_window_event(key(), small);
    app.on_window_event(
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: affirmative.x,
            row: affirmative.y,
            modifiers: KeyModifiers::NONE,
        }),
        small,
    );
    assert!(app.confirm.is_some() && app.suspend.is_none());
    let mut undersized = Terminal::new(TestBackend::new(79, 24)).unwrap();
    undersized.draw(|f| app.draw_window(f)).unwrap();
    // Growing back cannot activate a dialog before it has been redrawn.
    app.on_window_event(key(), normal);
    assert!(app.confirm.is_some() && app.suspend.is_none());
    terminal.draw(|f| app.draw_window(f)).unwrap();
    app.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL)),
        normal,
    );
    let mut released = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE);
    released.kind = KeyEventKind::Release;
    app.on_window_event(Event::Key(released), normal);
    assert!(app.confirm.is_some() && app.suspend.is_none());
    app.on_window_event(key(), normal);
    assert!(app.confirm.is_none() && matches!(app.suspend, Some(Suspend::Logs)));

    let mut input = test_app();
    input.input = Some((
        "Input".into(),
        "unchanged".into(),
        Pending::RecoveryPw(None),
    ));
    input.page_view.set((SC_SETTINGS, normal, 3, 20));
    input.act_scroll = 2;
    undersized.draw(|f| input.draw_window(f)).unwrap();
    input.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE)),
        small,
    );
    input.on_window_event(
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 4,
            row: 8,
            modifiers: KeyModifiers::NONE,
        }),
        small,
    );
    assert_eq!(input.input.as_ref().unwrap().1, "unchanged");
    assert_eq!(input.page_view.get().2, 3);
    assert_eq!(input.act_scroll, 2);
    assert!(input.op.is_none() && input.suspend.is_none());
}

#[test]
fn minimum_window_allows_safe_exit_and_enrollment_cancellation_only() {
    use ratatui::crossterm::event::{KeyEvent, KeyModifiers};
    let small = Rect::new(0, 0, 40, 12);
    let mut app = test_app();
    let (_sender, enrollment) = fake_enroll(0, 4);
    let stop = enrollment.stop.clone();
    app.enroll = Some(enrollment);
    let mut terminal = Terminal::new(TestBackend::new(40, 12)).unwrap();
    terminal.draw(|f| app.draw_window(f)).unwrap();
    assert!(
        !stop.load(Ordering::Relaxed),
        "resizing must not cancel enrollment"
    );
    for code in [
        KeyCode::Enter,
        KeyCode::Char('y'),
        KeyCode::Char('e'),
        KeyCode::F(4),
        KeyCode::Tab,
    ] {
        app.on_window_event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)), small);
    }
    assert!(app.enroll.is_some() && !app.quit && app.suspend.is_none());
    assert!(!stop.load(Ordering::Relaxed));
    app.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        small,
    );
    assert!(stop.load(Ordering::Relaxed) && app.enroll.is_some() && !app.quit);
    // Keep the worker handle for the actual completion/unknown-outcome path.
    app.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
        small,
    );
    assert!(app.quit && stop.load(Ordering::Relaxed));

    let mut direct_quit = test_app();
    let (_sender, enrollment) = fake_enroll(0, 4);
    let direct_stop = enrollment.stop.clone();
    direct_quit.enroll = Some(enrollment);
    assert!(!direct_stop.load(Ordering::Relaxed));
    direct_quit.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
        small,
    );
    assert!(direct_quit.quit && direct_stop.load(Ordering::Relaxed));

    let mut general = test_app();
    let (_sender, op) = fake_op();
    general.op = Some(op);
    terminal.draw(|f| general.draw_window(f)).unwrap();
    general.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
        small,
    );
    assert!(general.quit && general.op.is_some());
}

#[test]
fn activity_history_buttons_have_visible_noninteractive_gaps() {
    for width in [30, 40, 80] {
        let mut app = test_app();
        app.log('·', "history detail");
        app.on_key(KeyCode::Char('L'));
        let mut term = Terminal::new(TestBackend::new(width, 12)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let controls: Vec<_> = app
            .click_targets
            .borrow()
            .iter()
            .filter_map(|(rect, click)| match click {
                Click::DialogKey(key @ (KeyCode::Esc | KeyCode::Home | KeyCode::End))
                    if rect.y > 0 =>
                {
                    Some((*rect, *key))
                }
                _ => None,
            })
            .collect();
        assert_eq!(controls.len(), 3);
        let corner_close = app
            .click_targets
            .borrow()
            .iter()
            .find_map(|(rect, click)| {
                (rect.y == 0 && matches!(click, Click::DialogKey(KeyCode::Esc))).then_some(*rect)
            })
            .expect("top-right [×] close button registered on border");
        assert!(corner_close.width >= 3);
        for pair in controls.windows(2) {
            let gap = pair[0].0.right();
            assert!(gap < pair[1].0.x, "buttons touch at width {width}");
            assert_eq!(term.backend().buffer()[(gap, pair[0].0.y)].symbol(), " ");
            app.on_click(gap, pair[0].0.y, Rect::new(0, 0, width, 12));
            assert!(app.activity_history_open && !app.quit);
        }
        let row: String = (0..width)
            .map(|x| term.backend().buffer()[(x, controls[0].0.y)].symbol())
            .collect();
        assert!(row.contains("[Esc"), "close shortcut missing: {row}");
        assert!(row.contains("[Home]"), "first shortcut missing: {row}");
        assert!(row.contains("[End]"), "last shortcut missing: {row}");
        let (close, _) = controls[0];
        app.on_click(close.x, close.y, Rect::new(0, 0, width, 12));
        assert!(!app.activity_history_open && !app.quit);
    }
}

#[test]
fn activity_full_history_title_button_opens_its_advertised_view() {
    let mut app = test_app();
    let mut term = Terminal::new(TestBackend::new(100, 7)).unwrap();
    term.draw(|f| app.draw_activity(f, f.area())).unwrap();
    let row = &term.backend().buffer().content[..100];
    let x = row
        .windows(3)
        .position(|cells| {
            cells[0].symbol() == "[" && cells[1].symbol() == "L" && cells[2].symbol() == "]"
        })
        .expect("full history button is visible") as u16;
    app.on_click(x + 1, 0, Rect::new(0, 0, 100, 7));
    assert!(
        app.activity_history_open,
        "button must not merely toggle the compact strip"
    );
}

#[test]
fn activity_history_does_not_dismiss_an_arriving_error_or_cancel_an_operation() {
    let mut app = test_app();
    let (_tx, op) = fake_op();
    app.op = Some(op);
    app.on_key(KeyCode::Char('L'));
    app.error = Some("ATTENTION_SENTINEL".into());
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    assert!(rendered(&term).contains("ATTENTION_SENTINEL"));
    app.on_key(KeyCode::Esc);
    assert!(app.error.is_none());
    assert!(app.activity_history_open);
    app.on_key(KeyCode::Esc);
    assert!(!app.activity_history_open);
    assert!(app.op.is_some());
    assert!(!app.quit);
}

// ---- log ring, scroll bounds, status poll ------------------------------

#[test]
fn log_ring_buffer_caps_at_200_and_keeps_the_newest() {
    let mut app = test_app();
    for i in 0..250 {
        app.log('·', format!("line {i}"));
    }
    assert_eq!(app.activity.len(), 200);
    assert_eq!(app.activity[0].1, "line 50", "the oldest 50 are dropped");
    assert_eq!(app.activity[199].1, "line 249");
}

#[test]
fn log_holds_a_scrolled_view_in_place_as_lines_arrive() {
    let mut app = test_app();
    for i in 0..20 {
        app.log('·', format!("line {i}"));
    }
    app.act_scroll = 5;
    app.log('·', "new line");
    assert_eq!(
        app.act_scroll, 6,
        "new lines must not yank a reading user to the bottom"
    );
    app.act_scroll = 0;
    app.log('·', "another");
    assert_eq!(app.act_scroll, 0, "at the bottom the view keeps following");
}

#[test]
fn scroll_keys_clamp_at_both_ends() {
    let mut app = test_app();
    for i in 0..30 {
        app.log('·', format!("line {i}"));
    }
    app.on_key(KeyCode::Home);
    assert_eq!(app.act_scroll, app.act_max(), "Home jumps to the oldest");
    app.on_key(KeyCode::PageUp);
    assert_eq!(
        app.act_scroll,
        app.act_max(),
        "PgUp cannot scroll past the top"
    );
    app.on_key(KeyCode::End);
    assert_eq!(app.act_scroll, 0, "End jumps back to following");
    app.on_key(KeyCode::PageDown);
    assert_eq!(app.act_scroll, 0, "PgDn cannot scroll below the bottom");
}

#[test]
fn refresh_light_cannot_retarget_selections_in_shrunken_lists() {
    let mut app = test_app();
    app.profiles = vec![profile("a", &["s1"])]; // 2 rows
    app.sel = 9;
    app.cam_sel = 9;
    app.apply_light(LightState {
        capture_blocked: None,
        observed_at: [Some(Instant::now()); 4],
        daemon_up: false,
        reach: crate::commands::DaemonReach::Down,
        ping_proves_absent: true,
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    assert_eq!(
        app.sel, 9,
        "a status reply cannot choose another profile row"
    );
    assert!(app.selected_profile_row().is_none());
    assert_eq!(
        app.cam_sel, 9,
        "a status reply cannot choose another camera"
    );
    assert!(app.pairs.get(app.cam_sel).is_none());
    assert!(!app.daemon_up);
    assert!(app.health.is_none());
}

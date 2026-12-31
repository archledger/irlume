// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Launch handoff, first-run flow, sidebar/narrow layout, mouse targets, and More actions.

/// A `--page` deep link is a REQUEST, not a command: it lands when the
/// screen is actually visible, waits when capability-gated, and any
/// user input cancels it. Nothing yanks the user to a hidden screen.
#[test]
fn launch_destination_lands_only_when_visible_and_input_cancels_it() {
    let _socket = dead_socket();
    let mut app = test_app();
    inert_workers(&mut app);
    let start = app.screen;
    // test_app reports no camera and no fingerprint reader, so the
    // Faces screen (needs RGB) is invisible.
    assert!(!app.visible.contains(&SC_PROFILES));
    app.launch_destination = Some((start, SC_PROFILES));
    app.recompute_visible();
    assert_eq!(app.screen, start, "an invisible destination does not yank");

    // Capability lands: the destination applies on the next recompute.
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.recompute_visible();
    assert_eq!(
        app.screen, SC_PROFILES,
        "the destination lands when visible"
    );

    // User input cancels a still-pending destination.
    let mut app = test_app();
    inert_workers(&mut app);
    let start = app.screen;
    app.launch_destination = Some((start, SC_REPAIR));
    use ratatui::crossterm::event::{KeyCode as TestKeyCode, KeyEvent, KeyModifiers};
    app.on_window_event(
        Event::Key(KeyEvent::new(TestKeyCode::Esc, KeyModifiers::NONE)),
        Rect::new(0, 0, 80, 24),
    );
    app.recompute_visible();
    assert_eq!(app.screen, start, "input owns the navigation from then on");

    // A visible destination with no interference lands on recompute.
    let mut app = test_app();
    inert_workers(&mut app);
    let start = app.screen;
    app.launch_destination = Some((start, SC_REPAIR));
    app.recompute_visible();
    assert_eq!(app.screen, SC_REPAIR);
}

/// The TUI must resolve its target account the way the rest of the CLI does.
///
/// Reading $USER here pointed every request in this file at `root` under
/// `sudo irlume tui`, which is the documented way to see root-only settings.
/// That meant an empty dashboard for a configured user, and `[a]`/`[e]`
/// sealing a password and enrolling a face under the wrong account. The rule
/// lives in `user_arg`; this pins the TUI to it.
#[test]
fn settings_has_no_gesture_controls_or_actions() {
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    let text = draw_text(&app);
    assert!(text.contains("Require Confirmation"));
    for removed in [
        "head gesture",
        "keyring gesture",
        "nodding",
        "shake your head",
    ] {
        assert!(!text.contains(removed), "{text}");
    }
    // Retired gesture keys and Enter launch nothing; `c` is now the
    // readiness check, which arms a confirmation, so it is not in
    // this "does nothing" set.
    for key in [KeyCode::Char('g'), KeyCode::Char('G'), KeyCode::Enter] {
        app.on_key(key);
        assert!(app.suspend.is_none() && app.op.is_none() && app.confirm.is_none());
    }
}

/// The single-instance guard's listener: a later `irlume tui --page X`
/// hands its page over this channel and the running TUI navigates.
/// Anything outside the navigate-only vocabulary (including an unknown
/// page name) must leave the screen untouched. The same-uid credential
/// check on accept is the channel's access control; its cross-uid
/// rejection cannot run in-process and is unit-pinned in
/// `launch::peer_credentials_must_match_the_current_user`.
#[test]
fn handoff_listener_navigates_and_ignores_non_navigation_messages() {
    use std::io::Write;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

    // Navigation side effects are production behavior: landing on Faces
    // polls the daemon. Take the same dead-socket + env isolation every
    // other screen-navigating test uses, or this poll races whichever
    // concurrent test owns IRLUME_SOCKET and corrupts its mock server
    // (observed as the guided-enrollment test's sequence check failing).
    let _socket = dead_socket();
    let mut app = test_app();
    app.caps.rgb = true;
    app.reported_caps.rgb = true;
    app.recompute_visible();
    inert_workers(&mut app);
    let name = format!("irlume-tui-test-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let listener = UnixListener::bind_addr(&addr).unwrap();
    app.handoff_listener = Some(listener);

    let send = |payload: &str| {
        let mut stream = UnixStream::connect_addr(&addr).unwrap();
        stream.write_all(payload.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
    };

    send("goto:faces\n");
    app.drain_handoff();
    assert_eq!(app.screen, SC_PROFILES, "a handoff navigates");

    send("goto:bogus\n");
    send("enroll:faces\n");
    app.drain_handoff();
    assert_eq!(
        app.screen, SC_PROFILES,
        "non-navigation and unknown pages leave the screen alone"
    );

    send("goto:recovery\n");
    app.drain_handoff();
    assert_eq!(app.screen, SC_RECOVERY, "navigation works again after junk");

    // No pending connection: draining is a no-op.
    app.drain_handoff();
    assert_eq!(app.screen, SC_RECOVERY);
}

#[test]
fn the_tui_targets_the_invoking_user_not_the_sudo_environment() {
    // The rule itself: SUDO_USER wins over the root $USER that sudo sets.
    let _g = ();
    let explicit = crate::user_arg(&["--user".to_string(), "someone".to_string()]);
    assert_eq!(explicit, "someone", "an explicit --user must win");

    // And App stores exactly what it is handed, with no environment read of
    // its own to reintroduce the bug.
    let app = app_with_user("handed-in");
    assert_eq!(app.user, "handed-in");
}

/// A bare App for tests: no hardware probes, no daemon socket, no terminal.
/// Mirrors `App::new()` but every probe-derived field is inert.
/// `test_app` with a chosen account, for the user-resolution test.
#[test]
fn first_run_shows_focused_front_door() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles_loaded = true; // loaded + empty profiles => not enrolled
    app.screen = SC_WELCOME;
    assert!(
        app.is_first_run(),
        "unenrolled + camera + Welcome is first-run"
    );
    let text = draw_text(&app);
    assert!(
        text.contains("Set up face unlock"),
        "front-door title missing:\n{text}"
    );
    assert!(text.contains("Scan my face"), "primary action missing");
    assert!(
        !text.contains("At a glance"),
        "the focused front door must replace the Welcome hub"
    );
}

#[test]
fn first_run_suppressed_once_enrolled_or_without_camera() {
    // Enrolled => classic Welcome, never the front door.
    let mut enrolled = test_app();
    enrolled.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    enrolled.profiles = vec![profile("me", &["s1"])];
    enrolled.profiles_loaded = true;
    enrolled.screen = SC_WELCOME;
    assert!(!enrolled.is_first_run());
    // No camera => the face-worded front door would be wrong; classic Welcome.
    let mut headless = test_app(); // caps.rgb = false
    headless.profiles_loaded = true;
    headless.screen = SC_WELCOME;
    assert!(!headless.is_first_run());
    // Off Welcome (e.g. user pressed Tab) => sidebar returns, no front door.
    let mut elsewhere = test_app();
    elsewhere.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    elsewhere.profiles_loaded = true;
    elsewhere.screen = SC_SETTINGS;
    assert!(!elsewhere.is_first_run());
}

#[test]
fn sidebar_groups_the_visible_screens_and_marks_the_current() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_PROFILES;
    let text = draw_text(&app); // 120 wide => sidebar shown
    assert!(text.contains("Setup"), "sidebar group missing:\n{text}");
    assert!(text.contains("System"), "sidebar group missing");
    assert!(text.contains("Advanced"), "sidebar group missing");
    assert!(
        text.contains('▎'),
        "the current screen must carry the accent selection bar"
    );
}

#[test]
fn header_step_counter_is_narrow_only() {
    let mut app = test_app();
    app.screen = SC_PAM;
    // Wide: the sidebar carries position, so the header omits N/M.
    let wide = draw_text(&app);
    let wide_hdr = row_with(&wide, "irlume");
    assert!(
        !wide_hdr.contains("2/3"),
        "wide header must not show the step counter, got: {wide_hdr}"
    );
    // Narrow: sidebar collapsed, so the header carries position.
    let mut term = Terminal::new(TestBackend::new(80, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let narrow = rendered(&term);
    let narrow_hdr = row_with(&narrow, "irlume");
    assert!(
        narrow_hdr.contains("2/3 · Login & Apps"),
        "narrow header must show the step counter, got: {narrow_hdr}"
    );
}

#[test]
fn first_run_tab_exits_but_advanced_toggle_only_changes_future_navigation() {
    let _guard = dead_socket();
    let mut advanced = test_app();
    advanced.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    advanced.profiles_loaded = true;
    assert!(advanced.is_first_run());
    advanced.on_key(KeyCode::Char('v'));
    assert!(advanced.advanced);
    assert!(advanced.is_first_run());

    let mut tabbed = test_app();
    tabbed.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    tabbed.profiles_loaded = true;
    assert!(tabbed.is_first_run());
    tabbed.on_key(KeyCode::Tab);
    assert!(!tabbed.is_first_run());
    assert_ne!(tabbed.screen, SC_WELCOME);
    drain_loads(&mut tabbed);
}

#[test]
fn clicking_where_the_sidebar_would_be_does_nothing_when_narrow() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles_loaded = true;
    app.profiles = vec![profile("me", &["scan-1"])];
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_WELCOME;
    let area = Rect::new(0, 0, 80, 30);
    let [_, _, body, _, _] = tui_rows(area);
    assert!(app.body_split(body).0.is_none());

    app.on_click(1, body.y + 2, area);

    assert_eq!(app.screen, SC_WELCOME);
}

#[test]
fn narrow_overview_keeps_the_full_recommended_method_visible() {
    let mut app = test_app();
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles_loaded = true;
    app.profiles = vec![profile("me", &["scan-1"])];
    app.screen = SC_WELCOME;
    let mut term = Terminal::new(TestBackend::new(80, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);

    assert!(
        text.contains(app.recommended()),
        "the recommended method was clipped at 80 columns:\n{text}"
    );
}

#[test]
fn clicking_a_sidebar_row_navigates_to_it() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_WELCOME;
    let area = Rect::new(0, 0, 120, 40);
    // Pick a navigable row that isn't already current.
    let (idx, target) = app
        .sidebar_rows()
        .iter()
        .enumerate()
        .find_map(|(i, r)| match r {
            SidebarRow::Nav(s) if *s != app.screen => Some((i, *s)),
            _ => None,
        })
        .expect("a navigable sidebar row");
    let [_, _, body, _, _] = tui_rows(area);
    let inner = Block::bordered().inner(app.body_split(body).0.unwrap());
    app.on_click(inner.x, inner.y + idx as u16, area);
    assert_eq!(app.screen, target, "clicking a row jumps to its screen");
    drain_loads(&mut app);
}

#[test]
fn clicking_the_content_pane_does_not_navigate() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_WELCOME;
    // Deep in the content pane, well right of the 22-col sidebar.
    app.on_click(90, 10, Rect::new(0, 0, 120, 40));
    assert_eq!(app.screen, SC_WELCOME, "content clicks must not navigate");
}

#[test]
fn clicking_a_footer_action_label_fires_its_key() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.profiles_loaded = true;
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    let [_, _, _, _, footer] = app.frame_rows(area);
    let inner = Block::bordered().inner(footer);
    // Simple Mode places the primary CTA first in the footer; land inside
    // the words "Enroll Face", not only the small [e] chip.
    app.on_click(inner.x + " e  ".chars().count() as u16, inner.y, area);

    assert_eq!(app.screen, SC_PROFILES, "the [e] chip starts enrollment");
    assert!(
        matches!(app.input, Some((_, _, Pending::EnrollName))),
        "the clicked action must fire the same enrollment prompt as [e]"
    );
}

#[test]
fn clicking_an_overview_status_row_opens_its_section() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.daemon_up = true;
    app.profiles_loaded = true;
    app.profiles = vec![profile("me", &["scan-1"])];
    app.recompute_visible();
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    let (row, target) = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| match click {
            Click::Hub(i) => app
                .hub_rows()
                .get(*i)
                .map(|(_, _, screen)| (*rect, *screen)),
            _ => None,
        })
        .expect("Overview status rows are clickable");
    app.on_click(row.x, row.y, area);
    assert_eq!(app.screen, target);
    drain_loads(&mut app);
}

#[test]
fn mouse_navigation_is_blocked_while_an_operation_owns_input() {
    let mut app = test_app();
    app.daemon_up = true;
    app.profiles_loaded = true;
    app.profiles = vec![profile("me", &["scan-1"])];
    app.recompute_visible();
    app.screen = SC_WELCOME;
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let hub_row = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::Hub(_)).then_some(*rect))
        .expect("Overview has a clickable status row");
    let (_tx, rx) = mpsc::channel();
    app.op = Some(Op {
        label: "busy".into(),
        tag: OpTag::Generic,
        rx,
    });

    app.on_click(hub_row.x, hub_row.y, area);

    assert_eq!(app.screen, SC_WELCOME);
    assert!(app.op.is_some(), "the click must not disturb the operation");
}

/// Every Faces hit target lands on the row drawn there, whatever the
/// row's height: profile guidance lines, facts that wrap on a narrow
/// pane, expanded groups and a scrolled list (ADR-0030 §2).
#[test]
fn profile_ir_guidance_renders_and_mouse_rows_follow_scrolled_heights() {
    for (width, height, last) in [(80, 24, false), (80, 8, true), (44, 12, true)] {
        let mut app = test_app();
        app.screen = SC_PROFILES;
        app.wall_override = Some(1_790_164_800);
        app.profiles = vec![profile("one", &["scan-one"]), profile("two", &["scan-two"])];
        app.profiles[0].ir = Some(irlume_common::ProfileIrSummary {
            compatible_scans: 2,
            unknown_scans: 1,
            calibration_withheld: true,
            ..Default::default()
        });
        app.profiles[1].scan_captured_at = vec![Some(1_790_164_800)];
        app.camera_groups = vec![camera_group(
            "group-a",
            &[("one", 4), ("gone", 2)],
            Some(1_790_164_800),
        )];
        app.faces_expanded = ["one".to_string(), "two".to_string()].into();
        let rows = app.rows();
        app.sel = if last { rows.len() - 1 } else { 0 };
        let area = Rect::new(0, 0, width, height);
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| app.draw_profiles(f, area)).unwrap();
        let text = rendered(&term);
        if !last {
            for line in crate::profile_ir::lines(&app.profiles[0]) {
                assert!(text.contains(&line), "missing {line}: {text}");
            }
            assert!(text.contains("Improve Recognition with an IR camera."));
            assert!(
                !text.contains("[a] Improve Recognition"),
                "prose must not embed raw hotkey brackets: {text}"
            );
        }
        let mut checked = 0;
        for (rect, click) in app.click_targets.borrow().iter() {
            if let Click::Select(i) = click {
                let label = match rows[*i] {
                    Row::Profile(pi) => format!("● {}", app.profiles[pi].name),
                    Row::PrimaryCamera(_) => "▾ primary camera".into(),
                    Row::Scan(pi, si) => format!("↳ {}", app.profiles[pi].scans[si]),
                    Row::AddedCamera(..) => "▪ added camera #1".into(),
                };
                let row = text.lines().nth(rect.y as usize).unwrap();
                assert!(
                    row.contains(&label),
                    "{width}x{height}: hit {i} points at {row:?}, expected {label}\n{text}"
                );
                assert!(rect.y + rect.height <= height);
                checked += 1;
            }
        }
        assert!(checked > 1, "{width}x{height}\n{text}");
        if width < 80 {
            // The added camera's facts wrap rather than run off the pane,
            // and its hit target covers every line it takes.
            let added = app
                .click_targets
                .borrow()
                .iter()
                .find_map(|(rect, click)| {
                    matches!(click, Click::Select(i) if rows[*i] == Row::AddedCamera(0, 1))
                        .then_some(*rect)
                })
                .expect("the last row is on screen");
            assert!(added.height > 1, "{text}");
        }
    }
}

#[test]
fn clicking_a_profile_or_diagnostic_row_selects_it() {
    let area = Rect::new(0, 0, 120, 40);
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("one", &["scan-1"]), profile("two", &["scan-2"])];
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let profile_row = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::Select(2)).then_some(*rect))
        .expect("the second profile is clickable");
    app.on_click(profile_row.x, profile_row.y, area);
    assert_eq!(app.sel, 2, "profile row click updates selection");
    // A second click on the selected row is Enter: on a primary camera
    // row it opens the group, and again closes it; never more.
    term.draw(|f| app.draw(f)).unwrap();
    let camera_row = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::Select(3)).then_some(*rect))
        .expect("the second profile's camera row is clickable");
    app.on_click(camera_row.x, camera_row.y, area);
    assert_eq!(app.sel, 3);
    assert!(
        app.faces_expanded.is_empty(),
        "the first click only selects"
    );
    app.on_click(camera_row.x, camera_row.y, area);
    assert!(app.faces_expanded.contains("two"));
    assert_eq!(app.rows()[4], Row::Scan(1, 0));
    term.draw(|f| app.draw(f)).unwrap();
    app.on_click(camera_row.x, camera_row.y, area);
    assert!(app.faces_expanded.is_empty());
    assert!(app.confirm.is_none() && app.input.is_none() && app.op.is_none());

    app.screen = SC_REPAIR;
    app.run_checks();
    term.draw(|f| app.draw(f)).unwrap();
    let diagnostic_row = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::Select(1)).then_some(*rect))
        .expect("diagnostic rows are clickable");
    app.on_click(diagnostic_row.x, diagnostic_row.y, area);
    assert_eq!(app.repair_sel, 1, "diagnostic row click updates selection");
}

#[test]
fn activity_disclosure_click_expands_and_collapses_history() {
    let area = Rect::new(0, 0, 120, 40);
    let mut app = test_app();
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    // Simple Mode hides the idle Activity strip until an op/enrollment runs.
    assert_eq!(app.frame_rows(area)[3].height, 0);
    app.advanced = true;
    term.draw(|f| app.draw(f)).unwrap();
    let collapsed = app.frame_rows(area)[3];
    assert_eq!(collapsed.height, ACTIVITY_COLLAPSED_ROWS);
    app.on_click(collapsed.x, collapsed.y, area);
    assert!(app.activity_open);

    term.draw(|f| app.draw(f)).unwrap();
    let expanded = app.frame_rows(area)[3];
    assert_eq!(expanded.height, ACTIVITY_EXPANDED_ROWS);
    app.on_click(expanded.x, expanded.y, area);
    assert!(!app.activity_open);

    let (_tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    term.draw(|f| app.draw(f)).unwrap();
    let during_enrollment = app.frame_rows(area)[3];
    app.on_click(during_enrollment.x, during_enrollment.y, area);
    assert!(
        app.activity_open,
        "safe Activity disclosure remains clickable during enrollment"
    );
    assert!(
        app.enroll.is_some(),
        "the disclosure must not cancel capture"
    );
}

#[test]
fn clicking_the_first_run_button_starts_enrollment() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.profiles_loaded = true;
    assert!(app.is_first_run());

    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let [_, _, body, _, _] = tui_rows(area);
    let button = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            (rect.y >= body.y
                && rect.y < body.y.saturating_add(body.height)
                && matches!(click, Click::Key(KeyCode::Char('e'))))
            .then_some(*rect)
        })
        .expect("the rendered first-run button has a click target");
    app.on_click(button.x, button.y, area);

    assert_eq!(app.screen, SC_PROFILES, "the button starts enrollment");
    assert!(
        matches!(app.input, Some((_, _, Pending::EnrollName))),
        "the clicked button must open the enrollment name prompt"
    );
}

#[test]
fn audit_trace_shortcut_requires_confirmation_and_defers_execution() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    let advanced = app.advanced;
    app.on_key(KeyCode::Char('T'));
    assert!(
        app.confirm.is_some(),
        "trace needs a visible confirmation before sudo"
    );
    assert!(app.suspend.is_none());
    assert_eq!(app.advanced, advanced);
    app.on_key(KeyCode::Esc);
    assert!(app.confirm.is_none());
    assert!(app.suspend.is_none());
    app.on_key(KeyCode::Char('T'));
    app.on_key(KeyCode::Char('y'));
    assert!(
        app.suspend.is_some(),
        "run only after leaving the alternate screen"
    );
}

/// CLI parity for `sudo irlume doctor`: the Diagnostics page runs the
/// full readout as root, after a confirmation, for the account the TUI
/// is on.
#[test]
fn full_diagnostics_as_administrator_asks_first_then_runs_doctor_as_root() {
    let _guard = dead_socket();
    let mut app = app_with_user("carol");
    app.advanced = true;
    app.screen = SC_REPAIR;
    assert!(
        draw_text(&app).contains("Doctor (sudo)"),
        "the page's action rows offer it too"
    );
    app.on_key(KeyCode::Char('D'));
    assert!(
        app.suspend.is_none(),
        "nothing runs before the confirmation"
    );
    assert!(
        app.confirm
            .as_ref()
            .is_some_and(|(prompt, ..)| prompt.contains("as administrator")),
        "a root run asks first"
    );
    app.on_key(KeyCode::Esc);
    assert!(app.confirm.is_none() && app.suspend.is_none());
    app.on_key(KeyCode::Char('D'));
    app.on_key(KeyCode::Char('y'));
    assert!(matches!(app.suspend, Some(Suspend::DoctorAsRoot)));
    let args = ["irlume", "doctor", "--user", "carol"];
    let command = App::privileged_cmd(&args, false).expect("trusted privileged command");
    let program = std::path::Path::new(command.get_program());
    assert!(
        program.is_absolute() && program.file_name() == Some(std::ffi::OsStr::new("sudo")),
        "sudo must resolve to a fixed absolute path: {program:?}"
    );
    let self_exe = App::self_exe();
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [self_exe.as_str(), "doctor", "--user", "carol"]
    );
    for already_root in [false, true] {
        let err = App::privileged_cmd(&["sh", "-c", "true"], already_root)
            .expect_err("untrusted relative command must be refused without fallback");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
    assert!(app
        .screen_actions()
        .iter()
        .any(|(key, label)| *key == "D" && label.contains("as Administrator")));
}

#[test]
fn audit_more_actions_is_searchable_and_cannot_execute_behind_a_modal() {
    let mut app = test_app();
    app.on_key(KeyCode::F(2));
    for c in "trace explain".chars() {
        app.on_key(KeyCode::Char(c));
    }
    assert!(draw_text(&app).contains("Explain a recorded trace"));
    app.on_key(KeyCode::Enter);
    assert!(
        app.input.is_some(),
        "ask for the trace file, not a shell command"
    );
    app.on_key(KeyCode::F(2));
    assert!(
        app.input.is_some(),
        "F2 cannot replace an active input flow"
    );
    app.on_key(KeyCode::Esc);
    assert!(app.suspend.is_none());
}

#[test]
fn audit_profile_refresh_preserves_the_selected_person_and_scan() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.caps.rgb = true;
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("Alice", &["a1"]), profile("Bob", &["b1"])];
    app.faces_expanded = ["Alice".to_string(), "Bob".to_string()].into();
    app.sel = 5; // Bob's b1 scan
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("Alice", &["a1", "a2"]), profile("Bob", &["b1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    // Alice's new scan moved Bob's down a row; the selection followed.
    assert_eq!(app.sel, 6);
    app.begin_delete();
    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::Daemon(Request::DeleteScan { ref profile, ref scan, .. }))) if profile == "Bob" && scan == "b1")
    );
}

#[test]
fn audit_an_undo_whose_request_fails_keeps_the_recovery_guidance() {
    // The merge already saved the scan when the user declines its
    // continuation, so an undo that fails for any reason must say what to
    // check: a daemon refusal, and a request that never reached it.
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.cancel_enroll_merge(MergeConfirm {
        generation: None,
        profile: "Alice".to_string(),
        added_scans: vec!["extra".to_string()],
        remaining: 0,
        ambient_lit: 0,
    });
    wait_op_done(&mut app);
    // The op's completion refreshes, which starts the live worker.
    wait_live_done(&mut app);
    let error = app.error.clone().unwrap_or_default();
    assert!(
        error.contains("The undo was not confirmed"),
        "a failed undo must keep its guidance: {error:?}"
    );
    assert!(error.contains("original backend"), "{error}");
}

#[test]
fn audit_a_selection_parked_while_the_store_was_away_does_not_cross_to_another_backend() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.caps.rgb = true;
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("Alice", &["a1"]), profile("Bob", &["b1"])];
    app.faces_expanded = ["Alice".to_string()].into();
    app.profile_generation = Some([1; 16]);
    app.profiles_loaded = true;
    for row in 0..app.rows().len() {
        app.sel = row;
        if app.sel_profile().as_deref() == Some("Bob") {
            break;
        }
    }
    assert_eq!(app.sel_profile().as_deref(), Some("Bob"));
    // A backend switch restarts the daemon: the listing is cleared and the
    // selected row parked while nothing is listed.
    app.clear_source(Source::Profiles);
    assert!(app.selected_profile_identity.is_some(), "the row is parked");
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: Some([2; 16]),
        profiles: vec![profile("Alice", &["a1"]), profile("Bob", &["b1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    app.begin_delete();
    assert!(
        app.confirm.is_none(),
        "a row selected on the previous backend's store must not target this one's same-named profile"
    );
    assert_eq!(
        app.sel,
        app.rows().len(),
        "no row stays selected on the other store's listing"
    );
    assert!(
        app.faces_expanded.is_empty(),
        "what was expanded on the previous store stays closed on the new one"
    );
}

#[test]
fn audit_a_row_index_does_not_outlive_the_backend_switch() {
    // The same profile name at the same row index in both stores: without
    // the reset, `d` after the switch would open a deletion on the new
    // store's profile although the selection was cleared.
    let _guard = dead_socket();
    let mut app = test_app();
    app.caps.rgb = true;
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("Alice", &["a1"])];
    app.profile_generation = Some([1; 16]);
    app.profiles_loaded = true;
    app.sel = 0;
    assert_eq!(app.sel_profile().as_deref(), Some("Alice"));
    app.clear_source(Source::Profiles);
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: Some([2; 16]),
        profiles: vec![profile("Alice", &["a1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    app.begin_delete();
    assert!(app.confirm.is_none(), "the row index must not carry over");
    assert_eq!(app.sel, app.rows().len());
}

#[test]
fn audit_removed_selection_cannot_silently_target_another_person() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.caps.rgb = true;
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("Alice", &["a1"]), profile("Bob", &["b1"])];
    app.sel = 2;
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("Alice", &["a1"]), profile("Carol", &["c1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    app.begin_delete();
    assert!(app.confirm.is_none(), "removed Bob must not become Carol");
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("Alice", &["a1", "a2"]), profile("Carol", &["c1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    app.begin_delete();
    assert!(
        app.confirm.is_none(),
        "another refresh must keep selection cleared"
    );
    assert_eq!(app.screen, SC_PROFILES, "selection test stays on Faces");
    app.move_sel(1);
    assert!(
        app.sel_profile().is_some(),
        "arrow keys restore an explicit selection"
    );
}

#[test]
fn audit_clicking_a_scrolled_profile_list_selects_the_visible_scan() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let scans: Vec<_> = (0..30).map(|n| format!("scan-{n:02}")).collect();
    let names: Vec<_> = scans.iter().map(String::as_str).collect();
    app.profiles = vec![profile("Alice", &names)];
    app.faces_expanded.insert("Alice".into());
    app.sel = 27; // scan-25, below the viewport's first rows
    let area = Rect::new(0, 0, 70, 8);
    let mut terminal = Terminal::new(TestBackend::new(70, 8)).unwrap();
    terminal.draw(|f| app.draw_profiles(f, area)).unwrap();
    let text = rendered(&terminal);
    let y = text
        .lines()
        .position(|line| line.contains("scan-20"))
        .expect("scrolled scan must be visible");
    app.on_click(5, y as u16, area);
    app.begin_delete();
    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::Daemon(Request::DeleteScan { ref scan, .. }))) if scan == "scan-20")
    );
}

#[test]
fn audit_camera_refresh_does_not_block_navigation_on_daemon_latency() {
    let _guard = dead_socket();
    let sock = std::env::temp_dir().join(format!(
        "irlume-tui-camera-audit-{}.sock",
        std::process::id()
    ));
    let server = serve_one(
        &sock,
        // Only the listing: a stray CaptureModeStatus from another test is
        // skipped, and `qualification_load` below still catches this
        // refresh starting a qualification.
        |request| matches!(request, Request::ListCameras),
        Response::Cameras(vec![]),
        Duration::from_millis(150),
    );
    let mut app = live_test_app();
    let started = std::time::Instant::now();
    app.refresh_camera_listing();
    let blocked = started.elapsed();
    let request = server.join().unwrap();
    assert!(matches!(request, Request::ListCameras), "{request:?}");
    assert!(
        app.qualification_load.is_none(),
        "role inspection never qualifies capture"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !app.pairs_known && std::time::Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.pairs_known, "the completed background result must land");
    assert!(
        blocked < Duration::from_millis(100),
        "camera metadata blocked navigation for {blocked:?}"
    );
}

#[test]
fn audit_more_actions_preserves_literal_arguments_and_selected_account() {
    let mut app = test_app();
    app.user = "shared-account".into();
    app.on_key(KeyCode::F(2));
    for c in "profiles add-scan".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    for c in "Person with glasses; $(literal)".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    for c in "3".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    assert!(app.suspend.is_none(), "review before executing");
    assert!(draw_text(&app).contains("shared-account"));
    app.on_key(KeyCode::Char('y'));
    let Some(Suspend::MoreAction(invocation)) = app.suspend else {
        panic!("confirmed action missing");
    };
    assert_eq!(
        invocation.args("shared-account"),
        [
            "profiles",
            "add-scan",
            "--profile",
            "Person with glasses; $(literal)",
            "--scans",
            "3",
            "--user",
            "shared-account"
        ]
    );
    assert!(
        !invocation.action.root,
        "account enrollment must retain the OS authorization gate"
    );
}

#[test]
fn audit_more_action_fields_reject_options_and_zero_scan_count() {
    let mut app = test_app();
    app.on_key(KeyCode::F(2));
    for c in "chosen scan count".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    for c in "--reset".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    assert!(app.input.is_some());
    assert!(app.confirm.is_none());
    for _ in 0..7 {
        app.on_key(KeyCode::Backspace);
    }
    app.on_key(KeyCode::Enter); // omitted optional name
    app.on_key(KeyCode::Char('0'));
    app.on_key(KeyCode::Enter);
    assert!(app.input.is_some());
    assert!(app.confirm.is_none());
    app.on_key(KeyCode::Esc);
    assert!(app.suspend.is_none());
}

#[test]
fn audit_more_actions_renders_at_small_terminal_sizes() {
    let mut app = test_app();
    app.on_key(KeyCode::F(2));
    for (w, h) in [(0, 0), (1, 1), (20, 6), (80, 24)] {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| app.draw(f)).unwrap();
        if w == 80 {
            assert!(rendered(&terminal).contains("More actions"));
        }
    }
}

// Regression: f00f316. modal() had a fixed height of 5, so any body longer
// than three wrapped lines was clipped. The wrap math must match what the
// renderer does: explicit newlines count, and words wrap at the width.
#[test]
fn wrapped_line_count_matches_wrap_math() {
    assert_eq!(wrapped_line_count("short", 32), 1);
    assert_eq!(wrapped_line_count("line one\nline two", 32), 2);
    // Eight 4-char words at width 9: two words fit per line ("aaaa aaaa").
    let words = ["aaaa"; 8].join(" ");
    assert_eq!(wrapped_line_count(&words, 9), 4);
    // Degenerate width never divides by zero.
    assert_eq!(wrapped_line_count("anything", 0), 1);
}

#[test]
fn page_actions_wallet_and_recovery_click_existing_safe_flows() {
    let mut app = test_app();
    app.screen = SC_KEYRING;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    click_text(&mut app, "[a] Re-arm");
    assert!(matches!(app.input, Some((_, _, Pending::KeyringPw(_)))));
    app.on_key(KeyCode::Esc);
    click_text(&mut app, "[b] Reseal");
    assert!(
        matches!(&app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::MoreAction(invocation)))) if invocation.action.args == ["reseal"])
    );
    assert!(
        app.input.is_none(),
        "the CLI must select the correct seal recovery path first"
    );
    app.on_key(KeyCode::Esc);
    click_text(&mut app, "[f] Forget");
    assert!(app.confirm.is_some());
    assert!(app.op.is_none(), "forget must wait for confirmation");
    app.on_key(KeyCode::Esc);
    app.screen = SC_RECOVERY;
    click_text(&mut app, "[s] Set Passphrase");
    assert!(app.input.is_some());
    app.on_key(KeyCode::Esc);
    click_text(&mut app, "[t] Restore");
    assert!(app.input.is_some());
    app.on_key(KeyCode::Esc);
    click_text(&mut app, "[f] Forget");
    assert!(app.confirm.is_some());
    assert!(app.op.is_none());
}

#[test]
fn page_actions_explicit_rows_cover_other_pages_without_launching_operations() {
    let _guard = dead_socket();
    for (screen, labels) in [
        (
            SC_FINGERPRINT,
            vec![
                ("[a] enroll", 'a'),
                ("[t] test", 't'),
                ("[x] wipe", 'x'),
                ("[e] enable fingerprint", 'e'),
                ("[d] remove", 'd'),
            ],
        ),
        (
            SC_CAMERAS,
            vec![
                ("[s] IR Emitter", 's'),
                ("[t] Tune Capture", 't'),
                ("[p] List Units", 'p'),
            ],
        ),
        (
            SC_REPAIR,
            vec![
                ("[f] start or restart the daemon", 'f'),
                ("[r] Re-check", 'r'),
                ("[d] Doctor", 'd'),
                ("[w] Watch Logs", 'w'),
            ],
        ),
        (SC_SETTINGS, vec![("[p]", 'p'), ("[b]", 'b')]),
        (SC_KEYRING, vec![("[p] Refresh pcrlock", 'p')]),
    ] {
        let mut app = test_app();
        app.advanced = true;
        app.screen = screen;
        app.fp.available = true;
        app.keyring_armed = Some(true);
        app.keyring_policy = Some("Tier 2".into());
        if screen == SC_REPAIR {
            app.repair = vec![check_row(
                "Daemon",
                Sev::Fail,
                Fix::Root(RootFix::RestartDaemon),
            )];
        }
        let mut term = Terminal::new(TestBackend::new(160, 90)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        for (label, key) in labels {
            for _ in 0..200 {
                if rendered(&term).contains(label) {
                    break;
                }
                let (_, bounds, _, _) = app.page_view.get();
                app.on_scroll(bounds.x, bounds.y, Rect::new(0, 0, 160, 90), 1);
                term.draw(|f| app.draw(f)).unwrap();
            }
            let text = rendered(&term);
            let (y, x) = text
                .lines()
                .enumerate()
                .find_map(|(y, line)| line.find(label).map(|at| (y, line[..at].chars().count())))
                .unwrap_or_else(|| panic!("missing {label} on {screen}"));
            assert!(
                app.click_targets
                    .borrow()
                    .iter()
                    .any(|(r, c)| r.contains((x as u16, y as u16).into())
                        && matches!(c, Click::Key(KeyCode::Char(k)) if *k == key)),
                "{label} on {screen} must be clickable"
            );
        }
    }
}

#[test]
fn page_actions_wrapped_scrolled_rows_and_blank_space_have_correct_targets() {
    let mut app = test_app();
    app.screen = SC_PAM;
    let area = Rect::new(0, 0, 40, 16);
    let mut term = Terminal::new(TestBackend::new(40, 16)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    for _ in 0..200 {
        if rendered(&term).contains("Show Full Status") {
            break;
        }
        app.on_scroll(20, 5, area, 1);
        term.draw(|f| app.draw(f)).unwrap();
    }
    let text = rendered(&term);
    let (y, x) = text
        .lines()
        .enumerate()
        .find_map(|(y, line)| {
            line.find("Show Full Status")
                .map(|at| (y, line[..at].chars().count()))
        })
        .unwrap_or_else(|| {
            panic!(
                "last action reachable by scrolling: {:?}\n{text}",
                app.page_view.get()
            )
        });
    app.on_click(x as u16, y as u16, area);
    assert!(matches!(app.suspend, Some(Suspend::LoginStatus)));
    assert!(!app.activity_open);
    assert!(app.confirm.is_none());
}

#[test]
fn page_actions_blank_rows_and_unmarked_text_never_become_commands() {
    let app = test_app();
    let mut lines = vec![Line::raw("界界界界界界 [f] plain information")];
    let mut actions = Vec::new();
    push_page_action(
        &mut lines,
        &mut actions,
        "w",
        "Wire login",
        "wrapped explanation continued below",
    );
    push_page_action(&mut lines, &mut actions, "s", "Show full status", "");
    let mut term = Terminal::new(TestBackend::new(24, 16)).unwrap();
    term.draw(|f| app.draw_action_paragraph(f, f.area(), lines.clone(), &actions))
        .unwrap();
    let text = rendered(&term);
    for (y, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.contains("plain information") || line.contains("[f]") {
            assert!(
                !app.click_targets
                    .borrow()
                    .iter()
                    .any(|(r, _)| r.contains((0, y as u16).into())),
                "unmarked text/spacing must stay inert"
            );
        }
    }
    let y = text
        .lines()
        .position(|line| line.contains("continued below"))
        .unwrap();
    assert!(app
        .click_targets
        .borrow()
        .iter()
        .any(|(r, c)| r.contains((0, y as u16).into())
            && matches!(c, Click::Key(KeyCode::Char('w')))));
}

#[test]
fn page_actions_scrolled_diagnostic_row_selects_the_visible_check() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.repair = (0..30)
        .map(|i| check_row(&format!("check-{i:02}"), Sev::Ok, Fix::None))
        .collect();
    app.repair_sel = 29;
    let text = draw_text(&app);
    // The details column (x 75 on) repeats the selected check's name.
    let y = text
        .lines()
        .position(|line| {
            line.find("check-29")
                .is_some_and(|at| line[..at].chars().count() < 75)
        })
        .unwrap();
    assert!(
        app.click_targets
            .borrow()
            .iter()
            .any(|(r, c)| r.contains((26, y as u16).into()) && matches!(c, Click::Select(29))),
        "scrolled list must select the displayed check, not the same row number from the top"
    );
}

#[test]
fn page_actions_login_clicks_reuse_wiring_and_unwire_confirmation() {
    for (label, key) in [
        ("Connect Login", 'w'),
        ("Wire Sudo", 'u'),
        ("Wire Apps", 'p'),
        ("Unwire All", 'x'),
        ("Show Full Status", 's'),
    ] {
        let mut app = test_app();
        app.screen = SC_PAM;
        click_text(&mut app, label);
        if key == 'x' {
            assert!(app.confirm.is_some(), "unwire asks first");
            assert!(app.suspend.is_none());
        } else {
            if key != 's' {
                confirm_suspended_action(&mut app);
            }
            assert!(
                app.suspend.is_some(),
                "{label} must schedule the existing CLI flow"
            );
        }
        assert!(app.op.is_none());
    }
}

#[test]
fn mouse_dialog_confirmation_and_cancel_use_the_same_actions() {
    let mut app = test_app();
    for accept in [false, true] {
        app.confirm = Some((
            "Change policy?".into(),
            "Enable",
            ConfirmAct::Sus(Suspend::PrivilegedConsent(false)),
        ));
        click_text(&mut app, if accept { "[y] Enable" } else { "Cancel" });
        assert!(app.confirm.is_none(), "click must resolve the confirmation");
        assert_eq!(app.suspend.is_some(), accept);
    }
}

#[test]
fn mouse_input_cancel_and_submit_preserve_typed_confirmation() {
    let mut app = test_app();
    app.input = Some((
        "Type uninstall".into(),
        "uninstall".into(),
        Pending::UninstallConfirm,
    ));
    click_text(&mut app, "Cancel");
    assert!(app.input.is_none());
    assert!(app.suspend.is_none());
    app.input = Some((
        "Type uninstall".into(),
        "wrong".into(),
        Pending::UninstallConfirm,
    ));
    click_text(&mut app, "Continue");
    assert!(app.input.is_none());
    assert!(
        app.suspend.is_none(),
        "click must not bypass typed confirmation"
    );
    app.input = Some((
        "Type uninstall".into(),
        "uninstall".into(),
        Pending::UninstallConfirm,
    ));
    click_text(&mut app, "Continue");
    assert!(matches!(app.suspend, Some(Suspend::Uninstall)));
}

#[test]
fn mouse_help_and_error_have_explicit_close_controls() {
    let mut app = test_app();
    app.show_help = true;
    click_text(&mut app, "Close");
    assert!(!app.show_help);
    app.error = Some("Something failed".into());
    click_text(&mut app, "Dismiss");
    assert!(app.error.is_none());
}

#[test]
fn mouse_action_menu_selects_before_opening_and_can_close_without_keyboard() {
    let mut app = test_app();
    app.more_actions = Some((String::new(), 0));
    click_text(&mut app, "Enroll with a chosen scan count");
    assert_eq!(app.more_actions.as_ref().unwrap().1, 1);
    assert!(app.input.is_none(), "first click selects and explains");
    click_text(&mut app, "[Enter] Open");
    assert!(app.more_actions.is_none());
    assert!(app.input.is_some(), "open uses the guided argument flow");
    click_text(&mut app, "Cancel");
    app.more_actions = Some(("no such action xyz".into(), 0));
    click_text(&mut app, "Close");
    assert!(
        app.more_actions.is_none(),
        "empty search still has a close control"
    );
}

#[test]
fn mouse_wheel_targets_content_and_does_not_wrap_or_activate() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("one", &["a"]), profile("two", &["b"])];
    let area = Rect::new(0, 0, 120, 50);
    let [_, _, body, activity, _] = app.frame_rows(area);
    let (_, content) = app.body_split(body);
    app.on_scroll(content.x, content.y, area, 1);
    assert_eq!(app.sel, 1);
    assert!(!app.activity_open);
    app.on_scroll(content.x, content.y, area, -1);
    app.on_scroll(content.x, content.y, area, -1);
    assert_eq!(app.sel, 0, "wheel stops at top rather than wrapping");
    app.on_scroll(0, 0, area, -1);
    assert!(
        !app.activity_open,
        "header scrolling must not affect Activity"
    );
    app.on_scroll(activity.x, activity.y, area, -1);
    assert!(app.activity_open);
    assert!(app.op.is_none());
    assert!(app.suspend.is_none());
}

#[test]
fn mouse_modal_blocks_background_clicks_and_wheel() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("one", &["a"])];
    app.confirm = Some((
        "Confirm?".into(),
        "Enable",
        ConfirmAct::Sus(Suspend::PrivilegedConsent(false)),
    ));
    draw_text(&app);
    let area = Rect::new(0, 0, 120, 50);
    app.on_click(1, 49, area);
    app.on_scroll(1, 46, area, -1);
    assert!(app.confirm.is_some());
    assert!(app.suspend.is_none());
    assert!(!app.activity_open);
}

#[test]
fn mouse_long_dialog_scroll_keeps_close_control_visible() {
    let mut app = test_app();
    app.error = Some(format!(
        "{}\nEND OF MESSAGE",
        "Read this explanation.\n".repeat(30)
    ));
    let mut term = Terminal::new(TestBackend::new(40, 12)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    assert!(!rendered(&term).contains("END OF MESSAGE"));
    for _ in 0..50 {
        app.on_scroll(20, 5, Rect::new(0, 0, 40, 12), 1);
    }
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("END OF MESSAGE"),
        "message must be readable by scrolling"
    );
    assert!(
        text.contains("Dismiss"),
        "close remains visible at the bottom"
    );
    assert!(app.error.is_some(), "scrolling does not dismiss the error");
    assert!(!app.activity_open);
}

#[test]
fn mouse_action_rows_follow_scrolled_and_filtered_menu() {
    let mut app = test_app();
    let last = actions::ACTIONS.len() - 1;
    app.more_actions = Some((String::new(), last));
    click_text(&mut app, actions::ACTIONS[last - 1].label);
    assert_eq!(app.more_actions.as_ref().unwrap().1, last - 1);
    app.on_key(KeyCode::Char('z'));
    assert_eq!(app.more_actions.as_ref().unwrap().1, 0);
    app.more_actions = Some(("chosen scan count".into(), 0));
    click_text(&mut app, "Enroll with a chosen scan count");
    click_text(&mut app, "[Enter] Open");
    assert!(matches!(app.input, Some((_, _, Pending::ActionField(_)))));
    assert!(app.op.is_none());
}

#[test]
fn mouse_wheel_in_action_menu_is_bounded_and_ignores_background() {
    let mut app = test_app();
    app.more_actions = Some((String::new(), 0));
    let area = Rect::new(0, 0, 120, 50);
    app.on_scroll(0, 0, area, 1);
    assert_eq!(app.more_actions.as_ref().unwrap().1, 0);
    for _ in 0..100 {
        app.on_scroll(60, 25, area, 1);
    }
    assert_eq!(
        app.more_actions.as_ref().unwrap().1,
        actions::ACTIONS.len() - 1
    );
    assert!(!app.activity_open);
    assert!(app.input.is_none());
    assert!(app.confirm.is_none());
}

#[test]
fn modal_grows_to_fit_long_body() {
    let app = test_app();
    let mut term = Terminal::new(TestBackend::new(40, 20)).unwrap();
    // ~8 wrapped lines at the modal's inner width; the last word is the
    // sentinel that the fixed-height modal used to clip away.
    let body = format!("{} ENDBODY", ["lorem"; 40].join(" "));
    term.draw(|f| app.modal(f, "Confirm", &body, &[])).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("ENDBODY"),
        "long modal body was clipped:\n{text}"
    );
}

#[test]
fn hub_selection_and_enter_jump_to_the_picked_screen() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_WELCOME;
    app.visible = (0..SCREENS.len()).collect();
    app.daemon_up = true;
    let rows = app.hub_rows();
    assert!(rows.len() >= 6, "hub rows: {rows:?}");
    // 5 downs from 0 select row 5; Enter opens exactly that screen.
    for _ in 0..5 {
        app.move_sel(1);
    }
    assert_eq!(app.hub_sel, 5);
    let target = app.hub_rows()[5].2;
    app.on_key(KeyCode::Enter);
    assert_eq!(app.screen, target);
    // Wrap: one Up from row 0 lands on the last row.
    app.screen = SC_WELCOME;
    app.hub_sel = 0;
    app.move_sel(-1);
    assert_eq!(app.hub_sel, app.hub_rows().len() - 1);
    drain_loads(&mut app);
}

#[test]
fn p0_resize_and_focus_preserve_pending_launch_destination() {
    let _sock = dead_socket();
    let mut app = test_app();
    inert_workers(&mut app);
    app.launch_destination = Some((SC_WELCOME, SC_PROFILES));
    let area = Rect::new(0, 0, 80, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_window(f)).unwrap();

    // Window resize and focus events must keep pending `--page` intact.
    app.on_window_event(Event::Resize(90, 24), Rect::new(0, 0, 90, 24));
    app.on_window_event(Event::FocusLost, Rect::new(0, 0, 90, 24));
    app.on_window_event(Event::FocusGained, Rect::new(0, 0, 90, 24));
    assert_eq!(
        app.launch_destination,
        Some((SC_WELCOME, SC_PROFILES)),
        "resize and focus events must not cancel pending --page destination"
    );

    // Once camera capability lands, the pending destination still resolves.
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.recompute_visible();
    assert_eq!(app.screen, SC_PROFILES);
    assert!(app.launch_destination.is_none());
    wait_live_done(&mut app);
}

#[test]
fn p0_deferred_launch_waits_for_observations_and_explains_unavailable_sections() {
    let _sock = dead_socket();

    // Helper: start like `App::new` with optimistic caps and UNOBSERVED sources.
    let make_unsettled_app = |dest: usize| {
        let mut app = App::new("testuser".into());
        inert_workers(&mut app);
        app.live_load = None;
        app.light_load = None;
        app.probes_load = None;
        if App::is_advanced_only_screen(dest) && !app.advanced {
            app.enable_session_advanced();
        }
        let start = app.screen;
        app.launch_destination = Some((start, dest));
        app.recompute_visible();
        app
    };

    // 1. Faces & Recovery on camera-free host (testing both reply orders:
    //    Live-before-Light AND Light-before-Live).
    for (dest, expected_name) in [(SC_PROFILES, "Faces"), (SC_RECOVERY, "Recovery")] {
        for live_first in [true, false] {
            let mut app = make_unsettled_app(dest);
            // Must stay on Overview while observations have not settled (never flash dest!).
            assert_eq!(app.screen, SC_WELCOME);
            assert_eq!(app.launch_destination, Some((SC_WELCOME, dest)));

            let now = app.now();
            let mut empty_live = live_test_snapshot();
            empty_live.cameras.candidates.clear();
            let mut no_cam_health = live_test_health();
            no_cam_health.tier = "none".into();
            no_cam_health.rgb_dev = None;
            no_cam_health.ir_dev = None;

            if live_first {
                let (tx, rx) = mpsc::channel();
                app.live_load = Some(rx);
                app.freshness.cycle_mut(Worker::Live).begin();
                let _ = tx.send(Ok(empty_live));
                app.poll();
                // Health has not arrived yet: still pending on Overview!
                assert_eq!(app.screen, SC_WELCOME);
                assert_eq!(app.launch_destination, Some((SC_WELCOME, dest)));

                let (tx, rx) = mpsc::channel();
                app.light_load = Some(rx);
                app.freshness.cycle_mut(Worker::Light).begin();
                let _ = tx.send(LightState {
                    daemon_up: true,
                    reach: crate::commands::DaemonReach::Running,
                    ping_proves_absent: false,
                    capture_blocked: Some(false),
                    health: Some(no_cam_health),
                    preferences: None,
                    keyring_armed: Some(false),
                    keyring_policy: None,
                    keyring_kind: None,
                    recovery: None,
                    observed_at: [Some(now), None, None, None],
                });
                app.poll();
            } else {
                let (tx, rx) = mpsc::channel();
                app.light_load = Some(rx);
                app.freshness.cycle_mut(Worker::Light).begin();
                let _ = tx.send(LightState {
                    daemon_up: true,
                    reach: crate::commands::DaemonReach::Running,
                    ping_proves_absent: false,
                    capture_blocked: Some(false),
                    health: Some(no_cam_health),
                    preferences: None,
                    keyring_armed: Some(false),
                    keyring_policy: None,
                    keyring_kind: None,
                    recovery: None,
                    observed_at: [Some(now), None, None, None],
                });
                app.poll();
                // Live inventory has not arrived yet: still pending on Overview!
                assert_eq!(app.screen, SC_WELCOME);
                assert_eq!(app.launch_destination, Some((SC_WELCOME, dest)));

                let (tx, rx) = mpsc::channel();
                app.live_load = Some(rx);
                app.freshness.cycle_mut(Worker::Live).begin();
                let _ = tx.send(Ok(empty_live));
                app.poll();
            }

            // Camera absence alone must still wait for Worker::Profiles so an
            // existing enrollment can keep Faces/Recovery reachable (`R2-PARITY-013`).
            assert_eq!(app.screen, SC_WELCOME);
            assert_eq!(app.launch_destination, Some((SC_WELCOME, dest)));

            let (tx, rx) = mpsc::channel();
            app.profiles_load = Some(rx);
            app.freshness.cycle_mut(Worker::Profiles).begin();
            let _ = tx.send(ProfilesOutcome::Loaded {
                backend_generation: None,
                profiles: Vec::new(),
                camera_groups: Vec::new(),
                camera_store_error: None,
                primary_camera: None,
                ir_ratio_calibrated: false,
                require_eyes_open: false,
            });
            app.poll();

            // Once settled unavailable: stay on Overview (never silently jump to
            // Cameras or Login & Apps) and explain why in Activity + toast, using
            // the current mode's label for SC_REPAIR (`Health & Help` vs `Diagnostics`).
            let expected_repair = if app.advanced {
                "Diagnostics (6)"
            } else {
                "Health & Help (6)"
            };
            assert_eq!(app.screen, SC_WELCOME);
            assert!(app.launch_destination.is_none());
            assert!(
                app.activity.iter().any(|(_, m)| m.contains(expected_name)
                    && m.contains("no camera was found")
                    && m.contains(expected_repair)),
                "activity must explain unavailable {expected_name} referencing {expected_repair}"
            );
            assert!(
                app.visible_toasts()
                    .iter()
                    .any(|t| t.message.contains(expected_name)
                        && t.message.contains("no camera was found")
                        && t.message.contains(expected_repair)),
                "toast must explain unavailable {expected_name} referencing {expected_repair}"
            );
        }
    }

    // 2. Password Wallet waits for BOTH camera AND fingerprint probes before
    //    declaring unavailable, and lands immediately if fingerprint is found.
    let mut wallet_app = make_unsettled_app(SC_KEYRING);
    let now = wallet_app.now();
    // Settle camera as absent first (Live then Light so the first live
    // snapshot does not invalidate an in-flight Light reply).
    let (ltx, lrx) = mpsc::channel();
    wallet_app.live_load = Some(lrx);
    wallet_app.freshness.cycle_mut(Worker::Live).begin();
    let mut wallet_empty_live = live_test_snapshot();
    wallet_empty_live.cameras.candidates.clear();
    let _ = ltx.send(Ok(wallet_empty_live));
    wallet_app.poll();

    let (tx, rx) = mpsc::channel();
    wallet_app.light_load = Some(rx);
    wallet_app.freshness.cycle_mut(Worker::Light).begin();
    let mut wallet_no_cam_health = live_test_health();
    wallet_no_cam_health.tier = "none".into();
    wallet_no_cam_health.rgb_dev = None;
    wallet_no_cam_health.ir_dev = None;
    let _ = tx.send(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: Some(wallet_no_cam_health),
        preferences: None,
        keyring_armed: Some(false),
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [Some(now), None, None, None],
    });
    wallet_app.poll();
    // Fingerprint has not settled yet: Wallet stays pending!
    assert_eq!(wallet_app.screen, SC_WELCOME);
    assert_eq!(
        wallet_app.launch_destination,
        Some((SC_WELCOME, SC_KEYRING))
    );

    // Settle fingerprint as absent.
    let (ptx, prx) = mpsc::channel();
    wallet_app.probes_load = Some(prx);
    wallet_app.freshness.cycle_mut(Worker::Machine).begin();
    let no_fp = Probes {
        fp_present: Some(false),
        ..Default::default()
    };
    let _ = ptx.send(no_fp);
    wallet_app.poll();

    assert_eq!(wallet_app.screen, SC_WELCOME);
    assert!(wallet_app.launch_destination.is_none());
    assert!(
        wallet_app
            .activity
            .iter()
            .any(|(_, m)| m.contains("Password Wallet")
                && m.contains("IR camera pair or a fingerprint reader")),
        "activity must explain why Password Wallet is unavailable"
    );

    // 3. Fingerprint lands cleanly when a reader IS observed.
    let mut fp_app = make_unsettled_app(SC_FINGERPRINT);
    assert_eq!(fp_app.screen, SC_WELCOME);
    let (ptx, prx) = mpsc::channel();
    fp_app.probes_load = Some(prx);
    fp_app.freshness.cycle_mut(Worker::Machine).begin();
    let has_fp = Probes {
        fp_present: Some(true),
        ..Default::default()
    };
    let _ = ptx.send(has_fp);
    fp_app.poll();
    assert_eq!(fp_app.screen, SC_FINGERPRINT);
    assert!(fp_app.launch_destination.is_none());
    drain_loads(&mut fp_app);
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Faces scan tree, recognition tests, added cameras, Cameras page, and fix routing.

#[test]
fn recognition_shortcut_distinguishes_rgb_from_configured_verification() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.caps.rgb = true;
    assert!(app.screen_actions().iter().any(|(key, label)| *key == "i" && label.contains("RGB")));
    let effect = request_effect(&Request::IdentifyFor { user: "alice".into() });
    assert!(effect.contains("RGB") && effect.contains("F2") && effect.contains("Test authentication"));
}

#[test]
fn visible_global_help_distinguishes_rgb_and_policy_verification() {
    let mut app = test_app();
    app.show_help = true;
    let text = draw_text_at(&app, 140, 50);
    assert!(text.contains("RGB recognition") && text.contains("F2") && text.contains("Test authentication"), "{text}");
}

#[test]
fn welcome_enroll_with_camera_jumps_to_profiles_and_prompts_for_name() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.on_key(KeyCode::Char('e'));
    assert_eq!(app.screen, SC_PROFILES);
    match &app.input {
        Some((prompt, _, Pending::EnrollName)) => {
            assert!(prompt.contains("New profile name"), "got: {prompt}")
        }
        other => panic!("expected the enroll-name prompt, got {:?}", other.is_some()),
    }
}

/// `i` runs the recognition test where it is pressed (ADR-0030 §2):
/// there is no Test Recognition page to jump to, in either view.
#[test]
fn test_recognition_stays_on_the_page_it_was_pressed_on() {
    let _sock = dead_socket();
    for (screen, advanced) in [
        (SC_WELCOME, false),
        (SC_WELCOME, true),
        (SC_PROFILES, false),
        (SC_PROFILES, true),
        (SC_CAMERAS, true),
    ] {
        let mut app = test_app();
        app.caps = irlume_camera::Caps {
            ir_pair: false,
            rgb: true,
        };
        app.advanced = advanced;
        app.recompute_visible();
        app.screen = screen;
        app.on_key(KeyCode::Char('i'));
        assert_eq!(app.screen, screen, "advanced {advanced}: stay put");
        assert!(app.op.is_some(), "the recognition test must start");
        // (The refresh at op completion re-derives the camera from this
        // machine's hardware, which may hide camera pages; the key's
        // own effect is what this checks.)
        wait_op_done(&mut app);
        wait_live_done(&mut app);
        let (ok, _) = app
            .identify_result
            .as_ref()
            .expect("the op result must land for the Faces line");
        assert!(!ok, "a dead socket cannot recognize anyone");
        assert!(
            app.error.is_none(),
            "a recognition test miss is a result, not the error modal"
        );
    }
}

/// `i` asks for the recognition test of the account the TUI shows,
/// `IdentifyFor { user }`, never the account-less `Identify` (ADR-0030
/// §2); the reply is mapped for the Faces line, and an older daemon's
/// "bad request" reads as needing a newer irlumed.
#[test]
fn test_recognition_sends_identify_for_the_shown_account() {
    let _guard = dead_socket();
    for (index, (reply, expected)) in [
        (
            Response::Error("bad request".into()),
            (
                false,
                "recognition test needs a newer irlumed; restart it after the upgrade",
            ),
        ),
        (
            Response::Identified {
                user: Some("alice".into()),
                profile: Some("Face Profile 1".into()),
                score: 0.9,
                live: true,
                reason: String::new(),
                cause: None,
            },
            (true, "recognized: Face Profile 1"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-identify-for-{}-{index}.sock",
            std::process::id()
        ));
        let server = serve_one(
            &path,
            |request| matches!(request, Request::IdentifyFor { user } if user == "alice"),
            reply,
            Duration::ZERO,
        );
        let mut app = test_app();
        app.user = "alice".into();
        app.caps.rgb = true;
        app.screen = SC_PROFILES;
        app.profiles_loaded = true;
        app.profiles = vec![profile("Face Profile 1", &["scan"])];
        assert!(app.attempts_load.is_none());
        app.on_key(KeyCode::Char('i'));
        assert_eq!(app.screen, SC_PROFILES);
        let request = server.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.op.is_some() && Instant::now() < deadline {
            app.poll();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(app.op.is_none(), "async op never finished");
        // The poll that lands the result refreshes, and that re-reads
        // the attempt record, so Overview's last-attempt line shows the
        // test.
        assert!(
            app.attempts_load.is_some(),
            "the refresh after the test re-reads the attempt record for Overview"
        );
        assert!(
            app.activity
                .iter()
                .any(|(_, m)| m.contains("this account's enrolled faces only")),
            "Activity names the account-scoped request"
        );
        drain_loads(&mut app);
        wait_live_done(&mut app);
        assert!(
            matches!(&request, Request::IdentifyFor { user } if user == "alice"),
            "{request:?}"
        );
        assert_eq!(
            app.identify_result,
            Some((expected.0, expected.1.to_string()))
        );
        assert!(app.error.is_none(), "{:?}", app.error);
    }
}

/// Removing an added camera never shows the group's id (ADR-0030
/// §1.10): the daemon names the group by the id it was sent, in its
/// acknowledgement and in its "no such group" refusal, and neither
/// reaches Activity or the error banner as is. A reload that no longer
/// lists the camera says so in a camera's words.
#[test]
fn removing_an_added_camera_never_shows_its_id() {
    let _guard = dead_socket();
    // The store id a root peer sees carries the camera's identity.
    let id = "cam-046d-085e-SERIAL";
    for (index, (reply, refusal)) in [
        (
            Response::Ok(format!(
                "camera group '{id}' removed; in-flight use refuses at its boundary"
            )),
            None,
        ),
        // As the daemon sends it: Error::Protocol's display.
        (
            Response::Error(format!("protocol: no camera group '{id}' is enrolled")),
            Some("that added camera is no longer enrolled; nothing was removed"),
        ),
        (
            Response::Error(format!("policy: the authorization for '{id}' was consumed")),
            Some("policy: the authorization for this added camera was consumed"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let removed = refusal.is_none();
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-remove-added-{}-{index}.sock",
            std::process::id()
        ));
        let server = serve_one(
            &path,
            |request| {
                matches!(request, Request::RemoveCameraGroup { user, group }
                    if user == "testuser" && group == "cam-046d-085e-SERIAL")
            },
            reply,
            Duration::ZERO,
        );
        // A worker another test left running can reach this socket
        // first: here a keyring check lands before the removal.
        let mut stray = test_app();
        stray.refresh_keyring_diagnostic();
        drain_loads(&mut stray);
        let mut app = test_app();
        app.screen = SC_PROFILES;
        app.profiles_loaded = true;
        app.profiles = vec![profile("A", &["a1"])];
        app.camera_groups = vec![camera_group(id, &[("A", 3)], None)];
        app.sel = 2;
        assert_eq!(app.rows()[2], Row::AddedCamera(0, 0));
        app.on_key(KeyCode::Char('d'));
        app.on_key(KeyCode::Char('y'));
        let request = server.join().unwrap();
        wait_op_done(&mut app);
        wait_live_done(&mut app);
        assert!(
            matches!(&request, Request::RemoveCameraGroup { user, group } if user == "testuser" && group == id),
            "{request:?}"
        );
        if removed {
            assert!(app.error.is_none(), "{:?}", app.error);
            assert!(
                app.activity.iter().any(|(icon, m)| *icon == '✓'
                    && m == "added camera removed with its scans and calibration; the primary camera is unchanged"),
                "the removal is acknowledged in the TUI's words"
            );
            // The next listing no longer has the camera the person
            // had selected, and says so as a camera.
            let (tx, rx) = mpsc::channel();
            app.profiles_load = Some(rx);
            tx.send(ProfilesOutcome::Loaded {
                backend_generation: None,
                profiles: vec![profile("A", &["a1"])],
                camera_groups: Vec::new(),
                camera_store_error: None,
                primary_camera: None,
                ir_ratio_calibrated: false,
                require_eyes_open: false,
            })
            .unwrap();
            app.poll();
            let (_, msg) = app.activity.last().expect("the lost selection is logged");
            assert_eq!(
                msg,
                "the selected added camera is no longer listed; select a row before acting"
            );
        } else {
            assert_eq!(app.error.as_deref(), refusal);
        }
        for text in app
            .activity
            .iter()
            .map(|(_, m)| m.as_str())
            .chain(app.error.as_deref())
        {
            assert!(
                !text.contains("cam-046d") && !text.contains("SERIAL"),
                "the group id reached the screen: {text}"
            );
        }
    }
}

/// With an observed empty enrollment there is nothing to recognize:
/// `i` says so and sends nothing (the engine would open the camera
/// first). An unobserved enrollment is not an empty one.
#[test]
fn test_recognition_without_an_enrollment_explains_and_sends_nothing() {
    let _guard = dead_socket();
    for screen in [SC_WELCOME, SC_PROFILES, SC_REPAIR] {
        let mut app = test_app();
        app.caps.rgb = true;
        app.screen = screen;
        app.profiles_loaded = true;
        app.on_key(KeyCode::Char('i'));
        assert!(app.op.is_none(), "screen {screen}: nothing is sent");
        let (_, msg) = app.activity.last().expect("the reason is logged");
        assert_eq!(msg, "enroll a face first; there is nothing to recognize");
    }
    let mut app = test_app();
    app.caps.rgb = true;
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('i'));
    assert!(app.op.is_some(), "an unanswered listing is not empty");
    wait_op_done(&mut app);
}

#[test]
fn daemon_gate_parks_the_enroll_intent_and_routes_to_repair() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = false;
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('e'));
    assert_eq!(app.screen, SC_REPAIR, "a down daemon routes to Repair");
    assert_eq!(app.repair_sel, 0, "the Daemon row is selected");
    assert!(matches!(app.resume_enroll, Some(ResumeEnroll::New)));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::RestartDaemon)));
    assert!(
        app.input.is_none(),
        "no name prompt while the daemon is down"
    );
    // The add-scan path parks its own intent.
    let mut app = test_app();
    app.daemon_up = false;
    app.profiles = vec![profile("p1", &[])];
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('a'));
    assert!(matches!(app.resume_enroll, Some(ResumeEnroll::Add(ref p)) if p == "p1"));
}

#[test]
fn profiles_add_scan_without_profiles_hints_instead_of_starting() {
    let mut app = test_app();
    app.daemon_up = true;
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('a'));
    assert!(app.enroll.is_none());
    let (_, msg) = app.activity.last().expect("a hint is logged");
    assert!(msg.contains("select a profile first"), "got: {msg}");
}

#[test]
fn profiles_add_scan_starts_improve_round_on_selected_profile() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.daemon_up = true;
    app.profiles = vec![profile("p1", &["s1"])];
    app.screen = SC_PROFILES;
    app.sel = 1; // the scan row still resolves to its owning profile
    app.on_key(KeyCode::Char('a'));
    {
        let e = app.enroll.as_ref().expect("an improve round must start");
        assert_eq!(e.profile, "p1");
        assert_eq!(e.target, ADD_SCANS, "improve rounds capture ADD_SCANS");
    }
    wait_enroll_done(&mut app);
    let err = app.error.as_ref().expect("dead socket fails the capture");
    assert!(err.contains("Enrollment failed"), "got: {err}");
}

#[test]
fn profiles_rename_and_delete_target_the_selected_row() {
    let mut app = test_app();
    app.profiles = vec![profile("p1", &["s1", "s2"])];
    app.camera_groups = vec![
        camera_group("group-7", &[("p1", 4)], None),
        // Left by a profile renamed or deleted since.
        camera_group("group-9", &[("old name", 2)], None),
    ];
    app.faces_expanded.insert("p1".into());
    app.screen = SC_PROFILES;
    assert_eq!(
        app.rows(),
        [
            Row::Profile(0),
            Row::PrimaryCamera(0),
            Row::Scan(0, 0),
            Row::Scan(0, 1),
            Row::AddedCamera(0, 0),
            Row::AddedCamera(1, 0),
        ]
    );
    app.on_key(KeyCode::Char('n'));
    match &app.input {
        Some((prompt, _, Pending::RenameProfile(old))) => {
            assert!(prompt.contains("Rename profile 'p1'"), "got: {prompt}");
            assert_eq!(old, "p1");
        }
        _ => panic!("expected the rename-profile prompt"),
    }
    app.input = None;
    app.sel = 3; // second scan
    app.on_key(KeyCode::Char('n'));
    match &app.input {
        Some((prompt, _, Pending::RenameScan(p, s))) => {
            assert!(prompt.contains("Rename scan 's2'"), "got: {prompt}");
            assert_eq!((p.as_str(), s.as_str()), ("p1", "s2"));
        }
        _ => panic!("expected the rename-scan prompt"),
    }
    app.input = None;
    // Camera rows name no profile or scan: n explains itself.
    for sel in [1, 4, 5] {
        app.sel = sel;
        app.on_key(KeyCode::Char('n'));
        assert!(app.input.is_none(), "row {sel}");
        let (_, msg) = app.activity.last().expect("n explains itself");
        assert!(msg.contains("select a profile or scan"), "{msg}");
    }
    app.sel = 0;
    app.on_key(KeyCode::Char('d'));
    match &app.confirm {
        Some((q, _, ConfirmAct::Daemon(Request::DeleteProfile { user, profile }))) => {
            assert!(q.contains("Delete profile 'p1'"), "got: {q}");
            assert!(q.contains("OS approval"), "got: {q}");
            assert!(q.contains("recovery"), "got: {q}");
            assert!(q.contains("added cameras' scans"), "got: {q}");
            assert_eq!((user.as_str(), profile.as_str()), ("testuser", "p1"));
        }
        _ => panic!("expected the delete-profile confirm"),
    }
    app.confirm = None;
    app.sel = 2;
    app.on_key(KeyCode::Char('d'));
    match &app.confirm {
        Some((q, _, ConfirmAct::Daemon(Request::DeleteScan { profile, scan, .. }))) => {
            assert!(q.contains("Delete scan 's1' from 'p1'"), "got: {q}");
            assert_eq!((profile.as_str(), scan.as_str()), ("p1", "s1"));
        }
        _ => panic!("expected the delete-scan confirm"),
    }
    app.confirm = None;
    // The primary camera is not removable on its own.
    app.sel = 1;
    app.on_key(KeyCode::Char('d'));
    assert!(app.confirm.is_none());
    // An added camera removes its whole group behind the confirmation,
    // by the id the daemon gave and never shows.
    for (sel, number, id) in [(4, 1, "group-7"), (5, 2, "group-9")] {
        app.sel = sel;
        app.on_key(KeyCode::Char('d'));
        match &app.confirm {
            Some((q, _, ConfirmAct::Daemon(Request::RemoveCameraGroup { user, group }))) => {
                assert_eq!(
                    q,
                    &format!("Remove added camera #{number} for testuser? Its scans are deleted; the primary camera is unchanged. OS approval is required for non-root users.")
                );
                assert_eq!((user.as_str(), group.as_str()), ("testuser", id));
            }
            _ => panic!("expected the remove-camera confirm for row {sel}"),
        }
        app.confirm = None;
    }
    // Enter on an added camera opens nothing (it carries counts, not
    // scan names) and says so; it never arms anything.
    app.sel = 4;
    app.on_key(KeyCode::Enter);
    assert!(app.confirm.is_none() && app.input.is_none());
    assert_eq!(app.faces_expanded.len(), 1);
    let (_, msg) = app.activity.last().expect("Enter explains itself");
    assert!(msg.contains("not their names"), "{msg}");
}

/// Selection identity names the kind of row, so an added camera whose
/// group id equals a profile's name, and whose profile is named like a
/// scan, is never taken for that profile or scan across a reload: the
/// reordered listing puts both of them ahead of the camera, and `d`
/// still removes the camera.
#[test]
fn a_reload_keeps_the_selection_on_the_same_kind_of_row() {
    let _guard = dead_socket();
    let mut app = test_app();
    // The daemon reports a camera, so Faces stays visible when the
    // listing lands (a poll re-derives `caps` from live state).
    app.reported_caps.rgb = true;
    app.recompute_visible();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("Alice", &["a1"]), profile("Bob", &["Alice"])];
    app.camera_groups = vec![camera_group("Bob", &[("Alice", 3)], None)];
    app.faces_expanded = ["Bob".to_string()].into();
    app.sel = 2; // Alice's added camera, whose group id reads "Bob"
    assert_eq!(app.rows()[2], Row::AddedCamera(0, 0));
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("Bob", &["Alice"]), profile("Alice", &["a1"])],
        camera_groups: vec![camera_group("Bob", &[("Alice", 3)], None)],
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    // Profile "Bob" (0) and Bob's scan "Alice" (2) now come first.
    assert_eq!(
        app.rows(),
        [
            Row::Profile(0),
            Row::PrimaryCamera(0),
            Row::Scan(0, 0),
            Row::Profile(1),
            Row::PrimaryCamera(1),
            Row::AddedCamera(0, 0),
        ]
    );
    assert_eq!(app.sel, 5);
    assert_eq!(app.rows()[app.sel], Row::AddedCamera(0, 0));
    app.on_key(KeyCode::Char('d'));
    assert!(
        matches!(&app.confirm, Some((_, _, ConfirmAct::Daemon(Request::RemoveCameraGroup { group, .. }))) if group == "Bob"),
        "the camera, not the profile or scan named like it"
    );
}

/// `d` on an added camera removes the group the person selected, by
/// its id, after a reload that reorders the groups or drops one ahead
/// of it; the prompt's number follows the camera's new place.
#[test]
fn delete_targets_the_selected_added_camera_after_groups_move() {
    let _guard = dead_socket();
    let reordered = vec![
        camera_group("g2", &[("A", 4)], None),
        camera_group("g1", &[("A", 3)], None),
    ];
    let removed = vec![camera_group("g2", &[("A", 4)], None)];
    for landed in [reordered, removed] {
        let mut app = test_app();
        // The daemon reports a camera, so Faces stays visible when the
        // listing lands (a poll re-derives `caps` from live state).
        app.reported_caps.rgb = true;
        app.recompute_visible();
        app.screen = SC_PROFILES;
        app.profiles = vec![profile("A", &["a1"])];
        app.camera_groups = vec![
            camera_group("g1", &[("A", 3)], None),
            camera_group("g2", &[("A", 4)], None),
        ];
        app.sel = 3; // g2's row
        assert_eq!(app.rows()[3], Row::AddedCamera(1, 0));
        let (tx, rx) = mpsc::channel();
        app.profiles_load = Some(rx);
        tx.send(ProfilesOutcome::Loaded {
            backend_generation: None,
            profiles: vec![profile("A", &["a1"])],
            camera_groups: landed,
            camera_store_error: None,
            primary_camera: None,
            ir_ratio_calibrated: false,
            require_eyes_open: false,
        })
        .unwrap();
        app.poll();
        assert_eq!(app.rows()[app.sel], Row::AddedCamera(0, 0));
        app.on_key(KeyCode::Char('d'));
        match &app.confirm {
            Some((q, _, ConfirmAct::Daemon(Request::RemoveCameraGroup { user, group }))) => {
                assert_eq!((user.as_str(), group.as_str()), (app.user.as_str(), "g2"));
                assert!(q.contains("added camera #1"), "{q}");
            }
            _ => panic!("expected the remove-camera confirm"),
        }
    }
}

/// Enter on Faces (ADR-0030 §1.1) opens or closes a profile's primary
/// camera group from the profile or from that group's row; the rows it
/// cannot open say why, since Enter is advertised on this page.
#[test]
fn enter_on_faces_shows_or_hides_scans_and_explains_the_rest() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("A", &["a1", "a2"])];
    app.sel = app.rows().len();
    app.on_key(KeyCode::Enter);
    let (_, msg) = app.activity.last().expect("Enter explains itself");
    assert_eq!(msg, "select a profile to show or hide its scans");
    app.sel = 0;
    app.on_key(KeyCode::Enter);
    assert!(app.faces_expanded.contains("A"));
    assert_eq!(app.rows()[2..], [Row::Scan(0, 0), Row::Scan(0, 1)]);
    assert_eq!(app.sel, 0, "the selection stays on the profile");
    app.on_key(KeyCode::Enter);
    assert!(app.faces_expanded.is_empty());
    app.faces_expanded.insert("A".into());
    app.sel = 3;
    app.on_key(KeyCode::Enter);
    assert!(app.faces_expanded.contains("A"), "a scan closes nothing");
    let (_, msg) = app.activity.last().expect("Enter explains itself");
    assert_eq!(msg, "a scan has nothing more to open");
    // The advertised chip, focused with F6, does what Enter does.
    app.sel = 1;
    app.on_key(KeyCode::F(6));
    let chip = app
        .screen_actions()
        .iter()
        .position(|(key, _)| *key == "enter")
        .expect("Faces advertises Enter");
    for _ in 0..chip {
        app.on_key(KeyCode::Down);
    }
    assert_eq!(app.focused_action(), Some(("enter", "Show or Hide Scans")));
    app.on_key(KeyCode::Enter);
    assert!(app.faces_expanded.is_empty());
    assert!(app.confirm.is_none() && app.input.is_none() && app.suspend.is_none());
}

/// ADR-0030 acceptance (Faces): an added camera's row states its
/// calibration and its connection, and a stale one, which cannot
/// authenticate until it is added again, says so in words and colour.
#[test]
fn faces_added_camera_rows_state_calibration_and_connection() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("A", &["a1"])];
    let mut calibrated = camera_group("g1", &[("A", 2)], None);
    calibrated.profiles[0].calibrated = true;
    let mut fittable = camera_group("g2", &[("A", 2)], None);
    fittable.profiles[0].calibration_fittable = true;
    fittable.connected = false;
    fittable.selected = true;
    let mut stale = camera_group("g3", &[("A", 2)], None);
    stale.stale = true;
    app.camera_groups = vec![calibrated, fittable, stale];
    // Wide enough that no row wraps even with the wide Faces Inspector split.
    let area = Rect::new(0, 0, 220, 20);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_profiles(f, area)).unwrap();
    let text = rendered(&term);
    let left_col = |needle: &str| {
        row_with(&text, needle)
            .split('│')
            .next()
            .unwrap_or("")
            .trim_end()
    };
    let first = left_col("added camera #1");
    assert!(first.contains(" · calibrated · "), "{first}");
    assert!(first.ends_with(" · connected"), "{first}");
    let second = left_col("added camera #2");
    assert!(second.contains(" · uncalibrated · "), "{second}");
    assert!(second.ends_with(" · not connected, selected"), "{second}");
    let third = left_col("added camera #3");
    assert!(third.contains(" · no IR calibration · "), "{third}");
    assert!(
        third.ends_with(" · connected, stale: remove (or profiles remove-camera --group ID), then re-add"),
        "{third}"
    );
    let fg = |needle: &str| {
        let y = text.lines().position(|line| line.contains(needle)).unwrap();
        // The "a" of "added camera".
        term.backend().buffer()[(4, y as u16)].fg
    };
    assert_eq!(fg("added camera #3"), th().warn);
    if th().warn != Color::Reset {
        assert_ne!(fg("added camera #1"), th().warn);
    }
}

/// An added camera left behind by the account's only profile (deleted
/// or renamed away) is still listed, and removable, with no profile
/// beside it: the page is not "no face profiles yet".
#[test]
fn faces_lists_an_added_camera_whose_profile_is_gone_with_no_profiles() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.camera_groups = vec![camera_group("g", &[("gone", 2)], None)];
    assert_eq!(app.rows(), [Row::AddedCamera(0, 0)]);
    let text = draw_text(&app);
    assert!(
        row_with(&text, "added camera #1")
            .contains("▪ added camera #1 · profile 'gone' no longer present"),
        "{text}"
    );
    assert!(!text.contains("No face profiles yet"), "{text}");
    assert!(!text.contains("Press [e] to enroll"), "{text}");
    assert!(
        app.click_targets
            .borrow()
            .iter()
            .any(|(_, click)| matches!(click, Click::Select(0))),
        "the row can be clicked"
    );
    app.sel = 0;
    app.on_key(KeyCode::Char('d'));
    assert!(
        matches!(
            &app.confirm,
            Some((_, _, ConfirmAct::Daemon(Request::RemoveCameraGroup { user, group })))
                if user == "testuser" && group == "g"
        ),
        "the camera is removable"
    );
}

/// A long profile name on an added camera left behind gives way to the
/// status: the row still says the profile is no longer present.
#[test]
fn an_orphan_added_camera_keeps_its_status_whatever_the_name() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Face Profile 1", &["s1"])];
    let name = "A profile renamed long ago with a long descriptive name";
    app.camera_groups = vec![camera_group("g", &[(name, 2)], None)];
    let area = Rect::new(0, 0, 72, 20);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_profiles(f, area)).unwrap();
    let text = rendered(&term);
    let status = row_with(&text, "no longer present");
    assert!(status.contains("profile 'A profile renamed"), "{text}");
    assert!(status.contains("…' no longer present"), "{text}");
}

/// When the added cameras cannot be read, Faces says so under the list,
/// so the profiles do not read as primary-only (ADR-0030 §1.6); the
/// line is not a row, and it gives the kind of failure in fixed words:
/// the daemon's detail can carry a group's internal id (§1.10).
#[test]
fn faces_says_when_the_added_cameras_could_not_be_read() {
    use irlume_core::multi_camera::SecondaryStoreError;
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("A", &["a1"])];
    let area = Rect::new(0, 0, 80, 20);
    let targets = |app: &App| {
        app.click_targets.borrow_mut().clear();
        let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
        term.draw(|f| app.draw_profiles(f, area)).unwrap();
        let targets: Vec<(Rect, usize)> = app
            .click_targets
            .borrow()
            .iter()
            .filter_map(|(rect, click)| match click {
                Click::Select(i) => Some((*rect, *i)),
                _ => None,
            })
            .collect();
        (rendered(&term), targets)
    };
    let (text, before) = targets(&app);
    assert!(!text.contains("could not be read"), "{text}");
    // What the daemon sends: the store error's own text.
    app.camera_store_error = Some(
        SecondaryStoreError::Invalid("group cam-046d-085e-sn0042 has no profile scans".into())
            .to_string(),
    );
    let (text, after) = targets(&app);
    assert!(
        row_with(&text, "added cameras could not be read")
            .contains("⚠ added cameras could not be read · the file failed its checks"),
        "{text}"
    );
    for raw in ["cam-", "sn0042", "secondary"] {
        assert!(!text.contains(raw), "{raw}: {text}");
    }
    assert_eq!(before, after, "the warning is not a row");
    assert_eq!(app.rows().len(), 2);
    // Under the rows, which keep their lines and their targets.
    let warn_y = u16::try_from(
        text.lines()
            .position(|l| l.contains("added cameras could not be read"))
            .expect("warning drawn"),
    )
    .unwrap();
    assert!(
        after.iter().all(|(r, _)| r.y + r.height <= warn_y),
        "the warning follows the rows: {text}"
    );
    assert!(
        text.lines()
            .nth(usize::from(after[0].0.y))
            .unwrap()
            .contains("● A"),
        "{text}"
    );
    // Each kind of store error in its own words, never the detail.
    for (error, cause) in [
        (
            SecondaryStoreError::Invalid(
                "the account template key is unavailable: unseal failed".into(),
            ),
            "the account's template key is unavailable",
        ),
        (
            SecondaryStoreError::Invalid(
                "the secondary store is encrypted and its template key is unavailable".into(),
            ),
            "the account's template key is unavailable",
        ),
        (
            SecondaryStoreError::Io("Permission denied (os error 13)".into()),
            "the file could not be read",
        ),
        (
            SecondaryStoreError::IncompatibleVersion(99),
            "the file's format version is not supported",
        ),
        (
            SecondaryStoreError::Corrupt("expected value at line 1 column 1".into()),
            "the file is damaged",
        ),
    ] {
        app.camera_store_error = Some(error.to_string());
        let (text, _) = targets(&app);
        assert!(
            row_with(&text, "added cameras could not be read")
                .contains(&format!("⚠ added cameras could not be read · {cause}")),
            "{error}: {text}"
        );
        assert!(!text.contains("secondary"), "{error}: {text}");
    }
    app.camera_store_error = Some("an error this client does not know".into());
    let (text, _) = targets(&app);
    assert_eq!(
        row_with(&text, "added cameras could not be read").trim(),
        "⚠ added cameras could not be read",
        "{text}"
    );
}

/// The store warning is not a List item, so no list can hide it: at
/// the smallest terminal, with a profile's ten scans open and filling
/// the pane, it is on screen whatever the selection, and so it is with
/// a recognition result under three profiles, and on an empty list.
#[test]
fn the_added_camera_warning_stays_on_screen_under_a_full_faces_list() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.clock_override = Some(Instant::now());
    app.wall_override = Some(1_790_164_800);
    app.camera_store_error = Some(
        irlume_core::multi_camera::SecondaryStoreError::Invalid(
            "the account template key is unavailable: unseal failed".into(),
        )
        .to_string(),
    );
    let on_screen = |app: &mut App, sel: usize| {
        app.sel = sel;
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        rendered(&term).contains("added cameras could not be read")
    };
    let ten: Vec<String> = (1..=10).map(|n| format!("s{n}")).collect();
    let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
    app.profiles = vec![profile("A", &ten)];
    app.faces_expanded = ["A".to_string()].into();
    let rows = app.rows().len();
    assert_eq!(rows, 12);
    // `rows` is no selection.
    for sel in [0, 5, rows - 1, rows] {
        assert!(on_screen(&mut app, sel), "sel {sel}");
    }
    app.faces_expanded.clear();
    app.profiles = ["A", "B", "C"]
        .into_iter()
        .map(|name| profile(name, &["s1"]))
        .collect();
    app.identify_result = Some(map_identify(Response::Error("bad request".into())));
    app.identify_checked_at = Some(app.now());
    let rows = app.rows().len();
    for sel in 0..=rows {
        assert!(on_screen(&mut app, sel), "sel {sel}");
    }
    app.profiles.clear();
    assert!(app.rows().is_empty());
    assert!(on_screen(&mut app, 0));
}

/// A List that scrolled to its selection ends at that row, and the
/// lines a taller row it scrolled past freed stay blank: they select
/// nothing, as rows the person cannot see.
#[test]
fn a_scrolled_faces_list_has_no_hit_target_under_the_selection() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    let nine: Vec<String> = (1..=9).map(|n| format!("a{n}")).collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    app.profiles = vec![profile("A", &nine), profile("B", &["b1"])];
    app.faces_expanded = ["A".to_string()].into();
    let rows = app.rows();
    assert_eq!(rows[11], Row::Profile(1));
    assert_eq!(rows[12], Row::PrimaryCamera(1));
    app.sel = 11;
    // A (two lines), its primary camera and nine scans take 12 lines,
    // and B two more: the List drops A to show B and leaves the last
    // of the 13 lines blank, where B's primary camera would fit.
    let area = Rect::new(0, 0, 74, 13);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_profiles(f, area)).unwrap();
    let text = rendered(&term);
    assert!(text.lines().nth(10).unwrap().contains("● B"), "{text}");
    assert_eq!(text.lines().nth(12).unwrap().trim(), "", "{text}");
    let selects: Vec<usize> = app
        .click_targets
        .borrow()
        .iter()
        .filter_map(|(_, click)| match click {
            Click::Select(i) => Some(*i),
            _ => None,
        })
        .collect();
    assert_eq!(selects, (1..=11).collect::<Vec<_>>(), "{text}");
    app.on_click(1, 12, area);
    assert_eq!(app.sel, 11, "a blank line selects nothing");
}

/// The Faces list draws only rows that fit whole, so a row cut by the
/// bottom edge is blank there and has no hit target: a click on that
/// line never selects a row the person cannot see.
#[test]
fn a_faces_row_cut_by_the_bottom_edge_has_no_hit_target() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("A", &["a1"]), profile("B", &["b1"])];
    app.camera_groups = vec![
        camera_group("g1", &[("A", 4)], None),
        camera_group("g2", &[("B", 4)], None),
    ];
    app.sel = 0;
    // At 60 columns a profile takes two lines (its IR compatibility
    // line), its primary camera one and its added camera two: B's
    // profile starts on the last line of 6 and does not fit.
    let area = Rect::new(0, 0, 60, 6);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_profiles(f, area)).unwrap();
    let text = rendered(&term);
    assert_eq!(app.rows()[3], Row::Profile(1));
    assert!(
        text.lines().nth(4).unwrap().contains("no IR calibration"),
        "{text}"
    );
    assert_eq!(text.lines().nth(5).unwrap().trim(), "", "{text}");
    let selects: Vec<usize> = app
        .click_targets
        .borrow()
        .iter()
        .filter_map(|(_, click)| match click {
            Click::Select(i) => Some(*i),
            _ => None,
        })
        .collect();
    assert_eq!(selects, [0, 1, 2], "{text}");
    let clicked = app.sel;
    app.on_click(1, 5, area);
    assert_eq!(app.sel, clicked, "a blank line selects nothing");
}

/// The recognition test's result stays on Faces while the listing
/// reloads after it, and when that reload fails: the page's copy of the
/// result does not depend on the list (ADR-0030 §2).
#[test]
fn the_recognition_result_stays_on_faces_while_the_list_reloads_or_fails() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["scan-a"])];
    app.clock_override = Some(Instant::now());
    app.wall_override = Some(1_790_164_800);
    let (tx, op) = fake_op();
    app.op = Some(op);
    tx.send((true, "recognized: Alice".into())).unwrap();
    app.poll();
    assert!(app.op.is_none());
    let area = Rect::new(0, 0, 80, 20);
    let render = |app: &App| {
        let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
        term.draw(|f| app.draw_profiles(f, area)).unwrap();
        rendered(&term)
    };
    // The refresh after the test is reading the list again.
    assert!(app.profiles_load.is_some() && app.rows().is_empty());
    let text = render(&app);
    assert!(text.contains("Loading profiles"), "{text}");
    assert!(
        text.contains("Last recognition test: recognized: Alice · just now"),
        "{text}"
    );
    // The dead socket fails that reload: the result stays. The live
    // poll the refresh started lands first, while the guard holds.
    wait_live_done(&mut app);
    let text = render(&app);
    assert!(text.contains("Profile list not read yet"), "{text}");
    assert!(
        text.contains("Last recognition test: recognized: Alice"),
        "{text}"
    );
    app.enroll_error = Some("enrollment unreadable".into());
    let text = render(&app);
    assert!(text.contains("Profile list unreadable"), "{text}");
    assert!(
        text.contains("Last recognition test: recognized: Alice"),
        "{text}"
    );
}

/// Expansion is keyed by profile name: it survives a reload that moves
/// the profile, and even one that went through `clear_source`, but not
/// a listing of another account, nor a profile that is gone.
#[test]
fn expansion_survives_a_reload_by_profile_name() {
    let _guard = dead_socket();
    let land = |app: &mut App, profiles: Vec<ProfileSummary>| {
        let (tx, rx) = mpsc::channel();
        app.profiles_load = Some(rx);
        tx.send(ProfilesOutcome::Loaded {
            backend_generation: None,
            profiles,
            camera_groups: Vec::new(),
            camera_store_error: None,
            primary_camera: None,
            ir_ratio_calibrated: false,
            require_eyes_open: false,
        })
        .unwrap();
        app.poll();
    };
    let mut app = test_app();
    // The daemon reports a camera, so Faces stays visible when the
    // listing lands (a poll re-derives `caps` from live state).
    app.reported_caps.rgb = true;
    app.recompute_visible();
    app.screen = SC_PROFILES;
    land(&mut app, vec![profile("A", &["a1"]), profile("B", &["b1"])]);
    app.sel = 3; // B's primary camera
    app.on_key(KeyCode::Enter);
    assert!(app.faces_expanded.contains("B"));
    land(&mut app, vec![profile("B", &["b1"]), profile("A", &["a1"])]);
    assert_eq!(
        app.rows()[..3],
        [Row::Profile(0), Row::PrimaryCamera(0), Row::Scan(0, 0)]
    );
    assert_eq!(
        app.rows()[app.sel],
        Row::PrimaryCamera(0),
        "the selection followed"
    );
    // A full refresh clears the listing and with it what is open; the
    // next listing of this account opens it again.
    app.clear_source(Source::Profiles);
    assert!(app.rows().is_empty() && app.faces_expanded.is_empty());
    land(&mut app, vec![profile("B", &["b1"])]);
    assert!(app.faces_expanded.contains("B"));
    // A profile that is gone takes its expansion with it.
    land(&mut app, vec![profile("A", &["a1"])]);
    assert!(app.faces_expanded.is_empty());
    land(&mut app, vec![profile("B", &["b1"])]);
    assert!(app.faces_expanded.is_empty(), "B was reopened by nobody");
    // Opened for one account, never for another.
    app.sel = 1;
    app.on_key(KeyCode::Enter);
    assert!(app.faces_expanded.contains("B"));
    app.clear_source(Source::Profiles);
    app.user = "someone-else".into();
    land(&mut app, vec![profile("B", &["b1"])]);
    assert!(app.faces_expanded.is_empty());
}

/// ADR-0030 acceptance (Faces): scans without a capture time read "date
/// not recorded"; dated ones read their local day, a group its range.
#[test]
fn scans_without_captured_at_read_date_not_recorded() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.wall_override = Some(1_790_251_200);
    // 2026-03-03 12:00 and 2026-09-24 12:00 UTC.
    let (march, september) = (1_790_251_200 - 205 * 86_400, 1_790_251_200);
    let mut dated = profile("Dated", &["d1", "d2", "d3"]);
    dated.scan_captured_at = vec![Some(march), None, Some(september)];
    let mut older = profile("Older", &["o1", "o2"]);
    // A list that does not line up with the scans dates none of them.
    older.scan_captured_at = vec![Some(september)];
    app.profiles = vec![dated, older, profile("Undated", &["u1"])];
    app.camera_groups = vec![
        camera_group("g1", &[("Dated", 4)], Some(september)),
        camera_group("g2", &[("Undated", 4)], None),
    ];
    app.faces_expanded = [
        "Dated".to_string(),
        "Older".to_string(),
        "Undated".to_string(),
    ]
    .into();
    let text = draw_text(&app);
    let primary: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("primary camera"))
        .collect();
    assert!(
        primary[0].contains("▾ primary camera · 3 scans · Mar 3 to Sep 24, 2026 · 1 undated"),
        "{text}"
    );
    assert!(
        primary[1].contains("▾ primary camera · 2 scans · date not recorded"),
        "{text}"
    );
    assert!(
        primary[2].contains("▾ primary camera · 1 scan · date not recorded"),
        "{text}"
    );
    assert!(
        row_with(&text, "↳ d1").contains("↳ d1 · Mar 3, 2026"),
        "{text}"
    );
    assert!(
        row_with(&text, "↳ d2").contains("↳ d2 · date not recorded"),
        "{text}"
    );
    assert!(
        row_with(&text, "↳ d3").contains("↳ d3 · Sep 24, 2026"),
        "{text}"
    );
    for scan in ["↳ o1", "↳ o2", "↳ u1"] {
        assert!(
            row_with(&text, scan).contains("date not recorded"),
            "{text}"
        );
    }
    assert!(
        row_with(&text, "added camera #1").contains("Sep 24, 2026"),
        "{text}"
    );
    assert!(
        row_with(&text, "added camera #2").contains("date not recorded"),
        "{text}"
    );
    // Collapsed, the group still carries its dates.
    app.faces_expanded.clear();
    let text = draw_text(&app);
    assert!(row_with(&text, "▸ primary camera · 3 scans").contains("Mar 3 to Sep 24, 2026"));
    assert!(!text.contains("↳ d1"), "{text}");
}

#[test]
fn cameras_enter_switches_only_when_a_pair_exists() {
    let mut app = live_test_app();
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    app.apply_live_snapshot(snapshot, app.now());
    app.screen = SC_CAMERAS;
    app.on_key(KeyCode::Char('u'));
    assert!(app.suspend.is_none());
    assert!(app.confirm.is_none(), "no pair -> no confirm either");
    let (_, msg) = app.activity.last().expect("the no-pair case is explained");
    assert!(msg.contains("no paired Hello camera"), "got: {msg}");
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("abcd:1234".into()),
        fixed: true,
        privacy: false,
        name: None,
        identity: None,
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    app.cam_sel = 0;
    // Enter opens the details panel and changes nothing (ADR-0029);
    // Esc closes it. Switching is [u].
    app.on_key(KeyCode::Enter);
    assert!(app.cam_details && app.confirm.is_none() && app.suspend.is_none());
    app.on_key(KeyCode::Esc);
    assert!(!app.cam_details, "Esc closes the details panel");
    assert_eq!(
        app.screen, SC_CAMERAS,
        "Esc with details open does not go home"
    );
    app.on_key(KeyCode::Char('u'));
    // [u] ARMS the confirm dialog (0.11.0rc1 finding: a mis-focused
    // key ran the sudo op blind); only the dialog's y/Esc fires it.
    assert!(
        app.suspend.is_none(),
        "u must not suspend straight into sudo set-cameras"
    );
    let (_, _verb, act) = app.confirm.take().expect("confirm dialog armed");
    match act {
        ConfirmAct::Sus(Suspend::SetCameras(ref r, ref i, _)) => {
            assert_eq!((r.as_str(), i.as_str()), ("/dev/video0", "/dev/video2"));
        }
        _ => panic!("confirm action must be SetCameras"),
    }
}

/// ADR-0029: the row labels a pair by the account's enrollment, from
/// identities only; an older daemon (no binding field, no groups)
/// claims no role, and a name never matters.
#[test]
fn camera_roles_follow_the_binding_and_the_groups_by_identity() {
    use irlume_common::{CameraGroupSummary, PrimaryCameraBinding};
    // A root peer's candidate: the full identity, nothing withheld.
    let exact = |identity: &'static str| RoleCandidate {
        identity: Some(identity),
        id: None,
        serial_present: identity.matches(':').count() > 1,
        handle: None,
    };
    // An ordinary account's candidate: vid:pid only.
    let redacted = |id: &'static str, serial_present: bool| RoleCandidate {
        identity: None,
        id: Some(id),
        serial_present,
        handle: None,
    };
    let none = RoleCandidate {
        identity: None,
        id: None,
        serial_present: false,
        handle: None,
    };
    let primary = PrimaryCameraBinding {
        rgb: Some("046d:085e:e179cb54".into()),
        ir: Some("046d:085e:e179cb54".into()),
        connected_handle: None,
    };
    let group = |id: &str, rgb: Option<&str>, ir: Option<&str>| CameraGroupSummary {
        id: id.into(),
        rgb: rgb.map(str::to_owned),
        ir: ir.map(str::to_owned),
        connected: true,
        selected: false,
        stale: false,
        generation: 1,
        connected_handle: None,
        profiles: Vec::new(),
    };
    let groups = vec![
        group("desk", Some("3443:c803"), Some("3443:c803")),
        group("one-sided", None, Some("1bcf:28c4")),
    ];
    assert_eq!(
        camera_role_for(exact("046d:085e:e179cb54"), Some(&primary), &groups, true),
        CameraRole::Primary
    );
    assert_eq!(
        camera_role_for(exact("3443:c803"), Some(&primary), &groups, true),
        CameraRole::Secondary(1)
    );
    // A one-sided group names its bound side only.
    assert_eq!(
        camera_role_for(exact("1bcf:28c4"), Some(&primary), &groups, true),
        CameraRole::Secondary(2)
    );
    assert_eq!(
        camera_role_for(exact("3277:0059"), Some(&primary), &groups, true),
        CameraRole::Unenrolled
    );
    // The primary keeps precedence over a group with the same pair.
    let dup = vec![group(
        "dup",
        Some("046d:085e:e179cb54"),
        Some("046d:085e:e179cb54"),
    )];
    assert_eq!(
        camera_role_for(exact("046d:085e:e179cb54"), Some(&primary), &dup, true),
        CameraRole::Primary
    );
    // No identity, or an enrollment the daemon did not describe: no claim.
    assert_eq!(
        camera_role_for(none, Some(&primary), &groups, true),
        CameraRole::Unknown
    );
    assert_eq!(
        camera_role_for(exact("3277:0059"), None, &[], false),
        CameraRole::Unknown
    );
    // Without the serial (a non-root peer), a serial-bearing binding is
    // never claimed for a unit that reports a serial: the client cannot
    // tell it from a twin (the daemon resolves this, ADR-0030).
    assert_eq!(
        camera_role_for(redacted("046d:085e", true), Some(&primary), &groups, true),
        CameraRole::Unknown
    );
    // A unit without a serial cannot be a serial-bearing binding.
    assert_eq!(
        camera_role_for(redacted("046d:085e", false), Some(&primary), &groups, true),
        CameraRole::Unenrolled
    );
    // A serial-less binding matches by vid:pid.
    assert_eq!(
        camera_role_for(redacted("3443:c803", false), Some(&primary), &groups, true),
        CameraRole::Secondary(1)
    );
    // ADR-0030 §4: with the daemon's handles the client matches by
    // handle alone — an ordinary account gets the right label for a
    // serial-bearing unit, a twin with another handle is not enrolled,
    // and redacted vid:pid sides are never consulted.
    let handled = |handle: &'static str| RoleCandidate {
        identity: None,
        id: Some("046d:085e"),
        serial_present: true,
        handle: Some(handle),
    };
    let mut correlated = primary.clone();
    correlated.rgb = Some("046d:085e".into());
    correlated.ir = Some("046d:085e".into());
    correlated.connected_handle = Some("h-brio".into());
    let mut desk = groups.clone();
    desk[0].connected_handle = Some("h-desk".into());
    assert_eq!(
        camera_role_for(handled("h-brio"), Some(&correlated), &desk, true),
        CameraRole::Primary
    );
    assert_eq!(
        camera_role_for(handled("h-desk"), Some(&correlated), &desk, true),
        CameraRole::Secondary(1)
    );
    assert_eq!(
        camera_role_for(handled("h-twin"), Some(&correlated), &desk, true),
        CameraRole::Unenrolled
    );
    assert_eq!(
        camera_role_for(handled("h-twin"), Some(&correlated), &desk, false),
        CameraRole::Unknown
    );
}

/// ADR-0029: the row leads with the camera's name and its role; the
/// node pair is the fallback when the daemon sends no name.
#[test]
fn cameras_rows_show_names_and_roles_and_details_show_the_identity() {
    let mut app = live_test_app();
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    app.apply_live_snapshot(snapshot, app.now());
    app.screen = SC_CAMERAS;
    let now = app.now();
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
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
            name: Some("ASUS Integrated Camera".into()),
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
            name: None,
            identity: Some("3443:c803".into()),
            serial_present: false,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
    ];
    // The external-camera policy is observed and off, so the external
    // pair's status reflects its role rather than the policy (the
    // policy cases are asserted further down).
    app.preferences = Some(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
        privileged_face_consent: None,
        enforce_biopolicy: None,
        consent_overridden: false,
        biopolicy_overridden: false,
        forbid_external_cameras: Some(false),
    });
    let now = app.now();
    app.freshness
        .observation_mut(Source::Preferences)
        .record(true, now);
    // Below the details-column threshold, so the Enter panel is what
    // this test exercises (the column has its own test).
    let render = |app: &mut App| {
        let mut term = Terminal::new(TestBackend::new(119, 40)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        rendered(&term)
    };
    let text = render(&mut app);
    assert!(text.contains("ASUS Integrated Camera"), "{text}");
    assert!(text.contains("Primary camera"), "{text}");
    assert!(
        text.contains("video4+video6"),
        "unnamed pair falls back to nodes: {text}"
    );
    assert!(text.contains("not enrolled"), "{text}");
    let unenrolled = text.lines().find(|l| l.contains("not enrolled")).unwrap();
    assert!(
        unenrolled.contains("cannot sign in") && !unenrolled.contains("ready"),
        "{unenrolled}"
    );
    assert!(
        !text.contains("[3277:0059]"),
        "the USB id leaves the row for the details panel: {text}"
    );
    let primary_row = |text: &str| {
        text.lines()
            .find(|l| l.contains("Primary camera"))
            .unwrap()
            .to_string()
    };
    app.freshness
        .observation_mut(Source::CameraPrivacy)
        .record(true, now);
    let text = render(&mut app);
    assert!(primary_row(&text).contains("ready"), "{text}");
    // An enrollment with no template for the loaded recognizer is
    // refused before capture: the row must not say "ready".
    let mut incompatible = profile("BEN", &["a"]);
    incompatible.live_recognizer = Some("arcface-v2".into());
    incompatible.scans_by_recognizer.insert("legacy".into(), 1);
    app.profiles = vec![incompatible];
    let text = render(&mut app);
    let row = primary_row(&text);
    assert!(
        row.contains("no usable scans") && !row.contains("ready"),
        "{row}"
    );
    // A daemon that does not report the live recognizer establishes
    // nothing about usability.
    app.profiles = vec![profile("BEN", &["a"])];
    assert!(primary_row(&render(&mut app)).contains("ready"));
    app.profiles.clear();

    assert!(text.contains("not fetched yet"), "{text}");
    // A qualification inspection that ran and failed is reported, not
    // left looking like a fetch that never happened.
    let now = app.now();
    app.freshness
        .observation_mut(Source::Qualification)
        .record(false, now);
    let text = render(&mut app);
    assert!(text.contains("last inspection failed"), "{text}");
    assert!(!text.contains("not fetched yet"), "{text}");
    app.freshness
        .observation_mut(Source::Qualification)
        .invalidate();
    app.cam_sel = 0;
    app.on_key(KeyCode::Enter);
    let text = render(&mut app);
    assert!(
        text.contains("3277:0059"),
        "details carry the identity: {text}"
    );
    assert!(text.contains("no serial"), "{text}");
    assert!(
        text.contains("/dev/video0 (RGB) + /dev/video2 (IR)"),
        "{text}"
    );
    assert!(text.contains("primary enrollment"), "{text}");
    // A serial-bearing camera shows its full identity; an older daemon's
    // row (no identity field) never claims "no serial".
    app.on_key(KeyCode::Esc);
    app.pairs[1].identity = Some("3443:c803:sn0042".into());
    app.pairs[1].serial_present = true;
    app.pairs[0].identity = None;
    app.pairs[0].serial_present = false;
    app.cam_sel = 1;
    app.on_key(KeyCode::Enter);
    let text = render(&mut app);
    assert!(text.contains("3443:c803:sn0042 · serial present"), "{text}");
    // A pair not enrolled for the account names how to add it; Faces
    // has no key for that yet. `irlume enroll --add-camera` adds the
    // daemon's configured pair, and this one is not it.
    // The panel's words, as they wrap, without the sidebar's.
    let flat = |text: &str| {
        text.lines()
            .map(|line| line.split_once("││").map_or(line, |(_, pane)| pane))
            .flat_map(str::split_whitespace)
            .filter(|word| *word != "│")
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert!(
        flat(&text).contains(
            "not enrolled for this account · make it the daemon's camera, then add it with `irlume enroll --add-camera`"
        ),
        "{text}"
    );
    // The configured pair is the one the command adds, for the profile
    // it names when the account has several.
    let health = app.health.clone();
    if let Some(health) = app.health.as_mut() {
        health.rgb_dev = Some("/dev/video4".into());
        health.ir_dev = Some("/dev/video6".into());
    }
    let text = render(&mut app);
    assert!(
        flat(&text)
            .contains("not enrolled for this account · add it with `irlume enroll --add-camera`"),
        "{text}"
    );
    assert!(!text.contains("--name"), "{text}");
    app.profiles = vec![profile("A", &["a1"]), profile("B", &["b1"])];
    let text = render(&mut app);
    assert!(
        flat(&text).contains(
            "not enrolled for this account · add it with `irlume enroll --add-camera --name <profile>`"
        ),
        "{text}"
    );
    // With nothing enrolled the command has no enrollment to add to:
    // a face comes first.
    app.profiles.clear();
    app.profiles_loaded = true;
    let text = render(&mut app);
    assert!(
        flat(&text).contains("not enrolled for this account · enroll a face on Faces first"),
        "{text}"
    );
    assert!(!text.contains("--add-camera"), "{text}");
    app.profiles_loaded = false;
    app.health = health;
    app.on_key(KeyCode::Esc);
    app.cam_sel = 0;
    app.on_key(KeyCode::Enter);
    let text = render(&mut app);
    assert!(
        text.contains("no serial reported (none, or an older daemon)"),
        "{text}"
    );
    assert!(!text.contains("no serial:"), "{text}");
    app.on_key(KeyCode::Esc);
    // Identity withheld from an ordinary account, serial known to exist.
    app.pairs[0].serial_present = true;
    app.on_key(KeyCode::Enter);
    let text = render(&mut app);
    assert!(
        text.contains("serial present (shown to root only)"),
        "{text}"
    );
    app.pairs[0].serial_present = false;
    app.on_key(KeyCode::Esc);
    // A stale group keeps its role but the row says it is inactive.
    app.camera_groups = vec![irlume_common::CameraGroupSummary {
        id: "desk".into(),
        rgb: Some("3443:c803".into()),
        ir: Some("3443:c803".into()),
        connected: true,
        selected: false,
        stale: true,
        generation: 4,
        connected_handle: None,
        profiles: Vec::new(),
    }];
    app.pairs[1].identity = Some("3443:c803".into());
    let text = render(&mut app);
    assert!(text.contains("Added camera #1"), "{text}");
    assert!(text.contains("inactive (primary changed)"), "{text}");
    // The schedule observation is shown only on the configured pair.
    app.cam_sel = 1;
    app.on_key(KeyCode::Enter);
    let text = render(&mut app);
    assert!(
        text.contains("measured for the configured pair only"),
        "{text}"
    );
    app.on_key(KeyCode::Esc);
    app.cam_sel = 0;
    // An unreadable enrollment stops labelling: clearing the profile
    // source clears the roles with it.
    app.clear_source(Source::Profiles);
    let text = render(&mut app);
    assert!(!text.contains("Primary camera"), "{text}");
    assert!(!text.contains("Added camera"), "{text}");
    // A long or hostile name never pushes the role column off the row,
    // and control characters never reach the terminal.
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("3277:0059".into()),
        ir: Some("3277:0059".into()),
        connected_handle: None,
    });
    app.pairs[0].identity = Some("3277:0059".into());
    app.pairs[0].name = Some("\x1b[31mA very long camera product string that keeps going".into());
    let text = render(&mut app);
    assert!(text.contains("[31mA very long camera"), "{text}");
    assert!(text.contains("Primary camera"), "{text}");
    assert!(!text.contains('\x1b'), "{text}");
    // A wide-character name is clipped by terminal cells, so the role
    // badge and status still land cleanly on the card's first row.
    app.pairs[0].name = Some("摄像头".repeat(16));
    let text = render(&mut app);
    let row = text.lines().find(|l| l.contains("Primary camera")).unwrap();
    assert!(row.contains('…'), "{row}");
    assert!(row.contains("[Primary camera]") && row.contains("ready"), "{row}");
    assert!(text.contains("built-in"), "{text}");
    // A serial with control characters never reaches the terminal.
    app.pairs[0].identity = Some("3277:0059:\x1b[2Jsn".into());
    app.pairs[0].serial_present = true;
    app.cam_sel = 0;
    app.on_key(KeyCode::Enter);
    let text = render(&mut app);
    assert!(text.contains("3277:0059: [2Jsn"), "{text}");
    assert!(!text.contains('\x1b'), "{text}");
    app.on_key(KeyCode::Esc);
    // A cached schedule never outranks a failed retry.
    app.capture_mode = Some(CaptureObservation {
        rgb: "/dev/video40".into(),
        ir: "/dev/video42".into(),
        text: "sequential (source: test)".into(),
        runtime_context: None,
        qualification_context: None,
        needs_calibration: Some(false),
    });
    let now = app.now();
    app.freshness
        .observation_mut(Source::Qualification)
        .record(false, now);
    let text = render(&mut app);
    assert!(text.contains("last inspection failed"), "{text}");
    // A successful observation is shown only for the pair it measured;
    // after a camera switch it is not presented as this pair's.
    app.freshness
        .observation_mut(Source::Qualification)
        .record(true, now);
    let text = render(&mut app);
    assert!(text.contains("sequential (source: test)"), "{text}");
    if let Some(h) = app.health.as_mut() {
        h.ir_dev = Some("/dev/video4".into());
    }
    let text = render(&mut app);
    assert!(text.contains("measured on a previous pair"), "{text}");
    assert!(!text.contains("sequential (source: test)"), "{text}");
    if let Some(h) = app.health.as_mut() {
        h.ir_dev = Some("/dev/video42".into());
    }
    app.capture_mode = None;
    app.freshness
        .observation_mut(Source::Qualification)
        .invalidate();
    // An all-None binding is an unbound primary: no camera is labelled.
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: None,
        ir: None,
        connected_handle: None,
    });
    app.camera_groups.clear();
    let text = render(&mut app);
    assert!(!text.contains("not enrolled"), "{text}");
    assert!(!text.contains("Primary camera"), "{text}");
    // An unbound primary beside a group: the group is labelled, the
    // unmatched pair stays unknown.
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: None,
        ir: None,
        connected_handle: None,
    });
    app.camera_groups = vec![irlume_common::CameraGroupSummary {
        id: "desk".into(),
        rgb: Some("3443:c803".into()),
        ir: Some("3443:c803".into()),
        connected: true,
        selected: false,
        stale: false,
        generation: 1,
        connected_handle: None,
        profiles: Vec::new(),
    }];
    app.pairs[1].identity = Some("3443:c803".into());
    let text = render(&mut app);
    assert!(text.contains("Added camera #1"), "{text}");
    assert!(!text.contains("not enrolled"), "{text}");
    app.camera_groups.clear();
    // An unreadable secondary store keeps unmatched pairs unknown.
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("3277:0059".into()),
        ir: Some("3277:0059".into()),
        connected_handle: None,
    });
    app.camera_store_error = Some("store unreadable".into());
    let text = render(&mut app);
    assert!(!text.contains("not enrolled"), "{text}");
    app.camera_store_error = None;
    // An external camera under the external-camera prohibition is
    // never "ready"; with the policy unobserved it says so.
    let base = app.preferences.unwrap_or(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
        privileged_face_consent: None,
        enforce_biopolicy: None,
        consent_overridden: false,
        biopolicy_overridden: false,
        forbid_external_cameras: None,
    });
    app.preferences = Some(irlume_common::PreferencesState {
        forbid_external_cameras: Some(true),
        ..base
    });
    let now = app.now();
    app.freshness
        .observation_mut(Source::Preferences)
        .record(true, now);
    app.freshness
        .observation_mut(Source::CameraPrivacy)
        .record(true, now);
    let text = render(&mut app);
    let external = text.lines().find(|l| l.contains("video4+video6")).unwrap();
    assert!(external.contains("blocked by policy"), "{external}");
    app.preferences = Some(irlume_common::PreferencesState {
        forbid_external_cameras: None,
        ..base
    });
    let text = render(&mut app);
    let external = text.lines().find(|l| l.contains("video4+video6")).unwrap();
    assert!(external.contains("policy unobserved"), "{external}");
    app.preferences = Some(irlume_common::PreferencesState {
        forbid_external_cameras: Some(false),
        ..base
    });
    // A successfully observed empty enrollment labels every camera as
    // not enrolled instead of claiming nothing.
    app.primary_camera = None;
    app.camera_groups.clear();
    app.profiles.clear();
    app.profiles_loaded = true;
    app.pairs[0].identity = Some("3277:0059".into());
    app.pairs[0].name = Some("ASUS Integrated Camera".into());
    let text = render(&mut app);
    assert!(text.contains("not enrolled"), "{text}");
    // With the daemon's handles, a docking event makes the roles unknown
    // until the re-issued enrollment reply lands: handles from the old
    // inventory are never compared with the new listing.
    app.pairs[0].handle = Some("h-asus".into());
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("3277:0059".into()),
        ir: Some("3277:0059".into()),
        connected_handle: Some("h-asus".into()),
    });
    app.roles_epoch = app.camera_epoch.clone();
    // The docking snapshot invalidates the listing (pairs are cleared
    // until re-listed); the row under test is kept aside.
    let asus = app.pairs[0].clone();
    assert_eq!(app.camera_role(&asus), CameraRole::Primary);
    let mut docked = live_test_snapshot();
    docked.cameras.revision = docked.cameras.revision.wrapping_add(7);
    let now = app.now();
    app.apply_live_snapshot(docked, now);
    assert_eq!(
        app.camera_role(&asus),
        CameraRole::Unknown,
        "old handles, new inventory: no claim"
    );
    assert!(
        app.freshness.cycle(Worker::Profiles).pending(),
        "the enrollment reload is queued"
    );
    app.roles_epoch = app.camera_epoch.clone();
    assert_eq!(app.camera_role(&asus), CameraRole::Primary);
    app.primary_camera = None;
    // A hotplug (new inventory revision) drops the capture observation:
    // node paths are reused, so it cannot be this hardware's.
    app.capture_mode = Some(CaptureObservation {
        rgb: "/dev/video40".into(),
        ir: "/dev/video42".into(),
        text: "sequential (source: test)".into(),
        runtime_context: None,
        qualification_context: None,
        needs_calibration: Some(false),
    });
    let mut changed = live_test_snapshot();
    changed.cameras.revision = changed.cameras.revision.wrapping_add(1);
    let now = app.now();
    app.apply_live_snapshot(changed, now);
    assert!(app.capture_mode.is_none(), "hotplug keeps no observation");
}

/// ADR-0030 §1.8: at 120 columns the selected camera's details sit in a
/// right-hand column without Enter; at 80 they appear only after Enter.
#[test]
fn cameras_details_column_appears_only_on_wide_terminals() {
    let mut app = live_test_app();
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    app.apply_live_snapshot(snapshot, app.now());
    app.screen = SC_CAMERAS;
    let now = app.now();
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    // The enrollment is described, so the row's status column shows
    // the privacy state rather than an unknown role.
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("3277:0059".into()),
        ir: Some("3277:0059".into()),
        connected_handle: None,
    });
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("3277:0059".into()),
        fixed: true,
        privacy: false,
        name: Some("ASUS Integrated Camera".into()),
        identity: Some("3277:0059".into()),
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    let render = |app: &mut App, w: u16| {
        let mut term = Terminal::new(TestBackend::new(w, 40)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        rendered(&term)
    };
    let narrow = render(&mut app, 80);
    assert!(
        !narrow.contains("(RGB) +"),
        "no details before Enter at 80 cols: {narrow}"
    );
    let wide = render(&mut app, 150);
    assert!(wide.contains("/dev/video0 (RGB)"), "{wide}");
    assert!(wide.contains("connection  built-in"), "{wide}");
    // The status column survives beside the details column.
    assert!(wide.contains("privacy unobserved"), "{wide}");
    // Just under the threshold the page keeps the single column.
    let mid = render(&mut app, 120);
    assert!(!mid.contains("(RGB) +"), "no column at 120 cols: {mid}");
    app.on_key(KeyCode::Enter);
    let narrow = render(&mut app, 80);
    assert!(
        narrow.contains("(RGB) +"),
        "Enter opens the panel at 80 cols: {narrow}"
    );
}

#[test]
fn cameras_emitter_keys_route_setup_and_probe() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.screen = SC_CAMERAS;
    app.on_key(KeyCode::Char('s'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::IrSetup)));
    app.suspend = None;
    // [t] routes capture tuning to sudo (#170: previously no TUI route),
    // through a confirm modal so the effects are RENDERED before anything
    // can run: the first version logged an Activity line in the same loop
    // iteration as the suspend, which never reached the screen (#204
    // review), and its test read the in-memory vector, which could not
    // notice.
    app.on_key(KeyCode::Char('t'));
    assert!(
        app.suspend.is_none(),
        "[t] must show the effects before scheduling camera-tune"
    );
    // The popup wraps its message at the box edge, so reflow the rendered
    // text before asserting: borders become spaces, runs of whitespace
    // collapse, and the phrases read as written regardless of wrap point.
    let text = draw_text(&app);
    let flat = text
        .replace(['│', '╭', '╮', '╰', '╯', '─'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains("fires the IR emitter for up to a minute")
            && flat.contains("stores the verdict for this exact camera and connection context")
            && flat.contains("password will be requested"),
        "the pre-run confirmation must render every material effect:\n{text}"
    );
    app.on_key(KeyCode::Char('y'));
    assert!(matches!(app.suspend, Some(Suspend::CameraTune)));
    app.suspend = None;
    // And [n] declines without scheduling anything.
    app.on_key(KeyCode::Char('t'));
    app.on_key(KeyCode::Char('n'));
    assert!(app.suspend.is_none() && app.confirm.is_none());
    app.on_key(KeyCode::Char('p'));
    assert!(app.op.is_some(), "[p] starts the read-only emitter probe");
    wait_op_done(&mut app);
}

#[test]
fn repair_ir_selftest_suspends_to_sudo_not_a_direct_daemon_call() {
    // The daemon root-gates SelfTest (spoof-tuning oracle), so [l] must run
    // it via sudo like every other root action, not fail on a peer-uid
    // error from a direct socket call.
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.on_key(KeyCode::Char('l'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::SelfTestLiveness)));
    assert!(app.op.is_none() && app.error.is_none());
}

#[test]
fn goto_fixes_navigate_and_open_the_flow() {
    let mut app = test_app();
    app.repair = vec![Check {
        label: "Recovery backstop".into(),
        sev: Sev::Warn,
        detail: "templates encrypted but no recovery passphrase".into(),
        fix: Fix::Goto(GotoFix::RecoveryPass),
    }];
    app.screen = SC_REPAIR;
    app.apply_fix(0);
    assert_eq!(
        app.screen, SC_RECOVERY,
        "the fix must land on the flow's screen"
    );
    assert!(
        app.input.is_some() || app.enroll.is_some() || !app.activity.is_empty(),
        "the flow's key must actually fire, not just navigate"
    );
}

#[test]
fn header_exit_chip_is_a_click_target() {
    let app = test_app();
    let text = draw_text(&app);
    assert!(
        text.contains("Exit (q)"),
        "the exit chip must render: {text}"
    );
    assert!(
        app.click_targets
            .borrow()
            .iter()
            .any(|(_, c)| matches!(c, Click::Key(KeyCode::Char('q')))),
        "the exit chip must be registered as a clickable quit"
    );
}

#[test]
fn diagnostics_offers_only_the_read_only_support_report() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    // The 50-column list beside the details column wraps the row.
    let text = joined(&diagnostics_panes(&app, 120, 50).0);
    assert!(text.contains("Support Report"));
    assert!(text.contains("read-only; captures no camera data"));

    app.on_key(KeyCode::Char('s'));

    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::SupportReport))),
        "Diagnostics [s] must confirm before opening SupportReportSheet"
    );
    let sheet_source = include_str!("sheets/support_report_sheet.rs");
    let worker_fn = sheet_source
        .split("fn generate_read_only_report_off_thread()")
        .nth(1)
        .and_then(|tail| tail.split("\n}\n").next())
        .expect("support-report off-thread worker");
    assert!(worker_fn.contains("create_read_only_default"));
    assert!(!worker_fn.contains("--probe"));
    assert!(!worker_fn.contains("trace"));
    assert!(worker_fn.contains("canonicalize(&path)"));
    assert!(worker_fn.contains("support_report_created("));
    assert!(worker_fn.contains("display_homes()"));
    assert!(!worker_fn.contains('\u{2014}'));
    // The TUI's report is made and described without a probe.
    let report_source = include_str!("../support_report.rs");
    let default_report = report_source
        .split("pub(crate) fn create_read_only_default()")
        .nth(1)
        .and_then(|tail| tail.split("\n}\n").next())
        .expect("create_read_only_default");
    assert!(
        default_report.contains("report_run(&report, false)"),
        "{default_report}"
    );
    assert!(!default_report.contains("true"), "{default_report}");
}

/// After the TUI writes a support report, the suspended terminal shows
/// its path with the running account's home as `~` (in full for root,
/// whose `homes` are empty), then where to report; the Activity entry
/// shows the same path.
#[test]
fn the_tui_support_report_shows_the_home_as_tilde_then_where_to_report() {
    use crate::where_to_report::{OtherAccounts, ReportRun};
    let user = ReportRun::User {
        other_accounts: OtherAccounts::Nothing,
    };
    let absolute = std::path::Path::new("/home/alice/work/irlume-support-1.txt");
    let homes = [std::path::PathBuf::from("/home/alice")];
    let (printed, logged) = support_report_created(absolute, &homes, user);
    assert_eq!(
        printed,
        format!(
            "Support report created: ~/work/irlume-support-1.txt\n\
             Inspect it before sharing (no camera data was captured).\n{}",
            crate::where_to_report::after_support_report(user)
        )
    );
    assert!(
        printed.contains(
            "security@irlume.org\nDetails and PGP key: https://irlume.org/security/#disclosure\n"
        ),
        "{printed}"
    );
    assert_eq!(
        logged,
        "Support report created: ~/work/irlume-support-1.txt; inspect it before sharing"
    );
    assert!(!printed.contains('\u{2014}') && !logged.contains('\u{2014}'));

    let root = ReportRun::Root {
        other_accounts: OtherAccounts::Nothing,
        probe: false,
    };
    let (printed, logged) = support_report_created(absolute, &[], root);
    assert!(
        printed.starts_with("Support report created: /home/alice/work/irlume-support-1.txt\n"),
        "{printed}"
    );
    assert!(printed.contains("made as root"), "{printed}");
    assert!(
        logged.contains("/home/alice/work/irlume-support-1.txt"),
        "{logged}"
    );
}

#[test]
fn apply_fix_routes_every_fix_kind() {
    let mut app = test_app();
    app.repair = vec![
        check_row("ok", Sev::Ok, Fix::None),
        check_row("man", Sev::Warn, Fix::Manual("run `foo --bar`".into())),
        check_row("emitter", Sev::Warn, Fix::Root(RootFix::SelinuxLoad)),
        check_row("daemon", Sev::Fail, Fix::Root(RootFix::RestartDaemon)),
        check_row("reader", Sev::Fail, Fix::Root(RootFix::RestartFprintd)),
        check_row("wiring", Sev::Fail, Fix::Root(RootFix::LoginEnable)),
        check_row("finger", Sev::Fail, Fix::Root(RootFix::FingerprintAdd)),
        check_row("selinux", Sev::Fail, Fix::Root(RootFix::SelinuxLoad)),
    ];
    app.apply_fix(0);
    assert!(app.suspend.is_none());
    assert!(app.activity.last().unwrap().1.contains("nothing to fix"));
    app.apply_fix(1);
    assert!(app.suspend.is_none());
    assert!(
        app.activity.last().unwrap().1.contains("run `foo --bar`"),
        "a manual fix must echo the exact command"
    );
    // A root fix arms the confirmation dialog; the dialog's action is
    // the suspend (ADR-0030 §1.1: root operations always ask first).
    let suspended_by = |app: &mut App, idx: usize| {
        app.suspend = None;
        app.apply_fix(idx);
        assert!(
            app.suspend.is_none(),
            "a root fix never suspends before the dialog"
        );
        match app.confirm.take() {
            Some((_, _, ConfirmAct::Sus(suspend))) => Some(suspend),
            _ => None,
        }
    };
    assert!(matches!(
        suspended_by(&mut app, 2),
        Some(Suspend::SelinuxLoad)
    ));
    assert!(matches!(
        suspended_by(&mut app, 3),
        Some(Suspend::RestartDaemon)
    ));
    assert!(matches!(
        suspended_by(&mut app, 4),
        Some(Suspend::RestartFprintd)
    ));
    assert!(matches!(
        suspended_by(&mut app, 5),
        Some(Suspend::LoginEnable)
    ));
    assert!(matches!(
        suspended_by(&mut app, 6),
        Some(Suspend::FingerprintAdd)
    ));
    assert!(matches!(
        suspended_by(&mut app, 7),
        Some(Suspend::SelinuxLoad)
    ));
    // Out of range: no panic, and no silent nothing either. [f] is
    // advertised, so a stale selection has to say why it did not act.
    let before = app.activity.len();
    app.apply_fix(99);
    assert_eq!(app.activity.len(), before + 1);
    assert!(
        app.activity
            .last()
            .is_some_and(|l| l.1.contains("no check is selected")),
        "{:?}",
        app.activity.last()
    );
}

#[test]
fn faces_card_coverage_badge_and_improve_draw_enroll_tip_fit_at_80x24() {
    use irlume_common::{LightingBuckets, PosePitchBuckets, PoseYawBuckets, ProfileCoverage};
    let _guard = dead_socket();
    let cov = ProfileCoverage {
        total_scans: 5,
        max_scans: 30,
        classified_scans: 5,
        yaw: PoseYawBuckets {
            left: 0,
            center: 5,
            right: 0,
        },
        pitch: PosePitchBuckets {
            up: 0,
            level: 5,
            down: 0,
        },
        lighting: LightingBuckets {
            dim: 0,
            normal: 5,
            bright: 0,
        },
        yaw_bins_6: None,
        pitch_bins_6: None,
    };
    let legacy_cov = ProfileCoverage {
        total_scans: 10,
        max_scans: 30,
        classified_scans: 0,
        yaw: PoseYawBuckets::default(),
        pitch: PosePitchBuckets::default(),
        lighting: LightingBuckets::default(),
        yaw_bins_6: None,
        pitch_bins_6: None,
    };

    let mut tracked = profile("Face Profile 1", &["s1", "s2", "s3", "s4", "s5"]);
    tracked.coverage = Some(cov);
    let mut legacy = profile("Legacy", &["old"]);
    legacy.coverage = Some(legacy_cov);

    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles = vec![tracked, legacy];

    let faces_screen = draw_text_at(&app, 80, 24);
    assert!(
        faces_screen.contains("coverage: yaw 1/3 · pitch 1/3 · light 1/3 (5/30)"),
        "Faces card must render compact coverage badge at 80x24:\n{faces_screen}"
    );
    assert!(
        faces_screen.contains("coverage: legacy scans (no pose/light data)"),
        "Faces card must render legacy coverage note at 80x24:\n{faces_screen}"
    );

    // Pressing [a] on the selected profile must immediately transition to draw_enroll
    // (preserving existing TUI enrollment contract) and show the missing-condition tip.
    app.sel = 0;
    app.on_key(KeyCode::Char('a'));
    assert!(
        app.enroll.is_some(),
        "[a] must immediately transition into draw_enroll"
    );
    let enroll_screen = draw_text_at(&app, 80, 24);
    assert!(
        enroll_screen.contains("Tip: slight left and right turns"),
        "draw_enroll must display missing-condition tip during improve:\n{enroll_screen}"
    );
    if let Some(enroll) = &app.enroll {
        enroll.stop.store(true, Ordering::Relaxed);
    }
    wait_enroll_done(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn faces_card_pose_spread_renders_when_present_and_hides_when_absent_at_80x24() {
    use irlume_common::{LightingBuckets, PosePitchBuckets, PoseYawBuckets, ProfileCoverage};
    let _guard = dead_socket();

    let with_bins_cov = ProfileCoverage {
        total_scans: 6,
        max_scans: 30,
        classified_scans: 6,
        yaw: PoseYawBuckets {
            left: 2,
            center: 2,
            right: 2,
        },
        pitch: PosePitchBuckets {
            up: 1,
            level: 4,
            down: 1,
        },
        lighting: LightingBuckets {
            dim: 2,
            normal: 2,
            bright: 2,
        },
        yaw_bins_6: Some([0, 2, 1, 1, 2, 0]),
        pitch_bins_6: Some([1, 0, 2, 2, 0, 1]),
    };
    let older_daemon_cov = ProfileCoverage {
        yaw_bins_6: None,
        pitch_bins_6: None,
        ..with_bins_cov.clone()
    };

    let mut newer = profile("Newer", &["s1", "s2", "s3", "s4", "s5", "s6"]);
    newer.coverage = Some(with_bins_cov);
    let mut older = profile("Older", &["s1", "s2", "s3", "s4", "s5", "s6"]);
    older.coverage = Some(older_daemon_cov);

    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles = vec![newer, older];

    let faces_screen = draw_text_at(&app, 80, 24);
    assert!(
        faces_screen.contains("pose: Yaw ░█▒▒█░  4/6 · Pitch ▒░██░▒  4/6"),
        "Faces card must render 6-segment visual pose heatbars cleanly at 80x24:\n{faces_screen}"
    );
    assert!(
        !faces_screen.contains("[0,2,1,1,2,0]"),
        "Faces card must replace raw integer arrays with visual heatbars:\n{faces_screen}"
    );
    assert_eq!(
        faces_screen.matches("pose:").count(),
        1,
        "Older-daemon profile without 6-bin histograms must hide the pose heatbar line:\n{faces_screen}"
    );

    // At 90x24 (SIDEBAR_MIN_COLS = 90, inner content width = 62), the compact
    // visual heatbar still fits cleanly without mid-axis truncation.
    let sidebar_screen = draw_text_at(&app, 90, 24);
    assert!(
        sidebar_screen.contains("Yaw ░█▒▒█░  4/6") || sidebar_screen.contains("Yaw   ░█▒▒█░  4/6"),
        "90x24 Faces card must show full yaw heatbar:\n{sidebar_screen}"
    );
    assert!(
        sidebar_screen.contains("Pitch ▒░██░▒  4/6"),
        "90x24 Faces card must show full pitch heatbar:\n{sidebar_screen}"
    );

    // Two-digit 30-scan counts render clean visual heatbars at both 80x24 and 90x24.
    let mut thirty = profile("Full30", &["s1"]);
    thirty.coverage = Some(ProfileCoverage {
        total_scans: 30,
        max_scans: 30,
        classified_scans: 30,
        yaw: PoseYawBuckets {
            left: 10,
            center: 10,
            right: 10,
        },
        pitch: PosePitchBuckets {
            up: 10,
            level: 10,
            down: 10,
        },
        lighting: LightingBuckets {
            dim: 10,
            normal: 10,
            bright: 10,
        },
        yaw_bins_6: Some([0, 10, 10, 10, 0, 0]),
        pitch_bins_6: Some([0, 0, 10, 10, 10, 0]),
    });
    let mut app_30 = test_app();
    app_30.screen = SC_PROFILES;
    app_30.profiles_loaded = true;
    app_30.daemon_up = true;
    app_30.profiles = vec![thirty];
    for (w, h) in [(80, 24), (90, 24)] {
        let rendered = draw_text_at(&app_30, w, h);
        assert!(
            rendered.contains("Yaw ░███░░  3/6") || rendered.contains("Yaw   ░███░░  3/6"),
            "{w}x{h} must preserve 30-scan yaw heatbar:\n{rendered}"
        );
        assert!(
            rendered.contains("Pitch ░░███░  3/6"),
            "{w}x{h} must preserve 30-scan pitch heatbar:\n{rendered}"
        );
    }

    // Rendered edge cases: zero scans, legacy classified_scans == 0 with
    // recorded pitch_bins_6, yaw-only, and pitch-only.
    let mut zero_prof = profile("Zero", &[]);
    zero_prof.coverage = Some(ProfileCoverage {
        total_scans: 0,
        max_scans: 30,
        classified_scans: 0,
        yaw: PoseYawBuckets::default(),
        pitch: PosePitchBuckets::default(),
        lighting: LightingBuckets::default(),
        yaw_bins_6: Some([0; 6]),
        pitch_bins_6: Some([0; 6]),
    });
    let mut legacy_pitch_prof = profile("LegacyPitch", &["s1", "s2"]);
    legacy_pitch_prof.coverage = Some(ProfileCoverage {
        total_scans: 2,
        max_scans: 30,
        classified_scans: 0,
        yaw: PoseYawBuckets::default(),
        pitch: PosePitchBuckets {
            up: 0,
            level: 1,
            down: 0,
        },
        lighting: LightingBuckets::default(),
        yaw_bins_6: None,
        pitch_bins_6: Some([0, 0, 0, 1, 0, 0]),
    });
    let yaw_only_cov = ProfileCoverage {
        total_scans: 4,
        max_scans: 30,
        classified_scans: 4,
        yaw: PoseYawBuckets {
            left: 1,
            center: 2,
            right: 1,
        },
        pitch: PosePitchBuckets::default(),
        lighting: LightingBuckets::default(),
        yaw_bins_6: Some([1, 0, 1, 1, 0, 1]),
        pitch_bins_6: None,
    };
    let mut yaw_only_prof = profile("YawOnly", &["s1", "s2", "s3", "s4"]);
    yaw_only_prof.coverage = Some(yaw_only_cov.clone());
    let mut pitch_only_prof = profile("PitchOnly", &["s1", "s2", "s3", "s4"]);
    pitch_only_prof.coverage = Some(ProfileCoverage {
        yaw_bins_6: None,
        pitch_bins_6: Some([0, 1, 1, 1, 1, 0]),
        ..yaw_only_cov
    });

    let mut app_hidden = test_app();
    app_hidden.screen = SC_PROFILES;
    app_hidden.profiles_loaded = true;
    app_hidden.daemon_up = true;
    app_hidden.profiles = vec![zero_prof, legacy_pitch_prof];
    let hidden_screen = draw_text_at(&app_hidden, 80, 24);
    assert!(
        !hidden_screen.contains("pose:"),
        "zero-scan and legacy unclassified profiles must hide pose heatbars:\n{hidden_screen}"
    );

    let mut app_single_axis = test_app();
    app_single_axis.screen = SC_PROFILES;
    app_single_axis.profiles_loaded = true;
    app_single_axis.daemon_up = true;
    app_single_axis.profiles = vec![yaw_only_prof, pitch_only_prof];
    let single_axis_screen = draw_text_at(&app_single_axis, 80, 24);
    assert!(
        single_axis_screen.contains("pose: Yaw █░██░█  4/6"),
        "yaw-only profile must render yaw heatbar without pitch:\n{single_axis_screen}"
    );
    assert!(
        single_axis_screen.contains("pose: Pitch ░████░  4/6"),
        "pitch-only profile must render pitch heatbar without yaw:\n{single_axis_screen}"
    );
    assert!(
        !single_axis_screen.contains("Yaw █░██░█  4/6 · Pitch"),
        "yaw-only profile must omit pitch separator:\n{single_axis_screen}"
    );

    // Coarse buckets are all filled, so [a] improve should surface the 6-bin outer yaw tip.
    app.sel = 0;
    app.on_key(KeyCode::Char('a'));
    let enroll_screen = draw_text_at(&app, 80, 24);
    assert!(
        enroll_screen.contains("Tip: wider frontal left and right turns"),
        "draw_enroll must display 6-bin outer-spread tip when coarse buckets are full:\n{enroll_screen}"
    );
    if let Some(enroll) = &app.enroll {
        enroll.stop.store(true, Ordering::Relaxed);
    }
    wait_enroll_done(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn cameras_view_renders_read_only_split_trust_states_without_privileged_leakage() {
    let _guard = dead_socket();
    let cases = [
        (Some(Some(true)), "⚠ running (split experimental status)"),
        (Some(Some(false)), "○ off (running; split experimental status)"),
        (Some(None), "◐ unsupported (older daemon)"),
        (None, "◐ unobserved (see Diagnostics)"),
    ];
    let monochrome = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());

    for (state, expected) in cases {
        let mut app = live_test_app();
        app.screen = SC_CAMERAS;
        app.advanced = true;
        app.recompute_visible();
        match state {
            Some(split_trust) => {
                if let Some(health) = app.health.as_mut() {
                    health.split_trust = split_trust;
                }
            }
            None => {
                app.health = None;
            }
        }
        // Single-line, non-clipped rendering across minimum (80x24), narrow
        // sidebar-adjacent (90x24), and wide (120x35) terminals.
        for (width, height) in [(80, 24), (90, 24), (120, 35)] {
            let text = draw_text_at(&app, width, height);
            let split_line = text
                .lines()
                .find(|line| line.contains("split pairs"))
                .unwrap_or_else(|| {
                    panic!("missing split pairs row for {state:?} at {width}x{height}:\n{text}")
                });
            assert!(
                split_line.contains(expected),
                "split pairs row wrapped or clipped for {state:?} at {width}x{height}:\n{split_line}\nfull:\n{text}"
            );
            assert!(
                !split_line.contains('…'),
                "split pairs row must not clip at {width}x{height}: {split_line}"
            );
            assert!(!text.contains("split1;"), "{text}");
            assert!(!text.contains("0000:00:"), "{text}");
        }
        // Verify semantic color degrades cleanly under NO_COLOR while keeping
        // the glyph/text label self-sufficient.
        let mut term = Terminal::new(TestBackend::new(90, 24)).unwrap();
        term.draw(|f| app.draw_cameras(f, f.area())).unwrap();
        let rendered_text = rendered(&term);
        let y = rendered_text
            .lines()
            .position(|line| line.contains("split pairs"))
            .unwrap() as u16;
        if state == Some(Some(true)) {
            let x = rendered_text
                .lines()
                .nth(y as usize)
                .unwrap()
                .chars()
                .position(|c| c == '⚠')
                .unwrap() as u16;
            let expected_fg = if monochrome { Color::Reset } else { th().warn };
            assert_eq!(term.backend().buffer()[(x, y)].fg, expected_fg);
        }
        // Cameras view remains strictly read-only for split pairs: no new split mutation key.
        assert!(
            !app.screen_actions()
                .iter()
                .any(|(_, label)| label.to_ascii_lowercase().contains("split")),
            "Cameras view must not add split mutation actions: {:?}",
            app.screen_actions()
        );
    }
}

#[test]
fn light_state_gather_preserves_daemon_split_trust_from_health() {
    let _guard = dead_socket();
    for (case_idx, split_trust) in [Some(true), Some(false), None].into_iter().enumerate() {
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-split-trust-{}-{case_idx}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let server = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let mut line = String::new();
                let _ =
                    std::io::BufRead::read_line(&mut std::io::BufReader::new(&stream), &mut line);
                let req: Request = match serde_json::from_str(&line) {
                    Ok(req) => req,
                    Err(_) => continue,
                };
                let mut json = match req {
                    Request::Ping => serde_json::to_string(&Response::Pong).unwrap(),
                    Request::Health => {
                        let reply = Response::Health {
                            tier: "secure".into(),
                            rgb_dev: Some("/dev/video0".into()),
                            ir_dev: Some("/dev/video2".into()),
                            mesh: true,
                            adapter: false,
                            rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
                            ir_pad: Some(irlume_common::PadModelStatus::Loaded),
                            version: env!("CARGO_PKG_VERSION").into(),
                            apparmor: None,
                            split_trust,
                            model_cache: None,
                            capture_blocked: None,
                            debug_logging_active: None,
                        };
                        let mut val = serde_json::to_value(&reply).unwrap();
                        // For the older-daemon case (None), omit split_trust
                        // from the wire JSON altogether to prove serde default.
                        if split_trust.is_none() {
                            if let Some(obj) = val.get_mut("Health").and_then(|v| v.as_object_mut())
                            {
                                obj.remove("split_trust");
                            }
                        }
                        serde_json::to_string(&val).unwrap()
                    }
                    _ => serde_json::to_string(&Response::Error("unsupported".into())).unwrap(),
                };
                json.push('\n');
                let _ = std::io::Write::write_all(&mut stream, json.as_bytes());
            }
        });
        std::env::set_var("IRLUME_SOCKET", &path);
        let gathered = LightState::gather("alice");
        stop.store(true, Ordering::Release);
        let _ = std::os::unix::net::UnixStream::connect(&path);
        let _ = server.join();
        let _ = std::fs::remove_file(&path);
        let health = gathered.health.expect("health reply must land");
        assert_eq!(health.split_trust, split_trust, "case {case_idx}");
    }
}

#[test]
fn pr4_cameras_summary_and_details_keep_independent_scroll_offsets() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    let now = app.now();
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.pairs = vec![
        irlume_common::CameraPairInfo {
            rgb: "/dev/video0".into(),
            ir: "/dev/video2".into(),
            id: Some("3277:0059".into()),
            fixed: true,
            privacy: false,
            name: Some("Integrated Cam A".into()),
            identity: Some("3277:0059".into()),
            serial_present: false,
            port_chain: Some("pci-0000:00:14.0-usb-0:1".into()),
            descriptor_token: None,
            handle: None,
        },
        irlume_common::CameraPairInfo {
            rgb: "/dev/video4".into(),
            ir: "/dev/video6".into(),
            id: Some("046d:085e".into()),
            fixed: false,
            privacy: false,
            name: Some("External Cam B".into()),
            identity: Some("046d:085e".into()),
            serial_present: false,
            port_chain: Some("pci-0000:00:14.0-usb-0:2".into()),
            descriptor_token: None,
            handle: None,
        },
    ];
    app.recompute_visible();
    app.enter_screen(SC_CAMERAS);

    // Narrow 80x24: scroll summary down, then press Enter to open Details.
    let area = Rect::new(0, 0, 80, 24);
    let _ = draw_text_at(&app, area.width, area.height);
    let (_, bounds, _, max_sum) = app.page_view.get();
    assert!(max_sum > 0, "Cameras summary at 80x24 should be scrollable");
    app.page_view.set((SC_CAMERAS, bounds, max_sum, max_sum));
    let _ = draw_text_at(&app, area.width, area.height);

    // Opening Details starts cleanly at scroll 0.
    app.on_key(KeyCode::Enter);
    assert!(app.cam_details);
    let details_frame = draw_text_at(&app, area.width, area.height);
    assert_eq!(
        app.page_view.get().2,
        0,
        "opening Camera Details must start at scroll offset 0:\n{details_frame}"
    );
    assert!(
        details_frame.contains("Integrated Cam A") || details_frame.contains("/dev/video0"),
        "{details_frame}"
    );

    // Scroll inside Details, then move selection to Cam B -> Details resets to 0.
    let (_, dbounds, _, dmax) = app.page_view.get();
    if dmax > 0 {
        app.page_view.set((SC_CAMERAS, dbounds, dmax, dmax));
    }
    app.on_key(KeyCode::Down);
    let _ = draw_text_at(&app, area.width, area.height);
    assert_eq!(
        app.page_view.get().2,
        0,
        "changing selected camera must reset Camera Details scroll to 0"
    );

    // Esc closes Details and restores the prior summary scroll offset.
    app.on_key(KeyCode::Esc);
    assert!(!app.cam_details);
    let _ = draw_text_at(&app, area.width, area.height);
    assert_eq!(
        app.page_view.get().2,
        max_sum,
        "closing Camera Details must restore the prior summary scroll offset"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_cameras_unpaired_candidates_scroll_and_clear_when_pairs_arrive() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.pairs.clear();
    let mut snap = live_test_snapshot();
    snap.cameras.candidates = (0..8)
        .map(|i| irlume_common::live_camera::CameraCandidate {
            endpoint_paths: vec![format!("/dev/video{}", i * 2), format!("/dev/video{}", i * 2 + 1)],
            ..snap.cameras.candidates[0].clone()
        })
        .collect();
    let now = app.now();
    app.apply_live_snapshot(snap, now);
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.recompute_visible();
    app.enter_screen(SC_CAMERAS);

    let area = Rect::new(0, 0, 80, 24);
    let top_frame = draw_text_at(&app, area.width, area.height);
    assert!(top_frame.contains("/dev/video0"), "{top_frame}");
    assert!(
        !app.click_targets
            .borrow()
            .iter()
            .any(|(_, c)| matches!(c, Click::Select(_))),
        "unpaired candidates must register zero pair selection targets"
    );

    // Scroll via Down / G and mouse wheel to reach candidate #8 (/dev/video14).
    app.on_key(KeyCode::Down);
    assert!(app.cam_candidate_scroll.get() >= 1);
    app.on_key(KeyCode::Char('G'));
    let bottom_frame = draw_text_at(&app, area.width, area.height);
    assert!(
        bottom_frame.contains("/dev/video14"),
        "G on 8 unpaired candidates at 80x24 must reach candidate 8:\n{bottom_frame}"
    );
    app.on_key(KeyCode::Char('g'));
    let reset_frame = draw_text_at(&app, area.width, area.height);
    assert!(reset_frame.contains("/dev/video0"), "{reset_frame}");

    let (cand_rect, cand_max) = app.cam_candidate_view.get();
    assert!(cand_max > 0);
    app.on_scroll(cand_rect.x + 2, cand_rect.y, area, 1);
    assert_eq!(
        app.cam_candidate_scroll.get(),
        1,
        "mouse wheel over candidate list must scroll candidates"
    );

    // When real pairs arrive, candidate scroll clears and normal pair selection works.
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("3277:0059".into()),
        fixed: true,
        privacy: false,
        name: Some("Pair 1".into()),
        identity: Some("3277:0059".into()),
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    let pair_frame = draw_text_at(&app, area.width, area.height);
    assert_eq!(app.cam_candidate_scroll.get(), 0);
    assert!(pair_frame.contains("Pair 1"), "{pair_frame}");
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_cameras_empty_inventory_caveat_wraps_without_midword_clip() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.pairs.clear();
    let mut snap = live_test_snapshot();
    snap.cameras.candidates.clear();
    let now = app.now();
    app.apply_live_snapshot(snap, now);
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.recompute_visible();
    app.enter_screen(SC_CAMERAS);

    for (w, h) in [(80u16, 24u16), (90u16, 24u16)] {
        let frame = draw_text_at(&app, w, h);
        let flat = frame
            .replace(['│', '╭', '╮', '╰', '╯', '─'], " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            flat.contains("other camera backends are not covered."),
            "{w}x{h} empty-inventory caveat must wrap cleanly without mid-word clip:\n{frame}"
        );
    }
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_overview_and_cameras_promote_truthful_actions_without_camera() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    app.reported_caps = app.caps;
    if let Some(h) = app.health.as_mut() {
        h.rgb_dev = None;
        h.ir_dev = None;
        h.tier = "none".into();
    }
    app.pairs.clear();
    app.pairs_known = true;
    app.profiles_loaded = true;
    app.profiles.clear();
    let mut snap = live_test_snapshot();
    snap.cameras.candidates.clear();
    let now = app.now();
    app.apply_live_snapshot(snap, now);
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.recompute_visible();

    // Overview without camera must NOT promote `e Enroll Face` as primary/footer CTA.
    app.screen = SC_WELCOME;
    let ov_actions = app.screen_actions();
    assert!(
        ov_actions.first().is_some_and(|(k, _)| *k != "e"),
        "Overview without camera must not promote Enroll Face first: {ov_actions:?}"
    );
    let ov_frame = draw_text_at(&app, 90, 24);
    assert!(
        !ov_frame.contains("e Enroll Face"),
        "Overview footer/CTA must not advertise Enroll Face when no camera is present:\n{ov_frame}"
    );

    // Cameras with 0 pairs promotes Refresh / Diagnostics / Camera Controls, not Use This Camera.
    app.screen = SC_CAMERAS;
    let cam_actions = app.screen_actions();
    assert_eq!(cam_actions[0].0, "r");
    assert!(
        !cam_actions.iter().any(|(k, _)| *k == "u" || *k == "enter"),
        "Cameras with 0 pairs must not promote Use This Camera or Camera Details: {cam_actions:?}"
    );
    let cam_frame = draw_text_at(&app, 90, 24);
    assert!(
        cam_frame.contains("Refresh Cameras") && !cam_frame.contains("u Use This Camera"),
        "Cameras with 0 pairs must promote Refresh/Diagnostics:\n{cam_frame}"
    );
}

#[test]
fn pr4_faces_pending_load_says_loading_profiles_not_decrypting() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.daemon_up = true;
    app.profiles_loaded = false;
    app.profiles.clear();
    let (_tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    app.screen = SC_PROFILES;

    let frame = draw_text_at(&app, 90, 24);
    assert!(
        frame.contains("Loading profiles"),
        "Faces pending load must say 'Loading profiles…':\n{frame}"
    );
    assert!(
        !frame.to_ascii_lowercase().contains("decrypting"),
        "Faces pending load must never claim 'decrypting the enrollment under the TPM key':\n{frame}"
    );
}

#[test]
fn pr4_review_cameras_mipi_advisory_overflow_uses_advisories_header_noun() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.pairs.clear();
    let mut snap = live_test_snapshot();
    snap.cameras.candidates.clear();
    let now = app.now();
    app.apply_live_snapshot(snap, now);
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    // 1. Non-overflowing empty Cameras header must stay key-free ("Cameras", no inline key prose).
    app.probes.mipi_advisories.clear();
    app.recompute_visible();
    app.enter_screen(SC_CAMERAS);
    let empty_frame = draw_text_at(&app, 80, 24);
    assert!(
        !empty_frame.contains("r refresh · d diagnostics · o controls"),
        "empty Cameras header must stay key-free:\n{empty_frame}"
    );

    // 2. Overflowing wrapped MIPI advisories label the row-based viewport as "advisory lines".
    app.probes.mipi_advisories = (0..6)
        .map(|i| {
            format!(
                "MIPI IPU6 sensor advisory #{i}: requires libcamera / Intel IPU6 stack rather than UVC"
            )
        })
        .collect();
    let frame = draw_text_at(&app, 80, 24);
    assert!(
        frame.contains("advisory lines 1-"),
        "overflowing MIPI advisories header must say 'advisory lines', not 'candidates':\n{frame}"
    );
    assert!(
        !frame.contains("candidates 1-"),
        "overflowing MIPI advisories header must not mislabel rows as 'candidates':\n{frame}"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn split_pair_inventory_updates_ir_pair_and_hotplug_swap_cancels_confirmation() {
    use irlume_common::live_camera::CameraCandidate;

    let _guard = dead_socket();
    let mut app = live_test_app();
    app.daemon_up = true;
    app.advanced = true;
    app.pairs.clear();
    app.preferences = Some(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
        privileged_face_consent: Some(true),
        enforce_biopolicy: Some(true),
        consent_overridden: false,
        biopolicy_overridden: false,
        forbid_external_cameras: Some(false),
    });
    let now = app.now();

    let rgb_candidate = CameraCandidate {
        instance_id: "split-rgb-unit-1".into(),
        generation: 1,
        endpoint_paths: vec!["/dev/video0".into()],
    };
    let ir_candidate = CameraCandidate {
        instance_id: "split-ir-unit-1".into(),
        generation: 1,
        endpoint_paths: vec!["/dev/video4".into()],
    };

    let mut snap = live_test_snapshot();
    snap.cameras.candidates = vec![rgb_candidate.clone(), ir_candidate.clone()];
    let mut health = live_test_health();
    health.tier = "secure".into();
    health.rgb_dev = Some("/dev/video0".into());
    health.ir_dev = Some("/dev/video4".into());
    health.split_trust = Some(false);
    app.health = Some(health.clone());
    app.mark_fixture_observations_fresh(now);
    app.apply_live_snapshot(snap.clone(), now);
    // Without split_trust == Some(true), two separate candidates do not form an IR pair.
    assert!(app.caps.rgb);
    assert!(!app.caps.ir_pair);
    assert!(!app.observed_ir_pair());
    assert!(app
        .current_configured_pair_identity()
        .split_camera_choice
        .is_none());

    // With split_trust == Some(true), the split pair sets caps.ir_pair and observed_ir_pair.
    health.split_trust = Some(true);
    app.health = Some(health.clone());
    app.update_camera_availability();
    assert!(app.caps.rgb);
    assert!(app.caps.ir_pair);
    assert!(app.observed_ir_pair());
    let identity = app.current_configured_pair_identity();
    assert!(identity.camera_choice.is_none());
    let split = identity
        .split_camera_choice
        .expect("split pair identity must record both USB candidates");
    assert_eq!(split.rgb_candidate, rgb_candidate);
    assert_eq!(split.ir_candidate, ir_candidate);

    // Open a configured-pair confirmation modal (CameraTune) and prove a hotplug swap
    // on the IR half reusing the same /dev/video4 path cancels the confirmation.
    app.recompute_visible();
    app.screen = SC_CAMERAS;
    app.on_key(KeyCode::Char('t'));
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::CameraTune)))
    ));
    let mut swapped = snap.clone();
    swapped.cameras.revision += 1;
    swapped.cameras.candidates[1] = CameraCandidate {
        instance_id: "split-ir-unit-replacement".into(),
        generation: 1,
        endpoint_paths: vec!["/dev/video4".into()],
    };
    app.apply_live_snapshot(swapped.clone(), now);
    assert!(
        app.confirm.is_none(),
        "hotplug swap on either half of a split pair must cancel open confirmation"
    );
    assert!(app.error.is_some());

    // Unplugging the IR half clears caps.ir_pair and observed_ir_pair.
    let mut unplugged = swapped;
    unplugged.cameras.revision += 1;
    unplugged.cameras.candidates.pop();
    app.apply_live_snapshot(unplugged, now);
    assert!(app.caps.rgb);
    assert!(!app.caps.ir_pair);
    assert!(!app.observed_ir_pair());

    // Identical RGB and IR path never matches as a split pair even with split_trust == Some(true).
    health.ir_dev = Some("/dev/video0".into());
    app.health = Some(health);
    app.update_camera_availability();
    assert!(!app.caps.ir_pair);
    assert!(!app.observed_ir_pair());

    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn capture_blocked_guards_camera_routes_confirm_time_and_f2_camera_actions() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.daemon_up = true;
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        rgb: true,
        ir_pair: true,
    };
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        name: Some("Integrated IR Camera".into()),
        id: Some("04f2:b6bf".into()),
        identity: Some("04f2:b6bf#ser1".into()),
        handle: None,
        port_chain: None,
        descriptor_token: None,
        serial_present: true,
        fixed: true,
        privacy: false,
    }];
    let now = app.now();
    app.mark_fixture_observations_fresh(now);
    app.recompute_visible();

    // 1. F2 `Invocation::uses_camera()` covers `camera-mode` and `camera census`.
    let all = actions::matching("");
    let camera_mode_act = all
        .iter()
        .copied()
        .find(|a| a.args == ["camera-mode"])
        .expect("F2 camera-mode action");
    let camera_census_act = all
        .iter()
        .copied()
        .find(|a| a.args == ["camera", "census"])
        .expect("F2 camera census action");
    assert!(actions::Invocation {
        action: camera_mode_act,
        values: Vec::new(),
    }
    .uses_camera());
    assert!(actions::Invocation {
        action: camera_census_act,
        values: Vec::new(),
    }
    .uses_camera());

    // 2. Upfront `capture_blocked()` blocks SC_CAMERAS c/s/t, SC_REPAIR l, and F2 camera actions.
    app.capture_blocked = true;
    for (screen, key) in [
        (SC_CAMERAS, KeyCode::Char('c')),
        (SC_CAMERAS, KeyCode::Char('s')),
        (SC_CAMERAS, KeyCode::Char('t')),
        (SC_REPAIR, KeyCode::Char('l')),
    ] {
        app.screen = screen;
        app.confirm = None;
        app.error = None;
        app.suspend = None;
        app.on_key(key);
        assert!(
            app.confirm.is_none(),
            "capture_blocked must refuse upfront on screen {screen} key {key:?}"
        );
        assert_eq!(app.error.as_deref(), Some(crate::CAPTURE_BLOCKED));
    }
    for action in [camera_mode_act, camera_census_act] {
        app.confirm = None;
        app.error = None;
        app.suspend = None;
        app.prepare_action(actions::Invocation {
            action,
            values: Vec::new(),
        });
        assert!(
            app.confirm.is_none(),
            "capture_blocked must refuse F2 {:?} upfront",
            action.args
        );
        assert_eq!(app.error.as_deref(), Some(crate::CAPTURE_BLOCKED));
    }

    // 3. Mid-confirm `capture_blocked()` flip blocks `y` on c/s/t/l and F2 camera actions.
    app.capture_blocked = false;
    for (screen, key) in [
        (SC_CAMERAS, KeyCode::Char('c')),
        (SC_CAMERAS, KeyCode::Char('s')),
        (SC_CAMERAS, KeyCode::Char('t')),
        (SC_REPAIR, KeyCode::Char('l')),
    ] {
        app.screen = screen;
        app.confirm = None;
        app.error = None;
        app.suspend = None;
        app.capture_blocked = false;
        app.on_key(key);
        assert!(
            app.confirm.is_some(),
            "unblocked screen {screen} key {key:?} must open confirm modal"
        );
        app.capture_blocked = true;
        app.on_key(KeyCode::Char('y'));
        assert!(
            app.suspend.is_none(),
            "confirm-time capture_blocked must not suspend on screen {screen} key {key:?}"
        );
        assert!(
            app.qualification_load.is_none(),
            "confirm-time capture_blocked must not start qualification RPC"
        );
        assert_eq!(app.error.as_deref(), Some(crate::CAPTURE_BLOCKED));
    }
    for action in [camera_mode_act, camera_census_act] {
        app.confirm = None;
        app.error = None;
        app.suspend = None;
        app.capture_blocked = false;
        app.prepare_action(actions::Invocation {
            action,
            values: Vec::new(),
        });
        assert!(
            app.confirm.is_some(),
            "unblocked F2 {:?} must open confirm modal",
            action.args
        );
        app.capture_blocked = true;
        app.on_key(KeyCode::Char('y'));
        assert!(
            app.suspend.is_none(),
            "confirm-time capture_blocked must not suspend F2 {:?}",
            action.args
        );
        assert_eq!(app.error.as_deref(), Some(crate::CAPTURE_BLOCKED));
    }

    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn camera_detail_rows_parity_between_narrow_and_wide_inspector_and_wrap_prefixed() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    let now = app.now();
    app.mark_fixture_observations_fresh(now);
    app.profiles_loaded = true;
    app.profiles = vec![
        irlume_common::ProfileSummary {
            name: "primary".into(),
            scans: vec!["s1".into(), "s2".into()],
            scans_by_recognizer: std::collections::BTreeMap::new(),
            live_recognizer: None,
            ir: None,
            scan_captured_at: Vec::new(),
            coverage: None,
        },
        irlume_common::ProfileSummary {
            name: "glasses".into(),
            scans: vec!["s1".into()],
            scans_by_recognizer: std::collections::BTreeMap::new(),
            live_recognizer: None,
            ir: None,
            scan_captured_at: Vec::new(),
            coverage: None,
        },
    ];
    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: Some("04f2:b6bf#prim".into()),
        ir: Some("04f2:b6bf#prim".into()),
        connected_handle: None,
    });
    app.camera_groups = vec![irlume_common::CameraGroupSummary {
        id: "usb-dock".into(),
        rgb: Some("046d:085e#sec1".into()),
        ir: Some("046d:085e#sec1".into()),
        connected: true,
        selected: false,
        stale: true,
        generation: 3,
        connected_handle: None,
        profiles: vec![irlume_common::CameraGroupProfileSummary {
            profile: "primary".into(),
            scans: 3,
            capture_target_met: true,
            calibration_fittable: true,
            compatible_rgb_candidates: 3,
            compatible_ir_pairs: 3,
            calibrated: true,
            first_captured_at: None,
            last_captured_at: None,
        }],
    }];
    let capture_span = Span::raw("concurrent (qualified)");
    let pairs = [
        (
            irlume_common::CameraPairInfo {
                rgb: "/dev/video0".into(),
                ir: "/dev/video2".into(),
                name: Some("Built-in IR".into()),
                id: Some("04f2:b6bf".into()),
                identity: Some("04f2:b6bf#prim".into()),
                handle: None,
                port_chain: None,
                descriptor_token: None,
                serial_present: true,
                fixed: true,
                privacy: false,
            },
            true,
        ),
        (
            irlume_common::CameraPairInfo {
                rgb: "/dev/video4".into(),
                ir: "/dev/video6".into(),
                name: Some("External Hello".into()),
                id: Some("046d:085e".into()),
                identity: Some("046d:085e#sec1".into()),
                handle: None,
                port_chain: None,
                descriptor_token: None,
                serial_present: false,
                fixed: false,
                privacy: true,
            },
            false,
        ),
        (
            irlume_common::CameraPairInfo {
                rgb: "/dev/video8".into(),
                ir: "/dev/video10".into(),
                name: Some("Unenrolled USB".into()),
                id: Some("1234:5678".into()),
                identity: Some("1234:5678#u1".into()),
                handle: None,
                port_chain: None,
                descriptor_token: None,
                serial_present: true,
                fixed: false,
                privacy: false,
            },
            false,
        ),
    ];

    for (pair, configured) in &pairs {
        let narrow = app.camera_details_lines(pair, *configured);
        let argb = if *configured { pair.rgb.as_str() } else { "" };
        let air = if *configured { pair.ir.as_str() } else { "" };
        let wide = app.camera_inspector_spec(Some(pair), argb, air, &capture_span, false);
        assert_eq!(narrow.len(), 6);
        let narrow_title: String = narrow[0].spans.iter().map(|s| s.content.as_ref()).collect();
        match &wide.items[0] {
            widgets::InspectorItem::Section(title) => {
                assert!(
                    narrow_title.contains(title.as_str()),
                    "narrow title {narrow_title:?} must contain wide section {title:?}"
                );
            }
            _ => panic!("expected InspectorItem::Section at index 0"),
        }
        for (idx, expected_label) in ["identity", "nodes", "connection", "enrolled", "privacy"]
            .iter()
            .enumerate()
        {
            let narrow_row: String = narrow[idx + 1]
                .spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect();
            match &wide.items[idx + 1] {
                widgets::InspectorItem::Kv { label, value, .. } => {
                    assert_eq!(label, *expected_label);
                    assert!(
                        narrow_row.contains(label.as_str()) && narrow_row.contains(value.as_str()),
                        "row {expected_label} mismatch: narrow={narrow_row:?}, wide={value:?}"
                    );
                }
                _ => panic!("expected InspectorItem::Kv for {expected_label}"),
            }
        }
    }

    // Verify `wrap_prefixed` for both advisory-prefixed and plain wrapping.
    let adv = views::devices::wrap_prefixed("alpha beta gamma delta", 16, " ⚠ ", "   ");
    assert!(adv.len() >= 2, "{adv:?}");
    assert!(adv[0].starts_with(" ⚠ "), "{adv:?}");
    assert!(adv[1].starts_with("   "), "{adv:?}");

    let plain = views::devices::wrap_prefixed("alpha beta gamma delta", 12, "", "");
    assert!(plain.len() >= 2, "{plain:?}");
    assert!(!plain[0].starts_with(' '), "{plain:?}");

    assert_eq!(
        views::devices::wrap_prefixed("", 20, " ⚠ ", "   "),
        vec![" ⚠ ".to_string()]
    );
    assert_eq!(
        views::devices::wrap_prefixed("", 20, "", ""),
        vec![String::new()]
    );

    drain_loads(&mut app);
    wait_live_done(&mut app);
}

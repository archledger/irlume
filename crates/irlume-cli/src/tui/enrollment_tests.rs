// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Guided enrollment, framing viewfinder, profile generation checks, and merge review.

#[test]
fn guided_merge_prompt_keeps_one_operation_and_cancel_never_deletes_a_saved_scan() {
    let _guard = dead_socket();
    for accept in [true, false] {
        let mut app = test_app();
        let (_tx, mut enrollment) = fake_enroll(0, 10);
        let stop = enrollment.stop.clone();
        let (answer, reply) = mpsc::channel();
        enrollment.session_merge = Some(SessionMerge {
            profile: "Existing".into(),
            remaining: 9,
            answer,
        });
        app.enroll = Some(enrollment);
        let text = draw_text(&app);
        assert!(text.contains("No scans have been saved"));
        app.on_key(KeyCode::Char(if accept { 'y' } else { 'n' }));
        assert_eq!(reply.try_recv().unwrap(), accept);
        assert_eq!(app.enroll.is_some(), accept);
        assert_eq!(stop.load(Ordering::Relaxed), !accept);
        assert!(
            app.op.is_none(),
            "pending-session decline must not send a compensating DeleteScan"
        );
        // Decline refreshes light state and probes as well as profiles.
        // Keep the dead socket installed until all three workers finish;
        // otherwise a delayed Ping can enter the next test's fixture.
        drain_loads(&mut app);
        assert!(app.light_load.is_none());
        assert!(app.profiles_load.is_none());
        assert!(app.probes_load.is_none());
    }
}

// The steps of the guided enrollment the fake daemons below serve, one
// predicate per step, each for the `test-user` account these tests
// enroll (other tests' workers use `testuser`). `accept_wanted` skips
// anything else, so a stray request cannot stand in for the step.

/// Opening the framing session.
fn framing_start(request: &Request) -> bool {
    matches!(request, Request::PositionSession { user: Some(user), .. } if user == "test-user")
}

/// One framing sample on the fallback path.
fn framing_sample(request: &Request) -> bool {
    matches!(request, Request::PositionSample { user: Some(user) } if user == "test-user")
}

/// The capture: any enrollment request for the account, so a test can
/// still tell one batch from the per-scan requests it replaces.
fn enrollment_capture(request: &Request) -> bool {
    matches!(
        request,
        Request::EnrollmentSession { user, .. }
            | Request::Enroll { user, .. }
            | Request::AddScan { user, .. }
            if user == "test-user"
    )
}

#[test]
fn guided_enrollment_uses_one_batch_after_one_countdown() {
    use std::io::Write;
    let _guard = dead_socket();
    let path =
        std::env::temp_dir().join(format!("irlume-guided-batch-{}.sock", std::process::id()));
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::env::set_var("IRLUME_SOCKET", &path);
    let server = std::thread::spawn(move || {
        // The compatibility daemon rejects the new request before any
        // framing session is accepted, then serves the original API.
        let (mut unsupported, _, initial) = accept_wanted(&listener, framing_start);
        assert!(matches!(
            serde_json::from_str::<Request>(&initial).unwrap(),
            Request::PositionSession { .. }
        ));
        writeln!(
            unsupported,
            "{}",
            serde_json::to_string(&Response::Error("bad request".into())).unwrap()
        )
        .unwrap();
        drop(unsupported);
        for _ in 0..6 {
            let (mut socket, _, line) = accept_wanted(&listener, framing_sample);
            assert!(matches!(
                serde_json::from_str::<Request>(&line).unwrap(),
                Request::PositionSample { .. }
            ));
            writeln!(
                socket,
                "{}",
                serde_json::to_string(&Response::Position(good_report("Ready"))).unwrap()
            )
            .unwrap();
        }
        let (mut socket, _, line) = accept_wanted(&listener, enrollment_capture);
        let batch = matches!(serde_json::from_str::<Request>(&line).unwrap(),Request::EnrollmentSession { scans:10, improve:false, ref user, .. } if user=="test-user");
        if !batch {
            writeln!(
                socket,
                "{}",
                serde_json::to_string(&Response::Error("expected one batch".into())).unwrap()
            )
            .unwrap();
            return false;
        }
        for response in [
            Response::EnrollmentSession(irlume_common::EnrollmentEvent::Started),
            Response::EnrollmentSession(irlume_common::EnrollmentEvent::Progress {
                captured: 10,
                target: 10,
            }),
            Response::Enrolled {
                profile: "New".into(),
                created: true,
                added: 10,
                total: 10,
                room: Some(20),
                added_scans: vec![],
                ambient_lit: Some(0),
                coverage: None,
            },
        ] {
            writeln!(socket, "{}", serde_json::to_string(&response).unwrap()).unwrap();
        }
        true
    });
    let (tx, rx) = mpsc::channel();
    enroll_worker(
        "test-user".into(),
        "New".into(),
        None,
        10,
        false,
        Arc::new(AtomicBool::new(false)),
        tx,
    );
    let messages: Vec<_> = rx.try_iter().collect();
    let batch = server.join().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(
        batch,
        "guided enrollment must authorize and capture one bounded batch"
    );
    assert_eq!(
        messages
            .iter()
            .filter(|m| matches!(m, WMsg::Count(_)))
            .count(),
        3
    );
    assert!(messages.iter().any(|m| matches!(m, WMsg::Done { .. })));
}

#[test]
fn guided_enrollment_reuses_framing_connection_and_releases_it_before_authorization() {
    let messages = exercise_guided_session(false, false);
    assert!(!messages
        .iter()
        .any(|message| matches!(message, WMsg::Viewfinder { .. })));
}

#[test]
fn enrollment_viewfinder_opt_in_works_with_a_daemon_without_geometry() {
    let messages = exercise_guided_session(true, false);
    assert!(!messages.iter().any(|message| matches!(
        message,
        WMsg::Viewfinder { .. } | WMsg::CaptureFraming { .. }
    )));
    assert!(messages
        .iter()
        .any(|message| matches!(message, WMsg::CaptureStarted)));
    let cues = messages
        .iter()
        .filter(|message| matches!(message, WMsg::Cue { report, .. } if report.guidance == "Ready" && report.viewfinder.is_none()))
        .count();
    assert_eq!(cues, 3);
}

#[test]
fn enrollment_viewfinder_updates_without_touching_countdown() {
    let messages = exercise_guided_session(true, true);
    let beats: Vec<_> = messages
        .windows(2)
        .filter_map(|pair| match pair {
            [WMsg::Count(count), WMsg::Viewfinder {
                position: Some(position),
                ..
            }] => Some((*count, position.x)),
            _ => None,
        })
        .collect();
    assert_eq!(beats, [(3, 4), (2, 5), (1, 6)]);
    assert!(messages.windows(3).any(|messages| matches!(messages, [
        WMsg::CaptureStarted, WMsg::CaptureFraming { position: Some(position), .. },
        WMsg::Captured(10, 10)
    ] if position.x == 3)));
    assert_eq!(
        messages
            .iter()
            .filter(|m| matches!(m, WMsg::Cue { .. }))
            .count(),
        3,
        "countdown samples update only the viewfinder, not the cue"
    );
}

fn exercise_guided_session(viewfinder: bool, send_geometry: bool) -> Vec<WMsg> {
    use std::io::{BufRead, Write};
    let _guard = dead_socket();
    let path = std::env::temp_dir().join(format!(
        "irlume-guide-{}-{}-{}.sock",
        std::process::id(),
        u8::from(viewfinder),
        u8::from(send_geometry)
    ));
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::env::set_var("IRLUME_SOCKET", &path);
    let server = std::thread::spawn(move || {
        let (mut guide, mut reader, mut line) = accept_wanted(&listener, framing_start);
        let expected = if viewfinder {
            serde_json::json!({"PositionSession":{"user":"test-user","viewfinder":true}})
        } else {
            serde_json::json!({"PositionSession":{"user":"test-user"}})
        };
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            expected
        );
        writeln!(guide, "\"PositionSessionStarted\"").unwrap();
        for x in 1..=6 {
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&line).unwrap(),
                "Sample"
            );
            let mut report = good_report("Ready");
            if send_geometry {
                report.viewfinder = Some(irlume_common::FramingPosition { x, y: 5, size: 1 });
            }
            writeln!(
                guide,
                "{}",
                serde_json::to_string(&Response::Position(report)).unwrap()
            )
            .unwrap();
        }
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "client must request and await camera release before enrollment"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            "Finish"
        );
        writeln!(guide, "\"PositionSessionEnded\"").unwrap();
        line.clear();
        assert_eq!(
            reader.read_line(&mut line).unwrap(),
            0,
            "framing must close before enrollment authorization starts"
        );
        drop(reader);
        drop(guide);
        let (mut socket, _, line) = accept_wanted(&listener, enrollment_capture);
        let batch = matches!(serde_json::from_str::<Request>(&line).unwrap(),Request::EnrollmentSession { scans:10, improve:false, ref user, viewfinder: opted, .. } if user=="test-user" && opted == viewfinder);
        if !batch {
            writeln!(
                socket,
                "{}",
                serde_json::to_string(&Response::Error("expected one batch".into())).unwrap()
            )
            .unwrap();
            return false;
        }
        let started = Response::EnrollmentSession(irlume_common::EnrollmentEvent::Started);
        writeln!(socket, "{}", serde_json::to_string(&started).unwrap()).unwrap();
        if send_geometry {
            let feedback = Response::EnrollmentSession(irlume_common::EnrollmentEvent::Framing {
                position: Some(FramingPosition {
                    x: 3,
                    y: 5,
                    size: 1,
                }),
                sampled_mono_ms: irlume_common::enrollment_monotonic_ms().unwrap(),
            });
            writeln!(socket, "{}", serde_json::to_string(&feedback).unwrap()).unwrap();
        }
        for response in [
            Response::EnrollmentSession(irlume_common::EnrollmentEvent::Progress {
                captured: 10,
                target: 10,
            }),
            Response::Enrolled {
                profile: "New".into(),
                created: true,
                added: 10,
                total: 10,
                room: Some(20),
                added_scans: vec![],
                ambient_lit: Some(0),
                coverage: None,
            },
        ] {
            writeln!(socket, "{}", serde_json::to_string(&response).unwrap()).unwrap();
        }
        true
    });
    let (tx, rx) = mpsc::channel();
    enroll_worker(
        "test-user".into(),
        "New".into(),
        None,
        10,
        viewfinder,
        Arc::new(AtomicBool::new(false)),
        tx,
    );
    let messages: Vec<_> = rx.try_iter().collect();
    let batch = server.join();
    std::fs::remove_file(path).unwrap();
    assert!(
        batch.unwrap(),
        "guided enrollment must authorize and capture one bounded batch"
    );
    assert_eq!(
        messages
            .iter()
            .filter(|m| matches!(m, WMsg::Count(_)))
            .count(),
        3
    );
    assert!(messages.iter().any(|m| matches!(m, WMsg::Done { .. })));
    messages
}

#[test]
fn accepted_framing_failure_never_falls_back_or_starts_enrollment() {
    use std::io::{BufRead, Write};
    let _guard = dead_socket();
    let path =
        std::env::temp_dir().join(format!("irlume-guide-accepted-{}.sock", std::process::id()));
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::env::set_var("IRLUME_SOCKET", &path);
    let server = std::thread::spawn(move || {
        let (mut stream, mut reader, mut line) = accept_wanted(&listener, framing_start);
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(matches!(
            serde_json::from_str::<Request>(&line).unwrap(),
            Request::PositionSession { .. }
        ));
        writeln!(stream, "\"PositionSessionStarted\"").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "\"Sample\"\n");
        // The compatibility phrase is only meaningful BEFORE acceptance.
        writeln!(
            stream,
            "{}",
            serde_json::to_string(&Response::Error("bad request".into())).unwrap()
        )
        .unwrap();
        line.clear();
        assert_eq!(reader.read_line(&mut line).unwrap(), 0);
        listener
    });
    let (tx, rx) = mpsc::channel();
    enroll_worker(
        "test-user".into(),
        "New".into(),
        None,
        10,
        false,
        Arc::new(AtomicBool::new(false)),
        tx,
    );
    let messages: Vec<_> = rx.try_iter().collect();
    let listener = server.join().unwrap();
    // The worker has returned, so a fallback or enrollment request it
    // made is already queued. A worker another test left running may
    // have connected too: its request is refused and ignored.
    listener.set_nonblocking(true).unwrap();
    while let Ok((mut stream, _)) = listener.accept() {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut line = String::new();
        let _ = std::io::BufReader::new(&stream).read_line(&mut line);
        assert!(
            !serde_json::from_str::<Request>(&line).is_ok_and(|request| {
                framing_start(&request) || framing_sample(&request) || enrollment_capture(&request)
            }),
            "an accepted framing failure fell back or started enrollment: {line}"
        );
        let refusal = Response::Error("fake daemon: not the request under test".into());
        let _ = writeln!(stream, "{}", serde_json::to_string(&refusal).unwrap());
    }
    std::fs::remove_file(path).unwrap();
    assert!(messages.iter().any(|m| matches!(m, WMsg::Err(_))));
    assert!(!messages
        .iter()
        .any(|m| matches!(m, WMsg::Authorizing | WMsg::Done { .. })));
}

// ---- text entry & submit ----------------------------------------------

#[test]
fn input_editing_appends_backspaces_and_esc_cancels() {
    let mut app = test_app();
    app.input = Some((
        "Rename profile 'x' to:".into(),
        String::new(),
        Pending::RenameProfile("x".into()),
    ));
    for c in "abc".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Backspace);
    assert_eq!(app.input.as_ref().unwrap().1, "ab");
    // Nav keys must type into the buffer path, not switch tabs.
    assert_eq!(app.screen, SC_WELCOME);
    app.on_key(KeyCode::Esc);
    assert!(app.input.is_none(), "Esc cancels text entry");
    assert!(!app.quit, "Esc in a prompt must not quit the TUI");
}

#[test]
fn rename_submit_starts_the_async_rename_op() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.input = Some((
        "Rename profile 'old' to:".into(),
        "new name".into(),
        Pending::RenameProfile("old".into()),
    ));
    app.on_key(KeyCode::Enter);
    assert!(app.input.is_none(), "Enter consumes the prompt");
    assert_eq!(app.op.as_ref().map(|o| o.label.as_str()), Some("Rename"));
    wait_op_done(&mut app);
    assert!(
        app.error.is_some(),
        "a rename the daemon never acked must surface"
    );
}

#[test]
fn enroll_name_duplicate_is_rejected_before_capture() {
    let mut app = test_app();
    app.daemon_up = true;
    app.profiles = vec![profile("dup", &[])];
    app.input = Some((
        "New profile name (blank = default):".into(),
        "dup".into(),
        Pending::EnrollName,
    ));
    app.on_key(KeyCode::Enter);
    assert!(app.enroll.is_none(), "a duplicate name must not enroll");
    let (_, msg) = app.activity.last().unwrap();
    assert!(msg.contains("already exists"), "got: {msg}");
}

#[test]
fn enroll_name_blank_uses_the_default_and_starts_the_worker() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.daemon_up = true;
    app.input = Some((
        "New profile name (blank = default):".into(),
        String::new(),
        Pending::EnrollName,
    ));
    app.on_key(KeyCode::Enter);
    {
        let e = app.enroll.as_ref().expect("a blank name starts the enroll");
        assert_eq!(e.profile, "Face Profile 1");
        assert_eq!(e.target, ENROLL_SCANS);
    }
    wait_enroll_done(&mut app);
    let err = app.error.as_ref().expect("the dead socket fails the scan");
    assert!(err.contains("Enrollment failed"), "got: {err}");
}

fn profile_generation_fixture() -> (App, std::path::PathBuf) {
    let mut app = test_app();
    app.user = "tui-generation-fixture".into();
    app.screen = SC_PROFILES;
    app.caps.rgb = true;
    app.reported_caps = app.caps;
    app.daemon_up = true;
    app.recompute_visible();
    let path = std::env::temp_dir().join(format!(
        "irlume-tui-profile-generation-{}.sock",
        std::process::id()
    ));
    (app, path)
}

fn load_profile_generation(
    app: &mut App,
    path: &std::path::Path,
    generation: Option<[u8; 16]>,
    profiles: Vec<ProfileSummary>,
) {
    let server = serve_one(
        path,
        |request| {
            matches!(
                request,
                Request::ListProfiles {
                    user,
                    report_backend_generation: true,
                    ..
                } if user == "tui-generation-fixture"
            )
        },
        Response::Enrollment {
            profiles,
            backend_generation: generation,
            require_eyes_open: false,
            closure_calibrated: false,
            ir_ratio_calibrated: false,
            camera_groups: vec![],
            camera_store_error: None,
            primary_camera: None,
        },
        Duration::ZERO,
    );
    app.refresh_profiles();
    drain_loads(app);
    wait_live_done(app);
    server.join().unwrap();
    assert!(app.profiles_loaded);
    assert_eq!(app.profile_generation, generation);
}

fn assert_stale_profile_input_does_not_dispatch(app: &mut App, path: &std::path::Path) {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixListener;

    let listener = UnixListener::bind(path).unwrap();
    listener.set_nonblocking(true).unwrap();
    app.on_key(KeyCode::Enter);
    let staged = app.enroll.is_some() || app.op.is_some();
    if !staged {
        drain_loads(app);
        wait_live_done(app);
    }
    let socket_error = listener.accept().err().map(|error| error.kind());
    drop(listener);
    std::fs::remove_file(path).unwrap();
    // If a regression started work, disconnect it before driving poll.
    wait_enroll_done(app);
    wait_op_done(app);
    wait_live_done(app);
    assert!(!staged, "stale input must not stage a profile operation");
    assert_eq!(
        socket_error,
        Some(ErrorKind::WouldBlock),
        "unexpected daemon request"
    );
    assert!(app
        .error
        .as_ref()
        .is_some_and(|error| error.contains("face store changed")));
}

#[test]
fn profile_generation_prompt_starts_default_enrollment_with_the_typed_name() {
    let _sock = dead_socket();
    let (mut app, path) = profile_generation_fixture();
    assert!(!app.profiles_loaded);
    app.on_key(KeyCode::Char('e'));
    assert!(matches!(app.input, Some((_, _, Pending::EnrollName))));
    assert_eq!(app.input_profile_generation, None);
    for c in "First face".chars() {
        app.on_key(KeyCode::Char(c));
    }
    load_profile_generation(&mut app, &path, Some([0; 16]), vec![]);

    app.on_key(KeyCode::Enter);
    let staged = app
        .enroll
        .as_ref()
        .map(|enroll| (enroll.profile.clone(), enroll.generation, enroll.target));
    let submit_error = app.error.clone();
    wait_enroll_done(&mut app);
    wait_live_done(&mut app);
    assert!(app.input.is_none(), "one Enter must consume the prompt");
    assert_eq!(
        staged,
        Some(("First face".into(), Some([0; 16]), ENROLL_SCANS)),
        "the first default listing must not invalidate a new name: {submit_error:?}"
    );
}

#[test]
fn profile_generation_prompt_rejects_stale_or_disappearing_enrollment_generation() {
    let _sock = dead_socket();
    for (opened, submitted) in [
        (None, Some([7; 16])),
        (Some([0; 16]), None),
        (Some([7; 16]), Some([8; 16])),
        (Some([7; 16]), Some([0; 16])),
    ] {
        let (mut app, path) = profile_generation_fixture();
        if opened.is_some() {
            load_profile_generation(&mut app, &path, opened, vec![]);
        }
        app.on_key(KeyCode::Char('e'));
        assert!(matches!(app.input, Some((_, _, Pending::EnrollName))));
        assert_eq!(app.input_profile_generation, opened);
        app.on_key(KeyCode::Char('x'));
        load_profile_generation(&mut app, &path, submitted, vec![]);
        assert_stale_profile_input_does_not_dispatch(&mut app, &path);
    }
}

#[test]
fn profile_generation_prompt_requires_an_exact_observation_for_a_named_profile() {
    let _sock = dead_socket();
    let (mut app, path) = profile_generation_fixture();
    load_profile_generation(&mut app, &path, None, vec![profile("saved", &[])]);
    app.on_key(KeyCode::Char('n'));
    assert!(matches!(
        app.input,
        Some((_, _, Pending::RenameProfile(ref name))) if name == "saved"
    ));
    assert_eq!(app.input_profile_generation, None);
    app.on_key(KeyCode::Char('x'));
    load_profile_generation(&mut app, &path, Some([0; 16]), vec![profile("saved", &[])]);
    assert_stale_profile_input_does_not_dispatch(&mut app, &path);
}

/// A new enrollment parked behind a daemon start, with no store observed
/// yet, as the daemon fix leaves it when the daemon answers again.
fn parked_new_enrollment_after_restart() -> (App, std::path::PathBuf) {
    let (mut app, path) = profile_generation_fixture();
    app.daemon_up = false;
    app.on_key(KeyCode::Char('e'));
    assert!(matches!(app.resume_enroll, Some(ResumeEnroll::New)));
    app.confirm = None;
    app.daemon_up = true;
    app.resume_parked_enrollment();
    (app, path)
}

#[test]
fn resumed_new_enrollment_waits_for_the_restarted_store() {
    let _sock = dead_socket();
    let (mut app, path) = parked_new_enrollment_after_restart();
    assert!(
        app.input.is_none(),
        "the name prompt must wait for the profile load"
    );
    assert!(app
        .activity
        .iter()
        .any(|(_, line)| line == "daemon is up; waiting for the face list"));
    load_profile_generation(&mut app, &path, Some([7; 16]), vec![]);
    assert!(matches!(app.input, Some((_, _, Pending::EnrollName))));
    assert_eq!(app.input_profile_generation, Some([7; 16]));
    for c in "First face".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    let staged = app
        .enroll
        .as_ref()
        .map(|enroll| (enroll.profile.clone(), enroll.generation));
    let submit_error = app.error.clone();
    wait_enroll_done(&mut app);
    wait_live_done(&mut app);
    assert_eq!(
        staged,
        Some(("First face".into(), Some([7; 16]))),
        "the resumed enrollment must carry the loaded store: {submit_error:?}"
    );
}

#[test]
fn resumed_new_enrollment_is_dropped_when_the_store_load_fails() {
    let _sock = dead_socket();
    for daemon_error in [true, false] {
        let (mut app, path) = parked_new_enrollment_after_restart();
        if daemon_error {
            let server = serve_one(
                &path,
                |request| matches!(request, Request::ListProfiles { .. }),
                Response::Error("enrollment is unreadable".into()),
                Duration::ZERO,
            );
            app.refresh_profiles();
            drain_loads(&mut app);
            wait_live_done(&mut app);
            server.join().unwrap();
            assert_eq!(
                app.enroll_error.as_deref(),
                Some("enrollment is unreadable")
            );
        } else {
            std::env::set_var("IRLUME_SOCKET", "/nonexistent/irlume-test.sock");
            app.refresh_profiles();
            drain_loads(&mut app);
            wait_live_done(&mut app);
            assert!(app
                .activity
                .iter()
                .any(|(_, line)| line.starts_with("profile list not refreshed")));
        }
        assert!(app.input.is_none() && app.enroll.is_none());
        assert!(
            app.activity.iter().any(|(_, line)| line
                .starts_with("paused enrollment not resumed: the face list did not load")),
            "the drop is visible in Activity"
        );
        assert!(!app
            .activity
            .iter()
            .any(|(_, line)| line.contains("continuing enrollment")));
        // A later good load must not revive the dropped intent.
        load_profile_generation(&mut app, &path, Some([7; 16]), vec![]);
        assert!(app.input.is_none(), "the failed load dropped the intent");
    }
}

#[test]
fn resumed_new_enrollment_never_overrides_what_the_user_opened_meanwhile() {
    let _sock = dead_socket();
    for case in ["moved away", "own prompt", "confirmation", "F4", "help"] {
        let (mut app, path) = parked_new_enrollment_after_restart();
        assert_eq!(app.screen, SC_PROFILES, "{case}");
        match case {
            "moved away" => app.screen = SC_PAM,
            "own prompt" => {
                app.on_key(KeyCode::Char('e'));
                app.on_key(KeyCode::Char('x'));
            }
            "F4" => app.on_key(KeyCode::F(4)),
            "help" => app.on_key(KeyCode::Char('?')),
            _ => {
                app.confirm = Some((
                    "Unrelated question?".into(),
                    "Start",
                    ConfirmAct::Sus(Suspend::RestartDaemon),
                ))
            }
        }
        let screen = app.screen;
        load_profile_generation(&mut app, &path, Some([7; 16]), vec![]);
        assert_eq!(app.screen, screen, "{case}");
        match case {
            "own prompt" => assert!(
                matches!(app.input, Some((_, ref typed, Pending::EnrollName)) if typed == "x"),
                "{case}: the user's prompt must keep its text"
            ),
            _ => assert!(app.input.is_none(), "{case}"),
        }
        assert_eq!(app.confirm.is_some(), case == "confirmation", "{case}");
        assert_eq!(app.show_live, case == "F4", "{case}");
        assert_eq!(app.show_help, case == "help", "{case}");
        assert!(
            app.resume_new_enroll_on_load.is_none(),
            "{case}: the intent is dropped"
        );
        assert!(app.enroll.is_none(), "{case}");
    }
}

#[test]
fn resumed_new_enrollment_refuses_a_store_that_changed_while_paused() {
    let _sock = dead_socket();
    let (mut app, path) = profile_generation_fixture();
    load_profile_generation(&mut app, &path, Some([7; 16]), vec![]);
    app.daemon_up = false;
    app.on_key(KeyCode::Char('e'));
    assert_eq!(app.resume_enroll_generation, Some([7; 16]));
    app.confirm = None;
    app.daemon_up = true;
    app.resume_parked_enrollment();
    load_profile_generation(&mut app, &path, Some([8; 16]), vec![]);
    assert!(app.input.is_none() && app.enroll.is_none());
    assert!(
        app.error
            .as_ref()
            .is_some_and(|error| error.contains("face store changed")),
        "{:?}",
        app.error
    );
}

#[test]
fn enroll_name_submit_while_daemon_down_parks_the_named_intent() {
    let mut app = test_app();
    app.daemon_up = false;
    app.input = Some((
        "New profile name (blank = default):".into(),
        "zed".into(),
        Pending::EnrollName,
    ));
    app.on_key(KeyCode::Enter);
    assert!(app.enroll.is_none());
    assert!(
        matches!(app.resume_enroll, Some(ResumeEnroll::Named(ref n)) if n == "zed"),
        "the typed name must survive the daemon fix"
    );
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::RestartDaemon)));
}

// ---- confirm & merge flows --------------------------------------------

#[test]
fn only_the_first_new_profile_scan_can_require_merge_confirmation() {
    assert!(merge_confirmation_required(true, false));
    assert!(!merge_confirmation_required(true, true));
    assert!(
        !merge_confirmation_required(false, false),
        "AddScan always reports created=false and must never reopen the merge modal"
    );
}

#[test]
fn confirm_yes_fires_the_stored_request_async() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.confirm = Some((
        "Delete profile 'x'?".into(),
        "Confirm",
        ConfirmAct::Daemon(Request::Ping),
    ));
    app.on_key(KeyCode::Char('y'));
    assert!(app.confirm.is_none());
    assert!(app.op.is_some(), "[y] must run the stored request");
    assert!(
        app.activity.iter().any(|(_, m)| m.contains("(confirmed)")),
        "the confirmed op must be visible in Activity"
    );
    wait_op_done(&mut app);
    assert!(app.error.is_some(), "the dead-socket failure must surface");
}

#[test]
fn merge_prompt_raises_the_modal_and_caps_remaining_scans() {
    let _sock = dead_socket();
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, ENROLL_SCANS);
    app.enroll = Some(enroll);
    // Two slots left for the loaded recognizer, so the modal offers 2 even
    // though the requested target is larger.
    tx.send(WMsg::MergePrompt {
        profile: "Alice".into(),
        room: Some(2),
        added_scans: vec!["scan28".into()],
        ambient_lit: Some(1),
    })
    .unwrap();
    app.poll();
    assert!(app.enroll.is_none(), "the worker hands off to the modal");
    let mc = app.enroll_merge.as_ref().expect("the merge modal is up");
    assert_eq!(mc.profile, "Alice");
    assert_eq!(mc.remaining, 2, "remaining = min(target-1, room)");
    // Below the budget the requested count minus the merged scan survives.
    let (tx, enroll) = fake_enroll(0, ENROLL_SCANS);
    app.enroll = Some(enroll);
    app.enroll_merge = None;
    tx.send(WMsg::MergePrompt {
        profile: "Alice".into(),
        room: Some(25),
        added_scans: vec!["scan5".into()],
        ambient_lit: None,
    })
    .unwrap();
    app.poll();
    assert_eq!(
        app.enroll_merge.as_ref().unwrap().remaining,
        ENROLL_SCANS - 1
    );
    drain_loads(&mut app);
}

/// The upgrade window: a 0.9.0 TUI talking to a still-running 0.8.1
/// daemon, which is every upgrade between the package swap and the daemon
/// restart. That daemon never sends `room`. While the field was a plain
/// `usize` it defaulted to 0, indistinguishable from a genuinely full
/// profile, so the modal offered zero continuation scans and the user who
/// asked for ten got the one merged scan with nothing saying so. That is
/// the silent under-enrollment #290 exists to prevent.
#[test]
fn an_unreported_room_falls_back_to_the_requested_count() {
    let _sock = dead_socket();
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, ENROLL_SCANS);
    app.enroll = Some(enroll);
    tx.send(WMsg::MergePrompt {
        profile: "Alice".into(),
        room: None,
        added_scans: vec!["scan1".into()],
        ambient_lit: None,
    })
    .unwrap();
    app.poll();
    assert_eq!(
        app.enroll_merge.as_ref().expect("modal is up").remaining,
        ENROLL_SCANS - 1,
        "a daemon that did not say must not read as a full profile"
    );

    // Some(0) is a different answer and still means full.
    let (tx, enroll) = fake_enroll(0, ENROLL_SCANS);
    app.enroll = Some(enroll);
    app.enroll_merge = None;
    tx.send(WMsg::MergePrompt {
        profile: "Alice".into(),
        room: Some(0),
        added_scans: vec!["scan1".into()],
        ambient_lit: None,
    })
    .unwrap();
    app.poll();
    assert_eq!(
        app.enroll_merge.as_ref().expect("modal is up").remaining,
        0,
        "an explicit zero is a real answer and must still cap"
    );
    drain_loads(&mut app);
}

/// The mixed-recognizer state this release creates: a profile can hold more
/// than MAX_SCANS_PER_PROFILE scans in total across recognizers while the
/// loaded one still has room. Deriving remaining from `total` computed 0
/// here, so the user asked for ten scans, got the one merged scan, and the
/// new recognizer was left under-enrolled with no message saying so. The
/// daemon counts per recognizer and sends the answer; the TUI uses it.
#[test]
fn merge_remaining_follows_the_daemons_room_not_the_profile_total() {
    let _sock = dead_socket();
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, ENROLL_SCANS);
    app.enroll = Some(enroll);
    tx.send(WMsg::MergePrompt {
        profile: "Alice".into(),
        // The profile holds more than MAX_SCANS_PER_PROFILE across both
        // recognizers, yet the loaded one still has most of its own budget.
        room: Some(25),
        added_scans: vec!["scan1".into()],
        ambient_lit: None,
    })
    .unwrap();
    app.poll();
    assert_eq!(
        app.enroll_merge.as_ref().expect("modal is up").remaining,
        ENROLL_SCANS - 1,
        "a full profile-wide count must not zero out a recognizer with room"
    );
    drain_loads(&mut app);
}

#[test]
fn merge_modal_renders_the_resolved_profile() {
    let mut app = test_app();
    app.enroll_merge = Some(MergeConfirm {
        generation: None,
        profile: "Alice".into(),
        added_scans: vec!["s".into()],
        remaining: 4,
        ambient_lit: 0,
    });
    let text = draw_text(&app);
    assert!(text.contains("Already enrolled"), "modal title missing");
    assert!(text.contains("'Alice'"), "the owning profile must be named");
    assert!(text.contains("[y] add"), "the confirm keys must be shown");
}

#[test]
fn task2_review_stale_merge_never_sends_undo_to_the_refreshed_store() {
    let _sock = dead_socket();
    for (key, refresh_before_prompt) in [('y', false), ('n', true)] {
        let mut app = test_app();
        app.profile_generation = Some([9; 16]);
        let (tx, enrollment) = fake_enroll_for_merge_review(app.profile_generation);
        app.enroll = Some(enrollment);
        if refresh_before_prompt {
            app.profile_generation = Some([8; 16]);
        }
        tx.send(WMsg::MergePrompt {
            profile: "Alice".into(),
            added_scans: vec!["fixture scan".into()],
            room: Some(3),
            ambient_lit: None,
        })
        .unwrap();
        app.poll();
        app.profile_generation = Some([8; 16]);
        app.on_key(KeyCode::Char(key));
        assert!(app.op.is_none() && app.enroll.is_none());
        wait_live_done(&mut app);
        assert!(app
            .activity
            .iter()
            .any(|(_, message)| message.contains("original backend")
                && message.contains("already saved")));
    }
}

fn fake_enroll_for_merge_review(generation: Option<[u8; 16]>) -> (mpsc::Sender<WMsg>, EnrollUi) {
    let (tx, mut enrollment) = fake_enroll(0, 4);
    enrollment.generation = generation;
    (tx, enrollment)
}

#[test]
fn task2_review_same_explicit_generation_can_continue_or_undo_a_merge() {
    use irlume_common::BackendProfileMutation::{DeleteScan, EnrollmentSession};
    use std::io::{BufRead, Write};
    let _sock = dead_socket();
    // Continue once with the framing guide and once under reduced motion,
    // so the bound request is shown to carry the guide decision both ways.
    for (key, reduced) in [('y', false), ('y', true), ('n', false)] {
        let mut app = test_app();
        app.reduce_motion = reduced;
        app.user = "test-user".into();
        app.profile_generation = Some([9; 16]);
        let (tx, enrollment) = fake_enroll_for_merge_review(app.profile_generation);
        app.enroll = Some(enrollment);
        tx.send(WMsg::MergePrompt {
            profile: "Alice".into(),
            added_scans: vec!["fixture scan".into()],
            room: Some(3),
            ambient_lit: None,
        })
        .unwrap();
        app.poll();
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-merge-review-{}.sock",
            std::process::id()
        ));
        let server = if key == 'n' {
            serve_one(
                &path,
                |req| {
                    matches!(
                        req,
                        Request::BackendProfileMutation {
                            mutation: DeleteScan { .. },
                            ..
                        }
                    )
                },
                Response::Ok("fixture scan removed".into()),
                Duration::ZERO,
            )
        } else {
            let _ = std::fs::remove_file(&path);
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            std::env::set_var("IRLUME_SOCKET", &path);
            let path = path.clone();
            std::thread::spawn(move || {
                let (mut guide, mut reader, _) = accept_wanted(&listener, framing_start);
                writeln!(guide, "\"PositionSessionStarted\"").unwrap();
                let mut line = String::new();
                for _ in 0..6 {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    assert_eq!(line.trim(), "\"Sample\"");
                    writeln!(
                        guide,
                        "{}",
                        serde_json::to_string(&Response::Position(good_report("Ready"))).unwrap()
                    )
                    .unwrap();
                }
                line.clear();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), "\"Finish\"");
                writeln!(guide, "\"PositionSessionEnded\"").unwrap();
                let (mut socket, _, line) = accept_wanted(&listener, |req| {
                    enrollment_capture(req)
                        || matches!(
                            req,
                            Request::BackendProfileMutation {
                                mutation: EnrollmentSession { .. },
                                ..
                            }
                        )
                });
                drop(listener);
                std::fs::remove_file(path).unwrap();
                let reply = Response::Enrolled {
                    profile: "Alice".into(),
                    created: false,
                    added: 3,
                    total: 4,
                    room: Some(4),
                    added_scans: vec![],
                    ambient_lit: Some(0),
                    coverage: None,
                };
                writeln!(socket, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
                serde_json::from_str(&line).unwrap()
            })
        };
        let viewfinder = !app.reduce_motion;
        app.on_key(KeyCode::Char(key));
        if key == 'y' {
            assert!(
                app.enroll.is_some(),
                "an unchanged explicit generation can continue"
            );
            assert_eq!(app.enroll.as_ref().unwrap().generation, Some([9; 16]));
            wait_enroll_done(&mut app);
            assert!(
                matches!(server.join().unwrap(), Request::BackendProfileMutation {
                generation, mutation: EnrollmentSession { profile: Some(profile), scans: 3, improve: true, viewfinder: requested, .. }
            } if generation == [9; 16] && profile == "Alice" && requested == viewfinder)
            );
        } else {
            assert!(
                app.op.is_some(),
                "an unchanged explicit generation can undo"
            );
            wait_op_done(&mut app);
            assert!(
                matches!(server.join().unwrap(), Request::BackendProfileMutation {
                generation,
                mutation: DeleteScan { profile, scan, .. }
            } if generation == [9; 16] && profile == "Alice" && scan == "fixture scan")
            );
        }
        wait_live_done(&mut app);
    }
}

#[test]
fn merge_confirm_continues_with_the_base_offset() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.enroll_merge = Some(MergeConfirm {
        generation: None,
        profile: "Alice".into(),
        added_scans: vec!["s1".into()],
        remaining: 3,
        ambient_lit: 0,
    });
    app.on_key(KeyCode::Char('y'));
    assert!(app.enroll_merge.is_none());
    {
        let e = app.enroll.as_ref().expect("the continuation must start");
        assert_eq!(e.profile, "Alice");
        assert_eq!(e.target, 3);
        assert_eq!(e.base, 1, "the merged scan keeps the counter continuous");
    }
    wait_enroll_done(&mut app);
}

#[test]
fn merge_confirm_with_nothing_left_just_acknowledges() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.enroll_merge = Some(MergeConfirm {
        generation: None,
        profile: "Alice".into(),
        added_scans: vec!["s1".into()],
        remaining: 0,
        ambient_lit: 0,
    });
    app.on_key(KeyCode::Char('y'));
    assert!(app.enroll.is_none(), "nothing left to capture");
    assert!(
        app.activity
            .iter()
            .any(|(_, m)| m.contains("scan added to 'Alice'")),
        "the kept scan must be acknowledged"
    );
    // The terminal path refreshes daemon state. Finish those workers
    // before releasing the socket guard to the next test.
    drain_loads(&mut app);
}

#[test]
fn merge_decline_undoes_the_added_scan_and_stray_keys_are_ignored() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.enroll_merge = Some(MergeConfirm {
        generation: None,
        profile: "Alice".into(),
        added_scans: vec!["scanZ".into()],
        remaining: 3,
        ambient_lit: 0,
    });
    app.on_key(KeyCode::Char('x'));
    app.on_key(KeyCode::Enter);
    assert!(
        app.enroll_merge.is_some(),
        "a stray key must not resolve the merge modal"
    );
    app.on_key(KeyCode::Char('n'));
    assert!(app.enroll_merge.is_none());
    assert!(
        app.op.is_some(),
        "declining must fire the DeleteScan undo async"
    );
    assert!(
        app.activity
            .iter()
            .any(|(_, m)| m.contains("removing the scan added to 'Alice'")),
        "the undo must be explained in Activity"
    );
    wait_op_done(&mut app);
    // With no scan recorded there is nothing to undo: no op is started.
    let mut app = test_app();
    app.enroll_merge = Some(MergeConfirm {
        generation: None,
        profile: "Alice".into(),
        added_scans: Vec::new(),
        remaining: 3,
        ambient_lit: 0,
    });
    app.on_key(KeyCode::Esc);
    assert!(app.enroll_merge.is_none(), "Esc declines");
    assert!(app.op.is_none());
    // The terminal path refreshes daemon state. Finish those workers
    // before releasing the socket guard to the next test.
    drain_loads(&mut app);
}

// ---- enroll worker messages & the enroll key gate ----------------------

#[test]
fn poll_routes_cue_count_and_captured_to_the_enroll_ui() {
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    tx.send(WMsg::Count(3)).unwrap();
    app.poll();
    assert_eq!(app.enroll.as_ref().unwrap().count, Some(3));
    // A fresh cue clears the countdown (the user drifted off-frame).
    tx.send(test_cue(good_report("Hold still"))).unwrap();
    app.poll();
    {
        let e = app.enroll.as_ref().unwrap();
        assert_eq!(e.count, None, "a cue aborts the on-screen countdown");
        assert_eq!(e.last.as_ref().unwrap().0.guidance, "Hold still");
    }
    tx.send(WMsg::Count(2)).unwrap();
    tx.send(WMsg::Captured(1, 4)).unwrap();
    app.poll();
    let e = app.enroll.as_ref().unwrap();
    assert_eq!(e.captured, 1);
    assert_eq!(e.count, None, "a capture clears the countdown");
    assert!(
        app.activity.iter().any(|(_, m)| m == "captured scan 1/4"),
        "each capture must be logged"
    );
}

#[test]
fn poll_done_completes_the_enrollment() {
    let _sock = dead_socket();
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    tx.send(WMsg::Done { ambient_lit: 0 }).unwrap();
    app.poll();
    assert!(app.enroll.is_none());
    assert!(
        app.activity
            .iter()
            .any(|(_, m)| m.contains("enrollment complete")),
        "completion must be logged"
    );
    assert!(app.error.is_none());
    drain_loads(&mut app);
}

/// The enrollment hint is logged before "enrollment complete", so the
/// collapsed Activity strip, which shows the newest entry, still shows
/// the completion, or the ambient-light warning when there is one.
#[test]
fn the_enrollment_hint_never_hides_the_completion_or_the_ambient_warning() {
    const HINT: &str = "If face sign-in stops working, the Overview shows why.";
    for ambient_lit in [2, 0] {
        let _sock = dead_socket();
        let mut app = test_app();
        let (tx, enroll) = fake_enroll(0, 4);
        app.enroll = Some(enroll);
        tx.send(WMsg::Done { ambient_lit }).unwrap();
        app.poll();
        let logged: Vec<(char, String)> = app.activity.to_vec();
        assert!(app.enroll.is_none());
        // Wait for the refresh the finished enrollment started.
        drain_loads(&mut app);
        wait_live_done(&mut app);

        let hint = logged
            .iter()
            .position(|(icon, m)| *icon == '·' && m == HINT)
            .unwrap_or_else(|| panic!("no hint: {logged:?}"));
        let complete = logged
            .iter()
            .position(|(icon, m)| *icon == '✓' && m == "enrollment complete")
            .unwrap_or_else(|| panic!("no completion: {logged:?}"));
        assert_eq!(complete, hint + 1, "{logged:?}");
        if ambient_lit > 0 {
            assert_eq!(complete + 2, logged.len(), "{logged:?}");
            let (icon, warning) = logged.last().unwrap();
            assert_eq!(*icon, '!', "{logged:?}");
            assert!(warning.starts_with("2 scan(s) were lit"), "{logged:?}");
        } else {
            assert_eq!(complete + 1, logged.len(), "{logged:?}");
        }
    }
}

/// The Diagnostics doctor entry says that doctor output shows the
/// account name.
#[test]
fn the_doctor_entry_says_it_shows_the_account_name() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.on_key(KeyCode::Char('d'));
    assert!(app.doctor_sheet.is_some());
    assert!(app.suspend.is_none());
    let (icon, entry) = app.activity.last().expect("an entry");
    assert_eq!(*icon, '→');
    assert_eq!(
        entry,
        "irlume doctor (passive, no camera capture): platform readout (shows your account name)"
    );
    assert!(!app
        .activity
        .iter()
        .any(|(_, m)| m.contains("copy-pasteable")));
    drain_loads(&mut app);
}

#[test]
fn poll_err_strips_the_hardware_prefix_and_raises_the_banner() {
    let _sock = dead_socket();
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    tx.send(WMsg::Err("hardware: camera busy".into())).unwrap();
    app.poll();
    assert!(app.enroll.is_none());
    let err = app.error.as_ref().expect("a failed scan must surface");
    assert_eq!(err, "Enrollment failed: camera busy");
    // The terminal path refreshes daemon state. Finish those workers
    // before releasing the socket guard to the next test.
    drain_loads(&mut app);
}

#[test]
fn poll_unknown_keeps_the_continuation_hint_for_a_saved_merge() {
    let _sock = dead_socket();
    let message =
        "enrollment connection ended: closed; refresh profiles before retrying".to_string();
    let hinted = format!(
        "{message}. Check Faces on the original backend for the scan saved before this continuation."
    );
    for (base, expected) in [(0_usize, message.clone()), (1, hinted)] {
        let mut app = test_app();
        let (tx, enroll) = fake_enroll(base, 4);
        app.enroll = Some(enroll);
        tx.send(WMsg::Unknown(message.clone())).unwrap();
        app.poll();
        assert!(app.enroll.is_none());
        assert_eq!(app.error.as_deref(), Some(expected.as_str()), "base {base}");
        drain_loads(&mut app);
    }
}

/// Regression for #309: a framing guide that stops answering must not
/// leave the last cue on screen reading as a current biometric verdict.
/// The #187 session lost an hour to "No face detected" rendered against
/// a wedged capture the user's face could never satisfy.
#[test]
fn guide_stall_replaces_the_stale_cue_and_names_the_transport() {
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    // The nastiest stale state: every reading GOOD. A stall must hide all
    // of it, not just the guidance line (Codex round: the checklist and
    // quality bar are biometric verdicts too).
    tx.send(test_cue(good_report(
        "No face detected; look straight at the camera and center yourself",
    )))
    .unwrap();
    tx.send(WMsg::Count(3)).unwrap();
    app.poll();
    tx.send(WMsg::Stall("read timed out".into())).unwrap();
    app.poll();
    let e = app.enroll.as_ref().expect("enrollment stays up on a stall");
    assert_eq!(e.count, None, "a stall aborts the on-screen countdown");
    let text = draw_text(&app);
    assert!(
        text.contains("not answering") && text.contains("journalctl -u irlumed"),
        "the stall must be named, with the journal pointer: {text}"
    );
    assert!(
        text.contains("read timed out"),
        "the transport error is shown: {text}"
    );
    for stale in [
        "No face detected",
        "Quality",
        "Face detected",
        "Centered in frame",
        "Facing the camera",
        "Well lit",
    ] {
        assert!(
            !text.contains(stale),
            "stale live reading rendered during a stall: {stale}\n{text}"
        );
    }
    assert!(
        text.contains("cancel enrollment"),
        "cancel stays offered: {text}"
    );
}

/// Codex round on #309: the miss counter must survive the trip from a
/// countdown miss back through the framing loop. Before the fix, the
/// re-entry re-declared it at zero, so a daemon that flapped (answers
/// framing, dies in the countdown) could keep an enrollment looping
/// forever without ever reaching the give-up message.
#[test]
fn countdown_misses_count_toward_the_guide_limit() {
    let stop = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel();
    let send = |m: WMsg| tx.send(m).is_ok();
    // Scripted guide: three well-framed samples reach the countdown, then
    // every request times out. One countdown miss + two framing misses
    // must hit GUIDE_MISS_LIMIT (3) with no further requests.
    let script: Vec<Result<Response, String>> = vec![
        Ok(Response::Position(good_report("hold still"))),
        Ok(Response::Position(good_report("hold still"))),
        Ok(Response::Position(good_report("hold still"))),
        Err("read timed out".into()),
        Err("read timed out".into()),
        Err("read timed out".into()),
    ];
    let mut calls = script.into_iter();
    let mut sample = |_req: &Request| calls.next().expect("guide polled past the give-up");
    let mut misses = 0u32;
    let outcome = loop {
        match guide_until_capture("u", &stop, &send, &mut sample, &mut misses) {
            GuideOutcome::Reframe => continue,
            other => break other,
        }
    };
    assert!(matches!(outcome, GuideOutcome::Halt), "give-up must halt");
    assert!(calls.next().is_none(), "all six scripted samples consumed");
    drop(tx);
    let msgs: Vec<WMsg> = rx.iter().collect();
    let last = msgs.last().expect("messages were sent");
    match last {
        WMsg::Err(e) => assert!(
            e.contains("never answered") && e.contains("journalctl"),
            "the give-up says the guide never answered: {e}"
        ),
        o => panic!("the final message must be the give-up error, got {o:?}"),
    }
    let stalls = msgs.iter().filter(|m| matches!(m, WMsg::Stall(_))).count();
    assert_eq!(stalls, 2, "misses below the limit render as stalls");
}

#[test]
fn guide_unexpected_responses_do_not_copy_payloads_in_framing_or_countdown() {
    for ready_samples in [0, GOOD_STREAK] {
        let stop = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel();
        let send = |m| tx.send(m).is_ok();
        let mut remaining = ready_samples;
        let mut sample = |_req: &Request| {
            if remaining > 0 {
                remaining -= 1;
                Ok(Response::Position(good_report("hold still")))
            } else {
                Ok(Response::Ok("synthetic-sensitive-payload".into()))
            }
        };
        let outcome = guide_until_capture("synthetic-user", &stop, &send, &mut sample, &mut 0);
        assert!(matches!(outcome, GuideOutcome::Halt));
        drop(tx);
        let error = rx
            .into_iter()
            .find_map(|m| match m {
                WMsg::Err(e) => Some(e),
                _ => None,
            })
            .expect("wrong reply must end the guide with an error");
        assert!(!error.contains("synthetic-sensitive-payload"), "{error}");
        assert!(error.contains("not confirmed"), "{error}");
    }
}

/// A guide that recovers goes back to live cues with no stall residue.
#[test]
fn cue_after_stall_clears_the_stall() {
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    tx.send(WMsg::Stall("connect refused".into())).unwrap();
    tx.send(test_cue(good_report("Hold still"))).unwrap();
    app.poll();
    let text = draw_text(&app);
    assert!(text.contains("Hold still"), "live cues resume: {text}");
    assert!(
        !text.contains("not answering"),
        "no stall residue after a live cue: {text}"
    );
}

#[test]
fn continuous_enrollment_uses_one_panel_in_order() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, mut enrollment) = fake_enroll(0, 10);
    enrollment.last = Some((good_report("Center your face in the frame"), Instant::now()));
    app.enroll = Some(enrollment);

    let render = |app: &App| draw_text_at(app, 128, 48);
    let framing = render(&app);
    let guide_row = framing
        .lines()
        .position(|line| line.contains("Framing guide"))
        .unwrap();
    assert!(framing.contains("0 of 10 captured"));
    assert!(!framing.contains("Approve the system dialog"));
    tx.send(WMsg::Count(3)).unwrap();
    app.poll();
    let countdown = render(&app);
    assert!(countdown.contains("Hold still") && countdown.contains('3'));
    assert!(!countdown.contains("capturing in"));
    assert_eq!(
        countdown.lines().nth(guide_row),
        framing.lines().nth(guide_row)
    );
    tx.send(WMsg::Authorizing).unwrap();
    app.poll();
    let waiting = render(&app);
    assert!(waiting.contains("Approve the system dialog if prompted"));
    assert_eq!(
        waiting.lines().nth(guide_row),
        framing.lines().nth(guide_row)
    );
    assert!(!waiting.contains("Center your face in the frame"));
    assert!(!waiting.contains("((o))"));
    assert!(waiting.contains("0 of 10 captured"));

    tx.send(WMsg::CaptureStarted).unwrap();
    tx.send(WMsg::CaptureFraming {
        position: Some(FramingPosition {
            x: 5,
            y: 5,
            size: 2,
        }),
        sampled_mono_ms: irlume_common::enrollment_monotonic_ms().unwrap(),
    })
    .unwrap();
    app.poll();
    tx.send(WMsg::Captured(3, 10)).unwrap();
    tx.send(WMsg::CaptureFraming {
        position: Some(FramingPosition {
            x: 5,
            y: 5,
            size: 2,
        }),
        sampled_mono_ms: irlume_common::enrollment_monotonic_ms().unwrap(),
    })
    .unwrap();
    app.poll();
    let capturing = render(&app);
    assert!(
        capturing.contains("Keep facing the camera and hold still") && capturing.contains("((o))")
    );
    assert!(!capturing.contains("Approve the system dialog"));
    assert_eq!(
        capturing.lines().nth(guide_row),
        framing.lines().nth(guide_row)
    );
    assert!(capturing.contains("3 of 10 captured"));
    tx.send(WMsg::CaptureFraming {
        position: None,
        sampled_mono_ms: 0,
    })
    .unwrap();
    app.poll();
    let no_marker = render(&app);
    assert!(no_marker.contains("3 of 10 captured"));
    assert!(no_marker.contains("Keep facing the camera and hold still"));
    assert!(!no_marker.contains("((o))") && !no_marker.contains("No face"));

    tx.send(WMsg::Captured(10, 10)).unwrap();
    app.poll();
    let saving = render(&app);
    assert!(saving.contains("10 of 10 captured") && !saving.contains("Enrollment complete"));
    assert_eq!(
        saving.lines().nth(guide_row),
        framing.lines().nth(guide_row)
    );
    tx.send(WMsg::Done { ambient_lit: 0 }).unwrap();
    app.poll();
    let result = render(&app);
    assert!(app.enroll.is_none());
    assert!(result.contains("Enrollment complete") && result.contains("10 of 10 captured"));
    assert!(!result.contains("Scan 10 of 10"));
    assert_eq!(
        result.lines().nth(guide_row),
        framing.lines().nth(guide_row)
    );
    assert!(!result.contains("((o))"));
    app.on_key(KeyCode::Enter);
    assert!(!render(&app).contains("Framing guide"));
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn continuous_enrollment_wrapped_detail_does_not_move_guide() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 10);
    app.enroll = Some(enrollment);
    let anchors = |app: &App| {
        let text = draw_text_at(app, 100, 31);
        let locate = |needle| text.lines().position(|row| row.contains(needle)).unwrap();
        (locate("Framing guide"), locate("0 of 10 captured"))
    };
    let initial = anchors(&app);
    tx.send(WMsg::Stall(
        "The synthetic transport timed out while waiting for an answer from the local enrollment guide".into(),
    )).unwrap();
    app.poll();
    assert_eq!(anchors(&app), initial);
    assert!(draw_text_at(&app, 100, 31).contains("journalctl"));
}

#[test]
fn continuous_enrollment_does_not_repeat_count_in_collapsed_activity() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 10);
    app.enroll = Some(enrollment);
    tx.send(WMsg::Captured(3, 10)).unwrap();
    app.poll();
    let panel = draw_text_at(&app, 128, 48);
    assert!(panel.contains("3 of 10 captured"));
    assert!(!panel.contains("captured scan 3/10"));
    app.on_key(KeyCode::Char('L'));
    assert!(draw_text_at(&app, 128, 48).contains("captured scan 3/10"));
}

#[test]
fn continuous_enrollment_clears_obsolete_geometry() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 4);
    app.enroll = Some(enrollment);
    let now = irlume_common::enrollment_monotonic_ms().unwrap();
    let marker = Some(FramingPosition {
        x: 5,
        y: 5,
        size: 2,
    });
    let sample = |position, sampled_mono_ms| WMsg::CaptureFraming {
        position,
        sampled_mono_ms,
    };
    tx.send(WMsg::Authorizing).unwrap();
    tx.send(sample(marker, now)).unwrap();
    app.poll();
    let view = |app: &App| draw_text_at(app, 128, 48);
    assert!(!view(&app).contains("((o))"));
    tx.send(WMsg::CaptureStarted).unwrap();
    tx.send(sample(marker, now)).unwrap();
    app.poll();
    assert!(view(&app).contains("((o))"));
    for update in [
        sample(None, now),
        sample(marker, now.saturating_sub(2000)),
        sample(marker, u64::MAX),
    ] {
        tx.send(update).unwrap();
        app.poll();
        assert!(!view(&app).contains("((o))"));
    }
    tx.send(sample(marker, now)).unwrap();
    app.poll();
    app.on_key(KeyCode::Esc);
    let cancelled = view(&app);
    assert!(cancelled.contains("Cancellation requested") && !cancelled.contains("((o))"));
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn continuous_enrollment_fallback_keeps_truthful_progress() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 4);
    app.enroll = Some(enrollment);
    tx.send(WMsg::Authorizing).unwrap();
    tx.send(WMsg::CaptureStarted).unwrap();
    tx.send(WMsg::Captured(1, 4)).unwrap();
    app.poll();
    for (width, height, reduced) in [(80, 24, false), (100, 24, false), (128, 48, true)] {
        app.reduce_motion = reduced;
        let text = draw_text_at(&app, width, height);
        assert!(!text.contains("Framing guide"), "{width}x{height}: {text}");
        assert!(text.contains("Keep facing the camera and hold still"));
        assert!(text.contains("1 of 4 captured") && text.contains("cancel enrollment"));
        assert!(!text.contains("Face detected"), "{width}x{height}: {text}");
    }
    app.reduce_motion = false;
    let roomy = draw_text_at(&app, 100, 30);
    assert!(roomy.contains("Framing guide"));
    assert!(roomy.contains("1 of 4 captured"));
    tx.send(WMsg::LegacyScanRequested).unwrap();
    app.poll();
    let legacy = draw_text_at(&app, 80, 24);
    assert!(legacy.contains("Working on scan"));
    assert!(legacy.contains("Approve the system dialog if prompted"));
    assert!(!legacy.contains("Waiting for approval"));
    assert!(!legacy.contains("Face detected"));
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn continuous_enrollment_failure_and_cancellation_keep_the_last_count() {
    let _guard = dead_socket();
    for cancel in [false, true] {
        let mut app = test_app();
        app.screen = SC_PROFILES;
        let (tx, enrollment) = fake_enroll(0, 10);
        app.enroll = Some(enrollment);
        tx.send(WMsg::Captured(3, 10)).unwrap();
        app.poll();
        if cancel {
            app.on_key(KeyCode::Esc);
        } else {
            tx.send(WMsg::Err("synthetic failure".into())).unwrap();
            app.poll();
            app.on_key(KeyCode::Esc);
        }
        let result = draw_text_at(&app, 128, 48);
        assert!(result.contains(if cancel {
            "Cancellation requested"
        } else {
            "Enrollment failed"
        }));
        assert!(result.contains("3 of 10 captured"));
        assert!(!result.contains("Scan 4 of 10"));
        assert!(!result.contains("Enrollment complete"));
        assert!(result.contains("dismiss enrollment result"));
        click_text(&mut app, "dismiss enrollment result");
        assert!(app.enrollment_result.is_none());
        drain_loads(&mut app);
        wait_live_done(&mut app);
    }
}

#[test]
fn continuous_enrollment_result_does_not_steal_history_keys() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 4);
    app.enroll = Some(enrollment);
    app.activity_history_open = true;
    tx.send(WMsg::Done { ambient_lit: 0 }).unwrap();
    app.poll();
    assert!(app.enrollment_result.is_some());
    app.on_key(KeyCode::Esc);
    assert!(!app.activity_history_open);
    assert!(draw_text_at(&app, 128, 48).contains("Enrollment complete"));
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn continuous_enrollment_result_survives_opening_history() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 4);
    app.enroll = Some(enrollment);
    tx.send(WMsg::Done { ambient_lit: 0 }).unwrap();
    app.poll();

    app.on_key(KeyCode::Char('L'));
    assert!(app.activity_history_open);
    app.on_key(KeyCode::Esc);
    assert!(!app.activity_history_open);
    assert!(draw_text_at(&app, 128, 48).contains("Enrollment complete"));
    app.on_key(KeyCode::Enter);
    assert!(app.enrollment_result.is_none());
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn continuous_enrollment_result_survives_clicking_history() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 4);
    app.enroll = Some(enrollment);
    tx.send(WMsg::Done { ambient_lit: 0 }).unwrap();
    app.poll();
    drain_loads(&mut app);
    wait_live_done(&mut app);

    let area = Rect::new(0, 0, 128, 48);
    assert!(draw_text_at(&app, area.width, area.height).contains("Enrollment complete"));
    let history = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, target)| match target {
            Click::Key(KeyCode::Char('L')) => Some(*rect),
            _ => None,
        })
        .expect("rendered full-history button");
    app.on_click(history.x, history.y, area);
    assert!(app.activity_history_open);
    app.on_key(KeyCode::Esc);
    assert!(!app.activity_history_open);
    assert!(draw_text_at(&app, area.width, area.height).contains("Enrollment complete"));
    app.on_key(KeyCode::Esc);
    assert!(app.enrollment_result.is_none());
}

#[test]
fn continuous_enrollment_result_clears_when_returning_to_overview() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (tx, enrollment) = fake_enroll(0, 4);
    app.enroll = Some(enrollment);
    tx.send(WMsg::Done { ambient_lit: 0 }).unwrap();
    app.poll();
    drain_loads(&mut app);
    wait_live_done(&mut app);
    assert!(draw_text_at(&app, 128, 48).contains("Enrollment complete"));

    app.on_key(KeyCode::Char('h'));
    drain_loads(&mut app);
    assert_eq!(app.screen, SC_WELCOME);
    assert!(app.enrollment_result.is_none());
}

#[test]
fn enrollment_viewfinder_centers_cue_guide_and_progress_in_the_pane() {
    fn locate(text: &str, label: &str) -> (usize, usize) {
        text.lines()
            .enumerate()
            .find_map(|(y, row)| {
                row.find(label)
                    .map(|x| (y, row[..x].chars().count() * 2 + label.chars().count()))
            })
            .unwrap_or_else(|| panic!("missing {label}: {text}"))
    }

    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (_tx, mut enrollment) = fake_enroll(2, 8);
    enrollment.captured = 1;
    let now = Instant::now();
    enrollment.last = Some((good_report("Center your face in the frame"), now));
    app.clock_override = Some(now);
    enrollment.viewfinder = Some(ViewfinderSample {
        position: Some(FramingPosition {
            x: 2,
            y: 5,
            size: 1,
        }),
        sampled_at: now,
    });
    app.enroll = Some(enrollment);

    for (w, h, activity) in [(128, 48, false), (100, 32, false), (120, 36, true)] {
        app.activity_open = activity;
        let viewport = Rect::new(0, 0, w, h);
        let (_, pane) = app.body_split(app.frame_rows(viewport)[2]);
        let axis = usize::from(pane.x * 2 + pane.width);
        let framing = draw_text_at(&app, w, h);
        let old_cue = locate(&framing, "Center your face in the frame");
        let guide = locate(&framing, "Framing guide");
        let progress = locate(&framing, "[━━━━━━━─────────────────]");
        let captured = locate(&framing, "3 of 10 captured");
        let profile = locate(&framing, "Profile 'p'");
        assert_eq!(guide.0, old_cue.0 + 2, "one row between cue and guide");
        assert_eq!(
            progress.0,
            guide.0 + 10,
            "one row after all nine guide rows"
        );
        assert_eq!(progress.0, captured.0);
        assert_eq!(profile.0, progress.0 + 2, "one row before the profile");
        let rows: Vec<_> = framing.lines().collect();
        assert!(rows[guide.0 + 8].contains("└"));
        for row in [old_cue.0 + 1, progress.0 - 1, captured.0 + 1] {
            assert!(
                rows[row]
                    .chars()
                    .skip(usize::from(pane.x + 1))
                    .take(usize::from(pane.width - 2))
                    .all(|cell| cell == ' '),
                "{w}x{h}: nonblank separator at row {row}: {framing}"
            );
        }
        let progress_center = locate(&framing, "[━━━━━━━─────────────────]   3 of 10 captured");
        for (_, center) in [old_cue, guide, progress_center, profile] {
            assert!(axis.abs_diff(center) <= 1, "{w}x{h}: {framing}");
        }
        assert_eq!(guide.1, old_cue.1, "frame and cue share one cell axis");
        for absent in [
            "Scan 4 of 10",
            "Face detected",
            "Centered in frame",
            "Facing the camera",
            "Well lit",
            "Approve the system dialog",
        ] {
            assert!(!framing.contains(absent), "{w}x{h}: found {absent}");
        }
        assert!(framing.contains("cancel enrollment"));

        app.enroll.as_mut().unwrap().count = Some(3);
        let countdown = draw_text_at(&app, w, h);
        assert_eq!(locate(&countdown, "Hold still · 3").0, old_cue.0);
        assert_eq!(locate(&countdown, "Framing guide"), guide);
        assert_eq!(locate(&countdown, "[━━━━━━━─────────────────]"), progress);
        app.enroll.as_mut().unwrap().count = None;
    }
}

#[test]
fn enrollment_viewfinder_short_panes_keep_no_face_and_cancel_visible() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (_tx, mut enrollment) = fake_enroll(0, 4);
    let now = Instant::now();
    app.clock_override = Some(now);
    enrollment.last = Some((
        PositionReport {
            guidance: "No face detected; look straight at the camera and center yourself".into(),
            ..PositionReport::default()
        },
        now,
    ));
    app.enroll = Some(enrollment);

    for (width, height, activity) in [
        (80, 24, false),
        (96, 24, false),
        (106, 24, false),
        (100, 24, false),
        (120, 24, true),
        (120, 27, true),
    ] {
        app.activity_open = activity;
        let before_sample = draw_text_at(&app, width, height);
        app.enroll.as_mut().unwrap().viewfinder = Some(ViewfinderSample {
            position: None,
            sampled_at: now,
        });
        let text = draw_text_at(&app, width, height);
        assert_eq!(text, before_sample, "{width}x{height}: text layout jumped");
        assert!(!text.contains("Framing guide"), "{width}x{height}: {text}");
        assert!(text.contains("No face detected"));
        assert!(text.contains("0 of 4 captured"));
        assert!(text.contains("cancel enrollment"));
        app.enroll.as_mut().unwrap().viewfinder = None;
    }
}

#[test]
fn enrollment_viewfinder_measures_wrapped_profile_before_showing_the_frame() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (_tx, mut enrollment) = fake_enroll(0, 4);
    enrollment.profile =
        "Original office appearance with bright lighting and reading glasses enabled".into();
    let now = Instant::now();
    enrollment.last = Some((good_report("Center your face in the frame"), now));
    app.clock_override = Some(now);
    enrollment.viewfinder = Some(ViewfinderSample {
        position: Some(FramingPosition {
            x: 5,
            y: 5,
            size: 1,
        }),
        sampled_at: now,
    });
    app.enroll = Some(enrollment);

    let short = draw_text_at(&app, 100, 24);
    assert!(!short.contains("Framing guide"));
    assert!(short.contains("0 of 4 captured"));
    assert!(short.contains("Original office appearance") && short.contains("glasses enabled"));
    assert!(short.contains("cancel enrollment"));

    let roomy = draw_text_at(&app, 100, 33);
    assert!(roomy.contains("Framing guide"));
    assert!(roomy.contains("0 of 4 captured"));
    assert!(roomy.contains("Original office appearance") && roomy.contains("glasses enabled"));
    assert!(roomy.contains("cancel enrollment"));
}

#[test]
fn enrollment_viewfinder_mirrors_and_scales_without_color() {
    use irlume_common::FramingPosition;

    let draw = |position| {
        let mut terminal = Terminal::new(TestBackend::new(33, 9)).unwrap();
        terminal
            .draw(|frame| {
                let area = frame.area();
                framing_viewfinder::draw(frame, area, position);
            })
            .unwrap();
        let buffer = terminal.backend().buffer();
        let marker = buffer
            .area
            .positions()
            .find(|&position| buffer[position].symbol() == "o")
            .unwrap();
        assert_eq!(buffer[marker].fg, Color::Reset);
        assert_eq!(buffer[marker].bg, Color::Reset);
        (marker, rendered(&terminal))
    };

    let (upper, _) = draw(Some(FramingPosition {
        x: 2,
        y: 2,
        size: 0,
    }));
    let (lower, _) = draw(Some(FramingPosition {
        x: 8,
        y: 8,
        size: 0,
    }));
    let (center, small) = draw(Some(FramingPosition {
        x: 5,
        y: 5,
        size: 0,
    }));
    assert!(lower.x < center.x && center.x < upper.x);
    assert!(upper.y < center.y && center.y < lower.y);
    assert!(small.lines().any(|row| row.trim_matches(['│', ' ']) == "o"));

    let (medium_center, medium) = draw(Some(FramingPosition {
        x: 5,
        y: 5,
        size: 1,
    }));
    let (large_center, large) = draw(Some(FramingPosition {
        x: 5,
        y: 5,
        size: 2,
    }));
    assert_eq!(medium_center, center);
    assert_eq!(large_center, center);
    assert!(medium
        .lines()
        .any(|row| row.trim_matches(['│', ' ']) == "(o)"));
    assert!(large
        .lines()
        .any(|row| row.trim_matches(['│', ' ']) == "((o))"));
}

#[test]
fn enrollment_viewfinder_keeps_the_target_visible_at_every_position() {
    let mut terminal = Terminal::new(TestBackend::new(33, 9)).unwrap();
    for x in 0..=10 {
        for y in 0..=10 {
            for size in 0..=2 {
                let position = FramingPosition { x, y, size };
                terminal
                    .draw(|frame| {
                        let area = frame.area();
                        framing_viewfinder::draw(frame, area, Some(position));
                    })
                    .unwrap();
                let buffer = terminal.backend().buffer();
                for (point, expected) in [
                    ((11, 1), "┌"),
                    ((21, 1), "┐"),
                    ((11, 7), "└"),
                    ((21, 7), "┘"),
                ] {
                    assert_eq!(buffer[point].symbol(), expected, "{position:?}");
                }
                let marker = buffer
                    .area
                    .positions()
                    .find(|&cell| buffer[cell].symbol() == "o")
                    .unwrap();
                let glyph = ["o", "(o)", "((o))"][usize::from(size)];
                for (offset, symbol) in glyph.chars().enumerate() {
                    let start = marker.x - u16::from(size);
                    assert_eq!(
                        buffer[(start + u16::try_from(offset).unwrap(), marker.y)].symbol(),
                        symbol.to_string(),
                        "{position:?}"
                    );
                }
                for (corner, symbol) in
                    [((0, 0), "┌"), ((32, 0), "┐"), ((0, 8), "└"), ((32, 8), "┘")]
                {
                    assert_eq!(buffer[corner].symbol(), symbol, "{position:?}");
                }
                assert_eq!(
                    buffer
                        .content
                        .iter()
                        .filter(|cell| cell.symbol() == "o")
                        .count(),
                    1,
                    "{position:?}"
                );
                for row in 1..8 {
                    assert_eq!(buffer[(0, row)].symbol(), "│", "{position:?}");
                    assert_eq!(buffer[(32, row)].symbol(), "│", "{position:?}");
                }
            }
        }
    }
}

#[test]
fn enrollment_direction_uses_one_fresh_sample() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let at = Instant::now();
    app.clock_override = Some(at);
    let (tx, enroll) = fake_enroll(0, 10);
    app.enroll = Some(enroll);
    let center = "Center your face in the frame";
    let report = |guidance, viewfinder| PositionReport {
        centered: false,
        well_framed: false,
        viewfinder,
        ..good_report(guidance)
    };
    let marker = |x, size| Some(FramingPosition { x, y: 5, size });
    let render = |app: &App| draw_text_at(app, 128, 48);

    for (guidance, position, expected) in [
        (center, marker(3, 1), "Move slightly to your left"),
        (center, marker(7, 1), "Move slightly to your right"),
        (center, None, center),
        (center, marker(5, 1), center),
        ("Move closer", marker(3, 0), "Move closer"),
        ("Move back a little", marker(7, 2), "Move back a little"),
    ] {
        tx.send(WMsg::Cue {
            report: report(guidance, position),
            sampled_at: at,
        })
        .unwrap();
        app.poll();
        let text = render(&app);
        assert!(text.contains(expected), "missing {expected:?}: {text}");
        for direction in ["Move slightly to your left", "Move slightly to your right"] {
            assert_eq!(text.contains(direction), expected == direction);
        }
    }

    tx.send(WMsg::Cue {
        report: report(center, marker(3, 1)),
        sampled_at: at,
    })
    .unwrap();
    app.poll();
    app.clock_override = Some(at + Duration::from_secs(2));
    let expired = render(&app);
    assert!(!expired.contains("Move slightly"));
    assert!(!expired.contains("(o)"));

    app.clock_override = Some(at);
    tx.send(WMsg::Count(2)).unwrap();
    tx.send(WMsg::Viewfinder {
        position: marker(5, 2),
        sampled_at: at,
    })
    .unwrap();
    app.poll();
    assert_eq!(app.enroll.as_ref().unwrap().count, Some(2));
    // HalfBlock color canvas omits the legacy ASCII `((o))` overlay so it does
    // not collide with the drawn head circle; monochrome/Braille fallback keeps it.
    let color = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::TrueColor,
        false,
    );
    theme::with_test_theme(color, || {
        assert!(!render(&app).contains("((o))"));
    });
    let mono = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::Monochrome,
        false,
    );
    theme::with_test_theme(mono, || {
        assert!(render(&app).contains("((o))"));
    });
}

#[test]
fn enrollment_viewfinder_clears_and_preserves_text_fallback() {
    use irlume_common::FramingPosition;

    let _guard = dead_socket();
    let mono = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::Monochrome,
        false,
    );
    theme::with_test_theme(mono, || {
        let mut app = test_app();
        app.screen = SC_PROFILES;
        let (tx, enroll) = fake_enroll(0, 4);
        app.enroll = Some(enroll);
        let at = Instant::now();
        app.clock_override = Some(at);
        let update = |position| WMsg::Viewfinder {
            position,
            sampled_at: at,
        };
        let marker = Some(FramingPosition {
            x: 5,
            y: 5,
            size: 2,
        });
        let wide = |app: &App| draw_text_at(app, 120, 40);
        let present = |text: &str| text.contains("((o))");
        let cue = |guidance, viewfinder| WMsg::Cue {
            report: PositionReport {
                viewfinder,
                ..good_report(guidance)
            },
            sampled_at: at,
        };

        tx.send(cue("Lift your chin", None)).unwrap();
        app.poll();
        assert!(
            wide(&app).contains("Framing guide"),
            "keep the panel before a sample"
        );
        assert!(!present(&wide(&app)), "older daemon has no geometry");
        assert!(wide(&app).contains("Lift your chin"));

        tx.send(cue("Lift your chin", marker)).unwrap();
        app.poll();
        assert!(present(&wide(&app)));
        assert!(wide(&app).contains("Lift your chin"));

        let compact = draw_text_at(&app, 80, 24);
        assert!(!compact.contains("Framing guide"));
        assert!(compact.contains("Lift your chin"));
        assert!(compact.contains("cancel enrollment"));
        app.clock_override = Some(at + Duration::from_secs(2));
        assert!(wide(&app).contains("Framing guide"));
        assert!(
            !present(&wide(&app)),
            "widening does not restore stale geometry"
        );
        app.clock_override = Some(at);

        app.reduce_motion = true;
        assert!(!wide(&app).contains("Framing guide"));
        assert!(wide(&app).contains("Lift your chin"));
        app.reduce_motion = false;

        tx.send(WMsg::Count(2)).unwrap();
        tx.send(update(marker)).unwrap();
        app.poll();
        assert!(wide(&app).contains("Hold still · 2"));
        assert!(present(&wide(&app)));
        app.clock_override = Some(at + Duration::from_secs(2));
        assert!(!present(&wide(&app)), "expired marker");
        app.clock_override = Some(at);

        for position in [
            None,
            Some(FramingPosition {
                x: 20,
                y: 5,
                size: 2,
            }),
        ] {
            tx.send(update(position)).unwrap();
            app.poll();
            assert!(!present(&wide(&app)));
            assert!(wide(&app).contains("Framing guide"), "target stays visible");
        }

        tx.send(WMsg::Stall("synthetic timeout".into())).unwrap();
        app.poll();
        assert!(!present(&wide(&app)));
        assert!(wide(&app).contains("not answering"));

        tx.send(cue("Ready", marker)).unwrap();
        app.poll();
        assert!(present(&wide(&app)));
        tx.send(WMsg::Authorizing).unwrap();
        app.poll();
        assert!(wide(&app).contains("Framing guide"));
        assert!(!present(&wide(&app)));

        app.on_key(KeyCode::Esc);
        assert!(app.enroll.is_none());
        app.on_key(KeyCode::Enter);
        assert!(!wide(&app).contains("Framing guide"));
        drain_loads(&mut app);
        wait_live_done(&mut app);
    });
}

#[test]
fn enroll_esc_cancels_and_signals_the_worker_to_stop() {
    let _sock = dead_socket();
    let mut app = test_app();
    let (_tx, enroll) = fake_enroll(0, 4);
    let stop = enroll.stop.clone();
    app.enroll = Some(enroll);
    app.on_key(KeyCode::Char('e'));
    assert!(app.enroll.is_some(), "other keys are dead mid-capture");
    assert!(app.input.is_none());
    app.on_key(KeyCode::Esc);
    assert!(app.enroll.is_none());
    assert!(
        stop.load(Ordering::Relaxed),
        "Esc must signal the worker thread to stop"
    );
    assert!(
        app.activity
            .iter()
            .any(|(_, m)| m.contains("enrollment cancellation requested")),
        "the cancel must be logged"
    );
    drain_loads(&mut app);
}

#[test]
fn enrollment_shows_calibration_hint_before_scan_one_and_clears_on_progress() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let t0 = Instant::now();
    app.clock_override = Some(t0);
    let (tx, enrollment) = fake_enroll(0, 10);
    app.enroll = Some(enrollment);

    tx.send(WMsg::CaptureStarted).unwrap();
    app.poll();

    // Immediately after CaptureStarted on an unobserved camera, keep default privacy line.
    let initial = draw_text_at(&app, 128, 48);
    let guide_row = initial
        .lines()
        .position(|line| line.contains("Framing guide"))
        .expect("framing guide header");
    assert!(initial.contains("Keep facing the camera and hold still"));
    assert!(initial.contains("Embeddings only"));
    assert!(!initial.contains("Calibrating camera pair"));

    // After 3 s still at 0 of 10 with no live framing frames, explain the one-time calibration
    // without shifting `guide_row`.
    app.clock_override = Some(t0 + Duration::from_secs(3));
    let calibrating = draw_text_at(&app, 128, 48);
    assert!(calibrating.contains("Keep facing the camera and hold still"));
    assert!(
        calibrating.contains("Calibrating camera pair before scan 1"),
        "{calibrating}"
    );
    assert_eq!(
        calibrating.lines().nth(guide_row),
        initial.lines().nth(guide_row),
        "calibration detail line must not shift the framing guide row"
    );
    // Narrow 80x24 pane clips cleanly without panicking or dropping the cue.
    let narrow = draw_text_at(&app, 80, 24);
    assert!(narrow.contains("Keep facing the camera and hold still"));
    assert!(narrow.contains("Calibrating camera pair"), "{narrow}");

    // As soon as scan 1 arrives, the calibration hint clears back to the normal detail line.
    tx.send(WMsg::Captured(1, 10)).unwrap();
    app.poll();
    let after_scan = draw_text_at(&app, 128, 48);
    assert!(!after_scan.contains("Calibrating camera pair"));
    assert!(after_scan.contains("1 of 10 captured"));
    assert_eq!(
        after_scan.lines().nth(guide_row),
        initial.lines().nth(guide_row)
    );

    // RGB-only host (`ir_dev == None`) suppresses the 3 s calibration hint even under
    // reduce_motion and keeps suppressing it after Source::Health expires (> 20 s).
    let mut rgb_only = test_app();
    rgb_only.screen = SC_PROFILES;
    rgb_only.reduce_motion = true;
    rgb_only.clock_override = Some(t0);
    rgb_only.health = Some(HealthInfo {
        tier: "convenience".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: None,
        mesh: true,
        adapter: false,
        rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
        ir_pad: None,
        version: env!("CARGO_PKG_VERSION").into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });
    rgb_only
        .freshness
        .observation_mut(Source::Health)
        .record(true, t0);
    let (tx_rgb, mut enroll_rgb) = fake_enroll(0, 10);
    enroll_rgb.camera_pair_at_start = rgb_only.enroll_camera_pair();
    rgb_only.enroll = Some(enroll_rgb);
    tx_rgb.send(WMsg::CaptureStarted).unwrap();
    rgb_only.poll();
    rgb_only.clock_override = Some(t0 + Duration::from_secs(10));
    let rgb_text = draw_text_at(&rgb_only, 128, 48);
    assert!(!rgb_text.contains("Calibrating camera pair"), "{rgb_text}");
    // Advance past Health's 20 s TTL and poll so Health expires to None while captured == 0.
    rgb_only.clock_override = Some(t0 + Duration::from_secs(25));
    rgb_only.poll();
    assert!(
        rgb_only.health.is_none(),
        "premise: Source::Health expires after 20 s while enrollment pauses light refresh"
    );
    let rgb_after_expiry = draw_text_at(&rgb_only, 128, 48);
    assert!(
        !rgb_after_expiry.contains("Calibrating camera pair"),
        "RGB-only suppression must survive Health expiry: {rgb_after_expiry}"
    );
    drain_loads(&mut rgb_only);
    wait_live_done(&mut rgb_only);

    // Even when Health expires during pre-capture authorization before CaptureStarted arrives,
    // the enrollment's opening camera_pair_at_start snapshot still suppresses the hint.
    let mut rgb_pre_expiry = test_app();
    rgb_pre_expiry.screen = SC_PROFILES;
    rgb_pre_expiry.reduce_motion = true;
    rgb_pre_expiry.clock_override = Some(t0);
    rgb_pre_expiry.health = Some(HealthInfo {
        tier: "convenience".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: None,
        mesh: true,
        adapter: false,
        rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
        ir_pad: None,
        version: env!("CARGO_PKG_VERSION").into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });
    rgb_pre_expiry
        .freshness
        .observation_mut(Source::Health)
        .record(true, t0);
    let (tx_pre, mut enroll_pre) = fake_enroll(0, 10);
    enroll_pre.camera_pair_at_start = rgb_pre_expiry.enroll_camera_pair();
    rgb_pre_expiry.enroll = Some(enroll_pre);
    rgb_pre_expiry.clock_override = Some(t0 + Duration::from_secs(25));
    rgb_pre_expiry.poll();
    assert!(rgb_pre_expiry.health.is_none());
    tx_pre.send(WMsg::CaptureStarted).unwrap();
    rgb_pre_expiry.poll();
    rgb_pre_expiry.clock_override = Some(t0 + Duration::from_secs(30));
    let pre_text = draw_text_at(&rgb_pre_expiry, 128, 48);
    assert!(
        !pre_text.contains("Calibrating camera pair"),
        "RGB-only suppression must survive Health expiry prior to CaptureStarted: {pre_text}"
    );
    drain_loads(&mut rgb_pre_expiry);
    wait_live_done(&mut rgb_pre_expiry);

    // Fresh pair-matched `needs_calibration: Some(false)` suppresses the 3 s hint even under
    // reduce_motion and keeps suppressing it after Source::Health expires.
    let mut qualified = test_app();
    qualified.screen = SC_PROFILES;
    qualified.reduce_motion = true;
    qualified.clock_override = Some(t0);
    qualified.health = Some(HealthInfo {
        tier: "secure".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: Some("/dev/video2".into()),
        mesh: true,
        adapter: false,
        rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
        ir_pad: Some(irlume_common::PadModelStatus::Loaded),
        version: env!("CARGO_PKG_VERSION").into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });
    qualified
        .freshness
        .observation_mut(Source::Health)
        .record(true, t0);
    qualified.capture_mode = Some(CaptureObservation {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        text: "concurrent (measured)".into(),
        runtime_context: None,
        qualification_context: None,
        needs_calibration: Some(false),
    });
    qualified
        .freshness
        .observation_mut(Source::Qualification)
        .record(true, t0);
    let (tx_q, mut enroll_q) = fake_enroll(0, 10);
    enroll_q.camera_pair_at_start = qualified.enroll_camera_pair();
    qualified.enroll = Some(enroll_q);
    tx_q.send(WMsg::CaptureStarted).unwrap();
    qualified.poll();
    qualified.clock_override = Some(t0 + Duration::from_secs(10));
    let q_text = draw_text_at(&qualified, 128, 48);
    assert!(!q_text.contains("Calibrating camera pair"), "{q_text}");
    qualified.clock_override = Some(t0 + Duration::from_secs(25));
    qualified.poll();
    assert!(qualified.health.is_none());
    let q_after_expiry = draw_text_at(&qualified, 128, 48);
    assert!(
        !q_after_expiry.contains("Calibrating camera pair"),
        "qualified IR suppression must survive Health expiry: {q_after_expiry}"
    );

    // Restore fresh Health for the stale and pair-mismatch negative checks.
    qualified.clock_override = Some(t0);
    qualified.health = Some(HealthInfo {
        tier: "secure".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: Some("/dev/video2".into()),
        mesh: true,
        adapter: false,
        rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
        ir_pad: Some(irlume_common::PadModelStatus::Loaded),
        version: env!("CARGO_PKG_VERSION").into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });
    qualified
        .freshness
        .observation_mut(Source::Health)
        .record(true, t0);

    // Stale or pair-mismatched `needs_calibration: Some(true)` does NOT fire at t=0.
    qualified.capture_mode = Some(CaptureObservation {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        text: "unmeasured".into(),
        runtime_context: None,
        qualification_context: None,
        needs_calibration: Some(true),
    });
    qualified
        .freshness
        .observation_mut(Source::Qualification)
        .invalidate();
    qualified.clock_override = Some(t0);
    let (tx_stale, enroll_stale) = fake_enroll(0, 10);
    qualified.enroll = Some(enroll_stale);
    tx_stale.send(WMsg::CaptureStarted).unwrap();
    qualified.poll();
    let stale_text = draw_text_at(&qualified, 128, 48);
    assert!(
        !stale_text.contains("Calibrating camera pair"),
        "invalidated qualification must not fire immediately at t=0: {stale_text}"
    );
    // Pair mismatch (different IR node) with fresh observation also does NOT fire at t=0.
    qualified.capture_mode.as_mut().unwrap().ir = "/dev/video9".into();
    qualified
        .freshness
        .observation_mut(Source::Qualification)
        .record(true, t0);
    let mismatch_text = draw_text_at(&qualified, 128, 48);
    assert!(
        !mismatch_text.contains("Calibrating camera pair"),
        "pair-mismatched qualification must not fire immediately at t=0: {mismatch_text}"
    );
    drain_loads(&mut qualified);
    wait_live_done(&mut qualified);

    // Fresh pair-matched `needs_calibration: Some(true)` shows immediately at t=0,
    // and any CaptureFraming event (even `position: None`) latches it off permanently.
    let (tx2, enrollment2) = fake_enroll(0, 10);
    app.enroll = Some(enrollment2);
    app.clock_override = Some(t0);
    app.capture_mode = Some(CaptureObservation {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        text: "unmeasured".into(),
        runtime_context: None,
        qualification_context: None,
        needs_calibration: Some(true),
    });
    app.freshness
        .observation_mut(Source::Qualification)
        .record(true, t0);
    tx2.send(WMsg::CaptureStarted).unwrap();
    app.poll();
    let immediate = draw_text_at(&app, 128, 48);
    assert!(
        immediate.contains("Calibrating camera pair before scan 1"),
        "{immediate}"
    );

    // Even a `position: None` live framing event proves scan capture has begun and latches it off.
    tx2.send(WMsg::CaptureFraming {
        position: None,
        sampled_mono_ms: irlume_common::enrollment_monotonic_ms().unwrap(),
    })
    .unwrap();
    app.poll();
    app.clock_override = Some(t0 + Duration::from_secs(10));
    let after_none_framing = draw_text_at(&app, 128, 48);
    assert!(
        !after_none_framing.contains("Calibrating camera pair"),
        "CaptureFraming(None) must latch calibration hint off without flickering back: {after_none_framing}"
    );

    drain_loads(&mut app);
    wait_live_done(&mut app);
}

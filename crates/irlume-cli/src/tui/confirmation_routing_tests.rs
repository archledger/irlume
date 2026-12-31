// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Shortcut confirmation dialogs, sudo outcomes, response mappers, and key routing.

fn confirmation_app() -> App {
    let mut app = test_app();
    app.advanced = true;
    app.fp.available = true;
    app.keyring_policy = Some("Tier 2".into());
    app.probes.debug_tracing = DebugTracingState::Inactive;
    app.preferences = Some(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::Explicit(
            irlume_common::config::FaceSensorPolicy::IrOnlyExperimental,
        ),
        privileged_face_consent: Some(false),
        enforce_biopolicy: Some(true),
        consent_overridden: false,
        biopolicy_overridden: false,
        forbid_external_cameras: Some(true),
    });
    app
}

fn assert_same_suspend(actual: &Suspend, expected: &Suspend) {
    assert_eq!(
        std::mem::discriminant(actual),
        std::mem::discriminant(expected)
    );
    match (actual, expected) {
        (Suspend::Biopolicy(a), Suspend::Biopolicy(b))
        | (Suspend::PrivilegedConsent(a), Suspend::PrivilegedConsent(b))
        | (Suspend::FaceSensorPolicy(a), Suspend::FaceSensorPolicy(b))
        | (Suspend::LogsDebug(a), Suspend::LogsDebug(b)) => assert_eq!(a, b),
        _ => {}
    }
}

fn confirm_suspended_action(app: &mut App) {
    assert!(app.suspend.is_none(), "the command must not be queued yet");
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Sus(_)))));
    app.on_key(KeyCode::Char('y'));
    assert!(app.confirm.is_none());
}

macro_rules! confirms_shortcut {
    ($name:ident, $screen:expr, $key:expr, $expected:expr) => {
        #[test]
        fn $name() {
            let _guard = dead_socket();
            let expected = $expected;
            for cancel in [KeyCode::Esc, KeyCode::Char('n')] {
                let mut app = confirmation_app();
                app.screen = $screen;
                app.on_key(KeyCode::Char($key));
                assert!(app.suspend.is_none(), "first activation must only ask");
                let (question, verb, act) = app.confirm.as_ref().expect("confirmation");
                assert!(!question.is_empty() && !verb.is_empty());
                let ConfirmAct::Sus(action) = act else {
                    panic!("the confirmation must retain the command");
                };
                assert_same_suspend(action, &expected);
                app.on_key(KeyCode::Enter);
                assert!(app.suspend.is_none() && app.confirm.is_some());
                app.on_key(cancel);
                assert!(app.suspend.is_none() && app.confirm.is_none());
                app.on_key(KeyCode::Char($key));
                assert!(app.suspend.is_none());
                app.on_key(KeyCode::Char('y'));
                assert_same_suspend(app.suspend.as_ref().expect("confirmed command"), &expected);
                assert!(app.confirm.is_none());
                assert!(app.op.is_none() && app.enroll.is_none());
            }
        }
    };
}

confirms_shortcut!(login_shortcut_confirms, SC_PAM, 'w', Suspend::LoginEnable);

confirms_shortcut!(
    overview_login_shortcut_confirms,
    SC_WELCOME,
    'w',
    Suspend::LoginEnable
);

confirms_shortcut!(
    sudo_wiring_shortcut_confirms,
    SC_PAM,
    'u',
    Suspend::LoginEnableSudo
);

confirms_shortcut!(
    polkit_wiring_shortcut_confirms,
    SC_PAM,
    'p',
    Suspend::LoginEnablePolkit
);

confirms_shortcut!(
    emitter_setup_shortcut_confirms,
    SC_CAMERAS,
    's',
    Suspend::IrSetup
);

confirms_shortcut!(
    pcr_policy_shortcut_confirms,
    SC_KEYRING,
    'p',
    Suspend::PcrlockMakePolicy
);

confirms_shortcut!(
    fingerprint_add_shortcut_confirms,
    SC_FINGERPRINT,
    'a',
    Suspend::FingerprintAdd
);

confirms_shortcut!(
    fingerprint_enable_shortcut_confirms,
    SC_FINGERPRINT,
    'e',
    Suspend::FingerprintEnable
);

confirms_shortcut!(
    fingerprint_disable_shortcut_confirms,
    SC_FINGERPRINT,
    'd',
    Suspend::FingerprintDisable
);

confirms_shortcut!(
    biopolicy_disable_shortcut_confirms,
    SC_SETTINGS,
    'b',
    Suspend::Biopolicy(false)
);

confirms_shortcut!(
    dual_sensor_shortcut_confirms,
    SC_SETTINGS,
    'o',
    Suspend::FaceSensorPolicy(false)
);

confirms_shortcut!(
    consent_required_shortcut_confirms,
    SC_SETTINGS,
    'p',
    Suspend::PrivilegedConsent(true)
);

confirms_shortcut!(
    debug_logging_shortcut_confirms,
    SC_REPAIR,
    't',
    Suspend::LogsDebug(true)
);

confirms_shortcut!(
    overview_update_shortcut_confirms,
    SC_WELCOME,
    'u',
    Suspend::Update
);

#[test]
fn privileged_logs_shortcut_confirms() {
    let _sock = dead_socket();
    let mut app = confirmation_app();
    app.screen = SC_REPAIR;
    // [w] opens the non-blocking in-TUI LogsDrawer directly without sudo.
    app.on_key(KeyCode::Char('w'));
    assert!(app.logs_drawer.is_some());
    assert!(app.confirm.is_none());
    assert!(app.suspend.is_none());
    drain_loads(&mut app);
    // When journalctl reports permission denied, [S] escalates via confirmation to Suspend::Logs.
    app.logs_drawer = Some(LogsDrawer::from_entries(&[], Some("insufficient permissions")));
    app.on_key(KeyCode::Char('S'));
    assert!(app.logs_drawer.is_none());
    assert!(app.suspend.is_none());
    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::Logs)))),
        "sudo logs escalation must confirm first"
    );
    app.on_key(KeyCode::Char('y'));
    assert!(matches!(app.suspend, Some(Suspend::Logs)));
}

confirms_shortcut!(
    liveness_shortcut_confirms,
    SC_REPAIR,
    'l',
    Suspend::SelfTestLiveness
);

#[test]
fn support_report_shortcut_confirms() {
    let mut app = confirmation_app();
    app.screen = SC_REPAIR;
    app.on_key(KeyCode::Char('s'));
    assert!(app.suspend.is_none());
    assert!(app.support_report_sheet.is_none());
    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::SupportReport))),
        "support report must confirm before writing a file"
    );
    app.on_key(KeyCode::Char('n'));
    assert!(app.confirm.is_none());
    assert!(app.support_report_sheet.is_none());
}

#[test]
fn daemon_start_confirmation_cancellation_clears_parked_enrollment() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('e'));
    assert!(app.suspend.is_none());
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::RestartDaemon)))
    ));
    assert!(matches!(app.resume_enroll, Some(ResumeEnroll::New)));
    app.on_key(KeyCode::Esc);
    assert!(app.confirm.is_none() && app.suspend.is_none() && app.resume_enroll.is_none());
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('e'));
    app.on_key(KeyCode::Char('y'));
    assert!(matches!(app.suspend, Some(Suspend::RestartDaemon)));
    assert!(matches!(app.resume_enroll, Some(ResumeEnroll::New)));
}

#[test]
fn read_only_shortcuts_remain_direct() {
    let _sock = dead_socket();
    for (screen, key, expected) in [
        (SC_PAM, 's', Suspend::LoginStatus),
        (SC_REPAIR, 'a', Suspend::Diag),
        (SC_FINGERPRINT, 't', Suspend::FingerprintVerify),
    ] {
        let mut app = confirmation_app();
        app.screen = screen;
        app.on_key(KeyCode::Char(key));
        assert!(app.confirm.is_none());
        assert_same_suspend(app.suspend.as_ref().expect("read-only command"), &expected);
    }
    // Diagnostics [d] opens the read-only in-TUI DoctorSheet directly without confirmation.
    let mut app = confirmation_app();
    app.screen = SC_REPAIR;
    app.on_key(KeyCode::Char('d'));
    assert!(app.confirm.is_none());
    assert!(app.suspend.is_none());
    assert!(app.doctor_sheet.is_some());
    drain_loads(&mut app);
}

#[test]
fn parity_keys_route_to_the_right_actions() {
    use ratatui::crossterm::Command;

    // The new per-screen actions: keys must set the right suspend/confirm,
    // and destructive ones must go through the y/n gate, not act directly.
    //
    // A readable config, because [b] now refuses to pick a direction it
    // cannot read: the shipped settings.conf is 0600 root-owned, so an
    // unprivileged run sees EACCES and must say so rather than offer to
    // enable a gate that may already be enforcing.
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("irlume-tui-parity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("settings.conf"), "enforce_biopolicy=0\n").unwrap();
    let old_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
    std::env::set_var("IRLUME_CONFIG_DIR", &dir);
    std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

    let mut app = test_app();
    app.screen = SC_PAM;
    app.on_key(KeyCode::Char('u'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::LoginEnableSudo)));
    app.suspend = None;
    app.on_key(KeyCode::Char('p'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::LoginEnablePolkit)));
    app.suspend = None;
    // Un-wire: confirm first, nothing suspended yet; [y] flips it over.
    app.on_key(KeyCode::Char('x'));
    assert!(app.suspend.is_none());
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::LoginDisable)))
    ));
    app.on_key(KeyCode::Char('y'));
    assert!(matches!(app.suspend, Some(Suspend::LoginDisable)));
    app.suspend = None;

    // Fingerprint: reset is confirm-gated; verify honors reader absence.
    app.screen = SC_FINGERPRINT;
    app.fp.available = false;
    app.on_key(KeyCode::Char('t'));
    assert!(app.suspend.is_none(), "no reader: verify must not suspend");
    app.fp.available = true;
    app.on_key(KeyCode::Char('t'));
    assert!(matches!(app.suspend, Some(Suspend::FingerprintVerify)));
    app.suspend = None;
    app.on_key(KeyCode::Char('x'));
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::FingerprintReset)))
    ));
    app.on_key(KeyCode::Esc); // cancel path leaves nothing armed
    assert!(app.confirm.is_none() && app.suspend.is_none());

    // Repair debug toggle and Overview updater.
    app.advanced = true;
    app.probes.debug_tracing = DebugTracingState::Inactive;
    app.screen = SC_REPAIR;
    app.on_key(KeyCode::Char('t'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::LogsDebug(_))));
    app.suspend = None;
    app.screen = SC_WELCOME;
    app.on_key(KeyCode::Char('u'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::Update)));
    app.suspend = None;

    // Biopolicy [b]: enabling (from off) is confirm-gated; the confirm's
    // affirmative names the specific verb and carries the enable suspend.
    app.screen = SC_SETTINGS;
    app.preferences = Some(irlume_common::PreferencesState::observe());
    app.on_key(KeyCode::Char('b'));
    assert!(
        app.suspend.is_none(),
        "enabling biopolicy must confirm first"
    );
    match &app.confirm {
        Some((q, verb, ConfirmAct::Sus(Suspend::Biopolicy(true)))) => {
            assert!(q.contains("biopolicy") && *verb == "Enable");
        }
        _ => panic!("expected the biopolicy-enable confirm"),
    }
    app.on_key(KeyCode::Char('y'));
    assert!(matches!(app.suspend, Some(Suspend::Biopolicy(true))));
    app.suspend = None;

    // Check the capture commands as well as the selection state.
    let mut expected = String::new();
    assert!(!app.mouse_select);
    app.on_key(KeyCode::Char('M'));
    assert!(app.mouse_select);
    event::DisableMouseCapture.write_ansi(&mut expected).unwrap();
    assert_eq!(app.mouse_output, expected.as_bytes());
    app.on_key(KeyCode::Char('M'));
    assert!(!app.mouse_select);
    event::EnableMouseCapture.write_ansi(&mut expected).unwrap();
    assert_eq!(app.mouse_output, expected.as_bytes());
    match old_cfg {
        Some(v) => std::env::set_var("IRLUME_CONFIG_DIR", v),
        None => std::env::remove_var("IRLUME_CONFIG_DIR"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn confirm_modal_question_wraps_in_body() {
    let mut app = test_app();
    let question = format!(
        "Delete profile '{}ZZTARGETZZ' and all its scans?",
        ["word"; 20].join(" ")
    );
    app.confirm = Some((question, "Confirm", ConfirmAct::Daemon(Request::Ping)));
    let mut term = Terminal::new(TestBackend::new(80, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("ZZTARGETZZ"),
        "end of a long confirm question was clipped:\n{text}"
    );
    // The affirmative carries the verb now (GNOME HIG), cancel is first.
    assert!(
        text.contains("[y] Confirm"),
        "deliberate-confirm hint missing"
    );
    assert!(text.contains("Cancel"), "cancel option missing");
}

// Regression: f00f316. At MAX_PROFILES the guidance said only "delete one
// first"; refreshing your own face is what [a] Improve Recognition does,
// so the at-cap message must point there.
#[test]
fn audit_enroll_at_cap_points_to_improve_recognition() {
    let mut app = test_app();
    app.daemon_up = true; // skip the daemon gate; the cap check is next
    app.profiles = (0..MAX_PROFILES)
        .map(|i| ProfileSummary {
            name: format!("p{i}"),
            scans: Vec::new(),
            scans_by_recognizer: Default::default(),
            live_recognizer: None,
            ir: None,
            scan_captured_at: Vec::new(),
            coverage: None,
        })
        .collect();
    app.begin_enroll();
    assert!(
        app.input.is_some(),
        "an existing person must still reach matching at the profile cap"
    );
    let (_, msg) = app.activity.last().expect("a cap message is logged");
    assert!(
        msg.contains("Improve Recognition"),
        "at-cap guidance must name the add-scan path, got: {msg}"
    );
}

// Regression: 093dc56. Destructive confirms used to cancel on ANY key
// other than [y]; a stray keypress must now be ignored, and only [n] or
// Esc may cancel.
#[test]
fn confirm_ignores_stray_keys_and_cancels_only_on_n_or_esc() {
    let mut app = test_app();
    app.confirm = Some((
        "Delete profile 'x'?".into(),
        "Confirm",
        ConfirmAct::Daemon(Request::Ping),
    ));
    app.on_key(KeyCode::Char('x'));
    app.on_key(KeyCode::Char(' '));
    app.on_key(KeyCode::Enter);
    assert!(
        app.confirm.is_some(),
        "a stray key must not cancel a destructive confirm"
    );
    app.on_key(KeyCode::Char('n'));
    assert!(app.confirm.is_none(), "[n] cancels");
    app.confirm = Some((
        "Delete scan 's'?".into(),
        "Delete",
        ConfirmAct::Daemon(Request::Ping),
    ));
    app.on_key(KeyCode::Esc);
    assert!(app.confirm.is_none(), "Esc cancels");
}

// Regression: 093dc56. Uninstall must not run off keypresses alone: [U]
// opens a typed challenge, a wrong word cancels, and only the exact word
// "uninstall" reaches the sudo teardown.
#[test]
fn uninstall_requires_typed_word() {
    let mut app = test_app();
    app.screen = SC_WELCOME;
    app.on_key(KeyCode::Char('U'));
    assert!(
        matches!(app.input, Some((_, _, Pending::UninstallConfirm))),
        "[U] must open the typed uninstall challenge"
    );
    for c in "yes".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    assert!(app.input.is_none());
    assert!(
        app.suspend.is_none(),
        "a wrong word must not trigger the uninstall"
    );
    app.on_key(KeyCode::Char('U'));
    for c in "uninstall".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    assert!(
        matches!(app.suspend, Some(Suspend::Uninstall)),
        "the exact word must proceed to the sudo teardown"
    );
}

// Regression: cae2eea. The error banner says "press any key to dismiss",
// but PgUp/PgDn used to scroll the activity log instead of dismissing.
// Dismiss must take the key first; the NEXT PgUp scrolls.
#[test]
fn error_banner_dismissed_by_pgup_before_scroll() {
    let mut app = test_app();
    for i in 0..20 {
        app.log('·', format!("line {i}"));
    }
    app.error = Some("camera busy".into());
    app.on_key(KeyCode::PageUp);
    assert!(app.error.is_none(), "PgUp must dismiss the banner");
    assert_eq!(app.act_scroll, 0, "the dismissing key must not also scroll");
    app.on_key(KeyCode::PageUp);
    assert_eq!(app.act_scroll, 3, "with no banner up, PgUp scrolls");
}

// Regression: cae2eea. During a running op every key but q/Esc is
// swallowed, so the footer must not advertise the dead nav/action keys.
#[test]
fn footer_shows_minimal_keys_during_op() {
    let mut app = test_app();
    let (_tx, op) = fake_op();
    app.op = Some(op);
    let mut term = Terminal::new(TestBackend::new(100, 3)).unwrap();
    term.draw(|f| app.draw_footer(f, f.area())).unwrap();
    let text = rendered(&term);
    assert!(text.contains("working"), "op footer missing, got:\n{text}");
    assert!(
        !text.contains("switch tab"),
        "footer advertises dead nav keys during an op:\n{text}"
    );
    // Sanity: the normal footer returns once the op is gone (Simple Mode
    // shows primary CTA + More + Help; Advanced adds sections + shortcuts).
    app.op = None;
    term.draw(|f| app.draw_footer(f, f.area())).unwrap();
    let text = rendered(&term);
    assert!(text.contains("More") && text.contains("Help"), "{text}");
    app.advanced = true;
    term.draw(|f| app.draw_footer(f, f.area())).unwrap();
    let adv_text = rendered(&term);
    assert!(
        adv_text.contains("sections") && adv_text.contains("shortcuts"),
        "{adv_text}"
    );
}

// Regression: cae2eea. caps/fp_present were captured once at startup, so a
// camera hot-plugged after launch never revealed its tabs. refresh() must
// re-derive them. The seeded value is impossible for capabilities() to
// return (rgb is true whenever ir_pair is), so a frozen field keeps it and
// a re-derived one cannot.
#[test]
fn no_tui_code_path_enumerates_cameras_locally() {
    // #187: the TUI must never open a video node. Gating on "is the
    // daemon up" was not enough, because a Ping that times out (exactly
    // what a camera-busy daemon produces) read as down and licensed the
    // opens. The rule is now absolute, so it is pinned as a source
    // property: no camera-enumerating call may appear in this module
    // outside tests. An instrumented run is the empirical half (strace
    // counted 12 node opens before this change, 0 after); this catches
    // a reintroduction at review time instead.
    let src_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src_root.join("tui.rs")];
    let mut stack = vec![src_root.join("tui")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read src/tui") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name.ends_with("_tests.rs") {
                continue;
            }
            files.push(path);
        }
    }
    assert!(
        files.len() >= 15,
        "expected every production TUI module to be scanned, got {}",
        files.len()
    );
    for path in files {
        let src = std::fs::read_to_string(&path).expect("read TUI source");
        let end = [
            src.find("\n#[cfg(test)]\nmod "),
            src.find("\n#[cfg(test)]\npub(crate) mod "),
            src.find("\nmod tests"),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(src.len());
        let body = &src[..end];
        for banned in [
            "irlume_camera::discover_nodes",
            "irlume_camera::list_pairs",
            "irlume_camera::capabilities",
            "irlume_camera::privacy_engaged",
            // Falls through to discovery when no pair is configured, and it
            // sat in a per-frame draw path (#187 review).
            "irlume_camera::select_pair",
        ] {
            assert!(
                !body.contains(banned),
                "{}: {banned} opens video nodes; the TUI must ask the daemon (#187)",
                path.display()
            );
        }
    }
}

#[test]
fn health_supplies_capabilities_while_the_daemon_is_up() {
    // The other half of #187: having stopped probing, the TUI must still
    // know what hardware it has, from the daemon that already has the
    // cameras open. A secure tier means a usable IR pair; a reported RGB
    // device means RGB capture works.
    let secure = HealthInfo {
        tier: "secure".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: Some("/dev/video2".into()),
        mesh: true,
        adapter: false,
        rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
        ir_pad: Some(irlume_common::PadModelStatus::Loaded),
        version: "test".into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    };
    let caps = App::caps_from_health(&secure);
    assert!(
        caps.ir_pair && caps.rgb,
        "secure tier is an IR pair: {caps:?}"
    );
    let convenience = HealthInfo {
        tier: "convenience".into(),
        ir_dev: None,
        ..secure.clone()
    };
    let caps = App::caps_from_health(&convenience);
    assert!(
        !caps.ir_pair,
        "only the secure tier means an IR pair: {caps:?}"
    );
    assert!(caps.rgb, "an RGB device was reported: {caps:?}");
    let none = HealthInfo {
        tier: "none".into(),
        rgb_dev: None,
        ir_dev: None,
        ..secure
    };
    let caps = App::caps_from_health(&none);
    assert!(!caps.ir_pair && !caps.rgb, "no devices reported: {caps:?}");
}

#[test]
fn refresh_rederives_hardware_capabilities() {
    // The async flavor of the old property: a LANDED sweep replaces a
    // stale capability snapshot. refresh() itself only requests
    // (full_refresh_requests_the_machine_snapshot pins that), and an
    // unlanded snapshot must replace nothing
    // (full_refresh_does_not_replace_known_caps_with_unobserved_defaults).
    let _guard = dead_socket();
    let impossible = irlume_camera::Caps {
        ir_pair: true,
        rgb: false,
    };
    let mut app = test_app();
    app.caps = impossible;
    // An OBSERVED no-camera machine. `caps_probed` is what makes it an
    // observation rather than the unprobed default: since #187 the sweep
    // skips the device probe while the daemon is up, so the flag is the
    // only thing separating "looked, found none" from "did not look".
    app.probes = Probes {
        caps_probed: true,
        ..Probes::default()
    };
    app.probes_landed = true;
    app.recompute_checks();
    assert_ne!(
        app.caps, impossible,
        "a landed sweep must replace the stale capability snapshot"
    );
    assert!(
        app.caps.rgb || !app.caps.ir_pair,
        "re-derived caps must satisfy the capabilities() invariant"
    );
}

// Regression: cae2eea. The double-entry password stash must be Zeroizing,
// not a plain String, so the first entry is wiped on drop. This is a
// type-level check: reverting the stash to Option<String> breaks the
// return type below at compile time.
#[test]
fn password_stash_is_zeroizing() {
    fn stash(p: Pending) -> Option<zeroize::Zeroizing<String>> {
        match p {
            Pending::KeyringPw(s) => s,
            Pending::RecoveryPw(s) => s,
            _ => None,
        }
    }
    let k = stash(Pending::KeyringPw(Some(zeroize::Zeroizing::new(
        "pw".to_string(),
    ))));
    assert_eq!(k.as_deref().map(String::as_str), Some("pw"));
    let r = stash(Pending::RecoveryPw(Some(zeroize::Zeroizing::new(
        "phrase".to_string(),
    ))));
    assert_eq!(r.as_deref().map(String::as_str), Some("phrase"));
}

// Regression: 1da8bd3. refresh_light used to fire ~6 sequential daemon
// reads with long budgets, so a wedged daemon (accepting but never
// answering) froze the UI thread. The fix polls Ping first on a short
// budget and skips the remaining reads when it gets no answer. The fake
// daemon here accepts connections and never replies; only ONE connection
// (the Ping probe) may arrive.
#[test]
fn wedged_daemon_poll_short_circuits_after_ping() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let sock = std::env::temp_dir().join(format!("irlume-tui-wedge-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            counter.fetch_add(1, Ordering::SeqCst);
            held.push(stream); // hold the connection open, never answer
        }
    });
    std::env::set_var("IRLUME_SOCKET", &sock);
    // The gather itself (now on a worker) still short-circuits: one
    // unanswered Ping, nothing else touches the wedged daemon.
    let start = std::time::Instant::now();
    let l = LightState::gather("testuser");
    assert!(!l.daemon_up, "an unanswered Ping means the daemon is down");
    assert!(l.health.is_none());
    // Not an exact count: other tests' background workers are detached
    // and one can connect to whatever IRLUME_SOCKET names at that moment,
    // which put a stray accept here on the archhost runner. The bound
    // still discriminates the defect this guards: a gather that does NOT
    // skip after the failed Ping makes five connections BY ITSELF
    // (Ping, Health, KeyringInfo, HasSealedPassword, RecoveryStatus), so
    // any non-skipping gather fails this even with zero strays.
    let accepted = accepted.load(Ordering::SeqCst);
    assert!(
        (1..5).contains(&accepted),
        "a wedged daemon may see the Ping probe (plus a stray worker), never \
         the full poll set; accepted {accepted}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "the status poll must fail fast, not sit through full read budgets"
    );
    // And the UI-thread side never blocks at all: refresh_light only
    // SPAWNS the gather. This is the property the whole async split
    // exists for; the inline version cost up to one full poll budget
    // per tick against a busy daemon.
    let mut app = test_app();
    app.daemon_up = true;
    app.health = Some(HealthInfo {
        tier: "secure".into(),
        rgb_dev: None,
        ir_dev: None,
        mesh: true,
        adapter: false,
        rgb_pad: None,
        ir_pad: None,
        version: "test".into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });
    let start = std::time::Instant::now();
    app.refresh_light();
    assert!(
        start.elapsed() < Duration::from_millis(250),
        "refresh_light must not block the UI thread"
    );
    assert!(app.light_load.is_some(), "a gather must be in flight");
    // Landing the wedge result applies it: daemon down, stale health gone.
    for _ in 0..200 {
        app.poll();
        if !app.daemon_up {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    std::env::remove_var("IRLUME_SOCKET");
    let _ = std::fs::remove_file(&sock);
    assert!(!app.daemon_up, "the landed wedge result must apply");
    assert!(app.health.is_none(), "stale health must be cleared");
}

// Regression: 1da8bd3. After a merge confirm the continuation worker
// restarts its own count at 1, but the profile already holds the merged
// scan; the on-screen counter must add the EnrollUi base offset instead of
// restarting at 0.
#[test]
fn merge_continuation_scan_counter_keeps_base_offset() {
    let mut app = test_app();
    let (tx, enroll) = fake_enroll(1, 4); // one scan merged in already
    app.enroll = Some(enroll);
    tx.send(WMsg::Captured(1, 4)).unwrap();
    app.poll();
    let (_, msg) = app.activity.last().expect("a capture line is logged");
    assert_eq!(
        msg, "captured scan 2/5",
        "the counter must continue past the merged scan, not restart"
    );
}

// Regression: 4780805. PgUp/PgDn used to be swallowed by the op and enroll
// key gates; the activity panel must stay scrollable mid-op and mid-enroll,
// exactly when lines stream fastest.
#[test]
fn activity_scroll_reaches_panel_during_op_and_enroll() {
    let mut app = test_app();
    for i in 0..30 {
        app.log('·', format!("line {i}"));
    }
    let (_tx, op) = fake_op();
    app.op = Some(op);
    app.on_key(KeyCode::PageUp);
    assert_eq!(app.act_scroll, 3, "PgUp must scroll during a running op");
    app.on_key(KeyCode::PageDown);
    assert_eq!(app.act_scroll, 0, "PgDn must scroll during a running op");
    app.op = None;
    let (_tx2, enroll) = fake_enroll(0, 4);
    app.enroll = Some(enroll);
    app.on_key(KeyCode::PageUp);
    assert_eq!(app.act_scroll, 3, "PgUp must scroll during enrollment");
    assert!(app.enroll.is_some(), "PgUp must not cancel the enrollment");
}

// Regression: f709fff. Repair "logs" was bound to [v], which the global
// basic/all-tabs toggle swallows in on_key before on_action ever runs, so
// the action was dead. The binding is [g]; [v] must keep toggling the view
// without opening logs.
#[test]
fn repair_logs_binding_not_swallowed_by_global_toggle() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.on_key(KeyCode::Char('v'));
    assert!(app.advanced, "[v] is the global view toggle");
    assert!(app.logs_drawer.is_none(), "[v] must not open the logs view");
    assert!(app.suspend.is_none(), "[v] must not suspend to logs");
    app.screen = SC_REPAIR;
    app.on_key(KeyCode::Char('w'));
    assert!(
        app.logs_drawer.is_some(),
        "the advertised logs key must actually reach the Repair action"
    );
    drain_loads(&mut app);
}

// Regression: 0be786b. A cancelled or failed sudo during the enroll
// daemon-gate must drop the parked enrollment immediately; before the fix
// the resume path sat through a ~10s daemon wait for a daemon that was
// never started. Uses a fake `sudo` that exits 1 (the cancelled case).
#[test]
fn sudo_failure_drops_parked_enrollment() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("irlume-fake-sudo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("sudo");
    std::fs::write(&fake, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut app = test_app();
    app.resume_enroll = Some(ResumeEnroll::New);
    // Invoke only the harmless fixture. The privileged command builder has
    // its own tests; this exercises the child-exit state transition.
    app.sudo_step_as("start the daemon", &[fake.to_str().unwrap()], true);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        app.resume_enroll.is_none(),
        "a failed sudo must drop the parked enrollment immediately"
    );
    assert!(
        app.error.is_some(),
        "the failure must raise the error banner"
    );
}

/// Exercise the real child-process path with a harmless partial write.
/// Execute the temporary script directly, without elevation or PATH changes.
fn privileged_command_outcome(script: Option<&str>) -> (App, bool) {
    use std::os::unix::fs::PermissionsExt;
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!(
        "irlume-command-outcome-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&dir).unwrap();
    let command = dir.join("command");
    if let Some(script) = script {
        std::fs::write(
            &command,
            format!("#!/bin/sh\nprintf applied > \"$1\"\n{script}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let marker = dir.join("partial-change");
    let mut app = test_app();
    app.resume_enroll = Some(ResumeEnroll::New);
    app.sudo_step_as(
        "test action",
        &[command.to_str().unwrap(), marker.to_str().unwrap()],
        true,
    );
    let changed = marker.exists();
    std::fs::remove_dir_all(&dir).unwrap();
    (app, changed)
}

#[test]
fn sudo_failure_does_not_claim_a_partial_change_was_rolled_back() {
    for script in ["exit 7", "kill -TERM $$"] {
        let (app, changed) = privileged_command_outcome(Some(script));
        assert!(changed, "the command changed state before failing");
        let error = app.error.as_ref().expect("failed action must be visible");
        assert!(
            !error.contains("not applied"),
            "false rollback claim: {error}"
        );
        assert!(
            error.contains("may"),
            "partial completion is uncertain: {error}"
        );
        assert!(error.contains("review"), "show a recovery step: {error}");
        assert!(app.resume_enroll.is_none());
        assert!(!app.activity.iter().any(|(icon, _)| *icon == '✓'));
    }
}

#[test]
fn sudo_launch_failure_never_claims_completion_or_resumes_enrollment() {
    let (app, changed) = privileged_command_outcome(None);
    assert!(!changed);
    let error = app.error.as_ref().expect("launch failure must be visible");
    assert!(error.contains("could not start"), "got: {error}");
    assert!(app.resume_enroll.is_none());
    assert!(!app.activity.iter().any(|(icon, _)| *icon == '✓'));
}

#[test]
fn sudo_success_preserves_parked_enrollment_and_reports_completion() {
    let (app, changed) = privileged_command_outcome(Some("exit 0"));
    assert!(changed);
    assert!(app.error.is_none());
    assert!(app.resume_enroll.is_some());
    assert!(app.activity.iter().any(|(icon, _)| *icon == '✓'));
}

// ---- pure helpers -----------------------------------------------------

#[test]
fn map_ok_routes_ack_error_and_unexpected() {
    assert_eq!(map_ok(Response::Ok("done".into())), (true, "done".into()));
    assert_eq!(
        map_ok(Response::Error("boom".into())),
        (false, "boom".into())
    );
    let (ok, msg) = map_ok(Response::Pong);
    assert!(!ok);
    assert!(msg.contains("unexpected"), "got: {msg}");
}

/// A recognition test reads as who matched or, in the Overview's
/// words, the outcome and why nothing did; how the matcher measured
/// never shows, not even when the daemon's reason prose carries it
/// (ADR-0030 §2).
#[test]
fn map_identify_names_the_profile_or_the_cause_and_never_the_score() {
    use irlume_common::OutcomeCause as C;
    let identified = |user: Option<&str>, cause, reason: &str| Response::Identified {
        user: user.map(Into::into),
        profile: user.map(|_| "Face Profile 1".into()),
        score: 0.8125,
        live: true,
        reason: reason.into(),
        cause,
    };
    assert_eq!(
        map_identify(identified(Some("alice"), None, "")),
        (true, "recognized: Face Profile 1".into())
    );
    let mut texts = vec![map_identify(identified(Some("alice"), None, "")).1];
    for cause in attempts::ALL_CAUSES.iter().copied().map(Some).chain([None]) {
        let (ok, text) = map_identify(identified(
            None,
            cause,
            "score 0.412 below threshold 0.500 (cosine similarity)",
        ));
        assert!(!ok);
        // The daemon's filing of each cause, written out: a face
        // verdict, a cause this client cannot place and the two
        // refusals it decides before any camera were decisions; the
        // rest stopped the test first. Either way the outcome is said,
        // not left to colour (§1.5). No wildcard: a new cause does not
        // compile until it is placed here.
        let outcome = match cause {
            None
            | Some(
                C::NoFace
                | C::LivenessRefused
                | C::BelowThreshold
                | C::RetryThrottled
                | C::MethodNotAvailable
                | C::Unknown,
            ) => "refused",
            Some(
                C::PrivacyShutter
                | C::CameraUnavailable
                | C::NotEnrolledOnThisCamera
                | C::SetupUnavailable
                | C::Cancelled
                | C::TimedOut
                | C::Policy
                | C::Configuration
                | C::DaemonStarting
                | C::CameraInUse
                | C::LidClosed
                | C::StartupTimedOut
                | C::CaptureBlocked
                | C::Other,
            ) => "did not complete",
        };
        assert_eq!(
            text,
            format!("{outcome}: {}", attempts::cause_phrase(cause)),
            "{cause:?}"
        );
        texts.push(text);
    }
    assert_eq!(
        map_identify(identified(
            None,
            Some(irlume_common::OutcomeCause::BelowThreshold),
            ""
        ))
        .1,
        "refused: not recognized as an enrolled face"
    );
    // An engine that could not measure the capture sends `Other`: the
    // test did not complete, whatever the reason prose says.
    assert_eq!(
        map_identify(identified(
            None,
            Some(irlume_common::OutcomeCause::Other),
            ""
        ))
        .1,
        "did not complete: no reason recorded"
    );
    // The probe throttle and a face method that is not configured are
    // refusals the daemon decides before any camera and files as such,
    // as the Overview then shows them; a camera that cannot be used
    // did not let the test run.
    for (cause, expected) in [
        (
            C::RetryThrottled,
            "refused: Face attempt limited; use your password. Check irlume retry status.",
        ),
        (
            C::MethodNotAvailable,
            "refused: face unlock is not the configured method",
        ),
        (C::CameraUnavailable, "did not complete: camera unavailable"),
    ] {
        assert_eq!(map_identify(identified(None, Some(cause), "")).1, expected);
    }
    // An older daemon cannot parse IdentifyFor and says only this.
    let (ok, text) = map_identify(Response::Error("bad request".into()));
    assert!(!ok);
    assert_eq!(
        text,
        "recognition test needs a newer irlumed; restart it after the upgrade"
    );
    texts.push(text);
    // A daemon still loading its models refuses in a login's words and
    // files the test as not completed because it was starting.
    let (ok, text) = map_identify(Response::Error(
        "irlumed is still starting (loading models); retry, or use your password".into(),
    ));
    assert!(!ok);
    assert_eq!(text, "did not complete: the daemon was still starting");
    texts.push(text);
    // Any other refusal ran no test and is the daemon's own words.
    for refusal in [
        "camera busy: this account already has a camera operation in flight",
        "camera busy: other work is in progress; retry in a moment",
        "not authorized to test recognition for 'alice'",
    ] {
        assert_eq!(
            map_identify(Response::Error(refusal.into())),
            (false, format!("did not complete: {refusal}"))
        );
    }
    assert!(!map_identify(Response::Pong).0);
    for text in texts {
        let lower = text.to_lowercase();
        for word in attempts::FORBIDDEN_WORDS {
            assert!(!lower.contains(word), "{text}");
        }
    }
}

#[test]
fn map_confirm_accepts_ok_and_password_forgotten() {
    assert!(map_confirm(Response::Ok("deleted".into())).0);
    let (ok, msg) = map_confirm(Response::PasswordForgotten);
    assert!(ok);
    assert!(msg.contains("disarmed"), "got: {msg}");
    assert!(!map_confirm(Response::Error("e".into())).0);
}

/// The daemon's replies to a camera removal name the group by its id,
/// which the TUI never shows; any other refusal is its own words.
#[test]
fn map_camera_removed_never_echoes_the_group_id() {
    let id = "abc123";
    let (ok, text) = map_camera_removed(
        Response::Ok(format!(
            "camera group '{id}' removed; in-flight use refuses at its boundary"
        )),
        id,
    );
    assert!(ok);
    assert!(!text.contains(id) && !text.contains("in-flight"), "{text}");
    // The daemon sends Error::Protocol's display, "protocol: ...".
    for wire in [
        format!("protocol: no camera group '{id}' is enrolled"),
        format!("no camera group '{id}' is enrolled"),
    ] {
        assert_eq!(
            map_camera_removed(Response::Error(wire), id),
            (
                false,
                "that added camera is no longer enrolled; nothing was removed".into()
            )
        );
    }
    // Any other refusal keeps its words, never the id.
    assert_eq!(
        map_camera_removed(
            Response::Error(format!(
                "policy: group '{id}' changed; authorize {id} again"
            )),
            id
        ),
        (
            false,
            "policy: group this added camera changed; authorize this added camera again".into()
        )
    );
    assert_eq!(
        map_camera_removed(
            Response::Error("protocol: no secondary cameras are enrolled".into()),
            id
        ),
        (false, "protocol: no secondary cameras are enrolled".into())
    );
    assert!(!map_camera_removed(Response::Pong, id).0);
}

#[test]
fn map_sealed_reports_armed_and_prefixes_failures() {
    let (ok, msg) = map_sealed(Response::PasswordSealed);
    assert!(ok);
    assert!(msg.contains("keyring armed"), "got: {msg}");
    let (ok, msg) = map_sealed(Response::Error("tpm gone".into()));
    assert!(!ok);
    assert_eq!(msg, "arm failed: tpm gone");
}

#[test]
fn recommended_covers_every_hardware_tier() {
    let cases = [
        (true, true, true, "Face (IR)"),
        (false, true, true, "Fingerprint (secure), or Face (RGB)"),
        (false, true, false, "Face (RGB) · convenience"),
        (false, false, true, "Fingerprint"),
        (false, false, false, "Password remains available"),
    ];
    for (ir_pair, rgb, fp, want) in cases {
        let mut app = if ir_pair {
            live_test_app()
        } else {
            webcam_setup_app()
        };
        if !rgb {
            let mut snapshot = live_test_snapshot();
            snapshot.cameras.candidates.clear();
            app.apply_live_snapshot(snapshot, app.now());
        }
        app.fp_present = fp;
        let got = app.recommended();
        assert!(
            got.starts_with(want),
            "caps ir={ir_pair} rgb={rgb} fp={fp}: got '{got}', want prefix '{want}'"
        );
    }
}

#[test]
fn next_profile_name_skips_taken_names() {
    let mut app = test_app();
    assert_eq!(app.next_profile_name(), "Face Profile 1");
    app.profiles = vec![profile("Face Profile 1", &[])];
    assert_eq!(app.next_profile_name(), "Face Profile 2");
    app.profiles = vec![
        profile("Face Profile 1", &[]),
        profile("Face Profile 2", &[]),
        profile("Face Profile 3", &[]),
    ];
    assert_eq!(app.next_profile_name(), "Face Profile 4");
}

/// ADR-0030 acceptance (Faces): scans group by camera role. Each
/// profile has its primary camera group, collapsed until opened, then
/// the added cameras it has scans on; an added camera left by a profile
/// that is gone follows every profile. `a` on any row of a profile
/// targets that profile.
#[test]
fn faces_rows_group_scans_by_camera_role() {
    let mut app = test_app();
    app.profiles = vec![profile("a", &["s1", "s2"]), profile("b", &["t1"])];
    app.camera_groups = vec![
        camera_group("group-1", &[("b", 3), ("gone", 2)], None),
        camera_group("group-2", &[("a", 12)], None),
    ];
    assert_eq!(
        app.rows(),
        [
            Row::Profile(0),
            Row::PrimaryCamera(0),
            Row::AddedCamera(1, 0),
            Row::Profile(1),
            Row::PrimaryCamera(1),
            Row::AddedCamera(0, 0),
            Row::AddedCamera(0, 1),
        ],
        "collapsed: no scan rows"
    );
    app.faces_expanded.insert("a".into());
    let rows = app.rows();
    assert_eq!(
        rows[..5],
        [
            Row::Profile(0),
            Row::PrimaryCamera(0),
            Row::Scan(0, 0),
            Row::Scan(0, 1),
            Row::AddedCamera(1, 0),
        ]
    );
    assert_eq!(rows.len(), 9);
    for (sel, owner) in [
        (0, Some("a")),
        (1, Some("a")),
        (3, Some("a")),
        (4, Some("a")),
        (5, Some("b")),
        (7, Some("b")),
        // The orphan belongs to no listed profile.
        (8, None),
        (99, None),
    ] {
        app.sel = sel;
        assert_eq!(app.sel_profile().as_deref(), owner, "row {sel}");
    }
    app.screen = SC_PROFILES;
    app.sel = 8;
    app.on_key(KeyCode::Char('a'));
    assert!(app.enroll.is_none() && app.input.is_none());
    let (_, msg) = app.activity.last().expect("a hint is logged");
    assert!(msg.contains("select a profile first"), "{msg}");
    let text = {
        app.profiles_loaded = true;
        draw_text(&app)
    };
    assert!(
        row_with(&text, "added camera #2").contains("12 scans · capture target met"),
        "{text}"
    );
    assert!(
        row_with(&text, "no longer present").contains(
            "▪ added camera #1 · profile 'gone' no longer present · 2 of 10 scans (capture target)"
        ),
        "{text}"
    );
    // The raw group id is for the request, never the row (§1.10), and
    // the old [x] tip had no key behind it.
    assert!(
        !text.contains("group-1") && !text.contains("group-2"),
        "{text}"
    );
    assert!(!text.contains("[x]"), "{text}");
}

/// ADR-0030 acceptance (Faces): the count line states the scans against
/// the capture target, and nothing about readiness or conditions (the
/// tips below it keep that advice).
#[test]
fn the_count_line_states_the_capture_target_and_nothing_about_conditions() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    let names: Vec<String> = (0..12).map(|n| format!("s{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut live = profile("Many", &names);
    live.live_recognizer = Some("arcface".into());
    live.scans_by_recognizer = [("arcface".to_string(), 12)].into();
    app.profiles = vec![live, profile("Few", &["s1", "s2", "s3"])];
    let text = draw_text(&app);
    let many = row_with(&text, "● Many");
    let few = row_with(&text, "● Few");
    assert!(
        many.contains("● Many · 12 scans · capture target met"),
        "{many}"
    );
    assert!(
        few.contains("● Few · 3 of 10 scans (capture target)"),
        "{few}"
    );
    for line in [many, few] {
        let count = line
            .trim()
            .split(" · ")
            .skip(1)
            .collect::<Vec<_>>()
            .join(" · ");
        let lower = count.to_lowercase();
        assert!(lower.contains("capture target"), "{line}");
        for word in [
            "ready",
            "glasses",
            "light",
            "lighting",
            "sun",
            "condition",
            "angle",
            "score",
            "threshold",
        ] {
            assert!(!lower.contains(word), "{word} in {line}");
        }
    }
    // The advice about conditions stays, as the tips' own words.
    assert!(text.contains("glasses, low light"), "{text}");
}

// ---- tab visibility & navigation --------------------------------------

#[test]
fn compute_visible_matches_hardware_tiers() {
    let none = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    let rgb = irlume_camera::Caps {
        ir_pair: false,
        rgb: true,
    };
    let ir = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    let simple = VisibilityInputs::default();
    let adv = VisibilityInputs {
        fp_present: false,
        advanced: true,
    };
    // Simple Mode keeps everyday destinations only.
    assert_eq!(
        App::compute_visible(&none, simple, &[]),
        vec![SC_WELCOME, SC_PAM, SC_REPAIR]
    );
    assert_eq!(
        App::compute_visible(&rgb, simple, &[]),
        vec![SC_WELCOME, SC_PROFILES, SC_PAM, SC_REPAIR]
    );
    assert_eq!(
        App::compute_visible(&ir, simple, &[]),
        vec![SC_WELCOME, SC_PROFILES, SC_PAM, SC_REPAIR]
    );
    assert_eq!(
        App::compute_visible(
            &none,
            VisibilityInputs {
                fp_present: true,
                advanced: false,
            },
            &[]
        ),
        vec![SC_WELCOME, SC_FINGERPRINT, SC_PAM, SC_REPAIR]
    );
    // Advanced Mode hardware tiers:
    // No biometric hardware: only stable system destinations.
    assert_eq!(
        App::compute_visible(&none, adv, &[]),
        vec![SC_WELCOME, SC_PAM, SC_REPAIR, SC_SETTINGS]
    );
    // RGB-only adds Faces + Recovery + Cameras + Camera Controls, not Password Wallet.
    assert_eq!(
        App::compute_visible(&rgb, adv, &[]),
        vec![
            SC_WELCOME,
            SC_PROFILES,
            SC_RECOVERY,
            SC_PAM,
            SC_REPAIR,
            SC_CAMERAS,
            SC_CAMERA_CONTROLS,
            SC_SETTINGS
        ]
    );
    // An IR pair earns Password Wallet.
    assert_eq!(
        App::compute_visible(&ir, adv, &[]),
        vec![
            SC_WELCOME,
            SC_PROFILES,
            SC_KEYRING,
            SC_RECOVERY,
            SC_PAM,
            SC_REPAIR,
            SC_CAMERAS,
            SC_CAMERA_CONTROLS,
            SC_SETTINGS
        ]
    );
    // A fingerprint-only box gets Fingerprint + Password Wallet, no face tabs.
    assert_eq!(
        App::compute_visible(
            &none,
            VisibilityInputs {
                fp_present: true,
                advanced: true,
            },
            &[]
        ),
        vec![
            SC_WELCOME,
            SC_FINGERPRINT,
            SC_KEYRING,
            SC_PAM,
            SC_REPAIR,
            SC_SETTINGS
        ]
    );
    // Advanced view on full hardware shows every user-facing destination in
    // the same order as the sidebar; legacy Setup Status stays out.
    assert_eq!(
        App::compute_visible(
            &ir,
            VisibilityInputs {
                fp_present: true,
                advanced: true,
            },
            &[]
        ),
        NAV_ORDER.to_vec()
    );
    // Diagnostics never disappears as its live checks change.
    let fail = [check_row("x", Sev::Fail, Fix::None)];
    assert!(App::compute_visible(&none, simple, &fail).contains(&SC_REPAIR));
    let warn = [check_row("x", Sev::Warn, Fix::None)];
    assert!(App::compute_visible(&none, simple, &warn).contains(&SC_REPAIR));
    let ok = [check_row("x", Sev::Ok, Fix::None)];
    assert!(App::compute_visible(&none, simple, &ok).contains(&SC_REPAIR));
}

#[test]
fn tab_steps_wrap_and_walk_only_visible_screens() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: true,
    };
    app.daemon_up = true;
    app.recompute_visible();
    assert_eq!(app.screen, SC_WELCOME);
    app.sel = 3;
    app.on_key(KeyCode::Tab);
    assert_eq!(app.screen, SC_PROFILES, "Tab steps to Faces");
    assert_eq!(app.sel, 0, "changing tab resets the selection");
    app.on_key(KeyCode::Right);
    assert_eq!(
        app.screen, SC_PAM,
        "Recovery and Cameras stay hidden in Simple Mode"
    );
    app.on_key(KeyCode::BackTab);
    app.on_key(KeyCode::Left);
    assert_eq!(app.screen, SC_WELCOME);
    app.on_key(KeyCode::BackTab);
    assert_eq!(
        app.screen, SC_REPAIR,
        "BackTab from Overview wraps to the final visible Simple destination"
    );
    app.on_key(KeyCode::Tab);
    assert_eq!(app.screen, SC_WELCOME, "Tab from the last step wraps");
    // Advanced Mode exposes Recovery, Cameras, and Preferences in the Tab walk.
    app.set_advanced(true, false);
    app.on_key(KeyCode::BackTab);
    assert_eq!(
        app.screen, SC_SETTINGS,
        "BackTab in Advanced Mode wraps to Preferences"
    );
    drain_loads(&mut app);
}

#[test]
fn recompute_visible_snaps_to_nearest_surviving_screen() {
    let mut app = test_app();
    app.fp_present = true;
    app.recompute_visible();
    // Fingerprint shows only with a reader; losing it must snap off it.
    app.screen = SC_FINGERPRINT;
    assert!(app.visible.contains(&SC_FINGERPRINT));
    app.fp_present = false;
    app.recompute_visible();
    assert_ne!(
        app.screen, SC_FINGERPRINT,
        "losing the reader must land on a still-visible step"
    );
    assert!(
        app.visible.contains(&app.screen),
        "the landed screen is visible"
    );
}

#[test]
fn move_sel_wraps_within_each_screens_list() {
    let mut app = test_app();
    app.profiles = vec![profile("a", &["s1", "s2"])];
    // Profile, primary camera and, expanded, two scans: 4 rows.
    app.faces_expanded.insert("a".into());
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Up);
    assert_eq!(app.sel, 3, "Up from the top wraps to the last row");
    app.on_key(KeyCode::Char('j'));
    assert_eq!(app.sel, 0, "j from the bottom wraps to the top");
    app.on_key(KeyCode::Char('k'));
    assert_eq!(app.sel, 3);
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("a", Sev::Ok, Fix::None),
        check_row("b", Sev::Fail, Fix::None),
    ];
    app.on_key(KeyCode::Down);
    assert_eq!(app.repair_sel, 1, "Repair has its own selection");
    assert_eq!(app.sel, 3, "the profile selection must not move");
    app.on_key(KeyCode::Down);
    assert_eq!(app.repair_sel, 0);
    app.screen = SC_CAMERAS;
    app.pairs = vec![
        irlume_common::CameraPairInfo {
            rgb: "/dev/video0".into(),
            ir: "/dev/video2".into(),
            id: None,
            fixed: true,
            privacy: false,
            name: None,
            identity: None,
            serial_present: false,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
        irlume_common::CameraPairInfo {
            rgb: "/dev/video4".into(),
            ir: "/dev/video6".into(),
            id: None,
            fixed: false,
            privacy: false,
            name: None,
            identity: None,
            serial_present: false,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
    ];
    app.on_key(KeyCode::Up);
    assert_eq!(app.cam_sel, 1, "Cameras has its own selection");
}

// ---- key routing / actions --------------------------------------------

#[test]
fn quit_keys_work_everywhere_but_stray_keys_do_not() {
    let mut app = test_app();
    app.on_key(KeyCode::Char('q'));
    assert!(app.quit);
    // Esc does NOT quit (0.11.0rc1 finding: users press it reflexively to
    // back out and lost the whole TUI). It lands on Overview instead.
    let mut app = test_app();
    app.screen = SC_KEYRING;
    // Landing on Overview re-reads the attempt record; keep it off the
    // real socket.
    inert_workers(&mut app);
    app.on_key(KeyCode::Esc);
    assert!(!app.quit, "Esc must never exit the TUI");
    assert_eq!(app.screen, SC_WELCOME, "Esc goes home when nothing is open");
    // During a running op only q/Esc get through; the rest are swallowed.
    let mut app = test_app();
    let (_tx, op) = fake_op();
    app.op = Some(op);
    app.on_key(KeyCode::Tab);
    app.on_key(KeyCode::Char('e'));
    assert_eq!(app.screen, SC_WELCOME, "nav keys are dead during an op");
    assert!(!app.quit);
    app.on_key(KeyCode::Char('q'));
    assert!(
        !app.quit && matches!(app.confirm, Some((_, _, ConfirmAct::Quit))),
        "q during a running op must open quit confirmation"
    );
    app.on_key(KeyCode::Char('y'));
    assert!(app.quit, "confirming quit must exit during a running op");
    // Esc never quits (ADR-0030 §1.2), not even during a stalled op: q
    // is the escape hatch, and Esc says so.
    let mut app = test_app();
    let (_tx, op) = fake_op();
    app.op = Some(op);
    app.on_key(KeyCode::Esc);
    assert!(!app.quit, "Esc must not exit during an op; q does");
    let (_, msg) = app.activity.last().expect("Esc explains itself");
    assert!(msg.contains("q quits"), "{msg}");
}

#[test]
fn welcome_refresh_key_logs_and_reprobes() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.on_key(KeyCode::Char('r'));
    assert!(
        app.activity.iter().any(|(_, m)| m.contains("refreshing")),
        "[r] must announce the refresh in Activity"
    );
    assert!(
        app.attempts_load.is_some(),
        "[r] re-reads the attempt record the Overview leads with"
    );
    assert!(!app.daemon_up, "the dead socket means daemon down");
    drain_loads(&mut app);
}

#[test]
fn welcome_enroll_and_identify_without_camera_explain_instead_of_noop() {
    let mut app = test_app(); // caps: no camera
    app.on_key(KeyCode::Char('e'));
    assert!(app.input.is_none(), "no name prompt without a camera");
    let (_, msg) = app.activity.last().expect("a guidance line is logged");
    assert!(
        msg.contains("current camera availability is unconfirmed"),
        "got: {msg}"
    );
    let before = app.activity.len();
    app.on_key(KeyCode::Char('i'));
    assert!(app.op.is_none(), "identify must not start without a camera");
    assert_eq!(app.activity.len(), before + 1);
}

#[test]
fn p0_blocking_quit_confirm_owns_top_layer_over_help_more_actions_and_sections() {
    let _sock = dead_socket();
    let area = Rect::new(0, 0, 80, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();

    for overlay_kind in ["help", "more_actions", "sections"] {
        let mut app = test_app();
        inert_workers(&mut app);
        app.advanced = true;
        app.recompute_visible();
        app.screen = SC_REPAIR;

        // Attach a synthetic in-flight background support report receiver.
        let (tx, rx) = mpsc::channel();
        app.support_report_bg = Some((app.now(), rx));
        assert!(app.support_report_running());

        let mut saved_help_scroll = 0u16;
        match overlay_kind {
            "help" => {
                app.show_help = true;
                term.draw(|f| app.draw(f)).unwrap();
                app.on_key(KeyCode::End);
                saved_help_scroll = app.dialog_scroll.get();
                assert!(saved_help_scroll > 0, "Help must scroll at 80x24");
            }
            "more_actions" => {
                app.more_actions = Some(("status".into(), 1));
                term.draw(|f| app.draw(f)).unwrap();
            }
            "sections" => {
                app.sections = Some(2);
                term.draw(|f| app.draw(f)).unwrap();
            }
            _ => unreachable!(),
        }

        // Ctrl+Q opens blocking ConfirmAct::Quit while keeping the underlying
        // overlay suspended underneath.
        app.on_key_event(KeyCode::Char('q'), KeyModifiers::CONTROL);
        assert!(
            matches!(app.confirm, Some((_, _, ConfirmAct::Quit))),
            "{overlay_kind}: Ctrl+Q must arm Quit confirmation"
        );
        assert_eq!(app.top_layer(), TopLayer::Confirm);

        term.draw(|f| app.draw(f)).unwrap();
        let text = rendered(&term);
        assert!(
            text.contains("support report is still being written")
                && text.contains("[Esc] Cancel")
                && text.contains("[y] Quit"),
            "{overlay_kind}: blocking Quit confirmation must paint on top at 80x24:\n{text}"
        );

        // Underlying overlay targets (ActionRow / SectionRow) must NOT exist
        // while the blocking Quit dialog owns the top layer.
        let targets = app.click_targets.borrow().clone();
        assert!(
            !targets
                .iter()
                .any(|(_, c)| matches!(c, Click::ActionRow(_) | Click::SectionRow(_))),
            "{overlay_kind}: underlying overlay hit targets must not overwrite Confirm"
        );
        assert!(
            targets
                .iter()
                .any(|(_, c)| matches!(c, Click::DialogKey(KeyCode::Esc))),
            "{overlay_kind}: Confirm Cancel button must be clickable"
        );
        assert!(
            targets
                .iter()
                .any(|(_, c)| matches!(c, Click::DialogKey(KeyCode::Char('y')))),
            "{overlay_kind}: Confirm Quit button must be clickable"
        );

        // Paste and stray keys must NOT leak into More actions behind Confirm.
        app.on_paste("leaked");
        app.on_key(KeyCode::Char('x'));
        if overlay_kind == "more_actions" {
            assert_eq!(
                app.more_actions.as_ref().map(|(q, s)| (q.as_str(), *s)),
                Some(("status", 1)),
                "More actions query/selection must stay frozen while Confirm is on top"
            );
        }

        // Outside click locks without dismissing Confirm or underlying overlay.
        app.on_click(0, 0, area);
        assert!(app.confirm.is_some());
        assert!(app.dialog_lock_hint);

        // Esc cancels Confirm and cleanly restores the underlying overlay state.
        app.on_key(KeyCode::Esc);
        assert!(app.confirm.is_none());
        term.draw(|f| app.draw(f)).unwrap();
        match overlay_kind {
            "help" => {
                assert!(app.show_help);
                assert_eq!(app.top_layer(), TopLayer::Help);
                assert_eq!(
                    app.dialog_scroll.get(),
                    saved_help_scroll,
                    "cancelling Quit confirm must restore Help scroll position"
                );
            }
            "more_actions" => {
                assert_eq!(
                    app.more_actions.as_ref().map(|(q, s)| (q.as_str(), *s)),
                    Some(("status", 1))
                );
                assert_eq!(app.top_layer(), TopLayer::MoreActions);
            }
            "sections" => {
                assert_eq!(app.sections, Some(2));
                assert_eq!(app.top_layer(), TopLayer::Sections);
            }
            _ => unreachable!(),
        }

        // Re-open Quit confirm, then finish the background support report:
        // poll() must retire the obsolete Quit confirm and restore the overlay.
        app.on_key_event(KeyCode::Char('q'), KeyModifiers::CONTROL);
        assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
        let _ = tx.send(Err("synthetic completion".into()));
        app.poll();
        assert!(
            app.confirm.is_none(),
            "{overlay_kind}: obsolete Quit confirm must retire when support report finishes"
        );
        match overlay_kind {
            "help" => assert_eq!(app.top_layer(), TopLayer::Help),
            "more_actions" => assert_eq!(app.top_layer(), TopLayer::MoreActions),
            "sections" => assert_eq!(app.top_layer(), TopLayer::Sections),
            _ => unreachable!(),
        }
    }
}

#[test]
fn p0_help_owns_printable_keys_without_toggling_activity_or_losing_scroll() {
    let area = Rect::new(0, 0, 80, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();

    for initial_activity in [false, true] {
        let mut app = test_app();
        app.advanced = true;
        app.recompute_visible();
        app.screen = SC_REPAIR;
        app.activity_open = initial_activity;

        app.on_key(KeyCode::Char('?'));
        assert!(app.show_help);
        term.draw(|f| app.draw(f)).unwrap();

        app.on_key(KeyCode::End);
        let scrolled = app.dialog_scroll.get();
        assert!(scrolled > 0, "Help must scroll to bottom on End");

        // Pressing `A` and other unrelated printable keys must NOT toggle
        // Activity behind Help and must NOT reset Help's reading offset.
        for key in [
            KeyCode::Char('A'),
            KeyCode::Char('L'),
            KeyCode::Char('x'),
            KeyCode::Char('1'),
            KeyCode::Char('v'),
        ] {
            app.on_key(key);
            assert!(app.show_help, "key {key:?} must not dismiss Help");
            assert_eq!(
                app.activity_open, initial_activity,
                "key {key:?} must not toggle Activity behind Help"
            );
            assert_eq!(
                app.dialog_scroll.get(),
                scrolled,
                "key {key:?} must preserve Help reading offset"
            );
        }

        // PageUp still scrolls Help cleanly.
        app.on_key(KeyCode::PageUp);
        assert!(
            app.dialog_scroll.get() < scrolled,
            "PageUp must scroll Help upward"
        );

        // Closing Help and re-opening resets scroll to 0.
        app.on_key(KeyCode::Esc);
        assert!(!app.show_help);
        app.on_key(KeyCode::Char('?'));
        term.draw(|f| app.draw(f)).unwrap();
        assert_eq!(
            app.dialog_scroll.get(),
            0,
            "re-opening Help must start at the top"
        );
    }
}

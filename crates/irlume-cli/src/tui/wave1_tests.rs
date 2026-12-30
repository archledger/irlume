// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Wave 1 CLI parity (P0) and GUI Wave A tests.

#[test]
fn wave1_auth_test_feedback_handles_startup_timed_out_and_declined() {
    use std::os::unix::process::ExitStatusExt;

    let run = |code: i32, payload: serde_json::Value| {
        actions::auth_test_feedback(Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: format!("{payload}\n").into_bytes(),
            stderr: Vec::new(),
        }))
    };

    let declined = run(
        0,
        serde_json::json!({
            "command": "auth.test",
            "event": "result",
            "terminal": true,
            "data": {
                "granted": false,
                "refusal": "declined"
            }
        }),
    )
    .expect("declined refusal maps to AuthTestOutcome");
    assert!(!declined.granted);
    assert!(
        declined.message.contains("declined before completion"),
        "{}",
        declined.message
    );

    let timed_out = run(
        1,
        serde_json::json!({
            "command": "auth.test",
            "terminal": true,
            "ok": false,
            "error": { "code": "startup-timed-out" }
        }),
    )
    .expect_err("startup-timed-out maps to error guidance");
    assert!(
        timed_out.contains("first frame") && timed_out.contains("startup timed out"),
        "{timed_out}"
    );
}

#[test]
fn wave1_diagnostics_gates_onnx_runtime_when_litert_is_active() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.health = Some(live_test_health());
    app.probes.active_backend = Some(Backend::LiteRt);
    app.run_checks();

    assert!(
        !app.repair.iter().any(|c| c.label == "ONNX Runtime"),
        "LiteRT active must not claim ONNX Runtime loaded: {:?}",
        app.repair.iter().map(|c| &c.label).collect::<Vec<_>>()
    );
    let runtime = app
        .repair
        .iter()
        .find(|c| c.label == "Inference runtime")
        .expect("LiteRT runtime check row");
    assert_eq!(runtime.sev, Sev::Ok);
    assert!(
        runtime.detail.contains("LiteRT") && runtime.detail.contains("ONNX Runtime is not used"),
        "{}",
        runtime.detail
    );
    let models = app
        .repair
        .iter()
        .find(|c| c.label == "Models")
        .expect("Models check row");
    assert!(models.detail.contains("LiteRT"), "{}", models.detail);

    // When FaceMesh is missing under LiteRT, TFLite guidance must never
    // suggest IRLUME_MESH_MODEL overrides (forbidden under ADR-0043 §5).
    if let Some(health) = app.health.as_mut() {
        health.mesh = false;
    }
    app.run_checks();
    let tflite = app
        .repair
        .iter()
        .find(|c| c.label == "TFLite runtime")
        .expect("TFLite runtime row");
    assert_eq!(tflite.sev, Sev::Warn);
    match &tflite.fix {
        Fix::Manual(guide) => {
            assert!(
                !guide.contains("IRLUME_MESH_MODEL"),
                "LiteRT TFLite fix must not suggest IRLUME_MESH_MODEL: {guide}"
            );
            assert!(guide.contains("LiteRT"), "{guide}");
        }
        _ => panic!("expected Fix::Manual for missing LiteRT FaceMesh"),
    }
}

#[test]
fn wave1_diagnostics_surfaces_model_cache_status_variants() {
    use irlume_common::ModelCacheStatus;

    let _sock = dead_socket();
    let cases = [
        (
            ModelCacheStatus::Active {
                cached_roles: vec!["recognizer".into(), "rgb_pad".into()],
                fsverity_active: true,
                disk_bytes: 512 * 1024 * 1024,
            },
            Sev::Ok,
            "fs-verity active",
        ),
        (ModelCacheStatus::Disabled, Sev::Ok, "disabled"),
        (
            ModelCacheStatus::Fallback {
                reason: "low disk".into(),
            },
            Sev::Ok,
            "in-memory fallback (low disk)",
        ),
        (ModelCacheStatus::Unknown, Sev::Unknown, "unknown"),
    ];
    for (status, expected_sev, needle) in cases {
        let mut app = test_app();
        let mut health = live_test_health();
        health.model_cache = Some(status);
        app.health = Some(health);
        app.run_checks();
        let row = app
            .repair
            .iter()
            .find(|c| c.label == "Model cache")
            .expect("Model cache row present");
        assert_eq!(row.sev, expected_sev, "{}", row.detail);
        assert!(row.detail.contains(needle), "{}", row.detail);
    }
}

#[test]
fn wave1_diagnostics_and_faces_surface_ir_calibration_and_legacy_eyes_open() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();

    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("Alice", &["s1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: true,
    })
    .expect("send profiles outcome");
    app.poll();
    app.run_checks();

    let ir_cal = app
        .repair
        .iter()
        .find(|c| c.label == "IR calibration")
        .expect("IR calibration row");
    assert_eq!(ir_cal.sev, Sev::Warn);
    assert!(matches!(ir_cal.fix, Fix::Goto(GotoFix::Enroll)));

    let eyes = app
        .repair
        .iter()
        .find(|c| c.label == "Legacy eyes-open")
        .expect("Legacy eyes-open row");
    assert_eq!(eyes.sev, Sev::Warn);
    assert!(matches!(eyes.fix, Fix::Action(a) if a.args == actions::CLEAR_EYES_OPEN.args));

    app.screen = SC_PROFILES;
    app.advanced = false;
    let simple_faces_text = draw_text_at(&app, 120, 34);
    assert!(
        simple_faces_text.contains("⚠ legacy eyes-open policy blocks face authentication"),
        "{simple_faces_text}"
    );
    assert!(
        simple_faces_text.contains("clear it from Health & Help or More actions"),
        "Simple Mode must name Health & Help:\n{simple_faces_text}"
    );
    assert!(
        !simple_faces_text.contains("[F2]"),
        "Faces legacy notice must not embed bracketed key hints in prose:\n{simple_faces_text}"
    );
    app.advanced = true;
    app.recompute_visible();
    let advanced_faces_text = draw_text_at(&app, 120, 34);
    assert!(
        advanced_faces_text.contains("clear it from Diagnostics or More actions"),
        "Advanced Mode must name Diagnostics:\n{advanced_faces_text}"
    );

    // Clearing eyes-open and calibrating IR resolves both warnings.
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("Alice", &["s1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: true,
        require_eyes_open: false,
    })
    .expect("send calibrated outcome");
    app.poll();
    app.run_checks();

    let ir_cal = app
        .repair
        .iter()
        .find(|c| c.label == "IR calibration")
        .expect("IR calibration ok row");
    assert_eq!(ir_cal.sev, Sev::Ok);
    assert!(!app.repair.iter().any(|c| c.label == "Legacy eyes-open"));
}

#[test]
fn wave1_diagnostics_surfaces_off_thread_debug_tracing_and_apparmor() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.health = None;
    app.probes.debug_tracing = DebugTracingState::Active;
    app.probes.pam_cache.apparmor_enabled = true;
    app.probes.pam_cache.apparmor_profiled = false;
    app.run_checks();

    let debug_row = app
        .repair
        .iter()
        .find(|c| c.label == "Debug tracing")
        .expect("Debug tracing check row");
    assert_eq!(debug_row.sev, Sev::Warn);
    assert!(
        debug_row.detail.contains(crate::logs::DEBUG_ACTIVE_DETAIL),
        "active drop-in detail should retain DEBUG_ACTIVE_DETAIL: {}",
        debug_row.detail
    );
    assert!(matches!(debug_row.fix, Fix::Root(RootFix::DisableDebugLogs)));

    // Unreadable drop-in directory emits Sev::Unknown with DEBUG_UNKNOWN_DETAIL
    // and pressing `t` refuses honestly without guessing "Turn on".
    app.probes.debug_tracing = DebugTracingState::Unreadable;
    app.run_checks();
    let debug_unknown = app
        .repair
        .iter()
        .find(|c| c.label == "Debug tracing")
        .expect("Debug tracing unreadable check row");
    assert_eq!(debug_unknown.sev, Sev::Unknown);
    assert_eq!(debug_unknown.detail, crate::logs::DEBUG_UNKNOWN_DETAIL);
    assert!(matches!(debug_unknown.fix, Fix::None));
    app.on_key(KeyCode::Char('t'));
    assert!(
        app.confirm.is_none() && app.suspend.is_none(),
        "unreadable debug_tracing must not fabricate a toggle confirmation"
    );
    let (_, logged) = app.activity.last().expect("unreadable toggle logs message");
    assert!(logged.contains("could not be read"), "{logged}");

    // Unprobed state also refuses to guess on `t` and omits Diagnostics row.
    app.probes.debug_tracing = DebugTracingState::Unprobed;
    app.run_checks();
    assert!(!app.repair.iter().any(|c| c.label == "Debug tracing"));
    app.on_key(KeyCode::Char('t'));
    assert!(app.confirm.is_none() && app.suspend.is_none());

    let aa = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor fallback row from off-thread probe");
    assert_eq!(aa.sev, Sev::Warn);
    assert!(aa.detail.contains("unconfined"), "{}", aa.detail);

    app.probes.pam_cache.apparmor_profiled = true;
    app.run_checks();
    let aa_ok = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor profiled row");
    assert_eq!(aa_ok.sev, Sev::Ok);
    assert!(aa_ok.detail.contains("profile installed"), "{}", aa_ok.detail);
}

#[test]
fn apparmor_unconfined_separates_runtime_confinement_from_on_disk_profile_paths() {
    use observations::{
        AppArmorProfilePresence, APPARMOR_PACKAGE_PROFILE, APPARMOR_SOURCE_PROFILE,
    };
    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    let mut health = live_test_health();
    health.apparmor = Some("unconfined".into());
    app.health = Some(health);

    // 1. Unconfined with no profile file on disk: never claim a file is
    // installed or recommend /etc/apparmor.d/usr.bin.irlumed.
    app.probes.pam_cache.apparmor_enabled = true;
    app.probes.pam_cache.apparmor_profiled = false;
    app.probes.pam_cache.apparmor_profile = AppArmorProfilePresence::Absent;
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor row (absent)");
    assert_eq!(row.sev, Sev::Warn);
    assert!(
        row.detail.starts_with("daemon running unconfined")
            && row.detail.contains("no irlume AppArmor profile file found"),
        "{}",
        row.detail
    );
    match &row.fix {
        Fix::Manual(msg) => {
            assert!(
                !msg.contains(APPARMOR_PACKAGE_PROFILE) && !msg.contains(APPARMOR_SOURCE_PROFILE),
                "absent profile must not suggest an unobserved profile path: {msg}"
            );
        }
        _ => panic!("expected Fix::Manual for absent AppArmor profile"),
    }

    // 2. Unconfined with package profile path observed on disk.
    app.probes.pam_cache.apparmor_profiled = true;
    app.probes.pam_cache.apparmor_profile =
        AppArmorProfilePresence::Present(APPARMOR_PACKAGE_PROFILE);
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor row (package path)");
    assert!(
        row.detail.starts_with("daemon running unconfined")
            && row.detail.contains(APPARMOR_PACKAGE_PROFILE),
        "{}",
        row.detail
    );
    assert_eq!(
        diagnostic_copy_command(row, "alice").as_deref(),
        Some("sudo apparmor_parser -r /etc/apparmor.d/usr.bin.irlumed")
    );

    // 3. Unconfined with source-install profile path observed on disk.
    app.probes.pam_cache.apparmor_profile =
        AppArmorProfilePresence::Present(APPARMOR_SOURCE_PROFILE);
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor row (source path)");
    assert!(
        row.detail.starts_with("daemon running unconfined")
            && row.detail.contains(APPARMOR_SOURCE_PROFILE)
            && !row.detail.contains(APPARMOR_PACKAGE_PROFILE),
        "{}",
        row.detail
    );
    assert_eq!(
        diagnostic_copy_command(row, "alice").as_deref(),
        Some("sudo apparmor_parser -r /etc/apparmor.d/usr.local.bin.irlumed")
    );

    // 4. Unconfined with unknown profile presence (e.g. unreadable directory).
    app.probes.pam_cache.apparmor_profiled = false;
    app.probes.pam_cache.apparmor_profile = AppArmorProfilePresence::Unknown;
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor row (unknown)");
    assert!(
        row.detail.starts_with("daemon running unconfined")
            && row.detail.contains("could not be verified"),
        "{}",
        row.detail
    );
    assert_eq!(diagnostic_copy_command(row, "alice"), None);

    // 5a. Old daemon (Health reply present, `apparmor: None`): heuristic stays
    // visibly distinct from live confinement across absent and present states.
    let mut old_health = live_test_health();
    old_health.apparmor = None;
    app.health = Some(old_health);
    app.probes.pam_cache.apparmor_profile = AppArmorProfilePresence::Absent;
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor row (old daemon absent)");
    assert_eq!(row.sev, Sev::Warn);
    assert!(
        row.detail.contains("runtime confinement unknown (older daemon)")
            && !row.detail.contains(APPARMOR_PACKAGE_PROFILE),
        "{}",
        row.detail
    );

    app.probes.pam_cache.apparmor_profile =
        AppArmorProfilePresence::Present(APPARMOR_SOURCE_PROFILE);
    app.probes.pam_cache.apparmor_profiled = true;
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor row (old daemon source)");
    assert_eq!(row.sev, Sev::Ok);
    assert!(
        row.detail.contains("runtime confinement unknown (older daemon)")
            && row.detail.contains(APPARMOR_SOURCE_PROFILE),
        "{}",
        row.detail
    );

    // 5b. No Health reply (`app.health == None`): must not blame daemon age.
    app.health = None;
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "AppArmor")
        .expect("AppArmor row (health unavailable)");
    assert_eq!(row.sev, Sev::Ok);
    assert!(
        row.detail
            .contains("runtime confinement unknown (daemon health unavailable)")
            && !row.detail.contains("older daemon")
            && row.detail.contains(APPARMOR_SOURCE_PROFILE),
        "{}",
        row.detail
    );

    // 6. Candidate probe distinguishes package, source, and absent files.
    let tmp = std::env::temp_dir().join(format!("irlume-aa-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let pkg = tmp.join("usr.bin.irlumed");
    let src = tmp.join("usr.local.bin.irlumed");
    assert_eq!(
        AppArmorProfilePresence::probe_candidates([
            (APPARMOR_PACKAGE_PROFILE, pkg.as_path()),
            (APPARMOR_SOURCE_PROFILE, src.as_path()),
        ]),
        AppArmorProfilePresence::Absent
    );
    std::fs::write(&src, "# source").unwrap();
    assert_eq!(
        AppArmorProfilePresence::probe_candidates([
            (APPARMOR_PACKAGE_PROFILE, pkg.as_path()),
            (APPARMOR_SOURCE_PROFILE, src.as_path()),
        ]),
        AppArmorProfilePresence::Present(APPARMOR_SOURCE_PROFILE)
    );
    std::fs::write(&pkg, "# pkg").unwrap();
    assert_eq!(
        AppArmorProfilePresence::probe_candidates([
            (APPARMOR_PACKAGE_PROFILE, pkg.as_path()),
            (APPARMOR_SOURCE_PROFILE, src.as_path()),
        ]),
        AppArmorProfilePresence::Present(APPARMOR_PACKAGE_PROFILE)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn wave1_disable_debug_logs_fix_routes_through_confirmation() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.probes.debug_tracing = DebugTracingState::Active;
    app.run_checks();

    let idx = app
        .repair
        .iter()
        .position(|c| c.label == "Debug tracing")
        .expect("Debug tracing check row");
    app.repair_sel = idx;
    app.apply_fix(idx);

    assert!(
        app.suspend.is_none(),
        "DisableDebugLogs must confirm before suspending"
    );
    let (question, verb, act) = app
        .confirm
        .as_ref()
        .expect("DisableDebugLogs confirmation dialog");
    assert!(question.contains("sudo irlume logs debug off"), "{question}");
    assert_eq!(*verb, "Fix");
    assert!(matches!(act, ConfirmAct::Sus(Suspend::LogsDebug(false))));

    app.on_key(KeyCode::Char('y'));
    assert!(app.confirm.is_none());
    assert!(matches!(app.suspend, Some(Suspend::LogsDebug(false))));
}

#[test]
fn wave1_capture_qualification_reuses_doctor_human_formatting() {
    let no_auth = format_capture_qualification(Response::CaptureModeStatus {
        mode: "sequential".into(),
        source: "unqualified_no_authority".into(),
        qualification_state: "unqualified_no_authority".into(),
        qualification_reason: None,
        runtime_degradation: None,
        runtime_context: Some("yuyv 640x480@30 + y16 320x240@30".into()),
        qualification_context: Some(serde_json::json!({"usb": "hs", "version": 2})),
        rgb: "/dev/video40".into(),
        ir: Some("/dev/video42".into()),
    })
    .expect("capture mode status formats");
    assert!(
        !no_auth.text.contains("unqualified_no_authority"),
        "must not leak raw snake_case token: {}",
        no_auth.text
    );
    assert!(no_auth.runtime_context.is_some());
    assert!(no_auth.qualification_context.is_some());

    let changed = format_capture_qualification(Response::CaptureModeStatus {
        mode: "sequential".into(),
        source: "unqualified_context_changed".into(),
        qualification_state: "unqualified_context_changed".into(),
        qualification_reason: Some("usb-speed-changed".into()),
        runtime_degradation: None,
        runtime_context: Some("runtime-ctx".into()),
        qualification_context: Some(serde_json::json!({"saved": "ctx"})),
        rgb: "/dev/video40".into(),
        ir: Some("/dev/video42".into()),
    })
    .expect("context changed formats");
    assert!(
        !changed.text.contains("unqualified_context_changed"),
        "must not leak raw token: {}",
        changed.text
    );

    // Camera details surfaces both preserved contexts cleanly.
    let mut app = live_test_app();
    let now = app.now();
    app.mark_fixture_observations_fresh(now);
    app.screen = SC_CAMERAS;
    app.pairs = vec![live_test_pair()];
    app.pairs_known = true;
    app.classified_epoch = app.camera_epoch.clone();
    app.roles_epoch = app.camera_epoch.clone();
    app.cam_details = true;
    app.capture_mode = Some(no_auth);
    app.freshness
        .observation_mut(Source::Qualification)
        .record(true, now);
    let text = draw_text_at(&app, 120, 40);
    assert!(text.contains("yuyv 640x480@30"), "{text}");
    assert!(text.contains("qualify ctx"), "{text}");

    // When the latest qualification retry fails, stale runtime/qualification
    // contexts must NOT render beneath "last inspection failed".
    app.freshness
        .observation_mut(Source::Qualification)
        .record(false, now);
    let failed_text = draw_text_at(&app, 120, 40);
    assert!(failed_text.contains("last inspection failed"), "{failed_text}");
    assert!(
        !failed_text.contains("runtime ctx") && !failed_text.contains("qualify ctx"),
        "stale contexts must be hidden after failed retry:\n{failed_text}"
    );
}

#[test]
fn wave1_source_status_reports_in_flight_checking_and_updating() {
    let mut app = test_app();
    let t0 = Instant::now();
    app.clock_override = Some(t0);
    app.freshness = Freshness::default();
    let (_tx_l, rx_l) = mpsc::channel();
    app.light_load = Some(rx_l);
    assert_eq!(app.source_status(Source::Health), "checking…");

    app.freshness
        .observation_mut(Source::Health)
        .record(true, t0);
    app.clock_override = Some(t0 + Source::Health.max_age() + Duration::from_secs(1));
    assert!(
        app.source_status(Source::Health).contains("; updating"),
        "{}",
        app.source_status(Source::Health)
    );

    app.show_live = true;
    app.freshness = Freshness::default();
    let (_tx_p, rx_p) = mpsc::channel();
    app.profiles_load = Some(rx_p);
    let text = draw_text_at(&app, 120, 34);
    assert!(text.contains("checking…"), "{text}");
}

#[test]
fn wave1_no_stale_open_repair_labels_in_preferences() {
    let _sock = dead_socket();
    for (advanced, expected_title) in [(false, "Health & Help"), (true, "Diagnostics")] {
        let mut app = test_app();
        app.advanced = advanced;
        app.recompute_visible();
        app.screen = SC_SETTINGS;
        app.daemon_up = false;
        app.health = None;
        app.preferences = None;
        app.freshness = Freshness::default();
        let text = draw_text_at(&app, 120, 40);
        assert!(
            !text.contains("open Repair") && !text.contains("Open Repair"),
            "stale Repair label found (advanced={advanced}):\n{text}"
        );
        assert!(
            text.contains(expected_title),
            "expected dynamic screen title {expected_title}:\n{text}"
        );
    }
}

#[test]
fn wave1_ui_prefs_roundtrip_high_contrast() {
    let dir = std::env::temp_dir().join(format!(
        "irlume-tui-hc-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg = dir.join("tui.toml");
    let prefs = ui_prefs::UiPrefs {
        advanced: true,
        checklist_dismissed: true,
        high_contrast: true,
        split_ratio_pct: None,
    };
    ui_prefs::save(&cfg, prefs).expect("save high_contrast prefs");
    assert_eq!(ui_prefs::load(&cfg), prefs);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave1_no_color_emits_zero_color_sgr_across_screens_and_modals() {
    let _sock = dead_socket();
    let mono = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::Monochrome,
        false,
    );
    theme::with_test_theme(mono, || {
        let mut app = live_test_app();
        app.advanced = true;
        app.caps = irlume_camera::Caps {
            ir_pair: true,
            rgb: true,
        };
        app.reported_caps = app.caps;
        app.recompute_visible();
        app.profiles = vec![profile("Alice", &["s1"])];
        app.profiles_loaded = true;
        app.identify_result = Some((true, "recognized: Alice".into()));
        app.identify_checked_at = Some(app.now());
        let mut pair_ready = live_test_pair();
        pair_ready.name = Some("Integrated Camera".into());
        pair_ready.id = Some("1111:2222".into());
        pair_ready.identity = Some("1111:2222:integrated".into());
        pair_ready.fixed = true;
        pair_ready.privacy = false;
        let mut pair_priv = live_test_pair();
        pair_priv.rgb = "/dev/video6".into();
        pair_priv.ir = "/dev/video8".into();
        pair_priv.name = Some("External Camera".into());
        pair_priv.id = Some("2222:3333".into());
        pair_priv.identity = Some("2222:3333:external".into());
        pair_priv.fixed = true;
        pair_priv.privacy = true;
        app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
            rgb: pair_ready.identity.clone(),
            ir: pair_ready.identity.clone(),
            connected_handle: None,
        });
        app.pairs = vec![pair_ready, pair_priv];
        app.pairs_known = true;
        app.classified_epoch = app.camera_epoch.clone();
        app.roles_epoch = app.camera_epoch.clone();
        app.mark_fixture_observations_fresh(app.now());
        app.probes_landed = true;
        app.probes.secureboot = (true, true, false);
        app.run_checks();

        let assert_zero_color = |term: &Terminal<TestBackend>, label: &str| {
            let buf = term.backend().buffer();
            for y in 0..buf.area.height {
                for x in 0..buf.area.width {
                    let cell = &buf[(x, y)];
                    assert_eq!(
                        (cell.fg, cell.bg),
                        (Color::Reset, Color::Reset),
                        "{label}: non-Reset color at ({x},{y}) symbol={:?}",
                        cell.symbol()
                    );
                }
            }
        };

        // Check core screens and non-color glyphs.
        app.screen = SC_PROFILES;
        let mut term = Terminal::new(TestBackend::new(120, 34)).expect("term");
        term.draw(|f| app.draw(f)).expect("draw faces");
        assert_zero_color(&term, "Faces");
        let faces_text = rendered(&term);
        assert!(
            faces_text.contains("● Last recognition test:"),
            "Faces recognition test needs non-color glyph:\n{faces_text}"
        );

        app.screen = SC_CAMERAS;
        app.cam_details = true;
        term.draw(|f| app.draw(f)).expect("draw cameras");
        assert_zero_color(&term, "Cameras");
        let cam_text = rendered(&term);
        assert!(cam_text.contains("● ready"), "{cam_text}");
        assert!(cam_text.contains("⚠ privacy ON"), "{cam_text}");
        assert!(cam_text.contains("● open"), "{cam_text}");

        app.screen = SC_REPAIR;
        term.draw(|f| app.draw(f)).expect("draw diagnostics");
        assert_zero_color(&term, "Diagnostics");
        let diag_text = rendered(&term);
        assert!(
            diag_text.contains("● Secure Boot") || diag_text.contains("Secure Boot"),
            "{diag_text}"
        );
        assert!(diag_text.contains("● Secure Boot"), "{diag_text}");

        // Check modals + stacked toasts under NO_COLOR.
        app.show_toast_kind("Toast one", ToastKind::Info);
        app.show_toast_kind("Toast two", ToastKind::Warn);
        app.show_help = true;
        term.draw(|f| app.draw(f)).expect("draw help modal");
        assert_zero_color(&term, "Help modal");
        app.show_help = false;

        app.show_live = true;
        term.draw(|f| app.draw(f)).expect("draw F4 modal");
        assert_zero_color(&term, "F4 modal");
        app.show_live = false;

        app.more_actions = Some((String::new(), 0));
        term.draw(|f| app.draw(f)).expect("draw F2 modal");
        assert_zero_color(&term, "F2 modal");
    });
}

#[test]
fn wave1_overview_at_80x24_keeps_primary_cta_visible_and_never_colors_unknown_green() {
    let _sock = dead_socket();
    let dark = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::TrueColor,
        false,
    );
    theme::with_test_theme(dark, || {
        for activity_open in [false, true] {
            let mut app = test_app();
            app.advanced = true;
            app.caps = irlume_camera::Caps {
                ir_pair: true,
                rgb: true,
            };
            app.reported_caps = app.caps;
            app.recompute_visible();
            app.profiles = vec![profile("Alice", &["s1"])];
            app.profiles_loaded = true;
            app.activity_open = activity_open;
            app.screen = SC_WELCOME;

            let mut term = Terminal::new(TestBackend::new(80, 24)).expect("term");
            term.draw(|f| app.draw(f)).expect("draw overview 80x24");
            let text = rendered(&term);
            let (_, cta_label) = app.overview_primary();
            let [_, _, body, _, _] = app.frame_rows(Rect::new(0, 0, 80, 24));
            let body_lines: String = text
                .lines()
                .skip(usize::from(body.y))
                .take(usize::from(body.height))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                body_lines.contains(cta_label),
                "Overview CTA '{cta_label}' must stay visible at 80x24 (activity_open={activity_open}):\n{text}"
            );
            assert!(
                app.click_targets
                    .borrow()
                    .iter()
                    .any(|(rect, click)| matches!(click, Click::Key(_))
                        && rect.y >= body.y
                        && rect.y < body.bottom()),
                "Overview CTA must remain clickable inside main pane (activity_open={activity_open})"
            );
        }

        // Unobserved hardware must NOT be colored green (`th().ok`).
        let mut unknown_app = test_app();
        unknown_app.freshness = Freshness::default();
        unknown_app.screen = SC_WELCOME;
        unknown_app.health = None;
        unknown_app.probes_landed = false;
        unknown_app.fp_known = false;
        unknown_app.caps = irlume_camera::Caps {
            ir_pair: false,
            rgb: false,
        };
        let mut term = Terminal::new(TestBackend::new(100, 30)).expect("term");
        term.draw(|f| unknown_app.draw(f)).expect("draw unknown overview");
        let text = rendered(&term);
        let (y, line) = text
            .lines()
            .enumerate()
            .find(|(_, l)| l.contains("Hardware availability unknown"))
            .expect("unknown hardware recommendation line");
        assert!(line.contains("◐ Hardware availability unknown"), "{line}");
        let col = line
            .find('◐')
            .map(|idx| line[..idx].chars().count() as u16)
            .expect("glyph column");
        let cell = &term.backend().buffer()[(col, y as u16)];
        assert_ne!(cell.fg, dark.ok, "unknown hardware must never be styled green");
        assert_eq!(cell.fg, dark.warn);
    });
}

#[test]
fn wave1_cameras_at_90x24_and_80x24_protect_status_and_show_scrollbar() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_CAMERAS;
    app.profiles = vec![profile("Alice", &["s1"])];
    app.profiles_loaded = true;

    let mut p1 = live_test_pair();
    p1.name = Some("Very Long Integrated Lenovo ThinkPad IR Camera Model X1".into());
    p1.id = Some("1111:2222".into());
    p1.identity = Some("1111:2222:primary".into());
    p1.fixed = true;
    p1.privacy = true;

    let mut p2 = live_test_pair();
    p2.rgb = "/dev/video10".into();
    p2.ir = "/dev/video12".into();
    p2.name = Some("Another Extremely Long USB-C Webcam Name".into());
    p2.id = Some("2222:3333".into());
    p2.identity = Some("2222:3333:secondary".into());
    p2.fixed = true;
    p2.privacy = false;
    app.camera_groups = vec![camera_group("g1", &[("Alice", 10)], None)];
    app.camera_groups[0].rgb = p2.identity.clone();
    app.camera_groups[0].ir = p2.identity.clone();
    app.camera_groups[0].connected = true;

    app.primary_camera = Some(irlume_common::PrimaryCameraBinding {
        rgb: p1.identity.clone(),
        ir: p1.identity.clone(),
        connected_handle: None,
    });
    app.pairs = vec![p1.clone(), p2];
    app.pairs_known = true;
    app.classified_epoch = app.camera_epoch.clone();
    app.roles_epoch = app.camera_epoch.clone();
    app.mark_fixture_observations_fresh(app.now());

    for (w, h) in [(90u16, 24u16), (80u16, 24u16)] {
        let text = draw_text_at(&app, w, h);
        assert!(
            text.contains("⚠ privacy ON"),
            "{w}x{h} must keep '⚠ privacy ON' unclipped:\n{text}"
        );
        assert!(
            text.contains("● ready"),
            "{w}x{h} must keep '● ready' unclipped:\n{text}"
        );
        assert!(
            !text.contains("⚠…"),
            "{w}x{h} must never clip privacy glyph:\n{text}"
        );
    }

    // Overflowing camera list draws a scrollbar.
    let mut many = Vec::new();
    for idx in 0..16 {
        let mut p = p1.clone();
        p.name = Some(format!("Camera unit #{idx}"));
        p.rgb = format!("/dev/video{}", idx * 2);
        p.ir = format!("/dev/video{}", idx * 2 + 1);
        many.push(p);
    }
    app.pairs = many;
    let mut term = Terminal::new(TestBackend::new(80, 10)).expect("term");
    term.draw(|f| app.draw_cameras(f, f.area()))
        .expect("draw overflowing cameras");
    let text = rendered(&term);
    assert!(
        text.contains('█'),
        "overflowing Cameras list must render a vertical scrollbar thumb:\n{text}"
    );
}

#[test]
fn wave1_faces_added_camera_uses_single_width_glyph_and_shows_scrollbar() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["s1"])];
    app.camera_groups = vec![camera_group("g1", &[("Alice", 5)], None)];

    let text = draw_text_at(&app, 100, 30);
    assert!(text.contains("▪ added camera #1"), "{text}");
    assert!(!text.contains('▣'), "ambiguous ▣ glyph must be replaced:\n{text}");
    assert_eq!(Span::raw("▪").width(), 1);

    // Overflowing Faces list renders a scrollbar thumb.
    app.profiles = (0..12)
        .map(|i| profile(&format!("Person {i}"), &["s1"]))
        .collect();
    let mut term = Terminal::new(TestBackend::new(80, 8)).expect("term");
    term.draw(|f| app.draw_profiles(f, f.area()))
        .expect("draw overflowing faces");
    let overflow = rendered(&term);
    assert!(
        overflow.contains('█'),
        "overflowing Faces list must render a vertical scrollbar:\n{overflow}"
    );
}

#[test]
fn wave1_footer_adaptive_widths_and_short_cameras_hint() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.profiles_loaded = true;
    app.screen = SC_PROFILES;

    // Wide 160x44 and 120x34 footers must not append needless ellipsis to actions.
    for (w, h) in [(160u16, 44u16), (120u16, 34u16)] {
        let text = draw_text_at(&app, w, h);
        let footer = text.lines().rev().take(3).collect::<Vec<_>>().join("\n");
        assert!(
            footer.contains("Enroll Face") && !footer.contains("Enroll Face…"),
            "{w}x{h} footer should show full 'Enroll Face' without ellipsis:\n{footer}"
        );
    }

    // At 90x24 (sidebar open), primary CTA takes priority in footer.
    let text_90 = draw_text_at(&app, 90, 24);
    let footer_90 = text_90.lines().rev().take(3).collect::<Vec<_>>().join("\n");
    assert!(
        footer_90.contains("Enroll Face"),
        "90x24 footer must prioritize primary CTA:\n{footer_90}"
    );

    // SC_CAMERAS hint fits cleanly inside 80 cols with zero silent clipping or ellipsis.
    app.screen = SC_CAMERAS;
    let text_80 = draw_text_at(&app, 80, 24);
    let hint_line = text_80.lines().nth(1).expect("hint line");
    assert!(hint_line.contains("USB identity is verified"), "{hint_line}");
    assert!(
        !hint_line.contains('…'),
        "SC_CAMERAS hint must fit 80 cols without truncation: {hint_line}"
    );
}

#[test]
fn wave1_enrollment_progress_bar_zero_vs_partial_distinct_styling() {
    let dark = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::TrueColor,
        false,
    );
    theme::with_test_theme(dark, || {
        // 0 of 10: every rail cell must be dimmed unfilled `─`, zero bold accent `━`.
        let mut app = test_app();
        app.screen = SC_PROFILES;
        let (_tx, enroll) = fake_enroll(0, 10);
        app.enroll = Some(enroll);
        let mut term = Terminal::new(TestBackend::new(100, 32)).expect("term");
        term.draw(|f| app.draw(f)).expect("draw 0/10 enroll");
        let text = rendered(&term);
        let (y, line) = text
            .lines()
            .enumerate()
            .find(|(_, l)| l.contains("0 of 10 captured"))
            .expect("0 of 10 line");
        assert!(line.contains("[────────────────────────]"), "{line}");
        assert!(!line.contains('━'), "0/10 must show zero filled cells: {line}");
        let start_col = line
            .find('─')
            .map(|i| line[..i].chars().count() as u16)
            .expect("rail start");
        for offset in 0..24u16 {
            let cell = &term.backend().buffer()[(start_col + offset, y as u16)];
            assert_eq!(cell.symbol(), "─");
            assert!(cell.modifier.contains(Modifier::DIM));
            assert_ne!(cell.fg, dark.accent);
        }

        // 3 of 10: 7 filled bold accent `━` + 17 dimmed unfilled `─`.
        let (_tx2, mut enroll3) = fake_enroll(0, 10);
        enroll3.captured = 3;
        app.enroll = Some(enroll3);
        term.draw(|f| app.draw(f)).expect("draw 3/10 enroll");
        let text3 = rendered(&term);
        let (y3, line3) = text3
            .lines()
            .enumerate()
            .find(|(_, l)| l.contains("3 of 10 captured"))
            .expect("3 of 10 line");
        assert!(line3.contains("[━━━━━━━─────────────────]"), "{line3}");
        let fill_col = line3
            .find('━')
            .map(|i| line3[..i].chars().count() as u16)
            .expect("fill start");
        for offset in 0..7u16 {
            let cell = &term.backend().buffer()[(fill_col + offset, y3 as u16)];
            assert_eq!(cell.symbol(), "━");
            assert_eq!(cell.fg, dark.accent);
            assert!(cell.modifier.contains(Modifier::BOLD));
        }
        for offset in 7..24u16 {
            let cell = &term.backend().buffer()[(fill_col + offset, y3 as u16)];
            assert_eq!(cell.symbol(), "─");
            assert!(cell.modifier.contains(Modifier::DIM));
            assert_ne!(cell.fg, dark.accent);
        }
    });
}

#[test]
fn wave1_activity_warning_icon_uses_warning_label_and_warn_style() {
    let dark = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::TrueColor,
        false,
    );
    theme::with_test_theme(dark, || {
        let mut app = test_app();
        app.advanced = true;
        app.log('!', "bang warning");
        app.log('⚠', "triangle warning");

        // Full history renders both as "Warning", never "Info".
        let para = app.activity.paragraph(100, 10);
        let mut hist_term = Terminal::new(TestBackend::new(100, 10)).expect("term");
        hist_term
            .draw(|f| f.render_widget(para, f.area()))
            .expect("draw history");
        let hist = rendered(&hist_term);
        assert!(hist.contains("Warning bang warning"), "{hist}");
        assert!(hist.contains("Warning triangle warning"), "{hist}");
        assert!(!hist.contains("Info triangle warning"), "{hist}");

        // Activity strip renders '⚠' entries as "Warning" in th().warn without DIM.
        let mut term = Terminal::new(TestBackend::new(100, 26)).expect("term");
        term.draw(|f| app.draw(f)).expect("draw activity strip");
        let text = rendered(&term);
        let (y, line) = text
            .lines()
            .enumerate()
            .find(|(_, l)| l.contains("triangle warning"))
            .expect("triangle warning row");
        assert!(line.contains("Warning"), "{line}");
        let col = line
            .find("triangle warning")
            .map(|i| line[..i].chars().count() as u16)
            .expect("warning text col");
        let cell = &term.backend().buffer()[(col, y as u16)];
        assert_eq!(cell.fg, dark.warn);
        assert!(!cell.modifier.contains(Modifier::DIM));
    });
}

#[test]
fn wave1_modals_elevate_and_clamp_strictly_above_session_activity() {
    let _sock = dead_socket();
    for polarity in [theme::ThemePolarity::Dark, theme::ThemePolarity::Light] {
        let palette = theme::Theme::resolve(polarity, theme::ColorDepth::TrueColor, false);
        theme::with_test_theme(palette, || {
            for (w, h, act_open) in [(80u16, 24u16, false), (80u16, 24u16, true), (120u16, 34u16, false)] {
                let mut app = live_test_app();
                app.advanced = true;
                app.activity_open = act_open;
                app.recompute_visible();
                let area = Rect::new(0, 0, w, h);
                let [_, _, _, activity_area, _] = app.frame_rows(area);

                for modal_kind in ["f4", "help", "f2", "f3", "confirm"] {
                    app.show_live = modal_kind == "f4";
                    app.show_help = modal_kind == "help";
                    app.more_actions = (modal_kind == "f2").then(|| (String::new(), 0));
                    app.sections = (modal_kind == "f3").then_some(0);
                    app.confirm = (modal_kind == "confirm").then(|| {
                        (
                            "Proceed with synthetic test confirmation?".into(),
                            "Confirm",
                            ConfirmAct::Sus(Suspend::LoginEnable),
                        )
                    });

                    let mut term = Terminal::new(TestBackend::new(w, h)).expect("term");
                    term.draw(|f| app.draw(f)).expect("draw modal");
                    let rect = app
                        .overlay_rect
                        .get()
                        .expect("modal must record overlay_rect");
                    assert!(
                        rect.bottom() < activity_area.y,
                        "{polarity:?} {w}x{h} (act={act_open}) {modal_kind}: modal bottom {} + 1-row shadow must stay above Session activity y={}",
                        rect.bottom(),
                        activity_area.y
                    );
                    let buf = term.backend().buffer();
                    // Interior surface carries bg_elevated.
                    let interior = &buf[(rect.x + 1, rect.y + 1)];
                    assert_eq!(
                        interior.bg, palette.bg_elevated,
                        "{modal_kind} interior must paint bg_elevated"
                    );
                    // Backdrop outside modal carries DIM + bg_scrim.
                    let backdrop = &buf[(0, 0)];
                    assert!(backdrop.modifier.contains(Modifier::DIM));
                    assert_eq!(backdrop.bg, palette.bg_scrim);
                    // Drop shadow row right under modal carries bg_shadow.
                    let shadow_x = rect.x + 2;
                    let shadow_y = rect.bottom();
                    if shadow_x < w && shadow_y < h {
                        assert_eq!(
                            buf[(shadow_x, shadow_y)].bg,
                            palette.bg_shadow,
                            "{modal_kind} drop shadow must paint bg_shadow"
                        );
                    }
                }
            }
        });
    }
}

#[test]
fn wave1_stacked_toasts_stay_inside_main_pane_and_dismiss_independently() {
    let dark = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::TrueColor,
        false,
    );
    theme::with_test_theme(dark, || {
        let mut app = live_test_app();
        app.advanced = true;
        app.recompute_visible();
        app.show_toast_kind("First info notice", ToastKind::Info);
        app.show_toast_kind("Second warn notice", ToastKind::Warn);
        app.show_toast_kind("Third error notice", ToastKind::Error);
        app.show_toast_kind("Fourth newest notice", ToastKind::Info);

        for (w, h) in [(80u16, 24u16), (120u16, 34u16)] {
            let area = Rect::new(0, 0, w, h);
            let [_, _, body, activity_area, _] = app.frame_rows(area);
            let (_, main_pane) = app.body_split(body);

            let mut term = Terminal::new(TestBackend::new(w, h)).expect("term");
            term.draw(|f| app.draw(f)).expect("draw stacked toasts");
            let text = rendered(&term);
            assert!(text.contains("Fourth newest notice"), "{text}");
            assert!(text.contains("✗ Third error notice"), "{text}");
            assert!(text.contains("⚠ Second warn notice"), "{text}");
            assert!(!text.contains("▲ Second warn notice"), "{text}");
            assert!(
                !text.contains("First info notice"),
                "only MAX_VISIBLE_TOASTS (3) should render at once"
            );

            let toast_targets: Vec<(Rect, u64)> = app
                .click_targets
                .borrow()
                .iter()
                .filter_map(|(r, c)| match c {
                    Click::DismissToast(id) => Some((*r, *id)),
                    _ => None,
                })
                .collect();
            assert_eq!(toast_targets.len(), MAX_VISIBLE_TOASTS);
            let buf = term.backend().buffer();
            for (rect, _) in &toast_targets {
                assert!(
                    rect.x > main_pane.x
                        && rect.right() < main_pane.right()
                        && rect.y > main_pane.y
                        && rect.bottom() < main_pane.bottom()
                        && rect.bottom() <= activity_area.y,
                    "{w}x{h}: toast {rect:?} must stay strictly inside main_pane {main_pane:?} above activity {activity_area:?}"
                );
                assert_ne!(
                    buf[(rect.x, rect.y)].symbol(),
                    "▎",
                    "elevated toasts must not use a colored left-edge stripe"
                );
                assert_eq!(buf[(rect.x, rect.y)].bg, dark.bg_elevated);
            }
        }

        // Dismissing one toast removes only that toast while leaving others visible.
        let area = Rect::new(0, 0, 120, 34);
        let first_toast_rect = app
            .click_targets
            .borrow()
            .iter()
            .find_map(|(r, c)| matches!(c, Click::DismissToast(_)).then_some(*r))
            .expect("toast dismiss rect");
        let before = app.toasts.len();
        app.on_click(first_toast_rect.x, first_toast_rect.y, area);
        assert_eq!(app.toasts.len(), before - 1);
    });
}

#[test]
fn wave1_elevated_list_selection_uses_calm_surface_without_reversed_patchwork() {
    let _sock = dead_socket();
    let dark = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::TrueColor,
        false,
    );
    theme::with_test_theme(dark, || {
        let mut app = live_test_app();
        app.screen = SC_CAMERAS;
        app.pairs = vec![live_test_pair()];
        app.pairs_known = true;
        app.classified_epoch = app.camera_epoch.clone();
        app.roles_epoch = app.camera_epoch.clone();
        app.mark_fixture_observations_fresh(app.now());
        let mut term = Terminal::new(TestBackend::new(100, 30)).expect("term");
        term.draw(|f| app.draw(f)).expect("draw cameras dark");
        let text = rendered(&term);
        let y = text
            .lines()
            .position(|l| l.contains("video40+video42"))
            .expect("camera row") as u16;
        let buf = term.backend().buffer();
        let selected_cells: Vec<_> = (0..100u16)
            .map(|x| &buf[(x, y)])
            .filter(|c| c.bg == dark.bg_selected)
            .collect();
        assert!(
            !selected_cells.is_empty(),
            "selected Cameras row must paint bg_selected surface"
        );
        assert!(
            selected_cells
                .iter()
                .all(|c| !c.modifier.contains(Modifier::REVERSED)),
            "elevated selection surface must not layer Modifier::REVERSED over colored cells"
        );
        assert!(
            selected_cells.iter().any(|c| c.symbol() == "▎"),
            "elevated selection row must carry left accent bar ▎"
        );
    });

    // High-contrast keeps unambiguous BOLD | REVERSED | UNDERLINED with Reset colors.
    let hc = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::TrueColor,
        true,
    );
    theme::with_test_theme(hc, || {
        let style = list_selection_style();
        assert!(style.add_modifier.contains(Modifier::BOLD));
        assert!(style.add_modifier.contains(Modifier::REVERSED));
        assert!(style.add_modifier.contains(Modifier::UNDERLINED));
        assert_eq!(style.bg, None);
    });
}

#[test]
fn wave1_faces_scrollbar_covers_guidance_overflow_and_reaches_bottom() {
    // Case 1: 1 profile on an 8-row narrow pane: all selectable face rows fit,
    // so the list must NOT advertise an unreachable scrollbar for trailing guidance,
    // and click targets cover ONLY selectable rows.
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["s1"])];
    let rows_len = app.rows().len();
    assert_eq!(rows_len, 2);

    let area = Rect::new(0, 0, 74, 8);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).expect("term");
    term.draw(|f| app.draw_profiles(f, area))
        .expect("draw 1 profile");
    let buf = term.backend().buffer();
    let right_col: Vec<&str> = (0..area.height)
        .map(|y| buf[(area.width - 1, y)].symbol())
        .collect();
    assert!(
        right_col.iter().all(|s| *s != "█" && *s != "│"),
        "when all selectable rows fit, scrollbar must not advertise unreachable guidance: {right_col:?}"
    );
    let select_targets: Vec<usize> = app
        .click_targets
        .borrow()
        .iter()
        .filter_map(|(_, c)| match c {
            Click::Select(i) => Some(*i),
            _ => None,
        })
        .collect();
    assert_eq!(
        select_targets,
        (0..rows_len).collect::<Vec<_>>(),
        "click targets must cover only selectable face rows"
    );

    // Case 2: Multiple profiles overflowing the list: selecting the final
    // selectable row must drive the scrollbar thumb all the way to the bottom.
    app.profiles = (0..10)
        .map(|i| profile(&format!("Person {i}"), &["s1"]))
        .collect();
    let last_selectable = app.rows().len() - 1;
    app.sel = last_selectable;
    term.draw(|f| app.draw_profiles(f, area))
        .expect("draw scrolled faces");
    let buf = term.backend().buffer();
    let last_bar_row = (0..area.height)
        .rev()
        .find(|&y| matches!(buf[(area.width - 1, y)].symbol(), "█" | "│"))
        .expect("scrollbar present");
    assert_eq!(
        buf[(area.width - 1, last_bar_row)].symbol(),
        "█",
        "thumb must reach the bottom of the scrollbar at the final selectable row"
    );

    // Case 3: Wide Faces Inspector holds enrollment guidance and scrolls cleanly
    // down to the final guidance sentence.
    app.profiles = vec![profile("Alice", &["s1"])];
    app.sel = 0;
    let wide_area = Rect::new(0, 0, 110, 12);
    let mut wide_term =
        Terminal::new(TestBackend::new(wide_area.width, wide_area.height)).expect("wide term");
    wide_term
        .draw(|f| app.draw_profiles(f, wide_area))
        .expect("draw wide faces");
    let (_, _, _, max_scroll) = app.inspector_view.get();
    assert!(max_scroll > 0, "short wide Inspector must scroll to guidance");
    app.inspector_scroll = max_scroll;
    wide_term
        .draw(|f| app.draw_profiles(f, wide_area))
        .expect("draw wide faces scrolled to bottom");
    let scrolled_text = rendered(&wide_term);
    assert!(
        scrolled_text.contains("strong sunlight")
            && scrolled_text.contains("ambient IR")
            && scrolled_text.contains("unreliable."),
        "scrolling Faces Inspector must reach the final guidance sentence:\n{scrolled_text}"
    );
}

#[test]
fn wave1_modal_bounds_clamps_on_80x20_and_tiny_20x1() {
    let mut app = test_app();
    app.advanced = true;

    // 80x20 (sub-24 terminal) with Activity collapsed and expanded must still
    // clamp strictly inside `body` so modals never collide with Activity/footer.
    for activity_open in [false, true] {
        app.activity_open = activity_open;
        let area = Rect::new(0, 0, 80, 20);
        let [_, _, body, activity, footer] = app.frame_rows(area);
        let bounds = app.modal_bounds(area);
        assert!(
            bounds.y > body.y && bounds.bottom() < body.bottom(),
            "80x20 (activity_open={activity_open}): bounds {bounds:?} must stay inside body {body:?}"
        );
        assert!(
            bounds.bottom() < activity.y && bounds.bottom() < footer.y,
            "80x20 (activity_open={activity_open}): bounds {bounds:?} + 1-row shadow must stay above activity {activity:?} and footer {footer:?}"
        );
    }

    // Ultra-tiny viewports (20x1, 20x2) never return out-of-bounds rects or panic.
    for area in [Rect::new(0, 0, 20, 1), Rect::new(0, 0, 20, 2)] {
        let bounds = app.modal_bounds(area);
        assert!(
            bounds.x >= area.x
                && bounds.y >= area.y
                && bounds.right() <= area.right()
                && bounds.bottom() <= area.bottom(),
            "{area:?}: bounds {bounds:?} escaped viewport"
        );
        app.show_help = true;
        let mut term = Terminal::new(TestBackend::new(area.width, area.height)).expect("term");
        term.draw(|f| app.draw(f)).expect("tiny draw must not panic");
        app.show_help = false;
    }
}

#[test]
fn p0_health_bar_uses_distinct_patterns_in_color_and_unifies_warn_glyph() {
    use theme::{with_test_theme, ColorDepth, Theme, ThemePolarity};
    use widgets::{status_badge_span, CardTone};

    assert_eq!(CardTone::Warn.glyph(), "⚠");
    let badge = status_badge_span(CardTone::Warn, "Setup Needed").content.into_owned();
    assert!(badge.contains("⚠ Setup Needed") && !badge.contains('▲'), "{badge}");

    // Even in TrueColor mode, a single failure/warning/unknown beside many
    // passes uses distinct non-identical segment glyphs (not uniform `━`).
    for theme in [
        Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, false),
        Theme::resolve(ThemePolarity::Light, ColorDepth::TrueColor, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::Monochrome, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, true),
    ] {
        with_test_theme(theme, || {
            let line = widgets::segmented_health_bar_line(15, 1, 1, 1, 20).to_string();
            assert_eq!(line.chars().count(), 20);
            assert!(line.contains('█'), "ok segment pattern missing: {line}");
            assert!(line.contains('▓'), "warn segment pattern missing: {line}");
            assert!(line.contains('✕'), "fail segment pattern missing: {line}");
            assert!(line.contains('░'), "unknown segment pattern missing: {line}");
            assert!(!line.contains('━'), "identical color-only strokes must not be used: {line}");

            let empty = widgets::segmented_health_bar_line(0, 0, 0, 0, 12).to_string();
            assert_eq!(empty, "─".repeat(12));
        });
    }

    // Rendered Diagnostics frame uses unified `⚠` (not `▲`) for advisory totals.
    let mut diag_app = live_test_app();
    diag_app.advanced = true;
    diag_app.recompute_visible();
    diag_app.screen = SC_REPAIR;
    diag_app.repair = vec![
        Check {
            label: "Daemon".into(),
            sev: Sev::Ok,
            detail: "running".into(),
            fix: Fix::None,
        },
        Check {
            label: "Policy".into(),
            sev: Sev::Warn,
            detail: "advisory".into(),
            fix: Fix::None,
        },
        Check {
            label: "Camera".into(),
            sev: Sev::Fail,
            detail: "missing".into(),
            fix: Fix::None,
        },
        Check {
            label: "TPM".into(),
            sev: Sev::Unknown,
            detail: "unobserved".into(),
            fix: Fix::None,
        },
    ];
    let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
    term.draw(|f| diag_app.draw(f)).unwrap();
    let diag_text = rendered(&term);
    assert!(
        diag_text.contains("⚠ 1 advisory") && !diag_text.contains("▲ 1 advisory"),
        "Diagnostics advisory legend must use unified ⚠ glyph:\n{diag_text}"
    );
}

#[test]
fn p0_linux_console_render_avoids_dim_low_contrast_colors_and_missing_vga_glyphs() {
    use theme::{with_test_theme, ColorDepth, Theme};

    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.repair = vec![
        Check {
            label: "Daemon".into(),
            sev: Sev::Ok,
            detail: "running".into(),
            fix: Fix::None,
        },
        Check {
            label: "Policy".into(),
            sev: Sev::Warn,
            detail: "advisory • ≤ ≠ ▏".into(),
            fix: Fix::None,
        },
        Check {
            label: "Camera".into(),
            sev: Sev::Fail,
            detail: "missing".into(),
            fix: Fix::None,
        },
    ];
    app.repair_sel = 1;
    app.repair_expanded = true;

    let console = Theme::resolve_linux_console(ColorDepth::Ansi16, false);
    with_test_theme(console, || {
        for (screen, show_help) in [(SC_WELCOME, false), (SC_REPAIR, false), (SC_WELCOME, true)] {
            app.screen = screen;
            app.show_help = show_help;
            let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
            term.draw(|f| app.draw_window(f)).unwrap();
            let text = rendered(&term);
            assert!(
                text.contains('┌') && text.contains('┘'),
                "TERM=linux must render CP437 plain box corners:\n{text}"
            );
            if screen == SC_REPAIR && !show_help {
                assert!(
                    text.contains("advisory * < ! |"),
                    "TERM=linux must map • ≤ ≠ ▏ to console-safe ASCII:\n{text}"
                );
            }
            for cell in &term.backend().buffer().content {
                assert!(
                    !cell.modifier.contains(Modifier::DIM),
                    "TERM=linux must never emit Modifier::DIM (renders #555555 on VGA)"
                );
                assert!(
                    !matches!(
                        cell.fg,
                        Color::DarkGray | Color::Yellow | Color::Red | Color::Blue
                    ),
                    "TERM=linux must avoid low-contrast VGA colors, saw {:?}",
                    cell.fg
                );
                assert!(
                    !matches!(
                        cell.symbol(),
                        "╭" | "╮"
                            | "╰"
                            | "╯"
                            | "ℹ"
                            | "●"
                            | "○"
                            | "◐"
                            | "✕"
                            | "⚠"
                            | "…"
                            | "▏"
                            | "•"
                            | "≤"
                            | "≠"
                    ),
                    "TERM=linux must avoid glyphs missing on stock VGA console fonts, saw {:?}",
                    cell.symbol()
                );
            }
        }
    });

    // NO_COLOR + TERM=linux emits zero color SGR and zero DIM.
    let mono_console = Theme::resolve_linux_console(ColorDepth::Monochrome, false);
    with_test_theme(mono_console, || {
        app.screen = SC_WELCOME;
        app.show_help = false;
        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        term.draw(|f| app.draw_window(f)).unwrap();
        for cell in &term.backend().buffer().content {
            assert_eq!(cell.fg, Color::Reset);
            assert_eq!(cell.bg, Color::Reset);
            assert!(!cell.modifier.contains(Modifier::DIM));
        }
    });
}

#[test]
fn p0_mode_toggle_coalesces_opposite_toasts_while_preserving_warnings_and_history() {
    let mut app = test_app();
    let t0 = Instant::now();
    app.clock_override = Some(t0);
    app.show_toast_kind("Unrelated warning notice", ToastKind::Warn);

    app.set_advanced(true, false);
    assert_eq!(app.visible_toasts().len(), 2);
    assert!(app
        .visible_toasts()
        .iter()
        .any(|t| t.message.contains("Advanced mode enabled")));

    // Toggle back to Simple 1.2s later (well within 3.5s TTL).
    app.clock_override = Some(t0 + Duration::from_millis(1200));
    app.set_advanced(false, false);

    let toasts = app.visible_toasts();
    assert_eq!(
        toasts.len(),
        2,
        "opposite mode toasts must coalesce rather than stack: {toasts:?}"
    );
    assert!(
        toasts
            .iter()
            .any(|t| t.message.contains("Unrelated warning notice")),
        "coalescing mode toasts must preserve unrelated warnings"
    );
    assert!(
        toasts
            .iter()
            .any(|t| t.message.contains("Simple mode enabled")),
        "latest mode toast must be visible"
    );
    assert!(
        !toasts
            .iter()
            .any(|t| t.message.contains("Advanced mode enabled")),
        "superseded opposite mode toast must be replaced"
    );
    // Both mode transitions remain preserved in Session history.
    assert!(app
        .activity
        .iter()
        .any(|(_, m)| m.contains("Advanced mode enabled")));
    assert!(app
        .activity
        .iter()
        .any(|(_, m)| m.contains("Simple mode enabled")));
}

#[test]
fn p0_elevated_and_selected_surfaces_emit_explicit_contrasting_fg_on_mid_gray() {
    use theme::{
        classify_rgb_polarity, theme_color_to_rgb, wcag_contrast_rgb, with_test_theme, ColorDepth,
        Theme, ThemePolarity,
    };

    let mid_gray = (0x77, 0x77, 0x77);
    assert_eq!(classify_rgb_polarity(mid_gray), ThemePolarity::Light);

    let is_border_glyph = |sym: &str| {
        matches!(
            sym,
            "─" | "│" | "┌" | "┐" | "└" | "┘" | "╭" | "╮" | "╰" | "╯" | "├" | "┤" | "┬" | "┴" | "┼"
        )
    };

    for (depth_name, depth) in [
        ("TrueColor", ColorDepth::TrueColor),
        ("Ansi256", ColorDepth::Ansi256),
    ] {
        let palette = Theme::resolve_with_bg(ThemePolarity::Light, depth, false, Some(mid_gray));
        assert_eq!(palette.polarity, ThemePolarity::Light);
        assert_ne!(palette.fg_primary, Color::Reset);

        with_test_theme(palette, || {
            let mut app = live_test_app();
            app.advanced = true;
            app.daemon_up = true;
            app.caps = irlume_camera::Caps {
                ir_pair: true,
                rgb: true,
            };
            app.reported_caps = app.caps;
            app.pairs = vec![live_test_pair()];
            app.pairs_known = true;
            app.classified_epoch = app.camera_epoch.clone();
            app.roles_epoch = app.camera_epoch.clone();
            app.settings_snapshot = Some(synthetic_settings_snapshot());
            app.recompute_visible();

            let check_surface_contrast = |label: &str, term: &Terminal<TestBackend>| {
                let buf = term.backend().buffer();
                let mut elevated_text_cells = 0usize;
                for cell in &buf.content {
                    let is_elevated_bg = cell.bg == palette.bg_elevated
                        || cell.bg == palette.bg_selected
                        || cell.bg == palette.bg_hover;
                    if !is_elevated_bg || cell.symbol().trim().is_empty() {
                        continue;
                    }
                    assert_ne!(
                        cell.fg,
                        Color::Reset,
                        "{depth_name} {label}: cell {:?} on elevated/selected bg {:?} must not inherit Color::Reset fg",
                        cell.symbol(),
                        cell.bg
                    );
                    let fg_rgb = theme_color_to_rgb(cell.fg).unwrap_or_else(|| {
                        panic!("{depth_name} {label}: non-RGB fg {:?} on {:?}", cell.fg, cell.bg)
                    });
                    let bg_rgb = theme_color_to_rgb(cell.bg).expect("elevated bg RGB");
                    let ratio = wcag_contrast_rgb(fg_rgb, bg_rgb);
                    let min_ratio = if is_border_glyph(cell.symbol()) {
                        3.0
                    } else {
                        elevated_text_cells += 1;
                        4.5
                    };
                    assert!(
                        ratio >= min_ratio,
                        "{depth_name} {label}: glyph {:?} fg {:?} on bg {:?} contrast {ratio:.2}:1 < {min_ratio:.1}:1",
                        cell.symbol(),
                        cell.fg,
                        cell.bg
                    );
                }
                assert!(
                    elevated_text_cells > 0,
                    "{depth_name} {label}: expected at least one elevated/selected text cell"
                );
            };

            let mut term = Terminal::new(TestBackend::new(120, 34)).expect("term");

            // 1. Overview cards + elevated toast.
            app.screen = SC_WELCOME;
            app.show_toast_kind("Toast body on mid-gray", ToastKind::Info);
            term.draw(|f| app.draw(f)).expect("draw overview + toast");
            check_surface_contrast("overview+toast", &term);
            app.toasts.clear();

            // 2. Selected Cameras list row (`list_selection_style`).
            app.screen = SC_CAMERAS;
            term.draw(|f| app.draw(f)).expect("draw cameras");
            check_surface_contrast("cameras-selected", &term);

            // 3. Selected Settings row (`row_bg`).
            app.screen = SC_SETTINGS;
            term.draw(|f| app.draw(f)).expect("draw settings");
            check_surface_contrast("settings-selected", &term);

            // 4. Confirm modal (`modal_with_clicks`).
            app.confirm = Some((
                "Confirm body text must stay dark on white modal surface.".into(),
                "Confirm",
                ConfirmAct::Sus(Suspend::LoginEnable),
            ));
            term.draw(|f| app.draw(f)).expect("draw confirm modal");
            check_surface_contrast("confirm-modal", &term);
            app.confirm = None;

            // 5. Input modal (`draw_input_modal`).
            app.input = Some((
                "Enter profile name on mid-gray background.".into(),
                "alex".into(),
                Pending::EnrollName,
            ));
            app.input_cursor.set(TextCursor::end_of("alex"));
            term.draw(|f| app.draw(f)).expect("draw input modal");
            check_surface_contrast("input-modal", &term);
            app.input = None;

            // 6. Help modal (`modal_with_clicks`).
            app.show_help = true;
            term.draw(|f| app.draw(f)).expect("draw help modal");
            check_surface_contrast("help-modal", &term);
            app.show_help = false;

            // 7. More actions (`F2`) and Sections (`F3`).
            app.more_actions = Some(("enroll".into(), 0));
            term.draw(|f| app.draw(f)).expect("draw more actions");
            check_surface_contrast("more-actions", &term);
            app.more_actions = None;

            app.sections = Some(0);
            term.draw(|f| app.draw(f)).expect("draw sections");
            check_surface_contrast("sections", &term);
            app.sections = None;
        });
    }
}

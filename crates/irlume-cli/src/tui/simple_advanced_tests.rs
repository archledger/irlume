// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Tests for PR B: Simple vs Advanced progressive
// disclosure, header toggle pill, tui.toml persistence, KCM deep links,
// unified Simple Login & Apps cards, clean Simple Health & Help, and Overview
// guided setup checklist.

#[test]
fn simple_mode_defaults_to_four_calm_sections_clean_footer_and_hidden_idle_activity() {
    let mut app = test_app();
    // Simulate real daemon-reported caps (no local /dev/video probing per #187).
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles = vec![profile("Alex", &["front"])];
    app.profiles_loaded = true;
    app.daemon_up = true;
    app.probes_landed = true;
    app.recompute_visible();

    assert!(!app.advanced);
    assert_eq!(
        app.visible,
        vec![SC_WELCOME, SC_PROFILES, SC_PAM, SC_REPAIR],
        "Simple Mode exposes the 4 everyday destinations"
    );
    assert!(!app.show_activity_strip());

    let text = draw_text_at(&app, 120, 36);
    assert!(text.contains("Simple"), "header renders Simple pill: {text}");
    assert!(
        text.contains("Advanced"),
        "header renders Advanced pill: {text}"
    );
    assert!(
        text.contains("Health & Help"),
        "Simple sidebar uses plain label: {text}"
    );
    assert!(
        !text.contains("Session activity"),
        "idle Activity strip stays hidden in Simple Mode: {text}"
    );
    assert!(
        !text.contains("F6"),
        "Simple footer omits cryptic F6 controls chrome: {text}"
    );
    assert!(
        !text.contains("F4 details"),
        "Simple border omits raw observations telemetry caption: {text}"
    );
}

#[test]
fn header_mode_pill_toggles_between_simple_and_advanced_and_persists_to_tui_toml() {
    let dir = std::env::temp_dir().join(format!(
        "irlume-tui-prefs-test-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("tui.toml");

    let area = Rect::new(0, 0, 120, 36);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    // Simulate real daemon-reported caps (no local /dev/video probing per #187).
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles = vec![profile("Alex", &["front"])];
    app.profiles_loaded = true;
    app.ui_prefs_path = Some(cfg.clone());
    app.recompute_visible();

    term.draw(|f| app.draw(f)).unwrap();
    let adv_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::SetMode(true)).then_some(*rect))
        .expect("header registers clickable Advanced toggle");
    app.on_click(adv_rect.x, adv_rect.y, area);
    assert!(app.advanced);
    assert!(app.visible.contains(&SC_KEYRING));
    assert!(app.visible.contains(&SC_RECOVERY));
    assert!(app.visible.contains(&SC_CAMERAS));
    assert!(app.visible.contains(&SC_SETTINGS));
    assert!(app.show_activity_strip());

    let loaded = ui_prefs::load(&cfg);
    assert!(loaded.advanced, "Advanced choice persisted to tui.toml");

    // Clicking Simple switches back and persists mode = "simple".
    term.draw(|f| app.draw(f)).unwrap();
    let simple_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::SetMode(false)).then_some(*rect))
        .expect("header registers clickable Simple toggle");
    app.on_click(simple_rect.x, simple_rect.y, area);
    assert!(!app.advanced);
    assert!(!ui_prefs::load(&cfg).advanced);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_or_missing_tui_toml_fails_open_to_simple_mode() {
    let dir = std::env::temp_dir().join(format!(
        "irlume-tui-prefs-corrupt-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let missing = dir.join("does-not-exist.toml");
    assert_eq!(ui_prefs::load(&missing), ui_prefs::UiPrefs::default());

    let corrupt = dir.join("bad.toml");
    std::fs::write(&corrupt, "not valid toml ===\nmode = \"bogus\"\nchecklist_dismissed = maybe\n")
        .unwrap();
    assert_eq!(ui_prefs::load(&corrupt), ui_prefs::UiPrefs::default());

    let valid = dir.join("good.toml");
    std::fs::write(&valid, "# comment\nmode = \"advanced\"\nchecklist_dismissed = true\n")
        .unwrap();
    assert_eq!(
        ui_prefs::load(&valid),
        ui_prefs::UiPrefs {
            advanced: true,
            checklist_dismissed: true,
            high_contrast: false,
            split_ratio_pct: None,
        }
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kcm_handoff_and_fix_goto_open_advanced_session_without_overwriting_saved_simple_pref() {
    let _g = dead_socket();
    let dir = std::env::temp_dir().join(format!(
        "irlume-tui-prefs-session-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("tui.toml");
    ui_prefs::save(
        &cfg,
        ui_prefs::UiPrefs {
            advanced: false,
            checklist_dismissed: false,
            high_contrast: false,
            split_ratio_pct: None,
        },
    )
    .unwrap();

    // Fix::Goto targeting Password Wallet from Simple Mode activates session-temporary
    // Advanced Mode, enters Wallet, and preserves mode = "simple" on disk.
    let mut app = test_app();
    // Simulate real daemon-reported caps (no local /dev/video probing per #187).
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.ui_prefs_path = Some(cfg.clone());
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![Check {
        label: "Password Wallet".into(),
        sev: Sev::Warn,
        detail: "wallet not armed".into(),
        fix: Fix::Goto(GotoFix::KeyringArm),
    }];
    app.apply_fix(0);
    assert!(app.advanced, "session switches to Advanced for Wallet fix");
    assert!(app.advanced_session_override);
    assert_eq!(app.screen, SC_KEYRING);

    // Even if checklist dismissal writes tui.toml during the override, mode stays "simple".
    app.dismiss_checklist();
    let on_disk = ui_prefs::load(&cfg);
    assert!(
        !on_disk.advanced,
        "session override must never overwrite saved mode = \"simple\""
    );
    assert!(on_disk.checklist_dismissed);

    drain_loads(&mut app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fixed_section_digits_stay_invariant_in_simple_mode() {
    let _g = dead_socket();
    let mut app = test_app();
    // Simulate real daemon-reported caps (no local /dev/video probing per #187).
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles = vec![profile("Alex", &["front"])];
    app.profiles_loaded = true;
    app.recompute_visible();

    // Digit 5 still jumps to Login & Apps; digit 6 still jumps to Health & Help.
    app.on_key(KeyCode::Char('5'));
    assert_eq!(app.screen, SC_PAM);
    app.on_key(KeyCode::Char('6'));
    assert_eq!(app.screen, SC_REPAIR);

    // Hidden Advanced digits explain why without silently jumping or breaking ADR-0030 §1.3,
    // and surface visible feedback even while idle Activity is hidden.
    app.on_key(KeyCode::Char('8'));
    assert_eq!(app.screen, SC_REPAIR);
    assert!(
        app.activity
            .iter()
            .any(|(_, msg)| msg.contains("Advanced view")),
        "hidden Advanced digit explains how to reach Preferences"
    );
    assert!(
        app.active_toast()
            .is_some_and(|(msg, _)| msg.contains("Advanced view")),
        "hidden Advanced digit feedback surfaces visibly in Simple Mode"
    );
    drain_loads(&mut app);
}

#[test]
fn simple_login_and_apps_surfaces_wallet_and_recovery_and_health_hides_raw_tools() {
    let _g = dead_socket();
    let area = Rect::new(0, 0, 120, 44);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    // Simulate real daemon-reported caps (no local /dev/video probing per #187).
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles = vec![profile("Alex", &["front"])];
    app.profiles_loaded = true;
    app.keyring_armed = Some(false);
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        recovery_set: false,
        key_present: true,
        tpm_present: true,
    });
    app.recompute_visible();

    // Simple Login & Apps exposes inline Wallet and Recovery cards with working buttons.
    app.screen = SC_PAM;
    term.draw(|f| app.draw(f)).unwrap();
    let pam_text = rendered(&term);
    assert!(pam_text.contains("Wallet & recovery"), "{pam_text}");
    assert!(pam_text.contains("[a] Connect Wallet"), "{pam_text}");
    assert!(pam_text.contains("[c] Set passphrase"), "{pam_text}");
    let rec_btn = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            matches!(click, Click::Key(KeyCode::Char('c'))).then_some(*rect)
        })
        .expect("Simple Login & Apps exposes clickable Recovery button");
    app.on_click(rec_btn.x, rec_btn.y, area);
    assert_eq!(app.screen, SC_RECOVERY);
    assert!(app.input.is_some(), "opens recovery passphrase prompt");
    drain_loads(&mut app);

    // Simple Health & Help hides raw PCR policy and developer CLI actions.
    let mut health = test_app();
    health.screen = SC_REPAIR;
    health.keyring_policy = Some("pcrlock NV 0x1c00002 (Tier 2)".into());
    health.recompute_visible();
    let simple_health = draw_text_at(&health, 120, 40);
    assert!(
        !simple_health.contains("PCR policy"),
        "Simple Health hides raw PCR policy line: {simple_health}"
    );
    assert!(
        !simple_health.contains("Doctor (sudo)"),
        "Simple Health hides raw developer doctor flags: {simple_health}"
    );
    assert!(
        simple_health.contains("Support Report"),
        "Simple Health keeps plain Support Report: {simple_health}"
    );

    // Switching to Advanced restores full Diagnostics tools and PCR policy line.
    health.advanced = true;
    health.recompute_visible();
    let adv_diag = draw_text_at(&health, 120, 40);
    assert!(adv_diag.contains("PCR policy"), "{adv_diag}");
    assert!(adv_diag.contains("Doctor (sudo)"), "{adv_diag}");
}

#[test]
fn simple_overview_shows_dismissible_guided_setup_checklist_when_enrolled_and_unwired() {
    let area = Rect::new(0, 0, 120, 36);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut app = test_app();
    // Simulate real daemon-reported caps (no local /dev/video probing per #187).
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.probes_landed = true;
    app.profiles = vec![profile("Alex", &["front"])];
    app.profiles_loaded = true;
    app.pam_cache.rows = vec![("sddm".into(), true, false)];
    app.recompute_visible();

    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(text.contains("Setup checklist"), "{text}");
    assert!(text.contains("[w] Connect Login"), "{text}");
    assert!(text.contains("[x] Dismiss"), "{text}");
    assert!(text.contains("[c] Set passphrase"), "{text}");
    assert!(app.screen_actions().iter().any(|(k, _)| *k == "x"));
    assert!(app.screen_actions().iter().any(|(k, _)| *k == "c"));

    // Keyboard 'x' (and F6 focus) dismisses the checklist cleanly.
    let mut kb_app = test_app();
    kb_app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    kb_app.daemon_up = true;
    kb_app.probes_landed = true;
    kb_app.profiles = vec![profile("Alex", &["front"])];
    kb_app.profiles_loaded = true;
    kb_app.pam_cache.rows = vec![("sddm".into(), true, false)];
    kb_app.recompute_visible();
    kb_app.on_key(KeyCode::F(6));
    let mut saw_x = false;
    for _ in 0..kb_app.screen_actions().len() {
        if kb_app.focused_action().is_some_and(|(k, _)| k == "x") {
            saw_x = true;
            break;
        }
        kb_app.on_key(KeyCode::Down);
    }
    assert!(saw_x, "F6 must focus Dismiss Checklist");
    kb_app.on_key(KeyCode::Enter);
    assert!(kb_app.checklist_dismissed);

    let dismiss_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            matches!(click, Click::Key(KeyCode::Char('x'))).then_some(*rect)
        })
        .expect("checklist exposes clickable Dismiss button");
    app.on_click(dismiss_rect.x, dismiss_rect.y, area);
    assert!(app.checklist_dismissed);

    term.draw(|f| app.draw(f)).unwrap();
    let after = rendered(&term);
    assert!(!after.contains("[x] Dismiss"), "{after}");
    assert!(!after.contains("1. Face enrolled"), "{after}");
    assert!(after.contains("Setup checklist hidden"), "{after}");
}

#[test]
fn ui_prefs_hardening_rejects_symlinks_oversized_files_and_directory_paths() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "irlume-ui-prefs-hardening-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. save() rejects paths without a file name (e.g. "/").
    assert!(ui_prefs::save(std::path::Path::new("/"), ui_prefs::UiPrefs::default()).is_err());

    // 2. save() creates a 0o600 regular file cleanly.
    let target = dir.join("tui.toml");
    ui_prefs::save(
        &target,
        ui_prefs::UiPrefs {
            advanced: true,
            checklist_dismissed: false,
            high_contrast: false,
            split_ratio_pct: None,
        },
    )
    .unwrap();
    let mode = std::fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "saved preferences must use 0o600 permissions");

    // 3. load() fails open on a symlink (O_NOFOLLOW).
    let link = dir.join("link.toml");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        ui_prefs::load(&link),
        ui_prefs::UiPrefs::default(),
        "symlinked tui.toml must fail open to Simple Mode default"
    );

    // 4. load() fails open on an oversized file (>4096 bytes).
    let huge = dir.join("huge.toml");
    let mut big = "mode = \"advanced\"\n".to_string();
    big.push_str(&"#".repeat(5000));
    std::fs::write(&huge, big).unwrap();
    assert_eq!(
        ui_prefs::load(&huge),
        ui_prefs::UiPrefs::default(),
        "oversized tui.toml must fail open to Simple Mode default"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simple_status_title_keeps_pending_glyph_for_unknown_or_unusable_observations() {
    let mut app = visual_fixture(SC_WELCOME);
    app.advanced = false;
    app.repair.clear();
    app.probes_landed = true;
    app.probes.login_wired = true;
    app.probes.face_login_wired = Some(true);
    app.recompute_visible();
    assert_eq!(app.simple_status_title(), " ● Ready ");

    // An Unknown diagnostic check prevents claiming Ready even after probes land.
    app.repair.push(Check {
        label: "Setup observations".into(),
        sev: Sev::Unknown,
        detail: "machine probe unavailable".into(),
        fix: Fix::None,
    });
    assert_eq!(app.simple_status_title(), " ◐ Checking… ");

    // Clearing the check but invalidating Source::Machine still holds pending status.
    app.repair.clear();
    app.invalidate_source(Source::Machine);
    assert_eq!(app.simple_status_title(), " ◐ Checking… ");
}

#[test]
fn simple_login_and_apps_inline_wallet_and_recovery_have_keyboard_f6_and_help_support() {
    let _g = dead_socket();
    let mut app = test_app();
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.profiles = vec![profile("Alex", &["front"])];
    app.profiles_loaded = true;
    app.keyring_armed = Some(false);
    app.screen = SC_PAM;
    app.recompute_visible();

    // screen_actions() and help_body() expose both 'a' and 'c' in Simple Mode.
    let actions = app.screen_actions();
    assert!(actions.iter().any(|(k, _)| *k == "a"));
    assert!(actions.iter().any(|(k, _)| *k == "c"));
    let help = app.help_body();
    assert!(help.contains("Connect Wallet"), "{help}");
    assert!(help.contains("Set passphrase"), "{help}");

    // F6 focus walks onto both inline actions and Enter activates 'a' with its prompt.
    app.on_key(KeyCode::F(6));
    let mut saw_a = false;
    let mut saw_c = false;
    for _ in 0..actions.len() {
        if let Some((key, _)) = app.focused_action() {
            if key == "a" {
                saw_a = true;
            }
            if key == "c" {
                saw_c = true;
            }
        }
        app.on_key(KeyCode::Down);
    }
    assert!(saw_a && saw_c, "F6 must focus both inline setup actions");

    // Pressing 'a' directly on SC_PAM opens Password Wallet arm prompt.
    let mut wallet_app = test_app();
    wallet_app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    wallet_app.keyring_armed = Some(false);
    wallet_app.screen = SC_PAM;
    wallet_app.recompute_visible();
    wallet_app.on_key(KeyCode::Char('a'));
    assert_eq!(wallet_app.screen, SC_KEYRING);
    assert!(
        wallet_app.input.is_some(),
        "keyboard 'a' on Simple Login & Apps opens wallet password prompt"
    );
    drain_loads(&mut wallet_app);

    // Pressing 'c' directly on SC_PAM opens Recovery passphrase prompt.
    let mut rec_app = test_app();
    rec_app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    rec_app.screen = SC_PAM;
    rec_app.recompute_visible();
    rec_app.on_key(KeyCode::Char('c'));
    assert_eq!(rec_app.screen, SC_RECOVERY);
    assert!(
        rec_app.input.is_some(),
        "keyboard 'c' on Simple Login & Apps opens recovery passphrase prompt"
    );
    drain_loads(&mut rec_app);
    drain_loads(&mut app);
}

#[test]
fn simple_mode_surfaces_log_only_action_feedback_as_toast_without_showing_idle_activity() {
    let _g = dead_socket();
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.profiles_loaded = true;
    app.profiles.clear();
    app.screen = SC_PROFILES;
    app.recompute_visible();
    assert!(!app.show_activity_strip());

    // Pressing Test Recognition with observed empty enrollment logs a guidance line
    // and surfaces it via a non-blocking toast while keeping idle Activity hidden.
    app.on_key(KeyCode::Char('i'));
    assert!(!app.show_activity_strip());
    let (msg, is_err) = app
        .active_toast()
        .expect("log-only action feedback must surface as a visible toast in Simple Mode");
    assert!(!is_err);
    assert!(
        msg.to_lowercase().contains("enroll"),
        "toast should carry the guidance message, got: {msg}"
    );
    let rendered_ui = draw_text_at(&app, 120, 36);
    assert!(rendered_ui.contains(msg), "{rendered_ui}");
    drain_loads(&mut app);
}

#[test]
fn simple_mode_surfaces_async_op_and_suspended_action_completion_feedback() {
    let _g = dead_socket();
    let mut app = test_app();
    app.recompute_visible();
    assert!(!app.show_activity_strip());

    // Async op completion surfaces its success line as a toast once Activity hides.
    let (tx, rx) = mpsc::channel();
    tx.send((true, "profile renamed".into())).unwrap();
    app.op = Some(Op {
        label: "Rename".into(),
        tag: OpTag::Generic,
        rx,
    });
    app.poll();
    assert!(app.op.is_none());
    assert!(!app.show_activity_strip());
    assert_eq!(
        app.active_toast(),
        Some(("profile renamed", false)),
        "completed async op must surface visible feedback in Simple Mode"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);

    // Suspended action completion surfaces newly logged feedback when Activity is hidden.
    let mut sus_app = test_app();
    sus_app.recompute_visible();
    assert!(!sus_app.show_activity_strip());
    let log_seq = sus_app.log_seq;
    let toast_seq = sus_app.toast_seq;
    sus_app.log(
        '✓',
        "Test authentication for this account: command completed; see the result above",
    );
    sus_app.surface_hidden_activity_feedback(log_seq, toast_seq);
    assert!(
        sus_app
            .active_toast()
            .is_some_and(|(m, err)| !err && m.contains("command completed")),
        "suspended action log feedback must surface as a toast in Simple Mode"
    );
    drain_loads(&mut sus_app);
}

#[test]
fn simple_mode_replays_deferred_completion_toast_after_f4_details_closes() {
    let _g = dead_socket();
    let mut app = test_app();
    app.recompute_visible();
    app.show_live = true; // F4 details overlay open
    let (tx, rx) = mpsc::channel();
    tx.send((true, "profile renamed".into())).unwrap();
    app.op = Some(Op {
        label: "Rename".into(),
        tag: OpTag::Generic,
        rx,
    });
    app.poll();
    assert!(app.op.is_none());
    assert!(
        app.active_toast().is_none(),
        "toast waits while F4 details overlay is open"
    );
    assert!(app.pending_toast.is_some());

    // Closing F4 immediately displays the deferred completion toast.
    app.on_key(KeyCode::Esc);
    assert!(!app.show_live);
    assert_eq!(
        app.active_toast(),
        Some(("profile renamed", false)),
        "deferred completion toast must display after F4 closes"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn preference_save_failure_reports_session_only_and_keeps_session_usable() {
    let _g = dead_socket();
    let mut app = test_app();
    // "/" has no filename, so ui_prefs::save deterministically returns an error.
    app.ui_prefs_path = Some(std::path::PathBuf::from("/"));
    app.recompute_visible();

    app.set_advanced(true, true);
    assert!(app.advanced, "mode switch still applies for the session");
    assert!(
        app.active_toast()
            .is_some_and(|(msg, is_err)| is_err && msg.contains("session only")),
        "mode persistence failure must tell the user the change is session-only"
    );

    app.dismiss_checklist();
    assert!(app.checklist_dismissed);
    assert!(
        app.active_toast()
            .is_some_and(|(msg, is_err)| is_err && msg.contains("session only")),
        "checklist persistence failure must tell the user the change is session-only"
    );
    drain_loads(&mut app);
}

#[test]
fn missing_template_key_routes_simple_recovery_shortcuts_to_restore() {
    let _g = dead_socket();
    let missing_key = RecoveryInfo {
        encrypted: true,
        recovery_set: true,
        tpm_present: true,
        key_present: false,
    };

    // 1. Login & Apps Simple Mode card labels and routes to restore.
    let mut pam_app = test_app();
    pam_app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    pam_app.recovery = Some(missing_key);
    pam_app.screen = SC_PAM;
    pam_app.recompute_visible();
    let pam_text = draw_text_at(&pam_app, 120, 44);
    assert!(pam_text.contains("[c] Restore template key"), "{pam_text}");
    pam_app.on_key(KeyCode::Char('c'));
    assert_eq!(pam_app.screen, SC_RECOVERY);
    assert!(
        matches!(pam_app.input, Some((_, _, Pending::RecoveryRestorePw))),
        "Simple Login & Apps 'c' must open restore flow when template key is missing"
    );
    drain_loads(&mut pam_app);

    // 2. Overview Simple Mode setup checklist labels and routes to restore.
    let mut ov_app = test_app();
    ov_app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    ov_app.daemon_up = true;
    ov_app.probes_landed = true;
    ov_app.profiles = vec![profile("Alex", &["front"])];
    ov_app.profiles_loaded = true;
    ov_app.pam_cache.rows = vec![("sddm".into(), true, false)];
    ov_app.recovery = Some(missing_key);
    ov_app.recompute_visible();
    let ov_text = draw_text_at(&ov_app, 120, 36);
    assert!(ov_text.contains("[c] Restore template key"), "{ov_text}");
    ov_app.on_key(KeyCode::Char('c'));
    assert_eq!(ov_app.screen, SC_RECOVERY);
    assert!(
        matches!(ov_app.input, Some((_, _, Pending::RecoveryRestorePw))),
        "Overview checklist 'c' must open restore flow when template key is missing"
    );
    drain_loads(&mut ov_app);
}

#[test]
fn ui_prefs_parse_requires_matching_quotes_for_mode() {
    assert!(!ui_prefs::parse("mode = \"advanced").advanced);
    assert!(!ui_prefs::parse("mode = advanced\"").advanced);
    assert!(!ui_prefs::parse("mode = 'advanced\"").advanced);
    assert!(!ui_prefs::parse("mode = advanced").advanced);
    assert!(ui_prefs::parse("mode = \"advanced\"").advanced);
    assert!(ui_prefs::parse("mode = 'advanced'").advanced);
}

#[test]
fn simple_health_screen_actions_and_handlers_omit_developer_diagnostics_tools() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.recompute_visible();
    assert!(!app.advanced);

    let simple_keys: Vec<&str> = app.screen_actions().iter().map(|(k, _)| *k).collect();
    assert_eq!(simple_keys, vec!["r", "c", "s", "enter"]);
    app.repair = vec![check_row(
        "Enrollment",
        Sev::Warn,
        Fix::Goto(GotoFix::Enroll),
    )];
    let simple_fixable_keys: Vec<&str> = app.screen_actions().iter().map(|(k, _)| *k).collect();
    assert_eq!(simple_fixable_keys, vec!["f", "r", "c", "s", "enter"]);
    for dev_key in ['d', 'D', 'a', 'T', 'l', 'w', 't'] {
        assert!(!simple_keys.contains(&dev_key.to_string().as_str()));
        app.on_key(KeyCode::Char(dev_key));
        assert!(
            app.confirm.is_none() && app.suspend.is_none(),
            "Simple Mode must not dispatch developer diagnostics key '{dev_key}'"
        );
    }
    let simple_help = app.help_body();
    assert!(!simple_help.contains("Full Diagnostics"), "{simple_help}");
    assert!(!simple_help.contains("Test Infrared Camera"), "{simple_help}");

    app.advanced = true;
    let adv_keys: Vec<&str> = app.screen_actions().iter().map(|(k, _)| *k).collect();
    for dev_key in ["d", "D", "a", "T", "l", "w", "t"] {
        assert!(adv_keys.contains(&dev_key), "Advanced Mode keeps {dev_key}");
    }
}

fn app_unique_tag() -> usize {
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

#[test]
fn pr4_simple_mode_recovery_and_wallet_labels_match_everywhere() {
    let cases = [
        (
            "missing key needs restore",
            Some(RecoveryInfo {
                encrypted: true,
                key_present: false,
                recovery_set: true,
                tpm_present: true,
            }),
            Some(false),
            "Restore template key",
            "Connect Wallet",
        ),
        (
            "new setup without passphrase",
            Some(RecoveryInfo {
                encrypted: true,
                key_present: true,
                recovery_set: false,
                tpm_present: true,
            }),
            Some(false),
            "Set passphrase",
            "Connect Wallet",
        ),
        (
            "existing backup changes passphrase",
            Some(RecoveryInfo {
                encrypted: true,
                key_present: true,
                recovery_set: true,
                tpm_present: true,
            }),
            Some(false),
            "Change passphrase",
            "Connect Wallet",
        ),
        (
            "armed wallet manages wallet",
            Some(RecoveryInfo {
                encrypted: true,
                key_present: true,
                recovery_set: true,
                tpm_present: true,
            }),
            Some(true),
            "Change passphrase",
            "Manage Wallet",
        ),
    ];

    for (case_name, recovery, keyring_armed, expected_rec, expected_wallet) in cases {
        let mut app = live_test_app();
        app.advanced = false;
        app.daemon_up = true;
        app.caps = irlume_camera::Caps {
            ir_pair: true,
            rgb: true,
        };
        app.reported_caps = app.caps;
        app.profiles_loaded = true;
        app.profiles = vec![profile("Alex", &["front"])];
        app.probes_landed = true;
        app.probes.login_wired = false;
        app.recovery = recovery;
        app.keyring_armed = keyring_armed;
        app.recompute_visible();

        // Check Login & Apps body, F6 action list, and Help.
        app.screen = SC_PAM;
        let pam_text = draw_text_at(&app, 120, 36);
        assert!(
            pam_text.contains(expected_rec),
            "{case_name}: Login & Apps body missing '{expected_rec}':\n{pam_text}"
        );
        assert!(
            pam_text.contains(expected_wallet),
            "{case_name}: Login & Apps body missing '{expected_wallet}':\n{pam_text}"
        );
        let pam_actions = app.screen_actions();
        let rec_action = pam_actions
            .iter()
            .find(|(k, _)| *k == "c")
            .expect("c recovery action");
        assert!(
            rec_action.1.contains(expected_rec),
            "{case_name}: F6/screen_actions c label {:?} != '{expected_rec}'",
            rec_action.1
        );
        let wallet_action = pam_actions
            .iter()
            .find(|(k, _)| *k == "a")
            .expect("a wallet action");
        assert!(
            wallet_action.1.contains(expected_wallet),
            "{case_name}: F6/screen_actions a label {:?} != '{expected_wallet}'",
            wallet_action.1
        );
        let pam_help = app.help_body();
        assert!(
            pam_help.contains(expected_rec) && pam_help.contains(expected_wallet),
            "{case_name}: Login & Apps help mismatch:\n{pam_help}"
        );

        // When checklist recovery is visible on Overview, checklist, F6, and Help agree.
        app.screen = SC_WELCOME;
        if app.simple_checklist_recovery_visible() {
            let ov_text = draw_text_at(&app, 120, 36);
            assert!(
                ov_text.contains(expected_rec),
                "{case_name}: Overview checklist missing '{expected_rec}':\n{ov_text}"
            );
            let ov_help = app.help_body();
            assert!(
                ov_help.contains(expected_rec),
                "{case_name}: Overview help missing '{expected_rec}':\n{ov_help}"
            );
        }
    }

    // Unencrypted host with recovery_set=true keeps checklist recovery visible and
    // must say "Change passphrase" consistently across Overview checklist, F6, and Help.
    let mut unenc = live_test_app();
    unenc.advanced = false;
    unenc.daemon_up = true;
    unenc.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    unenc.reported_caps = unenc.caps;
    unenc.profiles_loaded = true;
    unenc.profiles = vec![profile("Alex", &["front"])];
    unenc.probes_landed = true;
    unenc.probes.login_wired = false;
    unenc.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: true,
        tpm_present: true,
    });
    unenc.recompute_visible();
    unenc.screen = SC_WELCOME;
    assert!(unenc.simple_checklist_recovery_visible());
    let ov_text = draw_text_at(&unenc, 120, 36);
    assert!(ov_text.contains("Change passphrase"), "{ov_text}");
    assert!(
        unenc
            .screen_actions()
            .iter()
            .any(|(k, l)| *k == "c" && l.contains("Change passphrase")),
        "welcome_screen_actions must say Change passphrase: {:?}",
        unenc.screen_actions()
    );
    assert!(unenc.help_body().contains("Change passphrase"));
}

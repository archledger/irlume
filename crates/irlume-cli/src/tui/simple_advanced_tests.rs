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
        }
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kcm_handoff_and_fix_goto_open_advanced_session_without_overwriting_saved_simple_pref() {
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

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fixed_section_digits_stay_invariant_in_simple_mode() {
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

    // Hidden Advanced digits explain why without silently jumping or breaking ADR-0030 §1.3.
    app.on_key(KeyCode::Char('8'));
    assert_eq!(app.screen, SC_REPAIR);
    assert!(
        app.activity
            .iter()
            .any(|(_, msg)| msg.contains("Advanced view")),
        "hidden Advanced digit explains how to reach Preferences"
    );
}

#[test]
fn simple_login_and_apps_surfaces_wallet_and_recovery_and_health_hides_raw_tools() {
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
    assert!(pam_text.contains("[ Connect Wallet ]"), "{pam_text}");
    assert!(pam_text.contains("[ Set passphrase ]"), "{pam_text}");
    let rec_btn = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::SimpleRecoveryAction).then_some(*rect))
        .expect("Simple Login & Apps exposes clickable Recovery button");
    app.on_click(rec_btn.x, rec_btn.y, area);
    assert_eq!(app.screen, SC_RECOVERY);
    assert!(app.input.is_some(), "opens recovery passphrase prompt");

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
        !simple_health.contains("doctor as administrator"),
        "Simple Health hides raw developer doctor flags: {simple_health}"
    );
    assert!(
        simple_health.contains("Create Support Report"),
        "Simple Health keeps plain Support Report: {simple_health}"
    );

    // Switching to Advanced restores full Diagnostics tools and PCR policy line.
    health.advanced = true;
    health.recompute_visible();
    let adv_diag = draw_text_at(&health, 120, 40);
    assert!(adv_diag.contains("PCR policy"), "{adv_diag}");
    assert!(adv_diag.contains("doctor as administrator"), "{adv_diag}");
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
    assert!(text.contains("[ Connect Login ]"), "{text}");
    assert!(text.contains("[ Dismiss ]"), "{text}");

    let dismiss_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::DismissChecklist).then_some(*rect))
        .expect("checklist exposes clickable Dismiss button");
    app.on_click(dismiss_rect.x, dismiss_rect.y, area);
    assert!(app.checklist_dismissed);

    term.draw(|f| app.draw(f)).unwrap();
    let after = rendered(&term);
    assert!(!after.contains("[ Dismiss ]"), "{after}");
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

fn app_unique_tag() -> usize {
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

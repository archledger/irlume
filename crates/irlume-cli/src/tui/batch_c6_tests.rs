// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Batch C6 desktop-GUI visual upgrade, widgets,
// screen interactions, --high-contrast compliance, and multi-viewport sweeps.

#[test]
fn c6_action_bar_and_status_card_wrapping_hitboxes_disabled_and_themes() {
    use theme::{with_test_theme, ColorDepth, Theme, ThemePolarity};
    use widgets::{ActionButton, ButtonVariant, CardTone};

    // Multi-row wrapping measurement matches drawn rows, and disabled buttons
    // register zero click targets while enabled buttons have exact non-overlapping rects.
    let buttons = vec![
        ActionButton::primary("e", "Enroll Face"),
        ActionButton::secondary("a", "Improve Recognition"),
        ActionButton::secondary("n", "Rename").with_enabled(false),
        ActionButton::destructive("d", "Delete Profile"),
    ];
    let expected_rows = widgets::measure_action_bar_rows(&buttons, 34, 2, true);
    assert!(
        expected_rows >= 2,
        "narrow 34-col bar must wrap across multiple rows, got {expected_rows}"
    );

    let app = test_app();
    let area = Rect::new(0, 0, 34, u16::try_from(expected_rows + 2).unwrap());
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    let mut drawn = 0u16;
    term.draw(|f| {
        drawn = app.draw_action_bar(f, area, &buttons, 2, true);
    })
    .unwrap();
    assert_eq!(usize::from(drawn), expected_rows);
    let hits = app.click_targets.borrow().clone();
    assert!(
        hits.iter()
            .any(|(_, c)| matches!(c, Click::Key(KeyCode::Char('e')))),
        "primary button must register hitbox"
    );
    assert!(
        hits.iter()
            .any(|(_, c)| matches!(c, Click::Key(KeyCode::Char('a')))),
        "secondary button must register hitbox"
    );
    assert!(
        hits.iter()
            .any(|(_, c)| matches!(c, Click::Key(KeyCode::Char('d')))),
        "destructive button must register hitbox"
    );
    assert!(
        hits.iter()
            .any(|(_, c)| matches!(c, Click::Key(KeyCode::F(2)))),
        "More [F2] overflow cue must register hitbox"
    );
    assert!(
        !hits
            .iter()
            .any(|(_, c)| matches!(c, Click::Key(KeyCode::Char('n')))),
        "disabled button must NOT register a click hitbox"
    );
    for (rect, _) in &hits {
        assert!(
            rect.right() <= area.right() && rect.bottom() <= area.bottom(),
            "hitbox {rect:?} must stay inside {area:?}"
        );
    }

    // Proportional segmented bar widths sum exactly to bar_width when total > 0.
    let segs = widgets::status_card::proportional_segments([5, 2, 1, 1], 24);
    assert_eq!(segs.iter().sum::<usize>(), 24);
    assert!(segs.iter().all(|&s| s >= 1));
    assert_eq!(
        widgets::status_card::proportional_segments([0, 0, 0, 0], 20),
        [0; 4]
    );

    // Qualitative gauge contains no numeric scores/thresholds.
    let gauge = Line::from(widgets::qualitative_gauge_spans(
        4,
        10,
        12,
        "Building",
        CardTone::Accent,
    ))
    .to_string();
    assert!(gauge.contains("Building"), "{gauge}");
    assert!(!gauge.contains('%'), "gauge must stay qualitative: {gauge}");

    // High-contrast mode emits ZERO Modifier::DIM on ActionBar and StatusCard.
    let hc = Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, true);
    with_test_theme(hc, || {
        let mut hc_term = Terminal::new(TestBackend::new(60, 8)).unwrap();
        hc_term
            .draw(|f| {
                let card = widgets::status_card_block(Some("Card"), CardTone::Ok, false, false);
                let inner = card.inner(Rect::new(0, 0, 60, 5));
                f.render_widget(card, Rect::new(0, 0, 60, 5));
                app.draw_action_bar(f, inner, &buttons, 0, false);
            })
            .unwrap();
        for cell in &hc_term.backend().buffer().content {
            assert!(
                !cell.modifier.contains(Modifier::DIM),
                "high-contrast ActionBar/StatusCard must never use Modifier::DIM"
            );
        }
    });

    // NO_COLOR (Monochrome) emits ZERO hue colors.
    let mono = Theme::resolve(ThemePolarity::Dark, ColorDepth::Monochrome, false);
    with_test_theme(mono, || {
        let mut mono_term = Terminal::new(TestBackend::new(60, 6)).unwrap();
        mono_term
            .draw(|f| {
                let card = widgets::status_card_block(Some("Card"), CardTone::Warn, false, false);
                let inner = card.inner(Rect::new(0, 0, 60, 5));
                f.render_widget(card, Rect::new(0, 0, 60, 5));
                app.draw_action_bar(
                    f,
                    inner,
                    &[ActionButton::custom(
                        "Copy Command",
                        ButtonVariant::Secondary,
                        Click::Key(KeyCode::Char('y')),
                    )],
                    0,
                    false,
                );
            })
            .unwrap();
        for cell in &mono_term.backend().buffer().content {
            assert_eq!(cell.fg, Color::Reset);
            assert_eq!(cell.bg, Color::Reset);
        }
    });
}

#[test]
fn c6_overview_hero_tiles_click_navigation_reflow_and_states() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.probes_landed = true;
    app.probes.login_wired = true;
    app.probes.tpm_present = true;
    app.profiles_loaded = true;
    let mut prof = profile("Alice", &["s1", "s2", "s3"]);
    prof.coverage = Some(irlume_common::ProfileCoverage {
        total_scans: 3,
        max_scans: 30,
        classified_scans: 3,
        yaw_bins_6: Some([1, 2, 0, 1, 0, 1]),
        pitch_bins_6: Some([0, 1, 2, 1, 0, 0]),
        lighting: irlume_common::LightingBuckets {
            dim: 1,
            normal: 2,
            bright: 0,
        },
        ..irlume_common::ProfileCoverage::default()
    });
    app.profiles = vec![prof];
    app.pam_cache.rows = vec![
        ("sddm".into(), true, true),
        ("kde (screenlock)".into(), true, true),
        ("sudo".into(), true, false),
    ];
    app.keyring_armed = Some(true);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.repair = vec![
        check_row("Daemon", Sev::Ok, Fix::None),
        check_row("Models", Sev::Ok, Fix::None),
    ];
    app.recompute_visible();
    app.screen = SC_WELCOME;

    // Wide 160x45 renders Hero Readiness Card + 2x2 Interactive Subsystem Tiles + Inspector.
    let area = Rect::new(0, 0, 160, 45);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(text.contains("● Ready"), "Hero Ready badge missing:\n{text}");
    assert!(text.contains("Face unlock is ready"), "{text}");
    assert!(text.contains("Pose "), "Faces tile pose bar missing:\n{text}");
    assert!(text.contains("4/6"), "Faces tile 4/6 coverage missing:\n{text}");
    assert!(text.contains("● SDDM") && text.contains("● KDE"), "{text}");
    assert!(text.contains("Tier 2"), "Wallet tile Tier 2 missing:\n{text}");

    // Clicking each interactive subsystem tile navigates directly to its screen.
    let hub_rows = app.hub_rows();
    let targets = app.click_targets.borrow().clone();
    for expected_screen in [SC_PROFILES, SC_PAM, SC_KEYRING, SC_REPAIR] {
        let idx = hub_rows
            .iter()
            .position(|(_, _, s)| *s == expected_screen)
            .expect("tile in hub_rows");
        let rect = targets
            .iter()
            .find_map(|(r, c)| matches!(c, Click::Hub(i) if *i == idx).then_some(*r))
            .expect("tile click hitbox");
        let mut nav_app = live_test_app();
        nav_app.advanced = true;
        nav_app.caps = app.caps;
        nav_app.reported_caps = app.reported_caps;
        nav_app.probes_landed = true;
        nav_app.probes.tpm_present = true;
        nav_app.recompute_visible();
        nav_app.screen = SC_WELCOME;
        let mut t2 = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
        t2.draw(|f| nav_app.draw(f)).unwrap();
        nav_app.on_click(rect.x + 1, rect.y + 1, area);
        assert_eq!(nav_app.screen, expected_screen);
        drain_loads(&mut nav_app);
    }

    // Compact 80x24 and 64x18 reflow cleanly without panics; disconnected/starting states work.
    for (w, h) in [(80u16, 24u16), (64u16, 18u16)] {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
    }
    let mut disconnected = test_app();
    disconnected.screen = SC_WELCOME;
    disconnected.daemon_up = false;
    disconnected.daemon_reach = crate::commands::DaemonReach::Down;
    let disc_text = draw_text_at(&disconnected, 120, 40);
    assert!(disc_text.contains("✕ Action Needed"), "{disc_text}");
    disconnected.daemon_reach = crate::commands::DaemonReach::Starting;
    let start_text = draw_text_at(&disconnected, 120, 40);
    assert!(start_text.contains("Starting") || start_text.contains("attention"), "{start_text}");
}

#[test]
fn c6_wallet_pipeline_recovery_vault_and_wide_inspectors() {
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.probes_landed = true;
    app.probes.tpm_present = true;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.recompute_visible();

    // Password Wallet wide (160x45): horizontal 3-node TPM Unlock Pipeline + Inspector Guide.
    app.screen = SC_KEYRING;
    let wide_wallet = draw_text_at(&app, 160, 45);
    assert!(wide_wallet.contains("TPM Unlock Pipeline"), "{wide_wallet}");
    assert!(
        wide_wallet.contains("● IR Face Login")
            && wide_wallet.contains("● TPM 2.0 · Tier 2")
            && wide_wallet.contains("● Login Password")
            && wide_wallet.contains("──▶"),
        "wide Wallet must show horizontal 3-node TPM pipeline:\n{wide_wallet}"
    );
    assert!(
        wide_wallet.contains("How Automatic Unlock Works"),
        "wide Wallet must activate right-hand Inspector Guide:\n{wide_wallet}"
    );

    // Narrow Password Wallet stacks pipeline nodes vertically with `▼`.
    let narrow_wallet = draw_text_at(&app, 64, 28);
    assert!(narrow_wallet.contains("▼"), "{narrow_wallet}");

    // Recovery wide (160x45): Recovery Vault Card 3-slot strip + Recovery Guide Inspector.
    app.screen = SC_RECOVERY;
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    let wide_rec = draw_text_at(&app, 160, 45);
    assert!(wide_rec.contains("Recovery Vault"), "{wide_rec}");
    assert!(
        wide_rec.contains("Passphrase")
            && wide_rec.contains("Encryption")
            && wide_rec.contains("Password Fallback")
            && wide_rec.contains("● Always Available"),
        "Recovery Vault Card must display 3-slot status strip:\n{wide_rec}"
    );
    assert!(
        wide_rec.contains("Recovery Guide"),
        "wide Recovery must activate right-hand Recovery Guide Inspector:\n{wide_rec}"
    );
}

#[test]
fn c6_pam_matrix_collapsible_uninstalled_and_inspector() {
    let mut app = visual_fixture(SC_PAM);
    app.recompute_visible();
    app.pam_cache.rows = vec![
        ("sddm".into(), true, true),
        ("kde (screenlock)".into(), true, true),
        ("sudo".into(), true, false),
        ("gdm-password".into(), false, false),
        ("lightdm".into(), false, false),
    ];
    app.pam_plan = Some(crate::pamwire::PamPlanPreview {
        is_nixos: false,
        surfaces: vec![
            crate::pamwire::PlannedSurface {
                id: "sddm",
                role: "greeter",
                change: crate::pamwire::PlannedChange::AlreadyCorrect,
                state: "sha256:0".into(),
                want: true,
                kept: false,
                face_blocked: false,
                adjustable: false,
            },
            crate::pamwire::PlannedSurface {
                id: "sudo",
                role: "elevation",
                change: crate::pamwire::PlannedChange::Wire,
                state: "sha256:1".into(),
                want: true,
                kept: false,
                face_blocked: false,
                adjustable: false,
            },
        ],
        unreadable: Vec::new(),
    });

    let area = Rect::new(0, 0, 160, 45);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let collapsed = rendered(&term);
    assert!(
        collapsed.contains("Surface")
            && collapsed.contains("Status")
            && collapsed.contains("Mode")
            && collapsed.contains("Role"),
        "PAM Integration Matrix header columns missing:\n{collapsed}"
    );
    assert!(collapsed.contains("▸ 2 uninstalled hidden"), "{collapsed}");
    assert!(!collapsed.contains("gdm-password"), "{collapsed}");
    assert!(
        collapsed.contains("+ wire in place") && collapsed.contains("● already wired"),
        "wide PAM Inspector must render diff-style Live PAM plan preview:\n{collapsed}"
    );

    // Mouse click expands the collapsible uninstalled row.
    let toggle_rect = target_rect(&app, |c| matches!(c, Click::TogglePamUninstalled))
        .expect("TogglePamUninstalled click target");
    app.on_click(toggle_rect.x, toggle_rect.y, area);
    assert!(app.pam_show_uninstalled);
    term.draw(|f| app.draw(f)).unwrap();
    let expanded = rendered(&term);
    assert!(
        expanded.contains("▾ 2 uninstalled shown")
            && expanded.contains("gdm-password")
            && expanded.contains("lightdm"),
        "{expanded}"
    );

    // Keyboard navigation (`G` -> toggle row, `Space` / `Enter`) collapses and re-expands.
    app.on_key(KeyCode::Char('G'));
    app.on_key(KeyCode::Char(' '));
    assert!(!app.pam_show_uninstalled);
    app.on_key(KeyCode::Enter);
    assert!(app.pam_show_uninstalled);
}

#[test]
fn c6_diagnostics_health_bar_category_tabs_inline_fix_and_copy_cmd() {
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("Daemon (irlumed)", Sev::Ok, Fix::None),
        check_row("SELinux policy", Sev::Fail, Fix::Root(RootFix::SelinuxLoad)),
        check_row("Models", Sev::Warn, Fix::Manual("sudo pacman -S irlume".into())),
        check_row("TPM check", Sev::Unknown, Fix::None),
    ];
    app.repair_sel = 1;

    let area = Rect::new(0, 0, 140, 42);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("● 1 ok")
            && text.contains("▲ 1 advisory")
            && text.contains("✕ 1 fail")
            && text.contains("◐ 1 unknown"),
        "segmented health bar counts missing:\n{text}"
    );
    assert!(text.contains("[ All (4) ]"), "{text}");
    assert!(text.contains("[ Fix (sudo) ]"), "{text}");
    assert!(text.contains("Copy Command"), "{text}");

    // Clicking `Failed` category pill filters strictly to failed checks.
    let fail_tab = target_rect(&app, |c| matches!(c, Click::DiagnosticsTab(DiagnosticsTab::Failed)))
        .expect("Failed tab click target");
    app.on_click(fail_tab.x, fail_tab.y, area);
    assert_eq!(app.repair_tab, DiagnosticsTab::Failed);
    term.draw(|f| app.draw(f)).unwrap();
    let filtered = rendered(&term);
    assert!(filtered.contains("SELinux policy"), "{filtered}");
    assert!(!filtered.contains("Daemon (irlumed)"), "{filtered}");

    // Pressing `c` cycles categories with keyboard parity.
    app.on_key(KeyCode::Char('c'));
    assert_eq!(app.repair_tab, DiagnosticsTab::Advisory);
    app.repair_tab = DiagnosticsTab::All;
    term.draw(|f| app.draw(f)).unwrap();

    // Clicking inline `[ Fix (sudo) ]` badge on check #1 opens its fix confirmation.
    let fix_rect = target_rect(&app, |c| matches!(c, Click::FixCheck(1)))
        .expect("inline FixCheck(1) badge click target");
    app.on_click(fix_rect.x, fix_rect.y, area);
    assert!(
        app.confirm.is_some(),
        "clicking inline [ Fix (sudo) ] badge must open fix confirmation"
    );
    app.confirm = None;

    // Clicking Inspector `[y] Copy Command` button logs/toasts the remediation command.
    app.repair_sel = 2;
    term.draw(|f| app.draw(f)).unwrap();
    let copy_rect = target_rect(&app, |c| matches!(c, Click::Key(KeyCode::Char('y'))))
        .expect("Inspector [y] Copy Command click target");
    app.toasts.clear();
    app.on_click(copy_rect.x, copy_rect.y, area);
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("sudo pacman -S irlume")),
        "Copy Command must copy or report the check's CLI command: {:?}",
        app.toasts
    );
}

#[test]
fn c6_cameras_topology_cards_and_labeled_latency_sparkline() {
    let _sock = dead_socket();
    let mut app = camera_layout_fixture();
    app.advanced = true;
    app.recompute_visible();

    // Clean empty latency state when no capture timings have been observed yet.
    app.attempts = None;
    let empty_text = draw_text_at(&app, 160, 45);
    assert!(
        empty_text.contains("├─ RGB /dev/video") && empty_text.contains("└─ IR /dev/video"),
        "2-line Camera Pair Topology Card branch lines missing:\n{empty_text}"
    );
    assert!(
        empty_text.contains("no recent capture timings"),
        "empty capture latency state must be explicit:\n{empty_text}"
    );

    // Populated real latency samples display latest, avg, and sample count.
    let cam = irlume_common::AttemptCamera {
        model: "1111:2222".into(),
        port_chain: None,
        descriptor_token: None,
        unit: None,
    };
    let make_entry = |seq: u64, capture_ms: u64| irlume_common::AttemptEntry {
        at: 1_790_164_800 - seq * 60,
        seq,
        kind: irlume_common::AttemptKind::Authenticate,
        surface: irlume_common::AttemptSurface::Lock,
        result: irlume_common::AttemptResult::Granted,
        cause: None,
        elapsed_ms: capture_ms + 120,
        capture_ms: Some(capture_ms),
        camera: Some(cam.clone()),
    };
    app.attempts = Some(AttemptsReply::Loaded(Box::new(irlume_common::AttemptRecord {
        latest_authenticate: Some(make_entry(3, 300)),
        latest_identify: None,
        cameras: vec![irlume_common::CameraAttempts {
            camera: cam.clone(),
            // Newest-first as returned by irlumed.
            attempts: vec![make_entry(3, 300), make_entry(2, 400), make_entry(1, 500)],
            connected: Some(true),
            name: Some("Synthetic camera".into()),
        }],
    })));
    let pop_text = draw_text_at(&app, 160, 45);
    assert!(
        pop_text.contains("latest 300 ms · avg 400 ms")
            && pop_text.contains("(3 samples)")
            && pop_text.contains('█'),
        "labeled capture latency sparkline summary missing:\n{pop_text}"
    );
}

#[test]
fn c6_preferences_unified_rows_positive_consent_polarity_and_env_lock() {
    use irlume_common::settings::SettingKey;
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&[
        "IRLUME_PRIVILEGED_FACE_CONSENT",
        "IRLUME_ENFORCE_BIOPOLICY",
    ]);
    std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
    std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    let mut pref = preference_fixture(false);
    pref.privileged_face_consent = Some(true);
    pref.enforce_biopolicy = Some(true);
    pref.biopolicy_overridden = true;
    app.preferences = Some(pref);
    if let Some(snap) = app.settings_snapshot.as_mut() {
        for obs in &mut snap.settings {
            if obs.key == SettingKey::PrivilegedFaceConsent.as_str() {
                obs.effective_value = Some("1".into());
                obs.file_value = Some("1".into());
            } else if obs.key == SettingKey::EnforceBiopolicy.as_str() {
                obs.effective_value = Some("1".into());
                obs.env_overridden = true;
            }
        }
    }

    // Positive polarity: `privileged_face_consent = Some(true)` renders `[ ● ON ]`
    // and toggling requests disabling confirmation (`PrivilegedConsent(false)`).
    let text_on = draw_text_at(&app, 150, 42);
    assert!(
        row_with(&text_on, "Require Confirmation").contains("[ ● ON ]"),
        "consent=true must render Require Confirmation [ ● ON ]:\n{text_on}"
    );
    assert!(
        row_with(&text_on, "Enforce Biopolicy").contains("[env locked]"),
        "overridden biopolicy must render [env locked] badge:\n{text_on}"
    );
    assert!(
        !app.click_targets
            .borrow()
            .iter()
            .any(|(_, c)| matches!(c, Click::SettingToggle(SettingKey::EnforceBiopolicy))),
        "env-locked Enforce Biopolicy toggle must NOT be clickable"
    );
    app.on_key(KeyCode::Char('p'));
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::PrivilegedConsent(false))))
    ));
    app.confirm = None;

    // Flipping to `privileged_face_consent = Some(false)` renders `[ ○ OFF ]`
    // and toggling requests re-enabling confirmation (`PrivilegedConsent(true)`).
    app.preferences.as_mut().unwrap().privileged_face_consent = Some(false);
    if let Some(snap) = app.settings_snapshot.as_mut() {
        for obs in &mut snap.settings {
            if obs.key == SettingKey::PrivilegedFaceConsent.as_str() {
                obs.effective_value = Some("0".into());
                obs.file_value = Some("0".into());
            }
        }
    }
    let text_off = draw_text_at(&app, 150, 42);
    assert!(
        row_with(&text_off, "Require Confirmation").contains("[ ○ OFF ]"),
        "consent=false must render Require Confirmation [ ○ OFF ]:\n{text_off}"
    );
    app.on_key(KeyCode::Char('p'));
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::PrivilegedConsent(true))))
    ));
}

#[test]
fn c6_high_contrast_zero_dim_and_multi_viewport_sweep_all_screens() {
    use theme::{with_test_theme, ColorDepth, Theme, ThemePolarity};
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.probes_landed = true;
    app.probes.tpm_present = true;
    app.probes.login_wired = true;
    app.fp_present = true;
    app.fp_known = true;
    app.fp.available = true;
    app.fp.device = Some("Synthetic Reader".into());
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["s1", "s2"])];
    app.pairs = vec![live_test_pair()];
    app.pairs_known = true;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    app.pam_cache.rows = vec![
        ("sddm".into(), true, true),
        ("gdm-password".into(), false, false),
    ];
    app.repair = vec![
        check_row("Daemon", Sev::Ok, Fix::None),
        check_row("Models", Sev::Warn, Fix::Manual("reinstall".into())),
    ];
    app.settings_snapshot = Some(synthetic_settings_snapshot());
    app.recompute_visible();

    // 1. ZERO Modifier::DIM in --high-contrast across ALL 10 screens.
    let hc = Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, true);
    with_test_theme(hc, || {
        for (screen, &screen_name) in SCREENS.iter().enumerate() {
            app.screen = screen;
            let mut term = Terminal::new(TestBackend::new(140, 42)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();
            for cell in &term.backend().buffer().content {
                assert!(
                    !cell.modifier.contains(Modifier::DIM),
                    "screen {screen_name} ({screen}) emitted Modifier::DIM in --high-contrast mode"
                );
            }
        }
    });

    // 2. Multi-viewport & multi-theme sweep across 160x45, 110x34, 80x24, 64x18.
    let themes = [
        Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, false),
        Theme::resolve(ThemePolarity::Light, ColorDepth::TrueColor, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::Ansi256, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::Ansi16, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::Monochrome, false),
    ];
    for theme in themes {
        with_test_theme(theme, || {
            for (w, h) in [(160u16, 45u16), (110, 34), (80, 24), (64, 18)] {
                let area = Rect::new(0, 0, w, h);
                for (screen, &screen_name) in SCREENS.iter().enumerate() {
                    app.screen = screen;
                    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
                    term.draw(|f| app.draw(f)).unwrap();
                    for (rect, _) in app.click_targets.borrow().iter() {
                        assert!(
                            rect.right() <= area.right() && rect.bottom() <= area.bottom(),
                            "screen {screen_name} at {w}x{h} registered out-of-bounds hitbox {rect:?}"
                        );
                    }
                    let text = rendered(&term)
                        .to_lowercase()
                        .replace("match thresholds (read-only)", "");
                    for forbidden in attempts::FORBIDDEN_WORDS {
                        assert!(
                            !text.contains(forbidden),
                            "ADR-0030 §5 forbidden word {forbidden:?} appeared on {screen_name} at {w}x{h}"
                        );
                    }
                }
            }
        });
    }
}

#[test]
fn c6_diagnostic_copy_command_rejects_prose_metacharacters_and_builds_safe_cli() {
    // 1. Prose, backticks, semicolons, subshells, newlines, and Fedora upgrade notice
    //    must NEVER be exposed as copyable CLI commands.
    let upgrade_advice = crate::upgrade_notice::TOKEN_UPGRADE_NOTICES[0].advice("alice");
    let rejected = [
        upgrade_advice.as_str(),
        "MIPI/ISP/IPU cameras are not standard UVC devices; attach a supported USB UVC RGB+IR camera or run `irlume camera census`",
        "inspect malformed files under /usr/share/irlume/cameras.d or run `irlume doctor`",
        "restore the backup, or re-enroll on the Faces page; if encrypted, the template key may be missing",
        "optional: enable the firmware TPM (fTPM/PTT) in BIOS, then re-enroll to encrypt at rest",
        "sudo pacman -S irlume; rm -rf /",
        "irlume doctor $(whoami)",
        "irlume doctor\nsudo rm -rf /",
        "sudo irlume doctor | cat",
    ];
    for text in rejected {
        let chk = check_row("Advisory", Sev::Warn, Fix::Manual(text.to_string()));
        assert_eq!(
            diagnostic_copy_command(&chk, "alice"),
            None,
            "unsafe or prose Fix::Manual must not yield a copyable command: {text:?}"
        );
    }

    // 2. Direct safe CLI commands and clean marker-prefixed commands pass validation.
    let direct = check_row("Models", Sev::Warn, Fix::Manual("sudo pacman -S irlume".into()));
    assert_eq!(
        diagnostic_copy_command(&direct, "alice").as_deref(),
        Some("sudo pacman -S irlume")
    );
    let marked = check_row(
        "AppArmor",
        Sev::Warn,
        Fix::Manual("enforce it: sudo aa-enforce /etc/apparmor.d/usr.bin.irlumed".into()),
    );
    assert_eq!(
        diagnostic_copy_command(&marked, "alice").as_deref(),
        Some("sudo aa-enforce /etc/apparmor.d/usr.bin.irlumed")
    );

    // 3. Privileged and per-user Fix::Action preserves `sudo` and shell-quoted `--user`.
    static ROOT_PER_USER_ACTION: actions::Action = actions::Action {
        label: "Admin repair",
        description: "Test root per-user action",
        args: &["keyring", "arm"],
        root: true,
        per_user: true,
        fields: &[],
    };
    let root_user_chk = check_row("Admin arm", Sev::Warn, Fix::Action(&ROOT_PER_USER_ACTION));
    assert_eq!(
        diagnostic_copy_command(&root_user_chk, "alice").as_deref(),
        Some("sudo irlume keyring arm --user 'alice'")
    );
    assert_eq!(
        diagnostic_copy_command(&root_user_chk, "a'b").as_deref(),
        Some("sudo irlume keyring arm --user 'a'\"'\"'b'")
    );
    let reseal = check_row("Wallet drift", Sev::Warn, Fix::Action(&actions::WALLET_RESEAL));
    assert_eq!(
        diagnostic_copy_command(&reseal, "alice").as_deref(),
        Some("irlume reseal --user 'alice'")
    );

    // 4. RootFix::RestartDaemon enables AND restarts irlumed; RootFix::FingerprintAdd
    //    carries shell-quoted `--user`.
    let restart = check_row(
        "Daemon",
        Sev::Fail,
        Fix::Root(RootFix::RestartDaemon),
    );
    assert_eq!(
        diagnostic_copy_command(&restart, "alice").as_deref(),
        Some("sudo systemctl enable irlumed && sudo systemctl restart irlumed")
    );
    let fp_add = check_row(
        "Fingerprint",
        Sev::Warn,
        Fix::Root(RootFix::FingerprintAdd),
    );
    assert_eq!(
        diagnostic_copy_command(&fp_add, "bob").as_deref(),
        Some("irlume fingerprint add --user 'bob'")
    );
    assert_eq!(
        diagnostic_copy_command(&fp_add, "a'b").as_deref(),
        Some("irlume fingerprint add --user 'a'\"'\"'b'")
    );

    // 5. Inspector hides Copy Command and `y` is not advertised for prose-only advice,
    //    while `y` copies when a safe visible command is selected.
    let mut app = app_with_user("alice");
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("Keyring upgrade", Sev::Warn, Fix::Manual(upgrade_advice)),
        reseal,
    ];
    app.repair_sel = 0;
    let prose_text = draw_text_at(&app, 140, 40);
    assert!(
        !prose_text.contains("Copy Command"),
        "Inspector must not show Copy Command for prose/backtick Fix::Manual:\n{prose_text}"
    );
    assert!(
        !app.screen_actions().iter().any(|(k, _)| *k == "y"),
        "screen_actions must omit `y` when selected check has no safe command"
    );

    app.repair_sel = 1;
    let safe_text = draw_text_at(&app, 140, 40);
    assert!(
        safe_text.contains("[y] Copy Command"),
        "Inspector must show [y] Copy Command for safe Fix::Action:\n{safe_text}"
    );
    assert!(
        app.screen_actions().iter().any(|(k, _)| *k == "y"),
        "screen_actions must expose `y` when selected check has a safe command"
    );
    app.toasts.clear();
    app.on_key(KeyCode::Char('y'));
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("irlume reseal --user 'alice'")),
        "pressing `y` must copy the safe command: {:?}",
        app.toasts
    );
}

#[test]
fn c6_overview_hero_badge_is_semantic_in_monochrome_and_high_contrast() {
    use theme::{with_test_theme, ColorDepth, Theme, ThemePolarity};

    let make_ready = || {
        let mut app = live_test_app();
        app.advanced = true;
        app.daemon_up = true;
        app.caps = irlume_camera::Caps {
            ir_pair: true,
            rgb: true,
        };
        app.reported_caps = app.caps;
        app.probes_landed = true;
        app.probes.login_wired = true;
        app.probes.tpm_present = true;
        app.profiles_loaded = true;
        app.profiles = vec![profile("Alice", &["s1"])];
        app.repair = vec![check_row("Daemon", Sev::Ok, Fix::None)];
        app.recompute_visible();
        app.screen = SC_WELCOME;
        app
    };

    for (label, theme) in [
        (
            "NO_COLOR Monochrome",
            Theme::resolve(ThemePolarity::Dark, ColorDepth::Monochrome, false),
        ),
        (
            "High Contrast Dark",
            Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, true),
        ),
        (
            "High Contrast Light",
            Theme::resolve(ThemePolarity::Light, ColorDepth::TrueColor, true),
        ),
    ] {
        with_test_theme(theme, || {
            let ready = make_ready();
            let ready_text = draw_text_at(&ready, 140, 42);
            assert!(
                ready_text.contains("● Ready") && !ready_text.contains("Action Needed"),
                "{label}: healthy Overview must show `● Ready`, never `Action Needed`:\n{ready_text}"
            );

            let mut setup = make_ready();
            setup.probes.login_wired = false;
            let setup_text = draw_text_at(&setup, 140, 42);
            assert!(
                setup_text.contains("▲ Setup Needed") && !setup_text.contains("Action Needed"),
                "{label}: setup-needed Overview must show `▲ Setup Needed`, never `Action Needed`:\n{setup_text}"
            );
        });
    }
}

#[test]
fn c6_diagnostics_category_tab_guards_hidden_checks_and_wraps_all_five_tabs_at_120x40() {
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("Daemon", Sev::Ok, Fix::None),
        check_row("SELinux policy", Sev::Fail, Fix::Root(RootFix::SelinuxLoad)),
    ];
    app.repair_sel = 1;

    // At 120x40 wide split (documented split threshold), all 5 category tabs including
    // `Passed` must render cleanly and register clickable hitboxes.
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    for tab in DiagnosticsTab::ALL {
        assert!(
            text.contains(tab.label()),
            "120x40 Diagnostics must render category tab {:?}:\n{text}",
            tab.label()
        );
        let rect = target_rect(&app, |c| matches!(c, Click::DiagnosticsTab(t) if t == tab))
            .unwrap_or_else(|| panic!("120x40 missing hitbox for tab {tab:?}"));
        assert!(
            rect.right() <= area.right() && rect.bottom() <= area.bottom(),
            "tab {tab:?} rect {rect:?} out of bounds {area:?}"
        );
    }

    // Switching to an empty category (`Unknown`) hides check #1; pressing `f`, `y`,
    // clicking FixCheck(1), or running `run_checks()` must NEVER target the hidden check.
    let unknown_rect =
        target_rect(&app, |c| matches!(c, Click::DiagnosticsTab(DiagnosticsTab::Unknown)))
            .expect("Unknown tab hitbox");
    app.on_click(unknown_rect.x, unknown_rect.y, area);
    assert_eq!(app.repair_tab, DiagnosticsTab::Unknown);
    assert!(app.filtered_repair_indices().is_empty());

    app.confirm = None;
    app.toasts.clear();
    app.on_key(KeyCode::Char('f'));
    assert!(
        app.confirm.is_none(),
        "pressing `f` on an empty Diagnostics category tab must never fix a hidden check"
    );
    app.on_key(KeyCode::Char('y'));
    assert!(
        app.toasts.is_empty(),
        "pressing `y` on an empty Diagnostics category tab must never copy a hidden check"
    );
    // Direct stale `Click::FixCheck(1)` or `apply_fix(1)` must also stay blocked.
    app.apply_fix(1);
    assert!(app.confirm.is_none());
    // Re-running checks while on a category tab clamps selection strictly within
    // `filtered_repair_indices()` (and never selects a hidden check when empty).
    app.run_checks();
    let after_unknown = app.filtered_repair_indices();
    if after_unknown.is_empty() {
        assert_eq!(app.selected_diagnostic_copy_command(), None);
    } else {
        assert!(
            after_unknown.contains(&app.repair_sel),
            "run_checks() must clamp selection onto a visible check in the active category tab"
        );
        assert_eq!(app.repair[app.repair_sel].sev, Sev::Unknown);
    }
    // Now switch to `Failed` when `run_checks()` produces zero failed checks.
    app.daemon_up = true;
    app.probes_landed = true;
    app.probes.reconcile_needed = false;
    app.probes.selinux_enforcing = false;
    app.repair_tab = DiagnosticsTab::Failed;
    app.repair_sel = 0;
    app.run_checks();
    assert!(
        app.filtered_repair_indices().is_empty(),
        "expected zero Failed checks after healthy run_checks()"
    );
    app.confirm = None;
    app.on_key(KeyCode::Char('f'));
    assert!(
        app.confirm.is_none(),
        "pressing `f` after run_checks() on empty Failed tab must not target a hidden check"
    );
    assert_eq!(app.selected_diagnostic_copy_command(), None);
}

#[test]
fn c6_action_bar_tight_width_never_overflows_and_narrow_wallet_scrollbar_preserves_border() {
    use theme::{with_test_theme, ColorDepth, Theme, ThemePolarity};
    use widgets::{ActionButton, ButtonVariant};

    let themes = [
        Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, false),
        Theme::resolve(ThemePolarity::Light, ColorDepth::TrueColor, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::Ansi16, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::Monochrome, false),
        Theme::resolve(ThemePolarity::Dark, ColorDepth::TrueColor, true),
    ];
    let buttons = [
        ActionButton::primary("a", "Arm Wallet"),
        ActionButton::secondary("a", "Re-arm"),
        ActionButton::secondary("F2", "More"),
        ActionButton::destructive("f", "Forget"),
        ActionButton::custom(
            "Copy Command",
            ButtonVariant::Secondary,
            Click::Key(KeyCode::Char('y')),
        ),
    ];
    for theme in themes {
        with_test_theme(theme, || {
            for btn in &buttons {
                for on_card in [false, true] {
                    for max_w in 0..=10 {
                        let (spans, w) = widgets::action_bar::button_spans_on_surface(
                            btn, false, false, max_w, on_card,
                        );
                        let sum_w: usize = spans.iter().map(Span::width).sum();
                        assert_eq!(w, sum_w);
                        assert!(
                            w <= max_w,
                            "button {:?} overflowed max_w={max_w} with w={w} (on_card={on_card})",
                            btn.label
                        );
                    }
                }
            }
        });
    }

    // Narrow 80x24 Password Wallet scrollbar sits in the inner right padding gutter
    // without overwriting the outer rounded frame's `│` / `╮` border at x = 79.
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.probes_landed = true;
    app.probes.tpm_present = true;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.recompute_visible();
    app.screen = SC_KEYRING;
    let area = Rect::new(0, 0, 80, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let (_, _, _, max_scroll) = app.page_view.get();
    if max_scroll > 0 {
        let buf = term.backend().buffer();
        let sb_hits: Vec<Rect> = app
            .click_targets
            .borrow()
            .iter()
            .filter_map(|(r, c)| matches!(c, Click::ScrollPage(_)).then_some(*r))
            .collect();
        assert!(!sb_hits.is_empty(), "overflowing Wallet must register scrollbar");
        for r in &sb_hits {
            assert_eq!(
                r.x,
                area.right() - 2,
                "full-width scrollbar must sit inside inner gutter (x={}), not outer border",
                area.right() - 2
            );
            assert_eq!(
                buf[(area.right() - 1, r.y)].symbol(),
                "│",
                "outer right border │ at row {} must remain intact",
                r.y
            );
        }
    }
}

#[test]
fn c6_pam_clamps_selection_on_toggle_and_hides_absent_not_wired_plan_surfaces() {
    let mut app = visual_fixture(SC_PAM);
    app.recompute_visible();
    app.pam_cache.rows = vec![
        ("sddm".into(), true, true),
        ("gdm-fingerprint".into(), false, false),
    ];
    app.pam_plan = Some(crate::pamwire::PamPlanPreview {
        is_nixos: false,
        surfaces: vec![
            crate::pamwire::PlannedSurface {
                id: "sddm",
                role: "greeter",
                change: crate::pamwire::PlannedChange::AlreadyCorrect,
                state: "sha256:0 absent".into(),
                want: true,
                kept: false,
                face_blocked: false,
                adjustable: false,
            },
            crate::pamwire::PlannedSurface {
                id: "gdm-fingerprint",
                role: "fingerprint greeter",
                change: crate::pamwire::PlannedChange::NotWired,
                state: format!("{} {}", crate::logintx::ABSENT, crate::logintx::ABSENT),
                want: false,
                kept: false,
                face_blocked: false,
                adjustable: false,
            },
        ],
        unreadable: Vec::new(),
    });

    // Absent NotWired surface (`gdm-fingerprint`) is excluded from the Inspector preview.
    let text = draw_text_at(&app, 140, 40);
    assert!(text.contains("sddm"), "{text}");
    assert!(
        !text.contains("gdm-fingerprint"),
        "absent NotWired surface must not appear in Live PAM plan preview:\n{text}"
    );

    // Out-of-bounds `pam_sel` clamps cleanly onto the disclosure row on Enter/Space.
    app.pam_sel = 99;
    app.on_key(KeyCode::Enter);
    assert!(app.pam_show_uninstalled);
    assert_eq!(app.pam_sel, 1);
    assert!(app.pam_reveal.get());
}

#[test]
fn c6_pam_mode_column_reads_observed_surface_mode_not_camera_hardware() {
    let mut app = visual_fixture(SC_PAM);
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.pam_cache.rows = vec![
        ("gdm-fingerprint".into(), true, true),
        ("sddm".into(), true, true),
        ("kde".into(), true, true),
        ("sudo".into(), true, true),
        ("polkit (apps)".into(), true, false),
        ("lightdm".into(), true, true),
    ];
    app.pam_cache.row_modes = vec![
        Some("keyring"),
        Some("face-first"),
        Some("on-demand"),
        Some("verify"),
        None,
        None,
    ];

    let text = draw_text_at(&app, 140, 40);
    assert!(
        row_with(&text, "gdm-fingerprint").contains("Keyring")
            && !row_with(&text, "gdm-fingerprint").contains("IR + PW"),
        "wired keyring surface must render observed `Keyring` mode, never `IR + PW`:\n{text}"
    );
    assert!(
        row_with(&text, "sddm").contains("Face-first"),
        "face-first surface mode missing:\n{text}"
    );
    assert!(
        row_with(&text, "kde").contains("On-demand"),
        "on-demand surface mode missing:\n{text}"
    );
    assert!(
        row_with(&text, "sudo").contains("Verify"),
        "verify surface mode missing:\n{text}"
    );
    assert!(
        row_with(&text, "polkit (apps)").contains("Password"),
        "unwired surface must display Password mode:\n{text}"
    );
    assert!(
        row_with(&text, "lightdm").contains("Wired")
            && !row_with(&text, "lightdm").contains("IR + PW"),
        "wired surface without explicit mode metadata must display Wired, not hardware guess:\n{text}"
    );
}

#[test]
fn c6_diagnostics_refresh_preserves_scroll_when_filtered_selection_stays_visible() {
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.probes_landed = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair_tab = DiagnosticsTab::Passed;
    app.run_checks();
    let visible = app.filtered_repair_indices();
    assert!(
        !visible.is_empty(),
        "expected at least one Passed check under healthy fixture"
    );
    app.repair_sel = visible[0];
    app.repair_reveal.set(false);

    // Repeating run_checks() while the selected check remains visible must NOT
    // re-arm repair_reveal (which would snap manual scrolling back every second).
    app.run_checks();
    assert_eq!(app.repair_sel, visible[0]);
    assert!(
        !app.repair_reveal.get(),
        "poll refresh with unchanged visible filtered selection must leave repair_reveal false"
    );

    // Switching to an empty category hides the selection, so run_checks() clamps
    // repair_sel to the sentinel AND sets repair_reveal = true.
    app.repair_tab = DiagnosticsTab::Failed;
    app.repair_reveal.set(false);
    app.run_checks();
    assert_eq!(app.repair_sel, app.repair.len());
    assert!(
        app.repair_reveal.get(),
        "hiding the selected check must clamp selection and set repair_reveal"
    );
}

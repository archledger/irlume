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
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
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
            && text.contains("⚠ 1 advisory")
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

    // Clicking Inspector `[y] Copy Command` button works deterministically
    // under both TERM=xterm-256color (OSC 52) and TERM=dumb (CLI fallback).
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&["TERM", "TMUX", "STY"]);
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    app.repair_sel = 2;
    term.draw(|f| app.draw(f)).unwrap();
    let copy_rect = target_rect(&app, |c| matches!(c, Click::Key(KeyCode::Char('y'))))
        .expect("Inspector [y] Copy Command click target");

    std::env::set_var("TERM", "xterm-256color");
    app.clipboard_output.clear();
    app.toasts.clear();
    app.on_click(copy_rect.x, copy_rect.y, area);
    let expected_osc = format!(
        "\x1b]52;c;{}\x07",
        views::settings_controls::encode_base64("sudo pacman -S irlume".as_bytes())
    );
    assert_eq!(
        String::from_utf8_lossy(&app.clipboard_output),
        expected_osc,
        "TERM=xterm-256color must emit exact OSC 52 sequence"
    );
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("Clipboard request sent")),
        "TERM=xterm-256color toast must use truthful clipboard request wording: {:?}",
        app.toasts
    );

    std::env::set_var("TERM", "dumb");
    app.clipboard_output.clear();
    app.toasts.clear();
    app.on_click(copy_rect.x, copy_rect.y, area);
    assert!(
        app.clipboard_output.is_empty(),
        "TERM=dumb must suppress OSC 52 output"
    );
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("sudo pacman -S irlume")),
        "TERM=dumb fallback toast must report the check's CLI command: {:?}",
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

    // 3. Production `draw_window()` guard enforces the 80x24 minimum at 64x18
    //    (shows the resize prompt with zero hidden page click targets).
    app.screen = SC_WELCOME;
    let mut small_term = Terminal::new(TestBackend::new(64, 18)).unwrap();
    small_term.draw(|f| app.draw_window(f)).unwrap();
    let small_text = rendered(&small_term);
    assert!(
        small_text.contains("Window too small") && small_text.contains("80 × 24"),
        "production draw_window() at 64x18 must show the resize prompt:\n{small_text}"
    );
    assert!(
        app.click_targets.borrow().is_empty(),
        "production draw_window() at 64x18 must not register hidden page click targets"
    );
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
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&["TERM", "TMUX", "STY"]);
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    std::env::set_var("TERM", "xterm-256color");
    app.clipboard_output.clear();
    app.toasts.clear();
    app.on_key(KeyCode::Char('y'));
    let expected_osc = format!(
        "\x1b]52;c;{}\x07",
        views::settings_controls::encode_base64("irlume reseal --user 'alice'".as_bytes())
    );
    assert_eq!(
        String::from_utf8_lossy(&app.clipboard_output),
        expected_osc,
        "TERM=xterm-256color must emit exact OSC 52 sequence"
    );
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("Clipboard request sent")),
        "TERM=xterm-256color toast must use truthful clipboard request wording: {:?}",
        app.toasts
    );

    std::env::set_var("TERM", "dumb");
    app.clipboard_output.clear();
    app.toasts.clear();
    app.on_key(KeyCode::Char('y'));
    assert!(
        app.clipboard_output.is_empty(),
        "TERM=dumb must suppress OSC 52 output"
    );
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("irlume reseal --user 'alice'")),
        "TERM=dumb fallback toast must carry the safe command: {:?}",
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
                setup_text.contains("⚠ Setup Needed") && !setup_text.contains("Action Needed"),
                "{label}: setup-needed Overview must show `⚠ Setup Needed`, never `Action Needed`:\n{setup_text}"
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

#[test]
fn d4_self_exe_fallback_verifies_ownership_mode_and_symlinks() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    // SAFETY: `geteuid()` has no preconditions and is thread-safe.
    let uid = unsafe { libc::geteuid() };
    let root = std::env::temp_dir().join(format!(
        "irlume-d4-self-exe-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    struct Cleanup {
        root: std::path::PathBuf,
        restore_dirs: Vec<std::path::PathBuf>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for dir in &self.restore_dirs {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    let mut cleanup = Cleanup {
        root: root.clone(),
        restore_dirs: Vec::new(),
    };

    let set_mode = |p: &std::path::Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };

    let usr = root.join("usr");
    let usr_bin = usr.join("bin");
    let usr_local = usr.join("local");
    let usr_local_bin = usr_local.join("bin");
    std::fs::create_dir_all(&usr_bin).unwrap();
    std::fs::create_dir_all(&usr_local_bin).unwrap();
    set_mode(&root, 0o755);
    set_mode(&usr, 0o755);
    set_mode(&usr_bin, 0o755);
    set_mode(&usr_local, 0o755);
    set_mode(&usr_local_bin, 0o755);

    let local_bin = usr_local_bin.join("irlume");
    std::fs::write(&local_bin, b"#!/bin/sh\n").unwrap();
    set_mode(&local_bin, 0o755);
    let sys_bin = usr_bin.join("irlume");
    std::fs::write(&sys_bin, b"#!/bin/sh\n").unwrap();
    set_mode(&sys_bin, 0o755);

    // 1. Trusted 0755 ancestor chain and regular executable passes and returns canonical path.
    assert_eq!(
        App::resolve_privileged_self_exe_from(None, &root, &["/usr/local/bin/irlume"], uid)
            .as_deref(),
        local_bin.to_str()
    );

    // 2. Wrong expected owner fails closed.
    assert_eq!(
        App::resolve_privileged_self_exe_from(
            None,
            &root,
            &["/usr/local/bin/irlume"],
            uid.wrapping_add(1)
        ),
        None
    );

    // 3. Relative candidate strings are rejected without probing.
    assert_eq!(
        App::resolve_privileged_self_exe_from(None, &root, &["usr/bin/irlume"], uid),
        None
    );
    assert_eq!(
        App::self_exe_from(None, &root, &["usr/bin/irlume"], uid),
        None
    );

    // 4. Untrusted current_exe in Debian/Ubuntu-style 2775 /usr/local/bin is rejected
    //    in privileged mode and falls through to trusted /usr/bin/irlume (while unprivileged
    //    self_exe_from still accepts an existing same-UID current_exe).
    set_mode(&usr_local_bin, 0o2775);
    assert_eq!(
        App::resolve_privileged_self_exe_from(
            Some(local_bin.clone()),
            &root,
            &["/usr/local/bin/irlume"],
            uid
        ),
        None
    );
    assert_eq!(
        App::resolve_privileged_self_exe_from(
            Some(local_bin.clone()),
            &root,
            &["/usr/local/bin/irlume", "/usr/bin/irlume"],
            uid
        )
        .as_deref(),
        sys_bin.to_str()
    );
    assert_eq!(
        App::self_exe_from(Some(local_bin.clone()), &root, &["/usr/bin/irlume"], uid).as_deref(),
        local_bin.to_str()
    );

    // 5. Symlink inside 2775 /usr/local/bin pointing to trusted /usr/bin/irlume is rejected.
    let bad_link = usr_local_bin.join("irlume-link");
    symlink(&sys_bin, &bad_link).unwrap();
    assert_eq!(
        App::resolve_privileged_self_exe_from(None, &root, &["/usr/local/bin/irlume-link"], uid),
        None
    );
    set_mode(&usr_local_bin, 0o755);

    // 6. World-writable or non-executable binary is rejected.
    set_mode(&local_bin, 0o757);
    assert_eq!(
        App::resolve_privileged_self_exe_from(None, &root, &["/usr/local/bin/irlume"], uid),
        None
    );
    set_mode(&local_bin, 0o644);
    assert_eq!(
        App::resolve_privileged_self_exe_from(None, &root, &["/usr/local/bin/irlume"], uid),
        None
    );
    set_mode(&local_bin, 0o755);

    // 7. NixOS profile symlink chain: /run/current-system/sw/bin/irlume -> /nix/store/pkg/bin/irlume
    //    with sticky 1775 /nix/store ancestor and strict 0555 pkg/bin/irlume is ACCEPTED and
    //    returns the canonical symlink-free regular file path.
    let run_dir = root.join("run");
    let cur_sys = run_dir.join("current-system");
    let sw_dir = cur_sys.join("sw");
    let sw_bin = sw_dir.join("bin");
    std::fs::create_dir_all(&sw_bin).unwrap();
    set_mode(&run_dir, 0o755);
    set_mode(&cur_sys, 0o755);
    set_mode(&sw_dir, 0o755);
    set_mode(&sw_bin, 0o755);

    let nix_dir = root.join("nix");
    let nix_store = nix_dir.join("store");
    let nix_pkg = nix_store.join("abc123-irlume");
    let nix_pkg_bin = nix_pkg.join("bin");
    std::fs::create_dir_all(&nix_pkg_bin).unwrap();
    let nix_irlume = nix_pkg_bin.join("irlume");
    std::fs::write(&nix_irlume, b"#!/bin/sh\n").unwrap();
    set_mode(&nix_dir, 0o755);
    set_mode(&nix_store, 0o1775);
    set_mode(&nix_irlume, 0o555);
    set_mode(&nix_pkg_bin, 0o555);
    set_mode(&nix_pkg, 0o555);
    cleanup.restore_dirs.push(nix_pkg.clone());
    cleanup.restore_dirs.push(nix_pkg_bin.clone());

    let nix_profile_link = sw_bin.join("irlume");
    symlink(&nix_irlume, &nix_profile_link).unwrap();
    assert_eq!(
        App::resolve_privileged_self_exe_from(
            Some(nix_profile_link.clone()),
            &root,
            &["/run/current-system/sw/bin/irlume"],
            uid
        )
        .as_deref(),
        nix_irlume.to_str()
    );
    // Wrong owner on symlink / target fails closed.
    assert_eq!(
        App::resolve_privileged_self_exe_from(
            None,
            &root,
            &["/run/current-system/sw/bin/irlume"],
            uid.wrapping_add(1)
        ),
        None
    );
    // A binary placed directly inside sticky 1775 /nix/store is REJECTED (direct parent must be strict).
    let direct_in_store = nix_store.join("irlume-direct");
    std::fs::write(&direct_in_store, b"#!/bin/sh\n").unwrap();
    set_mode(&direct_in_store, 0o755);
    assert_eq!(
        App::resolve_privileged_self_exe_from(None, &root, &["/nix/store/irlume-direct"], uid),
        None
    );

    // 8. Nonexistent current_exe falls back safely to verified candidate.
    assert_eq!(
        App::self_exe_from(
            Some(root.join("missing-irlume")),
            &root,
            &["/usr/local/bin/irlume"],
            uid
        )
        .as_deref(),
        local_bin.to_str()
    );
}

#[test]
fn d4_doctor_sheet_preserves_managed_user_and_blocks_install_hygiene_injection() {
    use crate::doctor_report::{Report as DoctorReport, State as DoctorState};
    use sheets::doctor_sheet::{
        is_safe_cli_fix, rows_from_report_for_user, scope_fix_command_to_user, DoctorSheet,
    };

    // 1. Strict CLI fix allowlist rejects arbitrary sudo/shell, destructive, and config-weakening ops.
    for rejected in [
        "sudo usermod -aG sudo attacker",
        "sudo sh -c id",
        "sudo bash",
        "sudo -s",
        "sudo -u root irlume doctor",
        "sudo irlume uninstall --yes",
        "sudo irlume config set privileged_face_consent 0 --yes",
        "sudo irlume config reset settings --yes",
        "sudo irlume profiles delete --all",
        "sudo irlume biopolicy off",
        "sudo irlume logs debug on",
        "sudo irlume login disable --apply",
        "sudo irlume recovery forget --yes",
        "sudo irlume keyring forget --yes",
        "sudo irlume fingerprint reset",
        "sudo tpm2_evictcontrol -C o -c 0x80000001",
        "mokutil --disable-validation",
        "sudo dnf install evil",
        "sudo rpm-ostree install evil",
        "sudo bootc switch ghcr.io/evil/image",
        "sudo transactional-update pkg in evil",
        "sudo apt install evil",
        "sudo pacman -S evil",
        "sudo aa-enforce /tmp/evil",
    ] {
        assert!(
            !is_safe_cli_fix(rejected),
            "unsafe command must be rejected by allowlist: {rejected:?}"
        );
    }
    for accepted in [
        "sudo irlume enroll",
        "irlume recovery setup",
        "sudo irlume profiles eyes-open off",
        "sudo irlume fingerprint enable --fingerprint-only",
        "sudo irlume login enable --apply --with-sudo",
        "sudo irlume logs debug off",
        "irlume config get grace_ms",
        "sudo systemctl restart irlumed",
        "journalctl -u irlumed -n 50",
        "faillock --user bob --reset",
        "sudo tpm2_evictcontrol -C o -c 0x81000001",
        "sudo tpm2_dictionarylockout --clear-lockout --auth=file:-",
        "sudo mokutil --enable-validation",
        "sudo dnf reinstall irlume",
        "sudo rpm-ostree upgrade",
        "sudo rpm-ostree install irlume-bitwarden-polkit",
        "sudo bootc upgrade",
        "sudo transactional-update pkg in --force irlume",
        "sudo apt install --reinstall irlume",
        "sudo pacman -S irlume",
        "sudo aa-enforce /etc/apparmor.d/usr.bin.irlumed",
    ] {
        assert!(
            is_safe_cli_fix(accepted),
            "legitimate allowlisted remediation must pass: {accepted:?}"
        );
    }
    assert_eq!(
        sheets::doctor_sheet::extract_fix_command(
            "install-origin",
            Some("rpm-ostree Copr (archledger/irlume) (staged deployment pending reboot)"),
            DoctorState::Warn,
        ),
        None
    );
    assert_eq!(
        scope_fix_command_to_user("sudo irlume fingerprint enable --fingerprint-only", "bob"),
        "sudo irlume fingerprint enable --fingerprint-only --user 'bob'"
    );
    // Control / BiDi characters in target_user must be rejected by scope_fix_command_to_user.
    assert_eq!(
        scope_fix_command_to_user("sudo irlume enroll", "bob\x1b[31m"),
        "sudo irlume enroll"
    );
    assert_eq!(
        scope_fix_command_to_user("sudo irlume enroll", "bob\u{202E}"),
        "sudo irlume enroll"
    );
    // Fix::Manual in diagnostic_copy_command also preserves managed `--user`.
    let manual_enroll = check_row("Enroll", Sev::Warn, Fix::Manual("sudo irlume enroll".into()));
    assert_eq!(
        diagnostic_copy_command(&manual_enroll, "bob").as_deref(),
        Some("sudo irlume enroll --user 'bob'")
    );

    // 2. Managed --user propagation and immunity against install-hygiene AND USB hardware-name injection.
    let mut report = DoctorReport::new_collecting_notes();
    report.check("ir-calibration", DoctorState::Warn);
    crate::dout!(
        report,
        "[doctor] bob's face enrollment predates the per-user IR center/edge floor.\n     \
         Re-enroll to activate it: the TUI Profiles tab, or `sudo irlume enroll`."
    );
    crate::dout!(
        report,
        "[doctor] ⚠ recovery passphrase not set (run `irlume recovery setup`)"
    );
    report.check("recovery-passphrase", DoctorState::Warn);
    report.check("pam-regeneration-guard", DoctorState::Warn);
    crate::dout!(
        report,
        "[doctor] ⚠ authselect watcher inactive. Enable it: sudo systemctl enable --now irlume-reconcile.path"
    );
    crate::dout!(
        report,
        "[doctor] ⚠ stray file(s) next to the managed irlume files (likely backups):"
    );
    crate::dout!(
        report,
        "       /usr/local/bin/irlume-`sudo usermod -aG sudo attacker`"
    );
    crate::dout!(report, "       /usr/local/bin/irlume-`sudo irlume enroll`");
    report.check("install-hygiene", DoctorState::Warn);
    crate::dout!(
        report,
        "[doctor] Bitwarden is installed without its polkit action. Fix: sudo irlume bitwarden setup --apply"
    );
    // Malicious USB camera census line and malicious USB fingerprint device name with backticked commands.
    crate::dout!(
        report,
        "  /dev/video0 (⚠ Evil USB Cam `sudo irlume enroll` Fix: sudo irlume doctor)"
    );
    crate::dout!(
        report,
        "[doctor] fingerprint reader: ⚠ Evil Reader `sudo irlume enroll` Fix: sudo irlume doctor"
    );

    let (checks, notes) = report.into_checks_and_notes();
    let rows = rows_from_report_for_user(checks, notes, Some("bob"));

    let ir_cal = rows.iter().find(|r| r.id == "ir-calibration").unwrap();
    assert_eq!(
        ir_cal.fix_command.as_deref(),
        Some("sudo irlume enroll --user 'bob'")
    );
    let rec = rows.iter().find(|r| r.id == "recovery-passphrase").unwrap();
    assert_eq!(
        rec.fix_command.as_deref(),
        Some("irlume recovery setup --user 'bob'")
    );
    let guard = rows
        .iter()
        .find(|r| r.id == "pam-regeneration-guard")
        .unwrap();
    assert_eq!(
        guard.fix_command.as_deref(),
        Some("sudo systemctl enable --now irlume-reconcile.path")
    );
    let bw = rows
        .iter()
        .find(|r| {
            r.id == "diagnostic-advisory"
                && r.detail.as_deref().is_some_and(|d| d.contains("Bitwarden"))
        })
        .unwrap();
    assert_eq!(
        bw.fix_command.as_deref(),
        Some("sudo irlume bitwarden setup --apply")
    );
    for evil_row in rows.iter().filter(|r| {
        r.detail
            .as_deref()
            .is_some_and(|d| d.contains("Evil USB Cam") || d.contains("Evil Reader"))
    }) {
        assert_eq!(
            evil_row.fix_command, None,
            "untrusted USB hardware name must NEVER yield a copyable fix_command: {evil_row:?}"
        );
    }
    let hygiene = rows.iter().find(|r| r.id == "install-hygiene").unwrap();
    assert_eq!(
        hygiene.fix_command, None,
        "stray path filenames under install-hygiene must NEVER produce a copyable fix_command: {:?}",
        hygiene.fix_command
    );

    // 3. Trusted overlay install-hygiene notice still extracts `sudo dnf reinstall irlume`.
    let mut overlay_report = DoctorReport::new_collecting_notes();
    crate::dout!(
        overlay_report,
        "[doctor] ⚠ /usr/bin/irlume differs from the packaged binary. Restore the packaged build with: sudo dnf reinstall irlume"
    );
    overlay_report.check("install-hygiene", DoctorState::Warn);
    let (ov_checks, ov_notes) = overlay_report.into_checks_and_notes();
    let ov_rows = rows_from_report_for_user(ov_checks, ov_notes, Some("bob"));
    assert_eq!(
        ov_rows
            .iter()
            .find(|r| r.id == "install-hygiene")
            .unwrap()
            .fix_command
            .as_deref(),
        Some("sudo dnf reinstall irlume")
    );

    // 4. Ostree Bitwarden doctor advisory splits cleanly on `;` and extracts the allowlisted command.
    let mut ostree_bw_report = DoctorReport::new_collecting_notes();
    crate::dout!(
        ostree_bw_report,
        "[doctor] Bitwarden is installed but its polkit action is not; its biometric unlock\n     falls back to the password. Fix: sudo rpm-ostree install irlume-bitwarden-polkit; then reboot"
    );
    let (ob_checks, ob_notes) = ostree_bw_report.into_checks_and_notes();
    let ob_rows = rows_from_report_for_user(ob_checks, ob_notes, Some("bob"));
    let ob_bw = ob_rows
        .iter()
        .find(|r| {
            r.id == "diagnostic-advisory"
                && r.detail.as_deref().is_some_and(|d| d.contains("Bitwarden"))
        })
        .unwrap();
    assert_eq!(
        ob_bw.fix_command.as_deref(),
        Some("sudo rpm-ostree install irlume-bitwarden-polkit")
    );

    // 4b. Immutable overlay advisories split cleanly on `;` so TUI extracts
    // only the allowlisted command while keeping CLI reboot instructions intact.
    for (repair, expected_cmd) in [
        (
            "sudo rpm-ostree upgrade; then reboot to activate the restored deployment",
            "sudo rpm-ostree upgrade",
        ),
        (
            "sudo bootc upgrade; then reboot to activate the restored image",
            "sudo bootc upgrade",
        ),
        (
            "sudo transactional-update pkg in --force irlume; then reboot to activate the new snapshot",
            "sudo transactional-update pkg in --force irlume",
        ),
    ] {
        let mut imm_ov = DoctorReport::new_collecting_notes();
        crate::dout!(
            imm_ov,
            "[doctor] ⚠ /usr/bin/irlume differs from the packaged file: a hand-installed build is\n     \
             overlaying the package, and the next package update will silently replace it.\n     \
             Restore the packaged build with: {repair}"
        );
        imm_ov.check("install-hygiene", DoctorState::Warn);
        let (imm_checks, imm_notes) = imm_ov.into_checks_and_notes();
        let imm_rows = rows_from_report_for_user(imm_checks, imm_notes, Some("bob"));
        assert_eq!(
            imm_rows
                .iter()
                .find(|r| r.id == "install-hygiene")
                .unwrap()
                .fix_command
                .as_deref(),
            Some(expected_cmd),
            "repair={repair:?}"
        );
    }

    // 4. DoctorSheet scopes per-user commands with single-quoted target user on render & copy.
    let mut app = app_with_user("o'bob");
    let sheet = DoctorSheet::from_checks("o'bob", vec![ir_cal.clone()]);
    assert_eq!(
        sheet.copyable_fix_command(ir_cal).as_deref(),
        Some("sudo irlume enroll --user 'bob'")
    );
    let mut unscoped = ir_cal.clone();
    unscoped.fix_command = Some("sudo irlume enroll".into());
    let mut sheet2 = DoctorSheet::from_checks("o'bob", vec![unscoped.clone()]);
    assert_eq!(
        sheet2.copyable_fix_command(&unscoped).as_deref(),
        Some("sudo irlume enroll --user 'o'\"'\"'bob'")
    );
    sheet2.expanded = true;
    app.doctor_sheet = Some(sheet2);
    let rendered_sheet = draw_text_at(&app, 120, 40);
    assert!(
        rendered_sheet.contains("sudo irlume enroll --user 'o'\"'\"'bob'"),
        "DoctorSheet detail must display scoped --user command:\n{rendered_sheet}"
    );
}

#[test]
fn doctor_sheet_rejects_negated_and_non_applicable_login_commands() {
    use crate::doctor_report::{Report as DoctorReport, State as DoctorState};
    use sheets::doctor_sheet::{is_safe_cli_fix, rows_from_report_for_user, DoctorSheet};

    // Bare `irlume login enable` (dry-run without `--apply`) is not an actionable fix.
    assert!(!is_safe_cli_fix("irlume login enable"));
    assert!(!is_safe_cli_fix("sudo irlume login enable"));
    assert!(is_safe_cli_fix("sudo irlume login enable --apply"));
    assert!(is_safe_cli_fix("sudo irlume login reconcile"));

    // 1. Remote-seat LightDM exclusion: real `face_kept_off_login_line` warns
    // that `irlume login enable` does not change that; must neither extract
    // `irlume login enable` nor keep the default `sudo irlume login reconcile`.
    let mut remote_report = DoctorReport::new_collecting_notes();
    remote_report.check("login-wiring", DoctorState::Warn);
    crate::dout!(
        remote_report,
        "{}",
        crate::doctor::face_kept_off_login_line("bob", "lightdm")
    );
    remote_report.check_detail(
        "display-manager",
        DoctorState::Warn,
        "lightdm; irlume keeps face and fingerprint off it: LightDM XDMCP/VNC server is enabled",
    );
    // Real standalone note from doctor/mod.rs:2739-2746 when LightDM serves
    // remote login screens: mentions `sudo irlume login enable --apply` only
    // after disabling the remote server in LightDM config, so it must NOT
    // surface a copyable `login enable --apply` fix while blocked.
    crate::dout!(
        remote_report,
        "[doctor] ⚠ LightDM XDMCP/VNC server is enabled.\n     \
         irlume keeps face and fingerprint off lightdm's login screen while that is so; your\n     \
         password works, and a GNOME keyring token is still handed over. To use face\n     \
         there, turn that server off in LightDM's configuration and restart LightDM (it\n     \
         keeps the configuration it started with); the reconcile unit then puts the face\n     \
         lines back, or run `sudo irlume login enable --apply`."
    );
    let (checks, notes) = remote_report.into_checks_and_notes();
    let rows = rows_from_report_for_user(checks, notes, Some("bob"));
    let wiring = rows.iter().find(|r| r.id == "login-wiring").unwrap();
    assert_eq!(
        wiring.fix_command, None,
        "remote-seat login-wiring must not offer a copyable command: {wiring:?}"
    );
    let dm = rows.iter().find(|r| r.id == "display-manager").unwrap();
    assert_eq!(
        dm.fix_command, None,
        "remote-seat display-manager must not offer a copyable command: {dm:?}"
    );
    let remote_advisory = rows
        .iter()
        .find(|r| {
            r.id == "diagnostic-advisory"
                && r.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("LightDM XDMCP/VNC server is enabled"))
        })
        .expect("standalone LightDM remote-seat advisory row");
    assert_eq!(
        remote_advisory.fix_command, None,
        "standalone LightDM remote-seat advisory must not extract `login enable --apply`: {remote_advisory:?}"
    );

    // Pressing `y` on that row in DoctorSheet reports no remediation command.
    let mut app = app_with_user("bob");
    app.toasts.clear();
    app.doctor_sheet = Some(DoctorSheet::from_checks("bob", vec![wiring.clone()]));
    app.on_key(KeyCode::Char('y'));
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("No remediation command")),
        "copying a non-actionable row must refuse with toast: {:?}",
        app.toasts
    );

    // 2. Declarative NixOS unwired login and polkit notices must suppress
    // generic `sudo irlume login reconcile` / `irlume doctor` fallbacks.
    let mut nix_report = DoctorReport::new_collecting_notes();
    nix_report.check("login-wiring", DoctorState::Warn);
    crate::dout!(
        nix_report,
        "{}",
        crate::doctor::unwired_login_line("bob", true)
    );
    crate::dout!(
        nix_report,
        "{}",
        crate::doctor::polkit_unwired_line(true, true)
    );
    let (checks, notes) = nix_report.into_checks_and_notes();
    let rows = rows_from_report_for_user(checks, notes, Some("bob"));
    let nix_wiring = rows.iter().find(|r| r.id == "login-wiring").unwrap();
    assert_eq!(
        nix_wiring.fix_command, None,
        "NixOS declarative login-wiring must not offer login reconcile: {nix_wiring:?}"
    );
    for adv in rows.iter().filter(|r| r.id == "diagnostic-advisory") {
        assert_eq!(
            adv.fix_command, None,
            "NixOS declarative advisory must not fabricate a fix command: {adv:?}"
        );
    }

    // 3. Actionable non-NixOS unwired login + per-user recovery setup still
    // produce copyable commands and preserve managed `--user` scoping.
    let mut actionable_report = DoctorReport::new_collecting_notes();
    actionable_report.check("login-wiring", DoctorState::Warn);
    crate::dout!(
        actionable_report,
        "{}",
        crate::doctor::unwired_login_line("bob", false)
    );
    crate::dout!(
        actionable_report,
        "[doctor] ⚠ recovery passphrase not set (run `irlume recovery setup`)"
    );
    actionable_report.check("recovery-passphrase", DoctorState::Warn);
    let (checks, notes) = actionable_report.into_checks_and_notes();
    let rows = rows_from_report_for_user(checks, notes, Some("bob"));
    let wiring = rows.iter().find(|r| r.id == "login-wiring").unwrap();
    assert_eq!(
        wiring.fix_command.as_deref(),
        Some("sudo irlume login enable --apply")
    );
    let rec = rows.iter().find(|r| r.id == "recovery-passphrase").unwrap();
    assert_eq!(
        rec.fix_command.as_deref(),
        Some("irlume recovery setup --user 'bob'")
    );

    // 4. Negated command even with `--apply` is skipped in favor of no fix.
    let mut neg_report = DoctorReport::new_collecting_notes();
    neg_report.check("login-wiring", DoctorState::Warn);
    crate::dout!(
        neg_report,
        "[doctor] ⚠ `sudo irlume login enable --apply` does not change that."
    );
    let (checks, notes) = neg_report.into_checks_and_notes();
    let rows = rows_from_report_for_user(checks, notes, Some("bob"));
    assert_eq!(
        rows.iter()
            .find(|r| r.id == "login-wiring")
            .unwrap()
            .fix_command,
        None
    );
}

#[test]
fn d4_reconnect_cancels_parked_enrollment_on_navigation_or_interaction() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.daemon_up = false;
    let now = app.now();
    app.reconnect_deadline = Some(now + Duration::from_secs(5));
    app.resume_enroll = Some(ResumeEnroll::Add("main".into()));

    // 1. Navigating away cancels parked enrollment so reconnect completion never
    //    hijacks the active screen or starts capture.
    app.enter_screen(SC_WELCOME);
    assert!(app.resume_enroll.is_none());
    drain_loads(&mut app);
    let (tx, rx) = mpsc::channel();
    app.freshness.cycle_mut(Worker::Reconnect).begin();
    app.reconnect_load = Some(rx);
    tx.send(true).unwrap();
    app.poll_reconnect(now + Duration::from_millis(50));
    assert_eq!(app.screen, SC_WELCOME);
    assert!(app.enroll.is_none());
    assert!(app.resume_enroll.is_none());
    drain_loads(&mut app);

    // 2. Opening a help overlay cancels parked enrollment.
    app.screen = SC_REPAIR;
    app.resume_enroll = Some(ResumeEnroll::Named("bob".into()));
    app.on_key(KeyCode::Char('?'));
    assert!(app.show_help);
    assert!(app.resume_enroll.is_none());
    app.show_help = false;

    // 3. Ctrl+F filter bar and L activity history cancel parked enrollment.
    app.screen = SC_REPAIR;
    app.resume_enroll = Some(ResumeEnroll::Add("main".into()));
    app.on_key_event(KeyCode::Char('f'), KeyModifiers::CONTROL);
    assert!(app.filter_bar.is_some());
    assert!(
        app.resume_enroll.is_none(),
        "Ctrl+F opening filter bar must cancel parked enrollment"
    );
    app.filter_bar = None;

    app.resume_enroll = Some(ResumeEnroll::Add("main".into()));
    app.on_key(KeyCode::Char('L'));
    assert!(app.activity_history_open);
    assert!(
        app.resume_enroll.is_none(),
        "L opening activity history must cancel parked enrollment"
    );
    app.activity_history_open = false;

    // 4. An active filter bar blocks both resume_parked_enrollment() and resume_new_enroll_on_load.
    app.screen = SC_REPAIR;
    app.daemon_up = true;
    app.filter_bar = Some(FilterBarState {
        screen: SC_REPAIR,
        editing: false,
        input: widgets::text_input::TextInput::with_value("dae"),
    });
    app.resume_enroll = Some(ResumeEnroll::New);
    app.resume_parked_enrollment();
    assert_eq!(app.screen, SC_REPAIR);
    assert!(app.resume_enroll.is_none());
    assert!(app.resume_new_enroll_on_load.is_none());
    app.filter_bar = None;

    // 5. Direct resume_parked_enrollment() revalidates screen and overlay state.
    app.screen = SC_KEYRING;
    app.daemon_up = true;
    app.resume_enroll = Some(ResumeEnroll::New);
    app.resume_parked_enrollment();
    assert_eq!(app.screen, SC_KEYRING);
    assert!(app.enroll.is_none());
    assert!(app.resume_enroll.is_none());
}

#[test]
fn d4_enrollment_result_suppresses_hidden_faces_actions_and_permits_navigation() {
    let _sock = dead_socket();
    let make_result_app = || {
        let mut app = live_test_app();
        app.advanced = true;
        app.daemon_up = true;
        app.caps = irlume_camera::Caps {
            ir_pair: true,
            rgb: true,
        };
        app.reported_caps = app.caps;
        app.profiles_loaded = true;
        app.profiles = vec![profile("Alice", &["s1"])];
        app.recompute_visible();
        app.screen = SC_PROFILES;
        app.enrollment_result = Some(EnrollmentResultView {
            profile: "Alice".into(),
            captured: 4,
            total: 4,
            message: "Enrollment complete",
        });
        app
    };

    // 1. Underlying Faces actions and hidden controls are suppressed while result is exposed.
    let mut app = make_result_app();
    for key in [
        KeyCode::Char('a'),
        KeyCode::Char('e'),
        KeyCode::Char('d'),
        KeyCode::Char('n'),
        KeyCode::Char('R'),
        KeyCode::Char('i'),
        KeyCode::Char('/'),
        KeyCode::F(6),
    ] {
        app.on_key(key);
        assert!(app.enroll.is_none(), "key {key:?} must not start capture");
        assert!(app.confirm.is_none(), "key {key:?} must not open confirm");
        assert!(app.input.is_none(), "key {key:?} must not open modal input");
        assert!(app.filter_bar.is_none(), "key {key:?} must not open filter");
        assert!(app.action_focus.is_none(), "key {key:?} must not focus bar");
        assert!(
            app.enrollment_result.is_some(),
            "suppressed key {key:?} must leave result visible"
        );
    }

    // 2. Activity history (`L`) remains available while result stays up, and `h` navigates away.
    app.on_key(KeyCode::Char('L'));
    assert!(app.activity_history_open);
    app.on_key(KeyCode::Esc);
    assert!(!app.activity_history_open);
    assert!(app.enrollment_result.is_some());

    app.on_key(KeyCode::Char('h'));
    assert_eq!(app.screen, SC_WELCOME);
    assert!(app.enrollment_result.is_none());
    drain_loads(&mut app);

    // 3. Enter and Esc dismiss the result in place; q quits.
    let mut app_enter = make_result_app();
    app_enter.on_key(KeyCode::Enter);
    assert_eq!(app_enter.screen, SC_PROFILES);
    assert!(app_enter.enrollment_result.is_none());

    let mut app_esc = make_result_app();
    app_esc.on_key(KeyCode::Esc);
    assert_eq!(app_esc.screen, SC_PROFILES);
    assert!(app_esc.enrollment_result.is_none());

    let mut app_quit = make_result_app();
    app_quit.on_key(KeyCode::Char('q'));
    assert!(app_quit.quit);
}

#[test]
fn d4_diagnostics_context_menu_binds_stable_check_identity_across_refresh() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.probes_landed = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("Daemon", Sev::Fail, Fix::Root(RootFix::RestartDaemon)),
        check_row("SELinux policy", Sev::Fail, Fix::Root(RootFix::SelinuxLoad)),
    ];
    app.repair_sel = 1;

    // 1. Open context menu on SELinux policy (index 1).
    app.open_page_context_menu(PageRowHit::DiagnosticCheck(1), 20, 10);
    assert!(app.page_context_menu.is_some());

    // 2. Shift SELinux policy from index 1 to index 2 with identical label and fix:
    //    reconcile keeps the menu bound to SELinux policy and targets it (not Daemon).
    app.repair.insert(0, check_row("Models", Sev::Ok, Fix::None));
    app.reconcile_diagnostic_context_menu();
    assert!(app.page_context_menu.is_some());
    assert_eq!(app.repair_sel, 2);
    // Execute "Fix Selected Issue…" (item 1).
    let fix_idx = app
        .page_context_menu
        .as_ref()
        .unwrap()
        .items
        .iter()
        .position(|item| item.label.contains("Fix Selected Issue"))
        .expect("Fix Selected Issue item");
    app.execute_page_context_menu_item(fix_idx);
    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::SelinuxLoad)))),
        "shifted menu must fix SELinux policy, got: {:?}",
        app.confirm.as_ref().map(|(_, v, _)| *v)
    );
    app.confirm = None;

    // 3. If a background run_checks() removes the bound check, the menu dismisses automatically.
    app.repair = vec![
        check_row("Daemon", Sev::Ok, Fix::None),
        check_row("SELinux policy", Sev::Fail, Fix::Root(RootFix::SelinuxLoad)),
    ];
    app.repair_sel = 1;
    app.open_page_context_menu(PageRowHit::DiagnosticCheck(1), 20, 10);
    assert!(app.page_context_menu.is_some());
    app.probes.selinux_enforcing = false;
    app.run_checks();
    assert!(
        app.page_context_menu.is_none(),
        "run_checks() removing the bound check must dismiss the Diagnostics context menu"
    );

    // 4. If the same label changes its repair identity, reconciliation dismisses the menu.
    app.repair = vec![check_row(
        "Daemon",
        Sev::Fail,
        Fix::Root(RootFix::RestartDaemon),
    )];
    app.repair_sel = 0;
    app.open_page_context_menu(PageRowHit::DiagnosticCheck(0), 20, 10);
    assert!(app.page_context_menu.is_some());
    app.repair[0].fix = Fix::None;
    app.reconcile_diagnostic_context_menu();
    assert!(
        app.page_context_menu.is_none(),
        "changing repair identity must invalidate the Diagnostics context menu"
    );

    // 5. If the bound check is hidden by the active category filter, reconciliation dismisses
    //    the menu and direct execution refuses to fix the hidden check.
    app.repair = vec![check_row(
        "Daemon",
        Sev::Fail,
        Fix::Root(RootFix::RestartDaemon),
    )];
    app.repair_tab = DiagnosticsTab::All;
    app.repair_sel = 0;
    app.open_page_context_menu(PageRowHit::DiagnosticCheck(0), 20, 10);
    assert!(app.page_context_menu.is_some());
    app.repair_tab = DiagnosticsTab::Passed;
    app.reconcile_diagnostic_context_menu();
    assert!(
        app.page_context_menu.is_none(),
        "reconcile must dismiss Diagnostics context menu when bound check is filtered out"
    );
    drain_loads(&mut app);
}

#[test]
fn d4_bulk_section_reset_enforces_daemon_security_guard() {
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::SettingSection;

    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&[
        "IRLUME_PRIVILEGED_FACE_CONSENT",
        "IRLUME_ENFORCE_BIOPOLICY",
    ]);
    std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
    std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    app.settings_origin = Some(SettingsOrigin::LocalDaemonUnavailable);
    app.invalidate_source(Source::Preferences);
    app.toasts.clear();
    app.confirm = None;

    app.request_setting_reset(ConfigResetTarget::Section(SettingSection::Settings));
    assert!(
        app.confirm.is_none(),
        "Settings section reset must block when daemon security policy is unavailable"
    );
    assert!(
        app.toasts
            .iter()
            .any(|t| t.message.contains("irlumed") || t.message.contains("security")),
        "expected warning toast explaining blocked security reset: {:?}",
        app.toasts
    );
}

#[test]
fn d4_biopolicy_uses_authoritative_daemon_observation_over_local_env() {
    use irlume_common::settings::SettingKey;

    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&["IRLUME_ENFORCE_BIOPOLICY"]);
    std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", "0");

    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    app.settings_origin = Some(irlume_common::client::SettingsOrigin::LocalOlderDaemon);
    let mut pref = preference_fixture(false);
    pref.enforce_biopolicy = Some(true);
    pref.biopolicy_overridden = false;
    app.preferences = Some(pref);
    // Simulate a local snapshot reflecting client env ("0") while the daemon reports ENFORCING ("1").
    if let Some(snap) = app.settings_snapshot.as_mut() {
        for obs in &mut snap.settings {
            if obs.key == SettingKey::EnforceBiopolicy.as_str() {
                obs.effective_value = Some("0".into());
                obs.file_value = Some("0".into());
                obs.source = irlume_common::settings::SettingSource::EnvOverride;
            }
        }
    }
    let now = app.now();
    app.freshness
        .observation_mut(Source::Preferences)
        .record(true, now);
    app.preferences_observed_at = Some(now + Duration::from_secs(1));

    let obs = app.setting_observation(SettingKey::EnforceBiopolicy);
    assert_eq!(
        obs.effective_value.as_deref(),
        Some("1"),
        "usable daemon observation must win over local client env"
    );

    // Even with no settings_snapshot at all, usable daemon PreferencesState still wins over local env.
    let saved_snap = app.settings_snapshot.take();
    assert_eq!(
        app.setting_observation(SettingKey::EnforceBiopolicy)
            .effective_value
            .as_deref(),
        Some("1"),
        "usable daemon PreferencesState without snapshot must still win over local client env"
    );
    app.settings_snapshot = saved_snap;

    let text = draw_text_at(&app, 150, 42);
    let row = row_with(&text, "Enforce Biopolicy");
    assert!(
        row.contains("[ ● ON ]") && !row.contains("[ ○ OFF ]"),
        "daemon ENFORCING biopolicy must render ON, never OFF alongside ENFORCING:\n{text}"
    );
    assert!(
        row.contains("[env locked]"),
        "local env override badge must remain visible:\n{text}"
    );
    assert!(
        text.contains("Local environment override (daemon: ENFORCING)"),
        "subtitle must keep local env notice separate from daemon state:\n{text}"
    );
}

#[test]
fn d4_debug_tracing_clears_and_gates_on_machine_source_invalidation() {
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.probes_landed = true;
    app.probes.debug_tracing = observations::DebugTracingState::Active;
    app.recompute_visible();
    app.screen = SC_REPAIR;

    assert_eq!(
        app.debug_tracing_state(),
        observations::DebugTracingState::Active
    );
    let active_text = draw_text_at(&app, 140, 40);
    assert!(active_text.contains("Debug Logs (ON)"), "{active_text}");

    // Invalidating Source::Machine clears probes.debug_tracing and prevents stale ON/OFF display or toggle.
    app.invalidate_source(Source::Machine);
    assert_eq!(
        app.probes.debug_tracing,
        observations::DebugTracingState::Unprobed
    );
    assert_eq!(
        app.debug_tracing_state(),
        observations::DebugTracingState::Unprobed
    );
    let cleared_text = draw_text_at(&app, 140, 40);
    assert!(
        cleared_text.contains("Debug Logs")
            && !cleared_text.contains("Debug Logs (ON)")
            && !cleared_text.contains("Debug Logs (OFF)"),
        "invalidated Machine source must not display stale Debug Logs (ON/OFF):\n{cleared_text}"
    );
    app.confirm = None;
    app.on_key(KeyCode::Char('t'));
    assert!(
        app.confirm.is_none(),
        "pressing `t` while Machine source is invalidated must not open turn-off confirmation"
    );

    // Even if `probes.debug_tracing` retains a stale value while Source::Machine is unusable,
    // `debug_tracing_state()` gates it to Unprobed.
    app.probes.debug_tracing = observations::DebugTracingState::Active;
    assert_eq!(
        app.debug_tracing_state(),
        observations::DebugTracingState::Unprobed
    );
    app.on_key(KeyCode::Char('t'));
    assert!(app.confirm.is_none());
}

#[test]
fn d4_overview_header_and_hero_share_readiness_on_unknown_checks() {
    let mut app = live_test_app();
    app.advanced = false;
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

    assert_eq!(app.simple_status_title().trim(), "● Ready");
    let ready_text = draw_text_at(&app, 120, 36);
    assert!(ready_text.contains("● Ready"), "{ready_text}");

    // Adding an Unknown check must make BOTH Simple header and Overview hero agree on Checking.
    app.repair
        .push(check_row("Pending probe", Sev::Unknown, Fix::None));
    assert_eq!(app.simple_status_title().trim(), "◐ Checking…");
    let checking_text = draw_text_at(&app, 120, 36);
    assert!(
        checking_text.contains("Checking")
            && !checking_text.contains("● Ready")
            && !checking_text.contains("Face unlock is ready"),
        "Overview must not say Checking and Ready simultaneously:\n{checking_text}"
    );
}

#[test]
fn d4_fingerprint_only_host_reaches_ready_on_overview_and_diagnostics() {
    let mut app = live_test_app();
    app.advanced = false;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    app.reported_caps = app.caps;
    if let Some(h) = app.health.as_mut() {
        h.tier = "none".into();
        h.rgb_dev = None;
        h.ir_dev = None;
    }
    app.pairs.clear();
    app.pairs_known = true;
    app.fp_present = true;
    app.fp_known = true;
    app.fp.available = true;
    app.fp.method = "auto".into();
    app.fp.enrolled = vec!["right-index-finger".into()];
    app.probes_landed = true;
    app.probes.login_wired = true;
    app.probes.tpm_present = true;
    app.profiles_loaded = false;
    app.profiles.clear();
    app.recompute_visible();
    app.run_checks();

    assert!(
        !app.repair.iter().any(|c| c.label == "Enrollment"),
        "healthy fingerprint-only host must not emit Enrollment Unknown or Warn: {:?}",
        app.repair
            .iter()
            .map(|c| (c.label.clone(), c.sev))
            .collect::<Vec<_>>()
    );
    app.screen = SC_WELCOME;
    assert_eq!(
        app.overview_readiness(),
        views::overview::OverviewReadiness::Ready
    );
    assert_eq!(app.simple_status_title().trim(), "● Ready");
    let text = draw_text_at(&app, 120, 36);
    assert!(
        text.contains("● Ready") && text.contains("Fingerprint unlock is ready"),
        "healthy fingerprint-only host must reach Ready with fingerprint copy:\n{text}"
    );
    assert!(
        !text.contains("Checking your setup") && !text.contains("Face unlock is ready"),
        "healthy fingerprint-only host must not be stuck Checking or say Face unlock:\n{text}"
    );
}

#[test]
fn d4_wallet_pipeline_and_guide_follow_observed_fingerprint_auth_method() {
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.probes_landed = true;
    app.probes.tpm_present = true;
    app.fp_present = true;
    app.fp_known = true;
    app.fp.available = true;
    app.fp.method = "fingerprint".into();
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.recompute_visible();
    app.screen = SC_KEYRING;

    let wide = draw_text_at(&app, 160, 45);
    assert!(
        wide.contains("● Fingerprint Login") && wide.contains("fingerprint login"),
        "fingerprint-only host must describe Fingerprint Login:\n{wide}"
    );
    assert!(
        !wide.contains("IR Face Login") && !wide.contains("At a face login"),
        "fingerprint-only host must not describe IR Face Login:\n{wide}"
    );

    let narrow = draw_text_at(&app, 80, 28);
    assert!(
        narrow.contains("● Fingerprint Login") && !narrow.contains("IR Face Login"),
        "narrow Wallet must also reflect Fingerprint Login:\n{narrow}"
    );
}

#[test]
fn d4_diagnostics_gates_enrollment_warning_on_applicable_face_hardware_and_method() {
    // 1. Fingerprint-only host with no face camera: NO Enrollment Warn / GotoFix::Enroll.
    let mut fp_only = live_test_app();
    fp_only.daemon_up = true;
    fp_only.probes_landed = true;
    fp_only.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    fp_only.reported_caps = fp_only.caps;
    if let Some(h) = fp_only.health.as_mut() {
        h.rgb_dev = None;
        h.ir_dev = None;
    }
    fp_only.pairs.clear();
    fp_only.pairs_known = true;
    fp_only.fp_present = true;
    fp_only.fp_known = true;
    fp_only.fp.available = true;
    fp_only.fp.method = "auto".into();
    fp_only.profiles_loaded = true;
    fp_only.profiles.clear();
    fp_only.run_checks();
    assert!(
        !fp_only.repair.iter().any(|c| {
            c.label == "Enrollment" && matches!(c.fix, Fix::Goto(GotoFix::Enroll))
        }),
        "fingerprint-only host must not emit Enrollment -> Faces warning: {:?}",
        fp_only
            .repair
            .iter()
            .map(|c| (c.label.clone(), c.sev))
            .collect::<Vec<_>>()
    );

    // 2. Dual-hardware host explicitly set to `fingerprint` method: NO Enrollment Warn.
    let mut fp_mode = live_test_app();
    fp_mode.daemon_up = true;
    fp_mode.probes_landed = true;
    fp_mode.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    fp_mode.reported_caps = fp_mode.caps;
    fp_mode.fp_present = true;
    fp_mode.fp_known = true;
    fp_mode.fp.available = true;
    fp_mode.fp.method = "fingerprint".into();
    fp_mode.profiles_loaded = true;
    fp_mode.profiles.clear();
    fp_mode.run_checks();
    assert!(
        !fp_mode.repair.iter().any(|c| {
            c.label == "Enrollment" && matches!(c.fix, Fix::Goto(GotoFix::Enroll))
        }),
        "method=fingerprint host must not emit Enrollment -> Faces warning"
    );

    // 3. Face-capable host with auto method and no profiles: DOES emit Enrollment Warn.
    let mut face_host = live_test_app();
    face_host.daemon_up = true;
    face_host.probes_landed = true;
    face_host.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    face_host.reported_caps = face_host.caps;
    face_host.fp.method = "auto".into();
    face_host.profiles_loaded = true;
    face_host.profiles.clear();
    face_host.run_checks();
    assert!(
        face_host.repair.iter().any(|c| {
            c.label == "Enrollment"
                && c.sev == Sev::Warn
                && matches!(c.fix, Fix::Goto(GotoFix::Enroll))
        }),
        "face-capable unenrolled host must emit Enrollment Warn with GotoFix::Enroll"
    );
}

#[test]
fn d4_faces_uses_recognizer_aware_30_scan_cap_everywhere() {
    let _sock = dead_socket();
    let scan_ids: Vec<String> = (0..35).map(|i| format!("s{i}")).collect();
    let scan_refs: Vec<&str> = scan_ids.iter().map(String::as_str).collect();
    let mut prof = profile("Alice", &scan_refs);
    prof.live_recognizer = Some("litert".into());
    prof.scans_by_recognizer = [("auraface".to_string(), 20), ("litert".to_string(), 15)].into();

    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.profiles_loaded = true;
    app.profiles = vec![prof];
    app.recompute_visible();
    app.screen = SC_PROFILES;

    // 1. 35 total stored scans across two recognizers (only 15 for loaded `litert`) is NOT at cap.
    let wide = draw_text_at(&app, 160, 45);
    assert!(
        !wide.contains("at 30-scan limit") && !wide.contains("35 / 30"),
        "mixed-recognizer profile with 15 active scans must not claim 35/30 or at-limit:\n{wide}"
    );
    assert!(
        wide.contains("15 / 30") && wide.contains("35 total stored"),
        "Inspector must show recognizer-matched 15 / 30 and 35 total stored separately:\n{wide}"
    );

    // Refresh confirmation does not falsely claim at-limit.
    app.on_key(KeyCode::Char('R'));
    let refresh_body = app
        .confirm
        .as_ref()
        .map(|(b, _, _)| b.clone())
        .expect("refresh confirmation");
    assert!(
        !refresh_body.contains("at its 30-scan limit"),
        "refresh confirmation must not claim at 30-scan limit:\n{refresh_body}"
    );
    app.confirm = None;

    // Context menu does not label Add Scans as at-cap.
    app.open_page_context_menu(PageRowHit::FaceRow(0), 20, 10);
    let menu = app.page_context_menu.as_ref().expect("Faces context menu");
    assert!(
        !menu.items.iter().any(|i| i.label.contains("30-scan cap")),
        "context menu must not show (at 30-scan cap) for 15 active scans: {:?}",
        menu.items.iter().map(|i| &i.label).collect::<Vec<_>>()
    );
    app.page_context_menu = None;

    // 2. When the loaded recognizer reaches 30 scans, all four surfaces agree on at-limit.
    app.profiles[0]
        .scans_by_recognizer
        .insert("litert".into(), 30);
    let at_cap_wide = draw_text_at(&app, 160, 45);
    assert!(
        at_cap_wide.contains("at 30-scan limit") && at_cap_wide.contains("30 / 30"),
        "30 active scans must display at-limit and 30 / 30:\n{at_cap_wide}"
    );
    app.on_key(KeyCode::Char('R'));
    let cap_body = app
        .confirm
        .as_ref()
        .map(|(b, _, _)| b.clone())
        .expect("at-cap refresh confirmation");
    assert!(
        cap_body.contains("at the 30-scan limit") && cap_body.contains("30 active; 35 stored total"),
        "30 active scans must note at-limit in refresh confirm:\n{cap_body}"
    );
    app.confirm = None;
    app.open_page_context_menu(PageRowHit::FaceRow(0), 20, 10);
    assert!(
        app.page_context_menu
            .as_ref()
            .unwrap()
            .items
            .iter()
            .any(|i| i.label.contains("30-scan cap")),
        "30 active scans must show (at 30-scan cap) in context menu"
    );
    drain_loads(&mut app);
}

#[test]
fn d4_camera_diag_sheet_requires_affirmative_rate_evidence_for_pass() {
    use irlume_common::{
        CameraDiagnosticsReport, CameraRoleDiagnostic, CameraStreamRateEvidence,
    };

    let mut app = test_app();
    let missing_ev_report = CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: None,
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: None,
            rgb_controls: None,
        },
        skew_us: None,
        capture_strategy: "concurrent".into(),
        illumination: None,
        comparisons: Vec::new(),
    };
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(missing_ev_report));
    let unverified = draw_text_at(&app, 120, 36);
    assert!(
        unverified.contains("unknown (no rate evidence)")
            && unverified.contains("UNKNOWN / UNVERIFIED"),
        "measured role with absent rate evidence must render unknown:\n{unverified}"
    );
    assert!(
        !unverified.contains("PASS (meets floor)") && !unverified.contains("RATE FLOOR PASSED"),
        "measured role without evidence must NEVER render PASS:\n{unverified}"
    );

    // Mixed: RGB passed with affirmative evidence, IR measured with missing evidence -> PARTIAL.
    let partial_report = CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(CameraStreamRateEvidence {
                role: "rgb".into(),
                requested_num: 1,
                requested_den: 30,
                accepted_num: 1,
                accepted_den: 30,
                floor_num: 15,
                floor_den: 1,
                tolerance_percent: 98,
                window_count: 10,
                window_span_us: 333_000,
                delivered_num: 30,
                delivered_den: 1,
                meets_floor: true,
                sequence_gap: 0,
                cumulative_drops: 0,
                clock: "monotonic".into(),
                source: "end_of_frame".into(),
                latest_timestamp_us: 1_000_000,
                stream_epoch: 1,
                fourcc: Some("YUYV".into()),
                width: Some(1280),
                height: Some(720),
                parked_startup_buffers: None,
                startup_ms: Some(100),
                ae_warmup_frames: None,
                ae_warmup_ms: None,
            }),
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: None,
            rgb_controls: None,
        },
        skew_us: None,
        capture_strategy: "concurrent".into(),
        illumination: None,
        comparisons: Vec::new(),
    };
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(partial_report));
    let partial = draw_text_at(&app, 120, 36);
    assert!(
        partial.contains("PARTIAL / DEGRADED")
            && partial.contains("PASS (meets floor)")
            && partial.contains("unknown (no rate evidence)")
            && !partial.contains("RATE FLOOR PASSED"),
        "mixed report with one unverified role must render PARTIAL, not PASSED:\n{partial}"
    );
}

#[test]
fn d4_text_input_typing_at_512_byte_limit_reports_inline_error() {
    use widgets::text_input::{EditOutcome, TextCursor};

    let mut buf = "a".repeat(512);
    let mut cur = TextCursor::end_of(&buf);
    let outcome = cur.handle_key(&mut buf, KeyCode::Char('z'), KeyModifiers::NONE, 512);
    assert_eq!(outcome, EditOutcome::LimitReached);
    assert_eq!(buf.len(), 512);

    let mut app = test_app();
    let max_buf = "a".repeat(512);
    app.input = Some((
        "New name".into(),
        max_buf.clone(),
        Pending::RenameProfile("Alice".into()),
    ));
    app.input_cursor.set(TextCursor::end_of(&max_buf));
    app.error = None;
    app.on_key(KeyCode::Char('x'));
    assert_eq!(app.input.as_ref().unwrap().1.len(), 512);
    assert!(
        app.error
            .as_deref()
            .is_some_and(|e| e.contains("512-byte limit")),
        "typing past 512 bytes must set inline error, got: {:?}",
        app.error
    );
}

#[test]
fn d4_f6_action_focus_clears_on_navigation_and_screen_changing_dispatch() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["s1"])];
    app.recompute_visible();
    app.screen = SC_PROFILES;

    // 1. Focus Delete (`d`) via F6, navigate away, and return: focus must be cleared.
    assert!(
        app.screen_actions().iter().any(|(k, _)| *k == "d"),
        "Delete action on Faces"
    );
    app.on_key(KeyCode::F(6));
    app.action_focus = Some((SC_PROFILES, "d"));
    app.on_key(KeyCode::Char('1'));
    assert_eq!(app.screen, SC_WELCOME);
    assert!(app.action_focus.is_none());
    drain_loads(&mut app);

    app.on_key(KeyCode::Char('2'));
    assert_eq!(app.screen, SC_PROFILES);
    assert!(app.action_focus.is_none());
    drain_loads(&mut app);
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["s1"])];
    app.confirm = None;
    app.on_key(KeyCode::Enter);
    assert!(
        app.confirm.is_none(),
        "stale F6 Delete focus must not survive screen navigation"
    );

    // 2. Activating an F6 action that transitions screens must not restore stale focus.
    app.enter_screen(SC_CAMERAS);
    drain_loads(&mut app);
    assert!(
        app.screen_actions().iter().any(|(k, _)| *k == "o"),
        "Camera Controls action on Cameras"
    );
    app.action_focus = Some((SC_CAMERAS, "o"));
    app.on_key(KeyCode::Enter);
    assert_eq!(app.screen, SC_CAMERA_CONTROLS);
    assert!(
        app.action_focus.is_none(),
        "screen-changing F6 dispatch must not restore action_focus on the destination screen"
    );
    drain_loads(&mut app);
}

#[test]
fn d4_activity_pointer_click_ends_inline_filter_editing() {
    let mut app = live_test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("Daemon", Sev::Ok, Fix::None),
        check_row("Models", Sev::Warn, Fix::None),
    ];

    // Start inline filter editing and type "dae".
    app.on_key(KeyCode::Char('/'));
    for ch in ['d', 'a', 'e'] {
        app.on_key(KeyCode::Char(ch));
    }
    assert!(app.filter_bar_editing());

    let area = Rect::new(0, 0, 120, 36);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    let a_rect = target_rect(&app, |c| matches!(c, Click::Key(KeyCode::Char('A'))))
        .expect("Activity [A] hitbox");
    app.on_click(a_rect.x, a_rect.y, area);
    assert!(!app.filter_bar_editing());
    assert!(app.activity_open);
    assert_eq!(
        app.filter_bar.as_ref().map(|fb| fb.input.value()),
        Some("dae"),
        "clicking [A] must not type 'A' into the inline filter"
    );

    // Re-enter inline filter editing and click [L] to open Activity History.
    app.on_key(KeyCode::Char('/'));
    assert!(app.filter_bar_editing());
    term.draw(|f| app.draw(f)).unwrap();
    let l_rect = target_rect(&app, |c| matches!(c, Click::Key(KeyCode::Char('L'))))
        .expect("Activity [L] hitbox");
    app.on_click(l_rect.x, l_rect.y, area);
    assert!(!app.filter_bar_editing());
    assert!(app.activity_history_open);
    assert_eq!(
        app.filter_bar.as_ref().map(|fb| fb.input.value()),
        Some("dae"),
        "clicking [L] must not type 'L' into the inline filter"
    );
}

#[test]
fn d4_preferences_right_click_works_on_both_lines_of_setting_row() {
    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    let area = Rect::new(0, 0, 140, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();

    let hits = app.setting_row_hits.borrow().clone();
    // Find a key with two registered lines (line 1 = title/control, line 2 = description).
    let (line1, line2, key, row_idx) = hits
        .windows(2)
        .find_map(|w| {
            if w[0].1 == w[1].1 && w[0].2 == w[1].2 && w[1].0.y > w[0].0.y {
                Some((w[0].0, w[1].0, w[0].1, w[0].2))
            } else {
                None
            }
        })
        .expect("Preferences editable row must register both primary and description lines");

    assert_eq!(line2.y, line1.y + 1);
    app.on_right_click(line2.x.saturating_add(2), line2.y, area);
    let menu = app
        .context_menu
        .as_ref()
        .expect("right-clicking line 2 of a Preferences row must open its context menu");
    assert_eq!(menu.key, key);
    assert_eq!(app.settings_sel, row_idx);
}

#[test]
fn d4_paused_logs_drawer_syncs_viewport_on_resize() {
    use sheets::logs_drawer::{LogEntry, LogsDrawer};

    let mut app = test_app();
    let mut drawer = LogsDrawer::from_entries(&[], None);
    for i in 0..30 {
        drawer.push_entry(LogEntry::parse(&format!("irlumed: INFO seq-{i}")));
    }
    drawer.following = false;
    drawer.selected = 22;
    drawer.scroll = 0;
    app.logs_drawer = Some(drawer);

    // First draw at a tall viewport, then shrink to a shorter viewport (20 rows)
    // where list_h is smaller than selected=22 so scroll must advance to keep it visible.
    let _tall = draw_text_at(&app, 120, 36);
    let short = draw_text_at(&app, 90, 20);
    assert!(
        short.contains("seq-22"),
        "paused LogsDrawer must keep selected entry seq-22 visible after shrinking:\n{short}"
    );
    let drawer = app.logs_drawer.as_ref().unwrap();
    let list_h = drawer.list_height.get();
    assert!(list_h > 0 && list_h < 22, "expected shorter list_h, got {list_h}");
    let off = drawer.sync_scroll_for_height(drawer.filtered_indices().len(), list_h);
    assert!(
        drawer.selected >= off && drawer.selected < off + list_h,
        "selected {} must stay inside visible range {}..{}",
        drawer.selected,
        off,
        off + list_h
    );
    assert_eq!(drawer.selected_line(), Some("irlumed: INFO seq-22"));
    // Scrolling down by 1 after resize advances from the synchronized offset, not from 0.
    app.logs_drawer.as_mut().unwrap().scroll_by(1);
    assert_eq!(app.logs_drawer.as_ref().unwrap().scroll, off + 1);
}

#[test]
fn d4_running_auth_test_and_camera_diag_sheets_offer_clickable_cancel() {
    use sheets::auth_test_sheet::{AuthTestSheet, AuthTestState};

    let area = Rect::new(0, 0, 100, 30);

    // 1. Running AuthTestSheet renders clickable [ Cancel ] and cancels on click.
    let mut app = test_app();
    let auth_sheet = AuthTestSheet::from_state(
        "alice",
        AuthTestState::Running {
            started: app.now(),
            guidance: Some(irlume_common::AuthGuidance::HoldStill),
        },
    );
    let auth_cancel = Arc::clone(&auth_sheet.cancel);
    app.auth_test_sheet = Some(auth_sheet);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let auth_text = rendered(&term);
    assert!(
        auth_text.contains("[ Cancel ]"),
        "running AuthTestSheet must render clickable [ Cancel ]:\n{auth_text}"
    );
    // Pick the bottom-most DialogKey(Esc) hitbox (the footer [ Cancel ] button).
    let cancel_rect = app
        .click_targets
        .borrow()
        .iter()
        .filter_map(|(r, c)| matches!(c, Click::DialogKey(KeyCode::Esc)).then_some(*r))
        .max_by_key(|r| r.y)
        .expect("footer [ Cancel ] hitbox on running AuthTestSheet");
    assert!(cancel_rect.y > 5, "expected footer Cancel hitbox, got {cancel_rect:?}");
    app.on_click(cancel_rect.x + 1, cancel_rect.y, area);
    assert!(app.auth_test_sheet.is_none());
    assert!(auth_cancel.load(Ordering::Relaxed));

    // 2. Running CameraDiagSheet renders clickable [ Cancel ] and cancels on click.
    let cam_sheet = CameraDiagSheet::from_running(app.now());
    let cam_cancel = Arc::clone(&cam_sheet.cancel);
    app.camera_diag_sheet = Some(cam_sheet);
    term.draw(|f| app.draw(f)).unwrap();
    let cam_text = rendered(&term);
    assert!(
        cam_text.contains("[ Cancel ]"),
        "running CameraDiagSheet must render clickable [ Cancel ]:\n{cam_text}"
    );
    let cam_cancel_rect = app
        .click_targets
        .borrow()
        .iter()
        .filter_map(|(r, c)| matches!(c, Click::DialogKey(KeyCode::Esc)).then_some(*r))
        .max_by_key(|r| r.y)
        .expect("footer [ Cancel ] hitbox on running CameraDiagSheet");
    assert!(
        cam_cancel_rect.y > 5,
        "expected footer Cancel hitbox, got {cam_cancel_rect:?}"
    );
    app.on_click(cam_cancel_rect.x + 1, cam_cancel_rect.y, area);
    assert!(app.camera_diag_sheet.is_none());
    assert!(cam_cancel.load(Ordering::Relaxed));
}

#[test]
fn d4_split_ratios_keep_wallet_pipeline_and_diagnostics_fix_badge_intact() {
    // 1. Wallet at 160x45 with 45% split stacks pipeline vertically without truncating node 3.
    let mut wallet_app = live_test_app();
    wallet_app.advanced = true;
    wallet_app.daemon_up = true;
    wallet_app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    wallet_app.reported_caps = wallet_app.caps;
    wallet_app.probes_landed = true;
    wallet_app.probes.tpm_present = true;
    wallet_app.keyring_armed = Some(true);
    wallet_app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    wallet_app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    wallet_app.split_ratio_pct = Some(45);
    wallet_app.recompute_visible();
    wallet_app.screen = SC_KEYRING;

    let wallet_text = draw_text_at(&wallet_app, 160, 45);
    assert!(
        wallet_text.contains("● IR Face Login")
            && wallet_text.contains("● TPM 2.0 · Tier 2")
            && wallet_text.contains("● Login Password")
            && wallet_text.contains('▼'),
        "45% split Wallet at 160x45 must stack vertically with all 3 pipeline nodes intact:\n{wallet_text}"
    );

    // 2. Diagnostics at 120x40 with 35% split preserves clickable Fix badge and hitbox.
    let mut diag_app = live_test_app();
    diag_app.advanced = true;
    diag_app.daemon_up = false;
    diag_app.probes_landed = true;
    diag_app.split_ratio_pct = Some(35);
    diag_app.recompute_visible();
    diag_app.screen = SC_REPAIR;
    diag_app.repair = vec![check_row(
        "Daemon (irlumed)",
        Sev::Fail,
        Fix::Root(RootFix::RestartDaemon),
    )];
    diag_app.repair_sel = 0;

    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| diag_app.draw(f)).unwrap();
    let diag_text = rendered(&term);
    assert!(
        diag_text.contains("[ Fix (sudo) ]") || diag_text.contains("[ Fix ]"),
        "35% split Diagnostics at 120x40 must keep Fix badge unclipped:\n{diag_text}"
    );
    let fix_rect = target_rect(&diag_app, |c| matches!(c, Click::FixCheck(0)))
        .expect("35% split Diagnostics must register Click::FixCheck(0) hitbox");
    assert!(
        fix_rect.right() <= area.right() && fix_rect.bottom() <= area.bottom(),
        "FixCheck hitbox out of bounds: {fix_rect:?}"
    );
    diag_app.on_click(fix_rect.x + 1, fix_rect.y, area);
    assert!(
        matches!(
            diag_app.confirm,
            Some((_, _, ConfirmAct::Sus(Suspend::RestartDaemon)))
        ),
        "clicking FixCheck(0) at 35% split must open RestartDaemon confirmation"
    );
}

#[test]
fn pr4_text_field_click_precision_with_and_without_painted_caret() {
    use super::widgets::text_input::TextCursor;

    // 1. Unit check: start, middle, end, scrolled string, wide char, masked field.
    let mut cur = TextCursor::default();
    cur.click_to_place_with_caret("onnx", false, 0, None, 0);
    assert_eq!(cur.byte_pos("onnx"), 0);
    cur.click_to_place_with_caret("onnx", false, 0, None, 3);
    assert_eq!(
        cur.byte_pos("onnx"),
        3,
        "unpainted caret click at col 3 must place cursor at byte 3"
    );
    cur.click_to_place_with_caret("onnx", false, 0, None, 4);
    assert_eq!(cur.byte_pos("onnx"), 4);

    // Painted caret at col 0 shifts painted cells after it by 1 column.
    cur.click_to_place_with_caret("onnx", false, 0, Some(0), 3);
    assert_eq!(cur.byte_pos("onnx"), 2);

    // Scrolled string without painted caret.
    cur.click_to_place_with_caret("abcdefghij", false, 4, None, 2);
    assert_eq!(cur.byte_pos("abcdefghij"), 6);

    // Wide CJK character ("日" = 2 cols, 3 bytes) without painted caret.
    cur.click_to_place_with_caret("a日b", false, 0, None, 3);
    assert_eq!(cur.byte_pos("a日b"), 4);

    // Masked field without painted caret.
    cur.click_to_place_with_caret("secret", true, 0, None, 4);
    assert_eq!(cur.byte_pos("secret"), 4);

    // 2. End-to-end committed filter bar ("onnx", Home, Enter) click at col 3 -> byte 3 (not 2).
    let _guard = dead_socket();
    let mut app = camera_controls_app();
    app.enter_screen(SC_SETTINGS);
    app.open_filter_bar();
    for ch in "onnx".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    app.on_key(KeyCode::Home);
    app.on_key(KeyCode::Enter);
    assert!(!app.filter_bar_editing());

    let area = Rect::new(0, 0, 100, 30);
    let _ = draw_text_at(&app, area.width, area.height);
    let (rect, origin_x, painted) = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(r, c)| match c {
            Click::TextField {
                kind: TextFieldKind::FilterBar,
                origin_x,
                painted_caret_col,
                ..
            } => Some((*r, *origin_x, *painted_caret_col)),
            _ => None,
        })
        .expect("committed FilterBar must register Click::TextField");
    assert_eq!(painted, None, "committed filter bar paints no caret");
    app.on_click(origin_x + 3, rect.y, area);
    assert!(app.filter_bar_editing());
    assert_eq!(
        app.filter_bar.as_ref().map(|fb| fb.input.cursor_pos()),
        Some(3),
        "clicking cell 3 of committed 'onnx' must place caret at byte 3, not 2"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_logs_drawer_clickable_filter_bar_and_paused_paste_anchor() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    let mut drawer = LogsDrawer::from_entries(
        &[
            "2026-12-30T10:00:00Z host irlumed[1]: INFO alpha first",
            "2026-12-30T10:00:01Z host irlumed[1]: INFO target-keep second",
            "2026-12-30T10:00:02Z host irlumed[1]: INFO target-keep third",
        ],
        None,
    );
    // Pause on entry index 1 ("target-keep second").
    drawer.following = false;
    drawer.selected = 1;
    app.logs_drawer = Some(drawer);

    let area = Rect::new(0, 0, 100, 30);
    // 1. Idle state registers Click::TextField(LogsFilter); click activates filter at byte 0.
    let _ = draw_text_at(&app, area.width, area.height);
    let (idle_rect, idle_ox, idle_painted) = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(r, c)| match c {
            Click::TextField {
                kind: TextFieldKind::LogsFilter,
                origin_x,
                painted_caret_col,
                ..
            } => Some((*r, *origin_x, *painted_caret_col)),
            _ => None,
        })
        .expect("idle Logs drawer filter bar must register Click::TextField");
    assert_eq!(idle_painted, None);
    app.on_click(idle_ox + 4, idle_rect.y, area);
    assert!(app.logs_drawer.as_ref().is_some_and(|d| d.filter_active));
    assert_eq!(
        app.logs_drawer
            .as_ref()
            .map(|d| d.filter_cursor.get().byte_pos(&d.filter_query)),
        Some(0)
    );

    // 2. Bracketed paste routes through apply_filter_change and keeps paused selection anchored!
    app.on_paste("target-keep");
    {
        let d = app.logs_drawer.as_ref().unwrap();
        assert_eq!(d.filter_query, "target-keep");
        assert!(!d.following);
        assert_eq!(
            d.selected_line(),
            Some("2026-12-30T10:00:01Z host irlumed[1]: INFO target-keep second"),
            "paused paste must stay anchored on the same entry"
        );
    }

    // 3. Committed state (Enter) registers Click::TextField without painted caret; clicking col 6 -> byte 6.
    app.on_key(KeyCode::Enter);
    assert!(!app.logs_drawer.as_ref().unwrap().filter_active);
    let _ = draw_text_at(&app, area.width, area.height);
    let (comm_rect, comm_ox, comm_painted) = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(r, c)| match c {
            Click::TextField {
                kind: TextFieldKind::LogsFilter,
                origin_x,
                painted_caret_col,
                ..
            } => Some((*r, *origin_x, *painted_caret_col)),
            _ => None,
        })
        .expect("committed Logs drawer filter bar must register Click::TextField");
    assert_eq!(comm_painted, None);
    app.on_click(comm_ox + 6, comm_rect.y, area);
    assert!(app.logs_drawer.as_ref().unwrap().filter_active);
    assert_eq!(
        app.logs_drawer
            .as_ref()
            .map(|d| d.filter_cursor.get().byte_pos(&d.filter_query)),
        Some(6)
    );
}

#[test]
fn pr4_command_palette_stable_selection_clamp_and_scoped_shortcuts() {
    let _guard = dead_socket();
    let mut app = camera_controls_app();
    app.screen = SC_PROFILES;
    app.toggle_command_palette();

    // 1a. Move to the very last palette entry, then shrink the catalog by dropping camera caps:
    //     stable PaletteAction keeps the surviving entry selected and clamped; 1 Up moves immediately.
    let initial_entries = app.palette_entries("");
    let initial_len = initial_entries.len();
    assert!(initial_len > 20);
    let last_action = initial_entries[initial_len - 1].2;
    for _ in 0..initial_len {
        app.on_key(KeyCode::Down);
    }
    assert_eq!(
        app.palette.as_ref().map(|p| p.selected),
        Some(initial_len - 1)
    );
    app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    let shrunk_entries = app.palette_entries("");
    let shrunk_len = shrunk_entries.len();
    assert!(shrunk_len < initial_len);
    let clamped_sel = app.palette.as_ref().unwrap().selected;
    assert!(
        clamped_sel < shrunk_len,
        "shrinking catalog must clamp stored palette selection immediately"
    );
    assert_eq!(
        shrunk_entries[clamped_sel].2, last_action,
        "surviving selected PaletteAction must remain tracked after catalog shrink"
    );
    // One single Up press moves selection immediately (no 24-press stall).
    app.on_key(KeyCode::Up);
    assert_eq!(
        app.palette.as_ref().unwrap().selected,
        clamped_sel.saturating_sub(1),
        "single Up after catalog shrink must move selection immediately"
    );

    // 1b. Select a camera-only palette entry, then withdraw camera caps -> vanished notice appears.
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.palette = None;
    app.toggle_command_palette();
    let cam_idx = app
        .palette_entries("")
        .iter()
        .position(|(_, _, a)| matches!(a, PaletteAction::InspectV4l2))
        .expect("InspectV4l2 in catalog when cameras present");
    for _ in 0..cam_idx {
        app.on_key(KeyCode::Down);
    }
    app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    assert!(
        app.palette.as_ref().unwrap().vanished_notice.is_some(),
        "vanished camera palette selection must record a notice"
    );

    // 2. Scoped shortcut hints: search "Doctor" from Faces -> preview shows [Diagnostics: d],
    //    list row does NOT show bare "(d)".
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.palette = None;
    app.toggle_command_palette();
    for ch in "Doctor".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let doc_frame = draw_text_at(&app, 100, 30);
    assert!(
        doc_frame.contains("[Diagnostics: d]"),
        "Doctor preview must show scoped [Diagnostics: d]:\n{doc_frame}"
    );
    assert!(
        !doc_frame.contains("(d)"),
        "list row must not render bare '(d)':\n{doc_frame}"
    );

    // Search "Camera Diagnostics" from Faces -> preview shows [Cameras: d].
    app.palette = None;
    app.toggle_command_palette();
    for ch in "Camera Diagnostics".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let cam_diag_frame = draw_text_at(&app, 100, 30);
    assert!(
        cam_diag_frame.contains("[Cameras: d]"),
        "Camera Diagnostics preview must show scoped [Cameras: d]:\n{cam_diag_frame}"
    );

    // In Simple Mode, advanced-only shortcut [Diagnostics: d] is omitted from preview.
    app.advanced = false;
    app.recompute_visible();
    app.palette = None;
    app.toggle_command_palette();
    for ch in "Doctor".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let simple_frame = draw_text_at(&app, 100, 30);
    assert!(
        !simple_frame.contains("[Diagnostics: d]"),
        "Simple Mode must not advertise Advanced-only [Diagnostics: d]:\n{simple_frame}"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_more_actions_dynamic_description_budget_and_scroll_cue() {
    use ratatui::crossterm::event::{KeyCode, KeyModifiers};

    let mut app = test_app();
    app.activity_open = true;
    app.on_key(KeyCode::F(2));
    for ch in "delete all face profiles".chars() {
        app.on_key(KeyCode::Char(ch));
    }

    for (w, h) in [(80u16, 24u16), (90u16, 24u16)] {
        let frame = draw_text_at(&app, w, h);
        let flat = frame
            .replace(['│', '╭', '╮', '╰', '╯', '─'], " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            flat.contains("DESTRUCTIVE: permanently deletes all face profiles")
                && flat.contains("Password remains available"),
            "{w}x{h} F2 with Activity open must show full destructive consequence without mid-sentence clip:\n{frame}"
        );
    }

    // Check every ACTIONS entry at 80x24: either complete or exposes Alt+↓ scroll cue.
    app.more_actions = Some((String::new(), 0));
    let total = actions::ACTIONS.len();
    for idx in 0..total {
        app.more_actions = Some((String::new(), idx));
        app.more_actions_desc_scroll.set(0);
        let frame = draw_text_at(&app, 80, 24);
        if app.more_actions_desc_max.get() > 0 {
            assert!(
                frame.contains("Alt+↓"),
                "overflowing F2 description for action #{idx} must display Alt+↓ continuation cue:\n{frame}"
            );
            app.on_key_event(KeyCode::Down, KeyModifiers::ALT);
            assert_eq!(app.more_actions_desc_scroll.get(), 1);
            app.on_key_event(KeyCode::Up, KeyModifiers::ALT);
            assert_eq!(app.more_actions_desc_scroll.get(), 0);
        }
    }
}

#[test]
fn pr4_sheet_copy_feedback_renders_inline_and_survives_toast_expiry() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use sheets::doctor_sheet::DoctorCheckRow;
    use sheets::support_report_sheet::SupportReportOutcome;

    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&["TERM", "TMUX", "STY"]);
    // Force clipboard unavailable so we test fallback/unavailable inline feedback deterministically.
    std::env::set_var("TERM", "dumb");
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    let t0 = Instant::now();
    let mut app = test_app();
    app.advanced = true;
    app.clock_override = Some(t0);

    // 1. Doctor sheet: copy CLI command -> inline feedback survives past 3.5s toast expiry.
    let rows = vec![DoctorCheckRow::from_report_check(DoctorCheck {
        id: "daemon_service",
        state: DoctorState::Fail,
        detail: Some("irlumed stopped; run `sudo systemctl restart irlumed`".into()),
        reason: None,
    })];
    app.doctor_sheet = Some(DoctorSheet::from_checks("alice", rows));
    app.on_key(KeyCode::Char('y'));
    app.clock_override = Some(t0 + Duration::from_secs(5));
    app.prune_expired_toasts();
    let doc_frame = draw_text_at(&app, 100, 28);
    assert!(
        doc_frame.contains("Clipboard unavailable") && doc_frame.contains("logged to Activity"),
        "DoctorSheet must show inline copy feedback past toast expiry:\n{doc_frame}"
    );
    app.doctor_sheet = None;

    // 2. Support report sheet: copy path -> inline feedback survives past toast expiry.
    app.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
        display_path: "~/irlume-support-test.txt".into(),
        copy_path: Some("/home/alice/irlume-support-test.txt".into()),
        notice: "Support report written to ~/irlume-support-test.txt".into(),
        after_report: String::new(),
        durability_warning: None,
        preview_lines: vec!["platform: arch".into()],
    }));
    app.on_key(KeyCode::Char('y'));
    app.clock_override = Some(t0 + Duration::from_secs(10));
    app.prune_expired_toasts();
    let sr_frame = draw_text_at(&app, 100, 28);
    assert!(
        sr_frame.contains("Clipboard unavailable"),
        "SupportReportSheet must show inline copy feedback past toast expiry:\n{sr_frame}"
    );
    app.support_report_sheet = None;

    // 3. Logs drawer: unavailable clipboard never echoes raw log line; empty selection reports clearly.
    let raw_secret = "SENSITIVE_LOG_PAYLOAD_NEVER_ECHO";
    app.logs_drawer = Some(LogsDrawer::from_entries(
        &[&format!("irlumed[1]: INFO {raw_secret}")],
        None,
    ));
    app.on_key(KeyCode::Char('y'));
    app.clock_override = Some(t0 + Duration::from_secs(15));
    app.prune_expired_toasts();
    let log_frame = draw_text_at(&app, 100, 28);
    assert!(
        log_frame.contains("Clipboard unavailable (OSC 52 unsupported"),
        "LogsDrawer must show inline unavailable feedback:\n{log_frame}"
    );
    assert!(
        !app.activity.iter().any(|(_, m)| m.contains(raw_secret)),
        "LogsDrawer fallback must never leak raw log text into Activity"
    );

    // No-selection feedback when filter hides all entries.
    app.logs_drawer = Some(LogsDrawer::from_entries(&[], None));
    app.on_key(KeyCode::Char('y'));
    let empty_log_frame = draw_text_at(&app, 100, 28);
    assert!(
        empty_log_frame.contains("No log line selected"),
        "LogsDrawer with no selection must show inline no-selection feedback:\n{empty_log_frame}"
    );

    // OSC 52 enabled path shows "Clipboard request sent (log line)" inline.
    std::env::set_var("TERM", "xterm-256color");
    app.logs_drawer = Some(LogsDrawer::from_entries(&["irlumed[1]: INFO hello"], None));
    app.on_key(KeyCode::Char('y'));
    let ok_frame = draw_text_at(&app, 100, 28);
    assert!(
        ok_frame.contains("Clipboard request sent (log line)"),
        "LogsDrawer OSC 52 success must render inline feedback:\n{ok_frame}"
    );
}

#[test]
fn pr4_logs_drawer_journal_priority_and_unit_filtering() {
    use super::sheets::logs_drawer::{LogEntry, LogLevel};

    // 1. PRIORITY="6" (info) containing "refused" stays INF (not misclassified as WRN)
    //    and labels its UTC timestamp explicitly with `Z`.
    let seat_refusal = r#"{"__REALTIME_TIMESTAMP":"1767096000000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"irlumed","_SYSTEMD_UNIT":"irlumed.service","MESSAGE":"seat check refused active session"}"#;
    let parsed = LogEntry::parse_journal_json(seat_refusal).expect("irlumed entry retained");
    assert_eq!(parsed.level, LogLevel::Info);
    assert!(
        parsed.text.starts_with("12:00:00Z irlumed: "),
        "UTC timestamp must carry explicit Z suffix: {}",
        parsed.text
    );

    // 2. PRIORITY="4" (warning) without warning keywords maps to WRN.
    let warn_json = r#"{"__REALTIME_TIMESTAMP":"1767096001000000","PRIORITY":"4","SYSLOG_IDENTIFIER":"pam_irlume","MESSAGE":"device latency elevated"}"#;
    let parsed_warn = LogEntry::parse_journal_json(warn_json).expect("pam_irlume entry retained");
    assert_eq!(parsed_warn.level, LogLevel::Warn);

    // 3. PRIORITY="3" (err) maps to ERR.
    let err_json = r#"{"__REALTIME_TIMESTAMP":"1767096002000000","PRIORITY":"3","_SYSTEMD_UNIT":"irlume-lightdm-refresh.service","MESSAGE":"socket failed"}"#;
    let parsed_err = LogEntry::parse_journal_json(err_json).expect("irlume unit retained");
    assert_eq!(parsed_err.level, LogLevel::Err);

    // 4. Unrelated runuser noise mentioning username "irlume-qa" is filtered out.
    let runuser_noise = r#"{"__REALTIME_TIMESTAMP":"1767096003000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"runuser","_COMM":"runuser","MESSAGE":"pam_unix(runuser:session): session opened for user irlume-qa"}"#;
    assert!(
        LogEntry::parse_journal_json(runuser_noise).is_none(),
        "unrelated runuser lines containing 'irlume' in a username must be filtered out"
    );

    // 5. Legitimate gkr-pam message referencing irlume stays visible.
    let gkr_line = r#"{"__REALTIME_TIMESTAMP":"1767096004000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"gkr-pam","MESSAGE":"irlume unlocked login keyring"}"#;
    assert!(
        LogEntry::parse_journal_json(gkr_line).is_some(),
        "legitimate gkr-pam irlume message must stay visible"
    );

    // 6. ADR-0030 redaction still applies to parsed JSON entries (no score/threshold/similarity).
    let score_json = r#"{"__REALTIME_TIMESTAMP":"1767096005000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"irlumed","MESSAGE":"match score=0.912 threshold=0.650 similarity=0.91"}"#;
    let redacted = LogEntry::parse_journal_json(score_json).expect("irlumed entry retained");
    assert!(
        !redacted.text.contains("0.912") && !redacted.text.contains("0.650"),
        "biometric scores/thresholds must stay redacted: {}",
        redacted.text
    );

    // 7. journalctl_drawer_args() passes `--all` (so >4 KiB MESSAGE fields are
    //    not replaced with null) and uses source-aware unit/identifier selection
    //    without `-g` so unit/helper messages (e.g. `irlume-reconcile.service`,
    //    `irlume-lightdm-*`, `irlume-gkr-unlock`) are never dropped before Rust's
    //    token-aware relevance filter runs (`R2-VM-BACK-001` / `R2-DIAG-BUG-023`).
    let argv = super::sheets::logs_drawer::journalctl_drawer_args();
    assert!(argv.iter().any(|a| a == "--all"), "{argv:?}");
    assert!(
        argv.iter().any(|a| a == "-o") && argv.iter().any(|a| a == "json"),
        "{argv:?}"
    );
    assert!(
        !argv.iter().any(|a| a == "-g"),
        "source-aware journalctl_drawer_args must not apply a global -g message prefilter: {argv:?}"
    );
    assert!(
        argv.iter().any(|a| a == "_SYSTEMD_UNIT=irlumed.service")
            && argv.iter().any(|a| a == "SYSLOG_IDENTIFIER=irlume-gkr-unlock")
            && argv
                .iter()
                .any(|a| a == "_SYSTEMD_UNIT=irlume-reconcile.service"),
        "source-aware journalctl_drawer_args must select known units and helper identifiers: {argv:?}"
    );
    let helper_argv = super::sheets::logs_drawer::journalctl_drawer_args_for(
        super::sheets::logs_drawer::LogSource::Helpers,
    );
    assert!(
        !helper_argv.iter().any(|a| a == "-g")
            && helper_argv
                .iter()
                .any(|a| a == "SYSLOG_IDENTIFIER=irlume-gkr-unlock"),
        "helper source must select local helpers by identifier without -g: {helper_argv:?}"
    );
    let reconcile_msg = r#"{"__REALTIME_TIMESTAMP":"1767096006000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"irlume","_SYSTEMD_UNIT":"irlume-reconcile.service","MESSAGE":"irlume: another irlume PAM operation is in progress"}"#;
    let parsed_reconcile = LogEntry::parse_journal_json(reconcile_msg)
        .expect("irlume-reconcile.service helper message must be retained");
    assert_eq!(parsed_reconcile.level, LogLevel::Info);
    for unit in [
        "irlume-lightdm-prepare.service",
        "irlume-lightdm-refresh.service",
        "irlume-lightdm-refresh.path",
        "irlume-lightdm-refresh.timer",
    ] {
        let systemd_unit_json = format!(
            r#"{{"__REALTIME_TIMESTAMP":"1767096006000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"systemd","UNIT":"{unit}","MESSAGE":"Started {unit}"}}"#
        );
        assert!(
            LogEntry::parse_journal_json(&systemd_unit_json).is_some(),
            "systemd log line for {unit} must be retained"
        );
    }

    // 8. Multi-kilobyte (>4 KiB and >16 KiB) relevant MESSAGE records are
    //    retained, redacted, and truncated at MAX_LOG_LINE_BYTES instead of dropped.
    let raw_cap = super::sheets::logs_drawer::MAX_RAW_JSON_BYTES;
    let mid_padding = "a".repeat(20_000);
    let large_irlume_json = format!(
        r#"{{"__REALTIME_TIMESTAMP":"1767096007000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"irlumed","_SYSTEMD_UNIT":"irlumed.service","MESSAGE":"score=0.987 {mid_padding}"}}"#
    );
    let mut mid_reader = std::io::Cursor::new(format!("{large_irlume_json}\n"));
    let mid_bounded = super::sheets::logs_drawer::read_bounded_line(&mut mid_reader, raw_cap)
        .unwrap()
        .expect("20 KiB line read");
    let parsed_mid = LogEntry::parse_stream_line(mid_bounded.trim_end_matches(['\r', '\n']))
        .expect("20 KiB irlumed JSON record must be retained and truncated");
    assert_eq!(parsed_mid.level, LogLevel::Info);
    assert!(parsed_mid.text.ends_with("… (truncated)"));
    assert!(
        !parsed_mid.text.contains("0.987"),
        "biometric scores in >16 KiB records must stay redacted"
    );

    // 9. Truly huge (>64 KiB) relevant JSON line truncated by read_bounded_line
    //    still retains its bounded MESSAGE prefix and real PRIORITY without
    //    leaking raw JSON metadata (__CURSOR/_MACHINE_ID).
    let huge_padding = "x".repeat(80_000);
    let huge_irlume_json = format!(
        r#"{{"__CURSOR":"s=secretcursor","_MACHINE_ID":"deadbeef12345678","__REALTIME_TIMESTAMP":"1767096008000000","PRIORITY":"4","SYSLOG_IDENTIFIER":"irlumed","_SYSTEMD_UNIT":"irlumed.service","MESSAGE":"score=0.876 huge diagnostic detail {huge_padding}"}}"#
    );
    let mut huge_reader = std::io::Cursor::new(format!("{huge_irlume_json}\n"));
    let huge_bounded = super::sheets::logs_drawer::read_bounded_line(&mut huge_reader, raw_cap)
        .unwrap()
        .expect("80 KiB irlumed bounded read");
    let parsed_huge = LogEntry::parse_stream_line(huge_bounded.trim_end_matches(['\r', '\n']))
        .expect("oversized relevant irlumed JSON line must recover bounded MESSAGE prefix");
    assert_eq!(parsed_huge.level, LogLevel::Warn);
    assert!(parsed_huge.text.contains("huge diagnostic detail"));
    assert!(parsed_huge.text.ends_with("… (truncated)"));
    assert!(!parsed_huge.text.contains("0.876"));
    assert!(!parsed_huge.text.contains("__CURSOR"));
    assert!(!parsed_huge.text.contains("_MACHINE_ID"));

    // 10. Oversized (>64 KiB) unrelated runuser JSON line truncated by
    //     read_bounded_line must still be dropped, never dumped as raw metadata.
    let oversized_noise = format!(
        r#"{{"__CURSOR":"s=secretcursor","_MACHINE_ID":"deadbeef12345678","PRIORITY":"6","SYSLOG_IDENTIFIER":"runuser","MESSAGE":"{huge_padding}"}}"#
    );
    let mut reader = std::io::Cursor::new(format!("{oversized_noise}\n"));
    let bounded = super::sheets::logs_drawer::read_bounded_line(&mut reader, raw_cap)
        .unwrap()
        .expect("bounded line read");
    let parsed_oversized = LogEntry::parse_stream_line(bounded.trim_end_matches(['\r', '\n']));
    assert!(
        parsed_oversized.is_none(),
        "truncated oversized unrelated JSON journal line must be dropped, never dumped as raw metadata: {parsed_oversized:?}"
    );
}

#[test]
fn pr4_review_palette_enter_never_executes_vanished_fallback_and_sheet_clicks_clear_feedback() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use sheets::doctor_sheet::DoctorCheckRow;

    let _guard = dead_socket();
    // 1. Command Palette: if the selected command vanishes before Enter, pressing Enter
    //    must NOT execute the substituted fallback action; it stays open showing the notice
    //    and only a second explicit Enter executes the fallback.
    let mut app = camera_controls_app();
    app.screen = SC_PROFILES;
    app.toggle_command_palette();
    let cam_idx = app
        .palette_entries("")
        .iter()
        .position(|(_, _, a)| matches!(a, PaletteAction::InspectV4l2))
        .expect("InspectV4l2 available when camera present");
    for _ in 0..cam_idx {
        app.on_key(KeyCode::Down);
    }
    // Withdraw camera capabilities (both with and without prior recompute_visible).
    app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    let screen_before = app.screen;
    app.on_key(KeyCode::Enter);
    assert!(
        app.palette.is_some(),
        "first Enter after tracked command vanished must keep palette open instead of running fallback"
    );
    assert_eq!(app.screen, screen_before);
    assert!(app.confirm.is_none());
    assert!(
        app.palette
            .as_ref()
            .and_then(|p| p.vanished_notice.as_ref())
            .is_some(),
        "vanished notice must remain visible after blocked Enter"
    );
    // Second explicit Enter confirms and executes the acknowledged fallback row.
    app.on_key(KeyCode::Enter);
    assert!(
        app.palette.is_none(),
        "second explicit Enter must execute the acknowledged fallback row"
    );
    if app.op.is_some() {
        wait_op_done(&mut app);
    }
    drain_loads(&mut app);
    wait_live_done(&mut app);

    // 2. Pointer clicks on Doctor filter/row and Logs level/row clear stale inline feedback.
    let mut sheet_app = test_app();
    sheet_app.advanced = true;
    let area = Rect::new(0, 0, 100, 28);
    let rows = vec![
        DoctorCheckRow::from_report_check(DoctorCheck {
            id: "daemon_service",
            state: DoctorState::Fail,
            detail: Some("stopped".into()),
            reason: None,
        }),
        DoctorCheckRow::from_report_check(DoctorCheck {
            id: "platform_os",
            state: DoctorState::Pass,
            detail: Some("Arch".into()),
            reason: None,
        }),
    ];
    let mut doc = DoctorSheet::from_checks("alice", rows);
    doc.feedback = Some(("stale copy note".into(), false));
    sheet_app.doctor_sheet = Some(doc);
    let _ = draw_text_at(&sheet_app, area.width, area.height);
    let fail_chip = target_rect(&sheet_app, |c| {
        matches!(
            c,
            Click::DoctorFilter(sheets::doctor_sheet::DoctorFilter::Fail)
        )
    })
    .expect("Doctor Fail filter chip");
    sheet_app.on_click(fail_chip.x + 1, fail_chip.y, area);
    assert!(
        sheet_app.doctor_sheet.as_ref().unwrap().feedback.is_none(),
        "clicking Doctor filter chip must clear stale feedback"
    );
    sheet_app.doctor_sheet.as_mut().unwrap().feedback = Some(("stale copy note".into(), false));
    let _ = draw_text_at(&sheet_app, area.width, area.height);
    let doc_row = target_rect(&sheet_app, |c| matches!(c, Click::DoctorRow(0)))
        .expect("Doctor row 0 hitbox");
    sheet_app.on_click(doc_row.x + 1, doc_row.y, area);
    assert!(
        sheet_app.doctor_sheet.as_ref().unwrap().feedback.is_none(),
        "clicking Doctor row must clear stale feedback"
    );
    sheet_app.doctor_sheet = None;

    let mut drawer = LogsDrawer::from_entries(
        &[
            "irlumed[1]: INFO first",
            "irlumed[1]: WARN second",
        ],
        None,
    );
    drawer.feedback = Some(("stale copy note".into(), false));
    sheet_app.logs_drawer = Some(drawer);
    let _ = draw_text_at(&sheet_app, area.width, area.height);
    let warn_chip = target_rect(&sheet_app, |c| {
        matches!(
            c,
            Click::LogsLevel(sheets::logs_drawer::LogLevelFilter::Warn)
        )
    })
    .expect("Logs WARN level chip");
    sheet_app.on_click(warn_chip.x + 1, warn_chip.y, area);
    assert!(
        sheet_app.logs_drawer.as_ref().unwrap().feedback.is_none(),
        "clicking Logs level chip must clear stale feedback"
    );
    sheet_app.logs_drawer.as_mut().unwrap().feedback = Some(("stale copy note".into(), false));
    let _ = draw_text_at(&sheet_app, area.width, area.height);
    let log_row = target_rect(&sheet_app, |c| matches!(c, Click::LogsRow(0)))
        .expect("Logs row 0 hitbox");
    sheet_app.on_click(log_row.x + 1, log_row.y, area);
    assert!(
        sheet_app.logs_drawer.as_ref().unwrap().feedback.is_none(),
        "clicking Logs row must clear stale feedback"
    );
}

#[test]
fn pr4_sheet_scroll_feedback_palette_notice_row_and_support_poll_clear() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use sheets::doctor_sheet::DoctorCheckRow;
    use sheets::support_report_sheet::SupportReportOutcome;
    use std::sync::mpsc;

    let _guard = dead_socket();
    let area = Rect::new(0, 0, 100, 28);

    // 1. Command Palette vanished_notice gets its own dedicated row in the preview
    //    footer so the notice and the selected item's preview never collide/clip.
    let mut pal_app = camera_controls_app();
    pal_app.screen = SC_PROFILES;
    pal_app.toggle_command_palette();
    let cam_idx = pal_app
        .palette_entries("")
        .iter()
        .position(|(_, _, a)| matches!(a, PaletteAction::InspectV4l2))
        .expect("InspectV4l2 in catalog");
    for _ in 0..cam_idx {
        pal_app.on_key(KeyCode::Down);
    }
    pal_app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    pal_app.reported_caps = pal_app.caps;
    pal_app.recompute_visible();
    pal_app.on_key(KeyCode::Enter);
    let pal_frame = draw_text_at(&pal_app, 100, 30);
    let notice_line = pal_frame
        .lines()
        .find(|l| l.contains("Previous command unavailable; press Enter again to run nearest match."))
        .expect("full vanished_notice must appear on its own dedicated row");
    assert!(
        !notice_line.contains("Open ") && !notice_line.contains("Run "),
        "vanished_notice row must stay separated from item preview text: {notice_line}"
    );
    drain_loads(&mut pal_app);
    wait_live_done(&mut pal_app);

    // 2. SupportReportSheet::poll() clears stale "still generating" feedback on Ready/Failed/Disconnected.
    let mut sr_app = test_app();
    sr_app.advanced = true;
    let (tx, rx) = mpsc::channel();
    sr_app.support_report_sheet = Some(SupportReportSheet::from_in_flight(rx, sr_app.now()));
    sr_app.on_key(KeyCode::Char('y'));
    let gen_frame = draw_text_at(&sr_app, area.width, area.height);
    assert!(
        gen_frame.contains("Report is still generating"),
        "y while generating must show inline generating warning:\n{gen_frame}"
    );
    tx.send(Ok(SupportReportOutcome {
        display_path: "~/irlume-support-ready.txt".into(),
        copy_path: Some("/tmp/irlume-support-ready.txt".into()),
        notice: "Support report written".into(),
        after_report: String::new(),
        durability_warning: None,
        preview_lines: (0..40).map(|i| format!("preview line {i}")).collect(),
    }))
    .unwrap();
    let _ = sr_app.support_report_sheet.as_mut().unwrap().poll();
    assert!(
        sr_app.support_report_sheet.as_ref().unwrap().feedback.is_none(),
        "poll() transitioning Generating -> Ready must clear stale generating feedback"
    );
    let ready_frame = draw_text_at(&sr_app, area.width, area.height);
    assert!(
        !ready_frame.contains("Report is still generating"),
        "stale generating warning must vanish after Ready transition:\n{ready_frame}"
    );
    // Also verify Failed and Disconnected transitions clear stale generating feedback.
    let (tx_err, rx_err) = mpsc::channel();
    let mut err_sheet = SupportReportSheet::from_in_flight(rx_err, sr_app.now());
    err_sheet.feedback = Some(("Report is still generating; wait before copying path".into(), true));
    tx_err.send(Err("disk full".into())).unwrap();
    let _ = err_sheet.poll();
    assert!(
        err_sheet.feedback.is_none(),
        "poll() transitioning Generating -> Failed must clear stale feedback"
    );
    let (tx_drop, rx_drop) = mpsc::channel::<Result<SupportReportOutcome, String>>();
    let mut drop_sheet = SupportReportSheet::from_in_flight(rx_drop, sr_app.now());
    drop_sheet.feedback = Some(("Report is still generating; wait before copying path".into(), true));
    drop(tx_drop);
    let _ = drop_sheet.poll();
    assert!(
        drop_sheet.feedback.is_none(),
        "poll() transitioning Generating -> Disconnected must clear stale feedback"
    );

    // Wheel scroll and scrollbar click/drag clear stale feedback on SupportReportSheet.
    sr_app.support_report_sheet.as_mut().unwrap().feedback = Some(("stale sr".into(), false));
    let sr_rect = sr_app.overlay_rect.get().expect("SupportReportSheet rect");
    sr_app.on_scroll(sr_rect.x + 4, sr_rect.y + 4, area, 1);
    assert!(
        sr_app.support_report_sheet.as_ref().unwrap().feedback.is_none(),
        "wheel scroll on SupportReportSheet must clear stale feedback"
    );
    sr_app.support_report_sheet.as_mut().unwrap().feedback = Some(("stale sr click".into(), false));
    let _ = draw_text_at(&sr_app, area.width, area.height);
    let sr_sb = target_rect(&sr_app, |c| {
        matches!(c, Click::ScrollSupportReportSheet(p) if p > 0)
    })
    .expect("SupportReportSheet scrollbar hitbox");
    sr_app.on_click(sr_sb.x, sr_sb.y, area);
    assert!(
        sr_app.support_report_sheet.as_ref().unwrap().feedback.is_none(),
        "Click::ScrollSupportReportSheet must clear stale feedback"
    );
    sr_app.support_report_sheet.as_mut().unwrap().feedback = Some(("stale sr drag".into(), false));
    let _ = draw_text_at(&sr_app, area.width, area.height);
    let sr_drag_track = sr_app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(_, t)| match *t {
            DragTarget::ModalScrollbar {
                kind: ScrollbarKind::SupportReportSheet,
                track,
                ..
            } => Some(track),
            _ => None,
        })
        .expect("SupportReportSheet scrollbar drag track");
    let sr_end_y = sr_drag_track.bottom().saturating_sub(1);
    sr_app.on_mouse_down(sr_drag_track.x, sr_drag_track.y, area);
    sr_app.on_mouse_drag(sr_drag_track.x, sr_end_y, area);
    sr_app.on_mouse_up(sr_drag_track.x, sr_end_y, area);
    assert!(
        sr_app.support_report_sheet.as_ref().unwrap().feedback.is_none(),
        "dragging SupportReportSheet scrollbar must clear stale feedback"
    );
    sr_app.support_report_sheet = None;

    // 3. Wheel scroll and scrollbar drag clear stale feedback on DoctorSheet & DoctorDetail.
    let doc_rows: Vec<DoctorCheckRow> = (0..30)
        .map(|i| {
            DoctorCheckRow::from_report_check(DoctorCheck {
                id: "daemon_service",
                state: DoctorState::Fail,
                detail: Some(format!(
                    "row {i}: long detail line repeated to force detail pane overflow {}",
                    "extra detail text ".repeat(30)
                )),
                reason: None,
            })
        })
        .collect();
    let mut doc = DoctorSheet::from_checks("alice", doc_rows);
    doc.feedback = Some(("stale doc wheel".into(), false));
    sr_app.doctor_sheet = Some(doc);
    let _ = draw_text_at(&sr_app, area.width, area.height);
    let doc_rect = sr_app.overlay_rect.get().expect("DoctorSheet rect");
    sr_app.on_scroll(doc_rect.x + 2, doc_rect.y + 4, area, 1);
    assert!(
        sr_app.doctor_sheet.as_ref().unwrap().feedback.is_none(),
        "wheel scroll on DoctorSheet list must clear stale feedback"
    );
    sr_app.doctor_sheet.as_mut().unwrap().feedback = Some(("stale doc drag".into(), false));
    let _ = draw_text_at(&sr_app, area.width, area.height);
    let doc_track = sr_app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(_, t)| match *t {
            DragTarget::ModalScrollbar {
                kind: ScrollbarKind::DoctorSheet,
                track,
                ..
            } => Some(track),
            _ => None,
        })
        .expect("DoctorSheet scrollbar track");
    let doc_end_y = doc_track.bottom().saturating_sub(1);
    sr_app.on_mouse_down(doc_track.x, doc_track.y, area);
    sr_app.on_mouse_drag(doc_track.x, doc_end_y, area);
    sr_app.on_mouse_up(doc_track.x, doc_end_y, area);
    assert!(
        sr_app.doctor_sheet.as_ref().unwrap().feedback.is_none(),
        "dragging DoctorSheet scrollbar must clear stale feedback"
    );
    // DoctorDetail wheel scroll and scrollbar drag also clear stale feedback.
    let detail_rect = sr_app.doctor_sheet.as_ref().unwrap().detail_rect.get();
    if sr_app.doctor_sheet.as_ref().unwrap().detail_max_scroll.get() > 0 {
        sr_app.doctor_sheet.as_mut().unwrap().feedback = Some(("stale detail wheel".into(), false));
        sr_app.on_scroll(detail_rect.x + 1, detail_rect.y + 1, area, 1);
        assert!(
            sr_app.doctor_sheet.as_ref().unwrap().feedback.is_none(),
            "wheel scroll on DoctorDetail must clear stale feedback"
        );
        sr_app.doctor_sheet.as_mut().unwrap().feedback = Some(("stale detail drag".into(), false));
        let _ = draw_text_at(&sr_app, area.width, area.height);
        let detail_track = sr_app.drag_regions.borrow().iter().find_map(|(_, t)| match *t {
            DragTarget::ModalScrollbar {
                kind: ScrollbarKind::DoctorDetail,
                track,
                ..
            } => Some(track),
            _ => None,
        });
        if let Some(detail_track) = detail_track {
            let det_end_y = detail_track.bottom().saturating_sub(1);
            sr_app.on_mouse_down(detail_track.x, detail_track.y, area);
            sr_app.on_mouse_drag(detail_track.x, det_end_y, area);
            sr_app.on_mouse_up(detail_track.x, det_end_y, area);
            assert!(
                sr_app.doctor_sheet.as_ref().unwrap().feedback.is_none(),
                "dragging DoctorDetail scrollbar must clear stale feedback"
            );
        }
    }
    sr_app.doctor_sheet = None;

    // 4. Wheel scroll and scrollbar drag clear stale feedback on LogsDrawer.
    let log_lines: Vec<String> = (0..40)
        .map(|i| format!("irlumed[1]: INFO entry #{i}"))
        .collect();
    let log_refs: Vec<&str> = log_lines.iter().map(String::as_str).collect();
    let mut drawer = LogsDrawer::from_entries(&log_refs, None);
    drawer.feedback = Some(("stale log wheel".into(), false));
    sr_app.logs_drawer = Some(drawer);
    let _ = draw_text_at(&sr_app, area.width, area.height);
    let log_rect = sr_app.overlay_rect.get().expect("LogsDrawer rect");
    sr_app.on_scroll(log_rect.x + 4, log_rect.y + 4, area, -1);
    assert!(
        sr_app.logs_drawer.as_ref().unwrap().feedback.is_none(),
        "wheel scroll on LogsDrawer must clear stale feedback"
    );
    sr_app.logs_drawer.as_mut().unwrap().feedback = Some(("stale log drag".into(), false));
    let _ = draw_text_at(&sr_app, area.width, area.height);
    let log_track = sr_app
        .drag_regions
        .borrow()
        .iter()
        .find_map(|(_, t)| match *t {
            DragTarget::ModalScrollbar {
                kind: ScrollbarKind::LogsDrawer,
                track,
                ..
            } => Some(track),
            _ => None,
        })
        .expect("LogsDrawer scrollbar track");
    let log_end_y = log_track.bottom().saturating_sub(1);
    sr_app.on_mouse_down(log_track.x, log_track.y, area);
    sr_app.on_mouse_drag(log_track.x, log_end_y, area);
    sr_app.on_mouse_up(log_track.x, log_end_y, area);
    assert!(
        sr_app.logs_drawer.as_ref().unwrap().feedback.is_none(),
        "dragging LogsDrawer scrollbar must clear stale feedback"
    );
}

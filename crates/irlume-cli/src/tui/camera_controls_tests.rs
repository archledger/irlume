// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Unit tests for PR B: TUI Camera Controls,
// upgraded Settings, Inspector + V4L2 inspect, Command Palette, Context Menu,
// safety modals, responsive layouts, WCAG AA contrast, and NO_COLOR=1 safety.

fn synthetic_settings_snapshot() -> irlume_common::SettingsSnapshot {
    use irlume_common::settings::{
        SettingKey, SettingObservation, SettingSource, SettingsFileState, SettingsSnapshot,
        ALL_SETTINGS,
    };
    let settings = ALL_SETTINGS
        .iter()
        .map(|def| {
            let mut obs = SettingObservation {
                key: def.key.as_str().to_owned(),
                section: def.section(),
                category: def.category,
                value_kind: def.value_kind.wire_kind(),
                apply_mode: def.apply_mode,
                safety: def.safety,
                env_var: def.env_var.map(str::to_owned),
                source: SettingSource::Default,
                effective_value: def.default_value.map(str::to_owned),
                default_value: def.default_value.map(str::to_owned),
                file_value: None,
                file_invalid: false,
                active_env_var: None,
                env_overridden: false,
                fail_closed: false,
            };
            if def.key == SettingKey::RgbBlc {
                obs.source = SettingSource::File;
                obs.file_value = Some("1".into());
                obs.effective_value = Some("1".into());
            }
            obs
        })
        .collect();
    SettingsSnapshot {
        schema_version: 1,
        file_state: SettingsFileState::Readable,
        settings,
    }
}

fn camera_controls_app() -> App {
    let mut app = test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.screen = SC_CAMERA_CONTROLS;
    app.settings_snapshot = Some(synthetic_settings_snapshot());
    app.settings_origin = Some(irlume_common::client::SettingsOrigin::Daemon);
    app.preferences = Some(preference_fixture(false));
    app.mark_fixture_observations_fresh(app.now());
    app
}

#[test]
fn camera_controls_renders_all_registry_keys_future_keys_and_navigation() {
    use irlume_common::settings::{
        SettingApplyMode, SettingCategory, SettingObservation, SettingSafety, SettingSection,
        SettingSource, SettingValueKindWire, ALL_SETTINGS,
    };
    let _sock = dead_socket();
    let mut app = camera_controls_app();
    inert_workers(&mut app);

    // Every SettingSection::Camera key from ALL_SETTINGS is included dynamically.
    let expected_camera_keys: Vec<_> = ALL_SETTINGS
        .iter()
        .filter(|d| d.section() == SettingSection::Camera)
        .map(|d| d.key)
        .collect();
    assert_eq!(app.camera_control_keys(), expected_camera_keys);
    assert_eq!(expected_camera_keys.len(), 16);

    // Forward-compatibility: a future key sent by a newer daemon appears automatically.
    let mut snap = synthetic_settings_snapshot();
    snap.settings.push(SettingObservation {
        key: "future_ir_tuning".into(),
        section: SettingSection::Camera,
        category: SettingCategory::CameraIr,
        value_kind: SettingValueKindWire::Bool,
        apply_mode: SettingApplyMode::Live,
        safety: SettingSafety::Standard,
        env_var: Some("IRLUME_FUTURE_IR_TUNING".into()),
        source: SettingSource::File,
        effective_value: Some("1".into()),
        default_value: Some("0".into()),
        file_value: Some("1".into()),
        file_invalid: false,
        active_env_var: None,
        env_overridden: false,
        fail_closed: false,
    });
    app.settings_snapshot = Some(snap);
    assert_eq!(app.extra_camera_observations().len(), 1);
    app.cam_ctrl_tab = CameraControlsTab::IrWashout;
    let text = draw_text_at(&app, 140, 38);
    assert!(text.contains("IR Proactive Round-1 ROI"), "{text}");
    assert!(text.contains("future_ir_tuning"), "{text}");

    // Sidebar lists `0 Camera Controls` alongside `8 Preferences` in Advanced mode,
    // hidden in Simple mode.
    app.cam_ctrl_tab = CameraControlsTab::All;
    let wide_text = draw_text_at(&app, 140, 38);
    assert!(wide_text.contains("0 Camera Controls"), "{wide_text}");
    assert!(wide_text.contains("8 Preferences"), "{wide_text}");

    // Digit `0` jumps to Camera Controls without disturbing 1..=9.
    app.screen = SC_WELCOME;
    app.on_key(KeyCode::Char('0'));
    assert_eq!(app.screen, SC_CAMERA_CONTROLS);
    app.on_key(KeyCode::Char('8'));
    assert_eq!(app.screen, SC_SETTINGS);
    app.on_key(KeyCode::Char('7'));
    assert_eq!(app.screen, SC_CAMERAS);

    // Cameras quick-jump `[o]` opens Camera Controls while `[c]` still inspects qualification.
    app.on_key(KeyCode::Char('c'));
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::CameraQualification))
    ));
    app.confirm = None;
    app.on_key(KeyCode::Char('o'));
    assert_eq!(app.screen, SC_CAMERA_CONTROLS);

    // Simple Mode hides Camera Controls and returns to Overview cleanly.
    app.set_advanced(false, false);
    assert!(!app.visible.contains(&SC_CAMERA_CONTROLS));
    assert_eq!(app.screen, SC_WELCOME);
}

#[test]
fn camera_controls_subtabs_filter_by_keyboard_and_mouse() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    assert_eq!(app.cam_ctrl_tab, CameraControlsTab::All);
    assert_eq!(app.camera_control_keys().len(), 16);

    // Keyboard `[f]` cycles All -> RGB Lighting -> IR & Washout -> Hardware Policy -> All.
    app.on_key(KeyCode::Char('f'));
    assert_eq!(app.cam_ctrl_tab, CameraControlsTab::RgbLighting);
    assert_eq!(app.camera_control_keys().len(), 9);

    app.on_key(KeyCode::Char('f'));
    assert_eq!(app.cam_ctrl_tab, CameraControlsTab::IrWashout);
    assert_eq!(app.camera_control_keys().len(), 4);

    app.on_key(KeyCode::Char('f'));
    assert_eq!(app.cam_ctrl_tab, CameraControlsTab::HardwarePolicy);
    assert_eq!(app.camera_control_keys().len(), 3);

    app.on_key(KeyCode::Char('f'));
    assert_eq!(app.cam_ctrl_tab, CameraControlsTab::All);

    // Mouse click directly on sub-tab hitbox switches category.
    let area = Rect::new(0, 0, 140, 38);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let ir_tab = target_rect(&app, |c| {
        matches!(c, Click::CameraTab(CameraControlsTab::IrWashout))
    })
    .expect("IR & Washout sub-tab hitbox");
    app.on_click(ir_tab.x, ir_tab.y, area);
    assert_eq!(app.cam_ctrl_tab, CameraControlsTab::IrWashout);
}

#[test]
fn camera_controls_toggle_and_segmented_interactions_respect_enter_non_mutation() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::SettingKey;
    let mut app = camera_controls_app();

    // ADR-0030 §1.1: Enter never mutates or opens confirmation on Camera Controls or Settings.
    app.on_key(KeyCode::Enter);
    assert!(app.confirm.is_none() && app.suspend.is_none() && app.op.is_none());
    app.screen = SC_SETTINGS;
    app.on_key(KeyCode::Enter);
    assert!(app.confirm.is_none() && app.suspend.is_none() && app.op.is_none());
    app.screen = SC_CAMERA_CONTROLS;

    // Space toggles the selected bool setting (`rgb_blc` is ON -> proposes "0").
    app.on_key(KeyCode::Char(' '));
    assert!(matches!(
        &app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::RgbBlc, value, needs_yes: false })))
            if value == "0"
    ));
    app.confirm = None;

    // Direct mouse click on toggle pill (`[ ● ON ]`) opens confirm for `rgb_blc`.
    let area = Rect::new(0, 0, 140, 38);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let toggle_rect = target_rect(&app, |c| {
        matches!(c, Click::SettingToggle(SettingKey::RgbBlc))
    })
    .expect("rgb_blc toggle hitbox");
    app.on_click(toggle_rect.x, toggle_rect.y, area);
    assert!(matches!(
        &app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::RgbBlc, value, .. })))
            if value == "0"
    ));
    app.confirm = None;

    // Direct click on segmented control option (`zero` on `rgb_blc_policy`).
    let zero_rect = target_rect(&app, |c| {
        matches!(c, Click::SettingSet(SettingKey::RgbBlcPolicy, "zero"))
    })
    .expect("rgb_blc_policy zero segment hitbox");
    app.on_click(zero_rect.x, zero_rect.y, area);
    assert!(matches!(
        &app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::RgbBlcPolicy, value, needs_yes: false })))
            if value == "zero"
    ));
    app.confirm = None;

    // Verify `[ Auto | Boost | Keep | Zero ]` renders and Space cycles through all 4 variants.
    let rendered_cc = rendered(&term);
    assert!(
        rendered_cc.contains("[ Auto | Boost | Keep | Zero ]"),
        "Camera Controls must render segmented rgb_blc_policy control:\n{rendered_cc}"
    );
    app.cam_ctrl_sel = 1; // rgb_blc_policy
    for (current, expected_next) in [
        ("auto", "boost"),
        ("boost", "keep"),
        ("keep", "zero"),
        ("zero", "auto"),
    ] {
        if let Some(snap) = app.settings_snapshot.as_mut() {
            if let Some(obs) = snap.settings.iter_mut().find(|o| o.key == "rgb_blc_policy") {
                obs.effective_value = Some(current.to_owned());
            }
        }
        assert_eq!(
            app.setting_next_value(SettingKey::RgbBlcPolicy).as_deref(),
            Some(expected_next),
            "rgb_blc_policy cycle from {current}"
        );
        app.confirm = None;
        app.on_key(KeyCode::Char(' '));
        assert!(
            matches!(
                &app.confirm,
                Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::RgbBlcPolicy, value, needs_yes: false })))
                    if value == expected_next
            ),
            "Space on rgb_blc_policy={current} must propose {expected_next}"
        );
    }
    app.confirm = None;
    if let Some(snap) = app.settings_snapshot.as_mut() {
        if let Some(obs) = snap.settings.iter_mut().find(|o| o.key == "rgb_blc_policy") {
            obs.effective_value = Some("auto".to_owned());
        }
    }
    app.cam_ctrl_sel = 0;

    // Direct click on segmented control option (`Ignore` on `profile_rgb_format`).
    let ignore_rect = target_rect(&app, |c| {
        matches!(c, Click::SettingSet(SettingKey::ProfileRgbFormat, "ignore"))
    })
    .expect("profile_rgb_format Ignore segment hitbox");
    app.on_click(ignore_rect.x, ignore_rect.y, area);
    assert!(matches!(
        &app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::ProfileRgbFormat, value, needs_yes: false })))
            if value == "ignore"
    ));
    app.confirm = None;

    // Direct click and Space cycle on segmented control (`[ Auto | Ignore ]` on `profile_rgb_blc`).
    let blc_ignore_rect = target_rect(&app, |c| {
        matches!(c, Click::SettingSet(SettingKey::ProfileRgbBlc, "ignore"))
    })
    .expect("profile_rgb_blc Ignore segment hitbox");
    app.on_click(blc_ignore_rect.x, blc_ignore_rect.y, area);
    assert!(matches!(
        &app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::ProfileRgbBlc, value, needs_yes: false })))
            if value == "ignore"
    ));
    app.confirm = None;
    app.cam_ctrl_sel = 8; // profile_rgb_blc
    for (current, expected_next) in [("auto", "ignore"), ("ignore", "auto")] {
        if let Some(snap) = app.settings_snapshot.as_mut() {
            if let Some(obs) = snap
                .settings
                .iter_mut()
                .find(|o| o.key == "profile_rgb_blc")
            {
                obs.effective_value = Some(current.to_owned());
            }
        }
        assert_eq!(
            app.setting_next_value(SettingKey::ProfileRgbBlc).as_deref(),
            Some(expected_next),
            "profile_rgb_blc cycle from {current}"
        );
        app.confirm = None;
        app.on_key(KeyCode::Char(' '));
        assert!(
            matches!(
                &app.confirm,
                Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::ProfileRgbBlc, value, needs_yes: false })))
                    if value == expected_next
            ),
            "Space on profile_rgb_blc={current} must propose {expected_next}"
        );
    }
    app.confirm = None;
    if let Some(snap) = app.settings_snapshot.as_mut() {
        if let Some(obs) = snap
            .settings
            .iter_mut()
            .find(|o| o.key == "profile_rgb_blc")
        {
            obs.effective_value = Some("auto".to_owned());
        }
    }
    app.cam_ctrl_sel = 0;

    // Switch to Hardware Policy tab and click `RGB-first` (`sequential`) segment on `parallel_stream_start`.
    app.cam_ctrl_tab = CameraControlsTab::HardwarePolicy;
    term.draw(|f| app.draw(f)).unwrap();
    let seq_rect = target_rect(&app, |c| {
        matches!(
            c,
            Click::SettingSet(SettingKey::ParallelStreamStart, "sequential")
        )
    })
    .expect("parallel_stream_start RGB-first segment hitbox");
    app.on_click(seq_rect.x, seq_rect.y, area);
    assert!(matches!(
        &app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::ParallelStreamStart, value, needs_yes: false })))
            if value == "sequential"
    ));
}

#[test]
fn security_and_reset_modals_show_exact_yes_commands_and_delegate_to_config_cli() {
    use irlume_common::settings::{SettingKey, SettingSection};
    use std::os::unix::process::ExitStatusExt as _;
    let _sock = dead_socket();
    let mut app = camera_controls_app();
    inert_workers(&mut app);

    // Security confirmation modal for `ignore_lid_state=1` shows `--yes` command & warning.
    app.request_setting_set(SettingKey::IgnoreLidState, "1");
    let (body, _, _) = app.confirm.as_ref().expect("security confirm modal");
    assert!(
        body.contains("sudo irlume config set ignore_lid_state 1 --yes"),
        "{body}"
    );
    assert!(body.contains("LidClosed"), "{body}");

    // Render modal and confirm it clamps strictly above Session activity.
    let area = Rect::new(0, 0, 100, 26);
    let [_, _, _, activity_area, _] = app.frame_rows(area);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let modal_rect = app.overlay_rect.get().expect("modal rect");
    assert!(
        modal_rect.bottom() < activity_area.y,
        "security confirm modal {modal_rect:?} must stay above activity {activity_area:?}"
    );

    // Confirming delegates strictly to `sudo irlume config set ... --yes` and sets restart_needed.
    let recorded = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
    let recorded_clone = recorded.clone();
    app.mock_sudo_status = Some(Box::new(move |cmd| {
        let mut argv = vec![cmd.get_program().to_string_lossy().into_owned()];
        argv.extend(cmd.get_args().map(|a| a.to_string_lossy().into_owned()));
        recorded_clone.lock().unwrap().push(argv);
        Ok(std::process::ExitStatus::from_raw(0))
    }));
    app.on_key(KeyCode::Char('y'));
    let sus = app.suspend.take().expect("ConfigSet suspended action");
    assert!(!app.restart_needed);
    app.run_suspended_action(sus);
    assert!(
        !app.restart_needed,
        "mutating live ignore_lid_state key must not raise session-local restart_needed"
    );
    {
        let calls = recorded.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let joined = calls[0].join(" ");
        assert!(
            joined.contains("config set ignore_lid_state 1 --yes"),
            "unexpected sudo argv: {joined}"
        );
    }

    // Reset defaults modal `[R]` shows exact `sudo irlume config reset --section camera --yes`.
    app.on_key(KeyCode::Char('R'));
    let (reset_body, _, _) = app.confirm.as_ref().expect("reset confirm modal");
    assert!(
        reset_body.contains("sudo irlume config reset --section camera --yes"),
        "{reset_body}"
    );
    app.on_key(KeyCode::Char('y'));
    let reset_sus = app.suspend.take().expect("ConfigReset suspended action");
    app.run_suspended_action(reset_sus);
    {
        let calls = recorded.lock().unwrap();
        let joined = calls[1].join(" ");
        assert!(
            joined.contains("config reset --section camera --yes"),
            "unexpected reset argv: {joined}"
        );
    }

    // Settings screen `[R]` targets `--section settings`.
    app.screen = SC_SETTINGS;
    app.on_key(KeyCode::Char('R'));
    assert!(matches!(
        app.confirm,
        Some((
            _,
            _,
            ConfirmAct::Sus(Suspend::ConfigReset {
                target: ConfigResetTarget::Section(SettingSection::Settings),
                needs_yes: true
            })
        ))
    ));
}

#[test]
fn nixos_readonly_symlink_banner_blocks_mutations_with_warning_toast() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.settings_read_only = Some(
        "refusing: /etc/irlume/settings.conf is a declaratively managed symlink (NixOS)".to_owned(),
    );

    // Banner visible on Camera Controls and Settings, citing the real NixOS option.
    let cam_text = draw_text_at(&app, 140, 38);
    assert!(
        cam_text.contains("environment.etc.\"irlume/settings.conf\""),
        "{cam_text}"
    );
    assert!(!cam_text.contains("services.irlume.settings"), "{cam_text}");
    app.screen = SC_SETTINGS;
    let set_text = draw_text_at(&app, 140, 38);
    assert!(
        set_text.contains("environment.etc.\"irlume/settings.conf\""),
        "{set_text}"
    );
    assert!(!set_text.contains("services.irlume.settings"), "{set_text}");
    app.screen = SC_CAMERA_CONTROLS;

    // Attempting Space toggle or R reset is blocked with a warning toast and no confirm modal.
    app.on_key(KeyCode::Char(' '));
    assert!(app.confirm.is_none() && app.suspend.is_none());
    let toast = app.toasts.back().expect("warning toast");
    assert_eq!(toast.kind, ToastKind::Warn);
    assert!(toast.message.contains("NixOS"), "{}", toast.message);

    app.on_key(KeyCode::Char('R'));
    assert!(app.confirm.is_none() && app.suspend.is_none());
}

#[test]
fn env_override_locks_local_mutations_and_guides_daemon_dropin_overrides() {
    use irlume_common::settings::{SettingKey, SettingSource};
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let blc_guard = EnvRestoreGuard::capture(&["IRLUME_RGB_BLC"]);
    std::env::set_var("IRLUME_RGB_BLC", "0");

    let mut app = camera_controls_app();
    if let Some(snap) = app.settings_snapshot.as_mut() {
        if let Some(obs) = snap.settings.iter_mut().find(|s| s.key == "rgb_blc") {
            obs.source = SettingSource::EnvOverride;
            obs.env_overridden = true;
            obs.active_env_var = Some("IRLUME_RGB_BLC".into());
            obs.effective_value = Some("0".into());
        }
    }
    let text = draw_text_at(&app, 140, 38);
    assert!(text.contains("▲ env override"), "{text}");
    assert!(text.contains("LOCAL LOCKED"), "{text}");

    // Local env override blocks mutation cleanly with warning toast naming the var.
    app.on_key(KeyCode::Char(' '));
    assert!(app.confirm.is_none() && app.suspend.is_none());
    let toast = app.toasts.back().expect("env lock toast");
    assert_eq!(toast.kind, ToastKind::Warn);
    assert!(
        toast.message.contains("IRLUME_RGB_BLC"),
        "{}",
        toast.message
    );

    drop(blc_guard);
    let _blc_cleared = EnvRestoreGuard::capture(&["IRLUME_RGB_BLC"]);
    std::env::remove_var("IRLUME_RGB_BLC");

    // Daemon-only systemd drop-in override (no local env var): Inspector labels
    // DAEMON DROP-IN and confirmation modal includes systemctl edit + restart guidance.
    let dropin_text = draw_text_at(&app, 140, 38);
    assert!(dropin_text.contains("DAEMON DROP-IN"), "{dropin_text}");
    app.request_setting_set(SettingKey::RgbBlc, "1");
    let (body, _, _) = app.confirm.as_ref().expect("confirm with drop-in note");
    assert!(
        body.contains("sudo systemctl edit irlumed")
            && body.contains("sudo systemctl restart irlumed"),
        "{body}"
    );
}

#[test]
fn restart_banner_appears_for_restart_keys_and_clears_after_restart_daemon() {
    use irlume_common::settings::SettingKey;
    use std::os::unix::process::ExitStatusExt as _;
    let _sock = dead_socket();
    let mut app = camera_controls_app();
    inert_workers(&mut app);
    app.mock_sudo_status = Some(Box::new(|_| Ok(std::process::ExitStatus::from_raw(0))));

    // Mutating a Live setting keeps restart_needed == false.
    app.run_suspended_action(Suspend::ConfigSet {
        key: SettingKey::RgbBlc,
        value: "0".into(),
        needs_yes: false,
    });
    assert!(!app.restart_needed);

    // Mutating a RestartRequired setting (`model_cache`) raises restart_needed and shows banner.
    app.run_suspended_action(Suspend::ConfigSet {
        key: SettingKey::ModelCache,
        value: "0".into(),
        needs_yes: false,
    });
    assert!(app.restart_needed);

    let area = Rect::new(0, 0, 140, 38);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(text.contains("Restart irlumed"), "{text}");

    // Clicking `[x] Restart irlumed` opens the RestartDaemonOnly confirmation modal.
    let btn = target_rect(&app, |c| matches!(c, Click::RestartDaemonBanner))
        .expect("Restart irlumed banner button");
    app.on_click(btn.x, btn.y, area);
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::RestartDaemonOnly)))
    ));
    app.on_key(KeyCode::Char('y'));
    let sus = app.suspend.take().expect("RestartDaemonOnly suspend");

    // Failed restart must keep restart_needed raised.
    let captured_args: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let cap_fail = std::sync::Arc::clone(&captured_args);
    app.mock_sudo_status = Some(Box::new(move |cmd| {
        let mut args = vec![cmd.get_program().to_string_lossy().into_owned()];
        args.extend(cmd.get_args().map(|a| a.to_string_lossy().into_owned()));
        *cap_fail.lock().unwrap() = args;
        Ok(std::process::ExitStatus::from_raw(1 << 8))
    }));
    app.run_suspended_action(sus.clone());
    assert!(
        app.restart_needed,
        "failed RestartDaemonOnly must keep restart_needed raised"
    );
    let argv = captured_args.lock().unwrap().clone();
    assert!(
        argv.windows(3).any(|w| {
            let p = std::path::Path::new(&w[0]);
            p.is_absolute()
                && p.file_name() == Some(std::ffi::OsStr::new("systemctl"))
                && w[1] == "restart"
                && w[2] == "irlumed"
        }),
        "RestartDaemonOnly must invoke fixed-path systemctl restart irlumed: {argv:?}"
    );
    assert!(
        !argv.iter().any(|a| a.contains("enable")),
        "RestartDaemonOnly must NOT alter systemd enablement: {argv:?}"
    );

    // Successful RestartDaemonOnly clears restart_needed.
    app.mock_sudo_status = Some(Box::new(|_| Ok(std::process::ExitStatus::from_raw(0))));
    app.run_suspended_action(sus);
    assert!(
        !app.restart_needed,
        "successful RestartDaemonOnly must clear restart_needed banner"
    );
}

#[test]
fn settings_screen_integrates_all_registry_keys_subtabs_and_inspector() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::SettingKey;
    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;

    // All 7 SettingSection::Settings keys are wired dynamically.
    assert_eq!(app.settings_section_keys().len(), 7);
    let top_text = draw_text_at(&app, 140, 38);
    assert!(top_text.contains("General & Security"), "{top_text}");
    assert!(top_text.contains("Performance & Cache"), "{top_text}");
    assert!(
        top_text.contains("pam_irlume and irlumed must agree"),
        "{top_text}"
    );

    // Navigating down with keyboard reveals the lower additional settings rows cleanly.
    app.on_key(KeyCode::Char('G'));
    let bottom_text = draw_text_at(&app, 140, 38);
    assert!(
        bottom_text.contains("Grouped PAD Evidence"),
        "{bottom_text}"
    );
    assert!(
        bottom_text.contains("Allow External Split Cameras"),
        "{bottom_text}"
    );
    assert!(bottom_text.contains("Auth Grace Window"), "{bottom_text}");
    assert!(
        bottom_text.contains("Prepacked ONNX Model Cache"),
        "{bottom_text}"
    );
    app.on_key(KeyCode::Char('g'));

    // Clicking `Performance & Cache` sub-tab filters to `grace_ms` and `model_cache`.
    let area = Rect::new(0, 0, 140, 38);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let perf_tab = target_rect(&app, |c| {
        matches!(c, Click::SettingsTab(SettingsControlsTab::PerformanceCache))
    })
    .expect("Performance & Cache sub-tab");
    app.on_click(perf_tab.x, perf_tab.y, area);
    assert_eq!(app.settings_tab, SettingsControlsTab::PerformanceCache);
    assert_eq!(
        app.settings_section_keys(),
        vec![SettingKey::GraceMs, SettingKey::ModelCache]
    );

    // Clicking `10s` segment on `grace_ms` opens ConfigSet("10000"), `Def` opens ConfigReset.
    term.draw(|f| app.draw(f)).unwrap();
    let ten_s = target_rect(&app, |c| {
        matches!(c, Click::SettingSet(SettingKey::GraceMs, "10000"))
    })
    .expect("grace_ms 10s segment");
    app.on_click(ten_s.x, ten_s.y, area);
    assert!(matches!(
        &app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key: SettingKey::GraceMs, value, .. })))
            if value == "10000"
    ));
    app.confirm = None;

    // When grace_ms is already at built-in default, clicking `Def` is a friendly no-op.
    let def_s = target_rect(&app, |c| {
        matches!(c, Click::SettingSet(SettingKey::GraceMs, ""))
    })
    .expect("grace_ms Def segment");
    app.on_click(def_s.x, def_s.y, area);
    assert!(app.confirm.is_none());
    assert!(app
        .toasts
        .back()
        .is_some_and(|t| t.message.contains("already using per-service defaults")));

    // Once grace_ms has a saved override, clicking `Def` opens ConfigReset.
    if let Some(snap) = app.settings_snapshot.as_mut() {
        if let Some(obs) = snap
            .settings
            .iter_mut()
            .find(|o| o.setting_key() == Some(SettingKey::GraceMs))
        {
            obs.source = irlume_common::settings::SettingSource::File;
            obs.file_value = Some("10000".into());
            obs.effective_value = Some("10000".into());
        }
    }
    term.draw(|f| app.draw(f)).unwrap();
    let def_s = target_rect(&app, |c| {
        matches!(c, Click::SettingSet(SettingKey::GraceMs, ""))
    })
    .expect("grace_ms Def segment");
    app.on_click(def_s.x, def_s.y, area);
    assert!(matches!(
        app.confirm,
        Some((
            _,
            _,
            ConfirmAct::Sus(Suspend::ConfigReset {
                target: ConfigResetTarget::Key(SettingKey::GraceMs),
                ..
            })
        ))
    ));
}

#[test]
fn command_palette_ctrl_k_filters_jumps_and_dismisses_cleanly() {
    use irlume_common::settings::SettingKey;
    use ratatui::crossterm::event::{KeyEvent, KeyModifiers};
    let _sock = dead_socket();
    let mut app = camera_controls_app();
    inert_workers(&mut app);
    app.screen = SC_WELCOME;

    let area = Rect::new(0, 0, 120, 34);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_window(f)).unwrap();

    // Open Command Palette with Ctrl+K via on_window_event.
    app.on_window_event(
        Event::Key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL)),
        area,
    );
    assert!(app.palette.is_some());

    // Render and confirm shadow modal clamps strictly above Session activity.
    let [_, _, _, activity_area, _] = app.frame_rows(area);
    term.draw(|f| app.draw_window(f)).unwrap();
    let pal_rect = app.overlay_rect.get().expect("palette rect");
    assert!(
        pal_rect.bottom() < activity_area.y,
        "Command Palette {pal_rect:?} must stay above activity {activity_area:?}"
    );
    let text = rendered(&term);
    assert!(text.contains("Command Palette (Ctrl+K)"), "{text}");

    // Type "ambient" to filter to `ir_ambient_subtract`, then Enter to jump straight there.
    for ch in "ambient".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    app.on_key(KeyCode::Enter);
    assert!(app.palette.is_none());
    assert_eq!(app.screen, SC_CAMERA_CONTROLS);
    assert_eq!(
        app.selected_setting_key(),
        Some(SettingKey::IrAmbientSubtract)
    );

    // Re-open palette and verify outside-backdrop click dismisses it cleanly.
    app.toggle_command_palette();
    term.draw(|f| app.draw_window(f)).unwrap();
    app.on_click(0, 0, area);
    assert!(
        app.palette.is_none(),
        "clicking outside Command Palette must dismiss it"
    );
}

struct EnvRestoreGuard {
    vars: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvRestoreGuard {
    fn capture(names: &[&'static str]) -> Self {
        Self {
            vars: names
                .iter()
                .map(|&name| (name, std::env::var_os(name)))
                .collect(),
        }
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        for (name, prev) in &self.vars {
            match prev {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
    }
}

#[test]
fn right_click_context_menu_toggles_resets_and_copies_cli_via_osc52() {
    use irlume_common::settings::SettingKey;
    use ratatui::crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&["TERM", "TMUX", "STY"]);
    std::env::set_var("TERM", "xterm-256color");
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    let mut app = camera_controls_app();

    let area = Rect::new(0, 0, 140, 38);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_window(f)).unwrap();

    // Right-click the first setting row (`rgb_blc`).
    let (row_rect, key, _) = app.setting_row_hits.borrow()[0];
    assert_eq!(key, SettingKey::RgbBlc);
    app.on_window_event(
        Event::Mouse(MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Right),
            column: row_rect.x + 2,
            row: row_rect.y,
            modifiers: KeyModifiers::NONE,
        }),
        area,
    );
    assert_eq!(app.context_menu.map(|m| m.key), Some(SettingKey::RgbBlc));

    // Render Context Menu and verify all 3 items are present.
    term.draw(|f| app.draw_window(f)).unwrap();
    let text = rendered(&term);
    assert!(text.contains("Toggle / Cycle value"), "{text}");
    assert!(text.contains("Reset key to default"), "{text}");
    assert!(text.contains("Copy CLI command"), "{text}");

    // Click item 2 ("Copy CLI command") -> writes OSC 52 on supported TTYs and raises toast.
    let copy_rect = target_rect(&app, |c| matches!(c, Click::ContextMenuItem(2)))
        .expect("Copy CLI command hitbox");
    app.on_click(copy_rect.x, copy_rect.y, area);
    assert!(app.context_menu.is_none());
    let expected_cmd = "sudo irlume config set rgb_blc 0";
    let expected_osc = format!(
        "\x1b]52;c;{}\x07",
        views::settings_controls::encode_base64(expected_cmd.as_bytes())
    );
    assert_eq!(String::from_utf8_lossy(&app.clipboard_output), expected_osc);
    let toast = app.toasts.back().expect("copy toast");
    assert!(toast.message.contains(expected_cmd), "{}", toast.message);

    // Under TERM=dumb, TERM=linux, TERM=vt100, TERM=vt220, and TMUX, OSC 52 is
    // suppressed and the toast accurately reports clipboard unavailable.
    for unsupported in ["dumb", "linux", "vt100", "vt220"] {
        app.clipboard_output.clear();
        std::env::set_var("TERM", unsupported);
        assert!(
            !app.copy_setting_cli_command(SettingKey::RgbBlc),
            "TERM={unsupported} must suppress OSC 52"
        );
        assert!(app.clipboard_output.is_empty());
        let fallback = app.toasts.back().expect("fallback toast");
        assert!(
            fallback
                .message
                .contains("CLI command (clipboard unavailable):"),
            "TERM={unsupported} toast: {}",
            fallback.message
        );
        assert!(
            fallback.message.contains(expected_cmd),
            "{}",
            fallback.message
        );
    }
    app.clipboard_output.clear();
    std::env::set_var("TERM", "xterm-256color");
    std::env::set_var("TMUX", "/tmp/tmux-1000/default,123,0");
    assert!(!app.copy_setting_cli_command(SettingKey::RgbBlc));
    assert!(app.clipboard_output.is_empty());
    std::env::remove_var("TMUX");

    // Re-open context menu and choose "Reset key to default" (item 1).
    term.draw(|f| app.draw_window(f)).unwrap();
    app.on_right_click(row_rect.x + 2, row_rect.y, area);
    term.draw(|f| app.draw_window(f)).unwrap();
    let reset_rect =
        target_rect(&app, |c| matches!(c, Click::ContextMenuItem(1))).expect("Reset key hitbox");
    app.on_click(reset_rect.x, reset_rect.y, area);
    assert!(matches!(
        app.confirm,
        Some((
            _,
            _,
            ConfirmAct::Sus(Suspend::ConfigReset {
                target: ConfigResetTarget::Key(SettingKey::RgbBlc),
                ..
            })
        ))
    ));
}

#[test]
fn v4l2_inspect_is_on_demand_only_and_renders_spinner_loaded_empty_and_error() {
    let _sock = dead_socket();
    let mut app = camera_controls_app();
    inert_workers(&mut app);

    // Entering Camera Controls NEVER starts a passive V4L2 probe.
    app.screen = SC_WELCOME;
    app.enter_screen(SC_CAMERA_CONTROLS);
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);
    assert!(app.v4l2_inspect_load.is_none());
    let idle_text = draw_text_at(&app, 140, 38);
    assert!(
        idle_text.contains("On-demand camera diagnostics"),
        "{idle_text}"
    );

    // Pressing `p` opens a blocking confirmation modal disclosing brief camera
    // open + restoration on close, without spawning a probe yet.
    app.on_key(KeyCode::Char('p'));
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::InspectV4l2))));
    let confirm_body = app
        .confirm
        .as_ref()
        .map(|(b, _, _)| b.as_str())
        .unwrap_or("");
    assert!(
        confirm_body.contains("briefly opens the camera")
            && confirm_body.contains("restores temporary session controls on close (best-effort; does not write persistent config)"),
        "{confirm_body}"
    );
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);
    assert!(app.v4l2_inspect_load.is_none());

    // Canceling with `n` keeps state Idle with no probe started.
    app.on_key(KeyCode::Char('n'));
    assert!(app.confirm.is_none());
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);
    assert!(app.v4l2_inspect_load.is_none());

    // Clicking `[p] Inspect V4L2` and Command Palette `InspectV4l2` also confirm first.
    let area = Rect::new(0, 0, 140, 38);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let btn =
        target_rect(&app, |c| matches!(c, Click::InspectV4l2)).expect("Inspect V4L2 button hitbox");
    app.on_click(btn.x, btn.y, area);
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::InspectV4l2))));
    app.on_key(KeyCode::Esc);
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);

    app.execute_palette_action(PaletteAction::InspectV4l2);
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::InspectV4l2))));
    // Confirming with `y` starts the real on-demand probe; wait for it to finish
    // against `dead_socket()` before installing synthetic receivers so no thread outlives the guard.
    app.on_key(KeyCode::Char('y'));
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Probing);
    assert!(app.v4l2_inspect_load.is_some());
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.v4l2_inspect_load.is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
        app.poll();
    }
    assert!(
        app.v4l2_inspect_load.is_none(),
        "real V4L2 inspect worker must terminate cleanly against dead_socket"
    );
    assert!(matches!(app.v4l2_inspect, V4l2InspectState::Error(_)));
    app.v4l2_inspect = V4l2InspectState::Idle;

    // Injecting an in-flight channel simulates confirmed Probing state.
    let (tx, rx) = mpsc::channel();
    app.v4l2_inspect = V4l2InspectState::Probing;
    app.v4l2_inspect_load = Some(V4l2InspectLoad::from_rx(rx));
    let probing_text = draw_text_at(&app, 140, 38);
    assert!(
        probing_text.contains("Inspecting RGB V4L2 controls"),
        "{probing_text}"
    );

    // Delivering synthetic read-only RGB controls renders `cur=` and `[min..max, def=...]`.
    let gen = app.v4l2_inspect_gen;
    tx.send((
        gen,
        Ok(vec![
            irlume_common::RgbControlDiagnostic {
                key: "blc".into(),
                kind: "integer".into(),
                current: Some(1),
                default: 0,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: Vec::new(),
            },
            irlume_common::RgbControlDiagnostic {
                key: "ae".into(),
                kind: "menu".into(),
                current: Some(3),
                default: 3,
                minimum: 1,
                maximum: 3,
                step: 1,
                flags: Vec::new(),
            },
        ]),
    ))
    .unwrap();
    app.poll();
    assert!(app.v4l2_inspect_load.is_none());
    let loaded_text = draw_text_at(&app, 140, 38);
    assert!(loaded_text.contains("cur=1 [0..2, def=0]"), "{loaded_text}");
    assert!(loaded_text.contains("cur=3 [1..3, def=3]"), "{loaded_text}");

    // Empty and Error states render cleanly.
    let (tx_empty, rx_empty) = mpsc::channel();
    app.v4l2_inspect_load = Some(V4l2InspectLoad::from_rx(rx_empty));
    tx_empty
        .send((app.v4l2_inspect_gen, Ok(Vec::new())))
        .unwrap();
    app.poll();
    assert!(matches!(app.v4l2_inspect, V4l2InspectState::Empty(_)));

    let (tx_err, rx_err) = mpsc::channel();
    app.v4l2_inspect_load = Some(V4l2InspectLoad::from_rx(rx_err));
    tx_err
        .send((app.v4l2_inspect_gen, Err("camera busy".into())))
        .unwrap();
    app.poll();
    assert!(matches!(&app.v4l2_inspect, V4l2InspectState::Error(m) if m == "camera busy"));
    let err_text = draw_text_at(&app, 140, 38);
    assert!(err_text.contains("camera busy"), "{err_text}");

    // Capture-blocked refuses V4L2 probing cleanly without spawning a worker.
    app.capture_blocked = true;
    app.start_v4l2_inspect();
    assert!(app.v4l2_inspect_load.is_none());
    assert!(matches!(app.v4l2_inspect, V4l2InspectState::Error(_)));
}

#[test]
fn responsive_layouts_140x38_90x24_80x24_keep_controls_scrollbar_and_bounds_clean() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.restart_needed = true;

    // 140x38: wide right-side Inspector visible on both Camera Controls and Settings.
    for screen in [SC_CAMERA_CONTROLS, SC_SETTINGS] {
        app.screen = screen;
        let text = draw_text_at(&app, 140, 38);
        assert!(
            text.contains("/etc/irlume/settings.conf"),
            "screen {screen}:\n{text}"
        );
        assert!(text.contains("Restart irlumed"), "screen {screen}:\n{text}");
        assert!(
            !text.contains('\u{2014}'),
            "no Unicode em dash allowed:\n{text}"
        );
    }

    // 90x24 and 80x24: compact strip visible, scrollbar thumb present on Camera Controls,
    // and every recorded click target strictly inside viewport bounds.
    for (w, h) in [(90u16, 24u16), (80u16, 24u16)] {
        for screen in [SC_CAMERA_CONTROLS, SC_SETTINGS] {
            app.screen = screen;
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();
            let text = rendered(&term);
            assert!(
                !text.contains('\u{2014}'),
                "{w}x{h} screen {screen}:\n{text}"
            );
            if screen == SC_CAMERA_CONTROLS {
                assert!(
                    text.contains('█'),
                    "{w}x{h} overflowing Camera Controls must render VerticalRight scrollbar:\n{text}"
                );
                assert!(
                    text.contains("[p] Inspect V4L2"),
                    "{w}x{h} compact strip must expose Inspect V4L2:\n{text}"
                );
            }
            for (rect, _) in app.click_targets.borrow().iter() {
                assert!(
                    rect.right() <= w && rect.bottom() <= h,
                    "{w}x{h} screen {screen}: click target {rect:?} escaped viewport"
                );
            }
        }
    }
}

#[test]
fn camera_controls_and_settings_meet_wcag_aa_and_no_color_zero_color_leak() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    fn channel_linear(c: u8) -> f64 {
        let s = f64::from(c) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    fn luminance((r, g, b): (u8, u8, u8)) -> f64 {
        0.2126 * channel_linear(r) + 0.7152 * channel_linear(g) + 0.0722 * channel_linear(b)
    }
    fn contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
        let l1 = luminance(a);
        let l2 = luminance(b);
        let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (hi + 0.05) / (lo + 0.05)
    }
    fn color_rgb(c: Color) -> (u8, u8, u8) {
        match c {
            Color::Rgb(r, g, b) => (r, g, b),
            Color::Indexed(i) if i >= 232 => {
                let v = 8 + (i - 232) * 10;
                (v, v, v)
            }
            Color::Indexed(i) if i >= 16 => {
                const STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];
                let idx = i - 16;
                (
                    STEPS[(idx / 36) as usize],
                    STEPS[((idx % 36) / 6) as usize],
                    STEPS[(idx % 6) as usize],
                )
            }
            other => panic!("unexpected color {other:?}"),
        }
    }

    // 1. Verify WCAG AA >= 4.5:1 for all new pill/badge/banner combinations across all 4 themes.
    let themes = [
        (
            "Breeze Dark",
            theme::Theme::resolve(
                theme::ThemePolarity::Dark,
                theme::ColorDepth::TrueColor,
                false,
            ),
            (0x23, 0x26, 0x29),
        ),
        (
            "Breeze Light",
            theme::Theme::resolve(
                theme::ThemePolarity::Light,
                theme::ColorDepth::TrueColor,
                false,
            ),
            (0xEF, 0xF0, 0xF1),
        ),
        (
            "Ansi256 Dark",
            theme::Theme::resolve(
                theme::ThemePolarity::Dark,
                theme::ColorDepth::Ansi256,
                false,
            ),
            (0x23, 0x26, 0x29),
        ),
        (
            "Ansi256 Light",
            theme::Theme::resolve(
                theme::ThemePolarity::Light,
                theme::ColorDepth::Ansi256,
                false,
            ),
            (0xEF, 0xF0, 0xF1),
        ),
    ];
    for (name, palette, base) in themes {
        let active_pill = palette.pill_active_style();
        let active_ratio = contrast(
            color_rgb(active_pill.fg.unwrap()),
            color_rgb(active_pill.bg.unwrap()),
        );
        assert!(
            active_ratio >= 4.5,
            "{name} pill_active_style contrast {active_ratio:.2}:1 < 4.5:1"
        );
        let warn_banner = palette.banner_warn_style();
        let warn_ratio = contrast(
            color_rgb(warn_banner.fg.unwrap()),
            color_rgb(warn_banner.bg.unwrap()),
        );
        assert!(
            warn_ratio >= 4.5,
            "{name} banner_warn_style contrast {warn_ratio:.2}:1 < 4.5:1"
        );
        let inactive_ratio = contrast(color_rgb(palette.muted), base);
        assert!(
            inactive_ratio >= 4.5,
            "{name} pill_inactive_style on base contrast {inactive_ratio:.2}:1 < 4.5:1"
        );
    }

    // 2. NO_COLOR=1 (Monochrome) and --high-contrast emit ZERO non-Reset color cells.
    for (label, mono) in [
        (
            "NO_COLOR=1",
            theme::Theme::resolve(
                theme::ThemePolarity::Dark,
                theme::ColorDepth::Monochrome,
                false,
            ),
        ),
        (
            "high-contrast",
            theme::Theme::resolve(
                theme::ThemePolarity::Dark,
                theme::ColorDepth::TrueColor,
                true,
            ),
        ),
    ] {
        theme::with_test_theme(mono, || {
            let mut app = camera_controls_app();
            app.restart_needed = true;
            app.settings_read_only = Some("NixOS declarative symlink".into());
            app.show_toast_kind("Synthetic notice", ToastKind::Warn);

            for screen in [SC_CAMERA_CONTROLS, SC_SETTINGS] {
                app.screen = screen;
                let mut term = Terminal::new(TestBackend::new(140, 38)).unwrap();
                term.draw(|f| app.draw(f)).unwrap();
                for cell in &term.backend().buffer().content {
                    assert_eq!(
                        cell.fg,
                        Color::Reset,
                        "{label} screen {screen} leaked fg color {:?} on '{}'",
                        cell.fg,
                        cell.symbol()
                    );
                    assert_eq!(
                        cell.bg,
                        Color::Reset,
                        "{label} screen {screen} leaked bg color {:?} on '{}'",
                        cell.bg,
                        cell.symbol()
                    );
                }
            }

            // Command Palette & Context Menu also emit zero non-Reset colors under NO_COLOR=1.
            app.screen = SC_CAMERA_CONTROLS;
            app.toggle_command_palette();
            let mut term = Terminal::new(TestBackend::new(120, 34)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();
            for cell in &term.backend().buffer().content {
                assert_eq!(cell.fg, Color::Reset, "{label} palette leaked fg");
                assert_eq!(cell.bg, Color::Reset, "{label} palette leaked bg");
            }
            app.palette = None;

            app.context_menu = Some(ContextMenuState {
                key: irlume_common::settings::SettingKey::RgbBlc,
                anchor_x: 20,
                anchor_y: 10,
                selected: 0,
            });
            term.draw(|f| app.draw(f)).unwrap();
            for cell in &term.backend().buffer().content {
                assert_eq!(cell.fg, Color::Reset, "{label} context menu leaked fg");
                assert_eq!(cell.bg, Color::Reset, "{label} context menu leaked bg");
            }
        });
    }
}

#[test]
fn settings_origin_observation_handles_daemon_older_daemon_and_unreachable() {
    use irlume_common::client::SettingsOrigin;
    use std::io::{BufRead, Write};
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _sock_guard = EnvRestoreGuard::capture(&["IRLUME_SOCKET"]);

    // 1. Live daemon returning SettingsStatus -> SettingsOrigin::Daemon.
    let path = std::env::temp_dir().join(format!(
        "irlume-tui-settings-ipc-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let snap = synthetic_settings_snapshot();
    let snap_reply = snap.clone();
    let srv = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
        reader.read_line(&mut line).unwrap();
        let req: Request = serde_json::from_str(line.trim()).unwrap();
        assert!(matches!(req, Request::SettingsStatus));
        let wire = serde_json::to_string(&Response::SettingsStatus(snap_reply)).unwrap();
        writeln!(stream, "{wire}").unwrap();
    });
    std::env::set_var("IRLUME_SOCKET", &path);
    let mut app = test_app();
    app.refresh_settings();
    drain_loads(&mut app);
    srv.join().unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(app.settings_origin, Some(SettingsOrigin::Daemon));
    assert_eq!(app.settings_snapshot, Some(snap));

    // 2. Older daemon returning "bad request" -> SettingsOrigin::LocalOlderDaemon + banner.
    let listener2 = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let srv2 = std::thread::spawn(move || {
        let (mut stream, _) = listener2.accept().unwrap();
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
        reader.read_line(&mut line).unwrap();
        let wire = serde_json::to_string(&Response::Error("bad request".into())).unwrap();
        writeln!(stream, "{wire}").unwrap();
    });
    app.refresh_settings();
    drain_loads(&mut app);
    srv2.join().unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(app.settings_origin, Some(SettingsOrigin::LocalOlderDaemon));
    app.screen = SC_CAMERA_CONTROLS;
    let older_text = draw_text_at(&app, 140, 38);
    assert!(older_text.contains("Older irlumed"), "{older_text}");

    // 3. Unreachable daemon -> SettingsOrigin::LocalDaemonUnavailable + banner.
    app.refresh_settings();
    drain_loads(&mut app);
    assert_eq!(
        app.settings_origin,
        Some(SettingsOrigin::LocalDaemonUnavailable)
    );
    let unavail_text = draw_text_at(&app, 140, 38);
    assert!(
        unavail_text.contains("Daemon unreachable"),
        "{unavail_text}"
    );
}

#[test]
fn camera_controls_footer_renders_space_cta_and_f6_enter_opens_confirmation() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    let text = draw_text_at(&app, 140, 38);
    assert!(
        text.contains("space") && text.contains("Toggle Setting"),
        "footer must render primary 'space' CTA on Camera Controls:\n{text}"
    );
    assert_eq!(footer_keycode("space"), Some(KeyCode::Char(' ')));

    // F6 focuses the primary action ("space") and Enter activates it cleanly.
    app.on_key(KeyCode::F(6));
    assert_eq!(
        app.focused_action().map(|(k, _)| k),
        Some("space"),
        "F6 must focus primary 'space' action"
    );
    app.on_key(KeyCode::Enter);
    assert!(
        matches!(
            app.confirm,
            Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { .. })))
        ),
        "F6 + Enter on 'space' CTA must open setting toggle confirmation"
    );
}

#[test]
fn unknown_and_unreadable_observations_never_guess_toggle_direction() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::{SettingKey, SettingSource};

    // 1. Unknown state (no snapshot and no preferences loaded yet) on SC_SETTINGS.
    let mut app = test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    app.settings_snapshot = None;
    app.preferences = None;

    for key in [
        SettingKey::FaceSensorPolicy,
        SettingKey::PrivilegedFaceConsent,
        SettingKey::EnforceBiopolicy,
    ] {
        app.confirm = None;
        app.request_setting_toggle(key);
        assert!(
            app.confirm.is_none(),
            "Unknown {key:?} must never open a guessed confirmation"
        );
        // Context menu item 0 ("Toggle / Cycle value") also refuses cleanly.
        app.context_menu = Some(ContextMenuState {
            key,
            anchor_x: 10,
            anchor_y: 10,
            selected: 0,
        });
        app.execute_context_menu_item(0);
        assert!(
            app.confirm.is_none(),
            "Context menu toggle on Unknown {key:?} must never guess"
        );
    }
    app.request_setting_set(SettingKey::FaceSensorPolicy, "ir-only-experimental");
    assert!(
        app.confirm.is_none(),
        "Explicit set on Unknown FaceSensorPolicy must be refused"
    );

    // 2. Unreadable observations for FaceSensorPolicy and AllowExternalSplitCameras.
    let mut app2 = camera_controls_app();
    app2.screen = SC_SETTINGS;
    if let Some(snap) = app2.settings_snapshot.as_mut() {
        for key in [
            SettingKey::FaceSensorPolicy,
            SettingKey::AllowExternalSplitCameras,
        ] {
            if let Some(obs) = snap
                .settings
                .iter_mut()
                .find(|o| o.setting_key() == Some(key))
            {
                obs.source = SettingSource::Unreadable;
                obs.effective_value = None;
                obs.file_value = None;
            }
        }
    }
    app2.request_setting_toggle(SettingKey::FaceSensorPolicy);
    assert!(app2.confirm.is_none());
    app2.request_setting_toggle(SettingKey::AllowExternalSplitCameras);
    assert!(app2.confirm.is_none());
    app2.request_setting_set(SettingKey::AllowExternalSplitCameras, "1");
    assert!(app2.confirm.is_none());

    // 3. GraceMs with SettingSource::Default (effective_value = None by design) still cycles!
    app2.request_setting_toggle(SettingKey::GraceMs);
    assert!(
        matches!(
            app2.confirm,
            Some((
                _,
                _,
                ConfirmAct::Sus(Suspend::ConfigSet {
                    key: SettingKey::GraceMs,
                    ..
                })
            ))
        ),
        "GraceMs built-in default (effective_value=None, source=Default) must still cycle"
    );
}

#[test]
fn daemon_env_override_blocks_consent_and_biopolicy_via_space_and_reset() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::{SettingKey, SettingSource};
    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    if let Some(snap) = app.settings_snapshot.as_mut() {
        for (key, env_var) in [
            (
                SettingKey::PrivilegedFaceConsent,
                "IRLUME_PRIVILEGED_FACE_CONSENT",
            ),
            (SettingKey::EnforceBiopolicy, "IRLUME_ENFORCE_BIOPOLICY"),
        ] {
            if let Some(obs) = snap
                .settings
                .iter_mut()
                .find(|o| o.setting_key() == Some(key))
            {
                obs.source = SettingSource::EnvOverride;
                obs.env_overridden = true;
                obs.active_env_var = Some(env_var.into());
            }
        }
    }
    for key in [
        SettingKey::PrivilegedFaceConsent,
        SettingKey::EnforceBiopolicy,
    ] {
        app.confirm = None;
        app.request_setting_toggle(key);
        assert!(
            app.confirm.is_none(),
            "daemon env override must block toggling {key:?}"
        );
        let toast = app.toasts.back().expect("daemon env block toast");
        assert!(
            toast.kind == ToastKind::Warn && toast.message.contains("Daemon environment override"),
            "{:?}",
            toast.message
        );
        app.request_setting_reset(ConfigResetTarget::Key(key));
        assert!(
            app.confirm.is_none(),
            "daemon env override must block resetting {key:?}"
        );
    }
}

#[test]
fn nixos_readonly_lock_blocks_legacy_settings_hotkeys_o_p_b() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    app.settings_read_only = Some(
        "settings.conf is a read-only symlink (NixOS environment.etc.\"irlume/settings.conf\")"
            .into(),
    );
    for key in ['o', 'p', 'b'] {
        app.confirm = None;
        app.toasts.clear();
        app.on_key(KeyCode::Char(key));
        assert!(
            app.confirm.is_none(),
            "NixOS read-only lock must block legacy SC_SETTINGS hotkey [{key}]"
        );
        let toast = app.toasts.back().expect("read-only warning toast");
        assert_eq!(toast.kind, ToastKind::Warn);
        assert!(
            toast
                .message
                .contains("environment.etc.\"irlume/settings.conf\""),
            "hotkey [{key}] toast: {}",
            toast.message
        );
        assert!(
            !toast.message.contains("services.irlume.settings"),
            "hotkey [{key}] toast must not cite nonexistent option: {}",
            toast.message
        );
    }
}

#[test]
fn settings_right_click_hits_track_wrapped_visual_rows_when_scrolled() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::SettingKey;
    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    let area = Rect::new(0, 0, 80, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();

    // Select `model_cache` (near the bottom of SC_SETTINGS, below wrapped prose)
    // and trigger reveal so the page scrolls down.
    let keys = app.settings_section_keys();
    let mc_idx = keys
        .iter()
        .position(|&k| k == SettingKey::ModelCache)
        .expect("model_cache in settings_section_keys");
    app.settings_sel = mc_idx;
    app.settings_reveal.set(true);
    term.draw(|f| app.draw_window(f)).unwrap();

    let (_, _, scroll, _) = app.page_view.get();
    assert!(
        scroll > 0,
        "SC_SETTINGS at 80x24 should scroll to model_cache"
    );

    // Find the recorded screen-space hitbox for `model_cache` and verify the
    // rendered terminal buffer at that exact row actually contains "Model Cache".
    let (mc_rect, _, _) = app
        .setting_row_hits
        .borrow()
        .iter()
        .copied()
        .find(|(_, k, _)| *k == SettingKey::ModelCache)
        .expect("model_cache right-click hitbox must be recorded when visible");
    let buf = term.backend().buffer();
    let row_str: String = (0..area.width)
        .map(|x| buf[(x, mc_rect.y)].symbol())
        .collect();
    assert!(
        row_str.contains("Model") || row_str.contains("Cache"),
        "rendered row y={} did not match Model Cache hitbox {mc_rect:?}: '{row_str}'",
        mc_rect.y
    );

    // Right-clicking that exact screen coordinate must open Context Menu for ModelCache.
    app.on_right_click(mc_rect.x + 2, mc_rect.y, area);
    assert_eq!(
        app.context_menu.map(|m| m.key),
        Some(SettingKey::ModelCache)
    );
}

#[test]
fn post_mutation_settings_load_abort_and_invalidation_do_not_stall_or_apply_stale() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{SettingKey, SettingSource};
    use std::os::unix::process::ExitStatusExt;

    let mut app = camera_controls_app();
    // 1. Start an in-flight settings cycle, then drop it inside `sudo_step_as_ok`.
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let pre_gen = app.freshness.cycle(Worker::Settings).generation();
    let (_tx_old, rx_old) = mpsc::channel();
    app.settings_load = Some(rx_old);
    app.mock_sudo_status = Some(Box::new(|_| Ok(std::process::ExitStatus::from_raw(0))));
    assert!(app.sudo_step_ok(
        "save rgb_blc=0",
        &["irlume", "config", "set", "rgb_blc", "0"]
    ));
    assert!(app.settings_load.is_none());
    assert!(
        app.freshness
            .cycle(Worker::Settings)
            .due(app.now(), Duration::from_secs(60)),
        "Worker::Settings must remain due after sudo_step_ok drops settings_load"
    );

    // 2. Starting a replacement settings worker after mutation must succeed and accept its outcome.
    assert!(
        app.freshness.cycle_mut(Worker::Settings).begin(),
        "replacement Worker::Settings cycle must begin cleanly"
    );
    let post_gen = app.freshness.cycle(Worker::Settings).generation();
    assert_ne!(pre_gen, post_gen);
    let mut updated = synthetic_settings_snapshot();
    if let Some(obs) = updated
        .settings
        .iter_mut()
        .find(|o| o.setting_key() == Some(SettingKey::RgbBlc))
    {
        obs.effective_value = Some("0".into());
        obs.file_value = Some("0".into());
        obs.source = SettingSource::File;
    }
    let (tx_new, rx_new) = mpsc::channel();
    app.settings_load = Some(rx_new);
    tx_new
        .send(SettingsPollOutcome {
            generation: post_gen,
            snapshot: updated.clone(),
            origin: SettingsOrigin::Daemon,
            read_only: None,
            observed_at: app.now(),
        })
        .unwrap();
    app.poll();
    assert_eq!(
        app.setting_observation(SettingKey::RgbBlc)
            .effective_value
            .as_deref(),
        Some("0"),
        "post-mutation SettingsPollOutcome must NOT be discarded"
    );

    // 3. A pre-invalidation SettingsPollOutcome arriving after invalidate_daemon_observations is dropped.
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let stale_gen = app.freshness.cycle(Worker::Settings).generation();
    let (tx_stale, rx_stale) = mpsc::channel();
    app.settings_load = Some(rx_stale);
    app.invalidate_daemon_observations();
    tx_stale
        .send(SettingsPollOutcome {
            generation: stale_gen,
            snapshot: synthetic_settings_snapshot(),
            origin: SettingsOrigin::Daemon,
            read_only: None,
            observed_at: app.now(),
        })
        .unwrap();
    app.poll();
    assert!(
        app.settings_snapshot.is_none(),
        "stale pre-invalidation SettingsPollOutcome must be discarded"
    );
}

#[test]
fn daemon_settings_snapshot_synchronizes_preference_state_without_contradiction() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{SettingKey, SettingSource};

    let mut app = test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    app.preferences = None;

    let mut snap = synthetic_settings_snapshot();
    if let Some(obs) = snap
        .settings
        .iter_mut()
        .find(|o| o.setting_key() == Some(SettingKey::EnforceBiopolicy))
    {
        obs.source = SettingSource::File;
        obs.file_value = Some("1".into());
        obs.effective_value = Some("1".into());
    }
    let gen = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx, rx) = mpsc::channel();
    app.settings_load = Some(rx);
    tx.send(SettingsPollOutcome {
        generation: gen,
        snapshot: snap,
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: app.now(),
    })
    .unwrap();
    app.poll();

    assert_eq!(app.preference_state().enforce_biopolicy, Some(true));
    assert_eq!(app.preference_state().privileged_face_consent, Some(true));
    let text = draw_text_at(&app, 140, 38);
    assert!(text.contains("ENFORCING"), "{text}");
    assert!(
        !text.contains("[ ◐ UNKNOWN ]"),
        "daemon SettingsSnapshot must never show contradictory UNKNOWN badges:\n{text}"
    );
}

#[test]
fn extra_daemon_camera_keys_are_selectable_scrollable_and_readonly_on_80x24() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::{
        SettingApplyMode, SettingCategory, SettingObservation, SettingSafety, SettingSection,
        SettingSource, SettingValueKindWire,
    };
    let mut app = camera_controls_app();
    if let Some(snap) = app.settings_snapshot.as_mut() {
        snap.settings.push(SettingObservation {
            key: "future_ir_tuning".into(),
            section: SettingSection::Camera,
            category: SettingCategory::CameraIr,
            value_kind: SettingValueKindWire::Bool,
            apply_mode: SettingApplyMode::Live,
            safety: SettingSafety::Standard,
            env_var: Some("IRLUME_FUTURE_IR_TUNING".into()),
            source: SettingSource::File,
            effective_value: Some("1".into()),
            default_value: Some("0".into()),
            file_value: Some("1".into()),
            file_invalid: false,
            active_env_var: None,
            env_overridden: false,
            fail_closed: false,
        });
    }
    assert_eq!(app.camera_controls_row_count(), 17);

    // Jump to last row (`G`) on 80x24 -> selects and scrolls to the extra daemon key.
    app.on_key(KeyCode::Char('G'));
    assert_eq!(app.cam_ctrl_sel, 16);
    assert!(app.selected_setting_key().is_none());
    assert_eq!(
        app.selected_extra_camera_observation()
            .map(|o| o.key.as_str()),
        Some("future_ir_tuning")
    );
    let text = draw_text_at(&app, 80, 24);
    assert!(text.contains("future_ir_tuning"), "{text}");

    // Pressing Space on the read-only extra key refuses mutation cleanly.
    app.on_key(KeyCode::Char(' '));
    assert!(app.confirm.is_none());
    let toast = app.toasts.back().expect("read-only extra key toast");
    assert!(toast.message.contains("future_ir_tuning"));
}

#[test]
fn v4l2_inspect_generation_drops_stale_results_on_invalidation_hotplug_and_capture_block() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    let stale_gen = app.v4l2_inspect_gen;
    let (tx, rx) = mpsc::channel();
    app.v4l2_inspect = V4l2InspectState::Probing;
    app.v4l2_inspect_load = Some(V4l2InspectLoad::from_rx(rx));

    // Invalidate daemon observations -> resets to Idle and advances generation.
    app.invalidate_daemon_observations();
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);
    assert!(app.v4l2_inspect_gen > stale_gen);

    // Injecting the stale generation result back on a receiver is dropped.
    let (tx2, rx2) = mpsc::channel();
    app.v4l2_inspect_load = Some(V4l2InspectLoad::from_rx(rx2));
    tx2.send((
        stale_gen,
        Ok(vec![irlume_common::RgbControlDiagnostic {
            key: "stale_ctrl".into(),
            kind: "integer".into(),
            current: Some(9),
            default: 0,
            minimum: 0,
            maximum: 10,
            step: 1,
            flags: Vec::new(),
        }]),
    ))
    .unwrap();
    drop(tx);
    app.poll();
    assert_eq!(
        app.v4l2_inspect,
        V4l2InspectState::Idle,
        "stale V4L2 result from prior generation must be discarded"
    );

    // Camera epoch change via LiveStatus also resets V4L2 state and bumps generation.
    app.v4l2_inspect = V4l2InspectState::Loaded {
        controls: Vec::new(),
        checked_at: app.now(),
    };
    let gen_before_hotplug = app.v4l2_inspect_gen;
    let mut live = live_test_snapshot();
    live.stage = irlume_common::live::LiveStage::Ready;
    live.cameras.state = irlume_common::live_camera::CameraInventoryState::Current;
    live.cameras.supervisor_id = Some("sup-1".into());
    live.cameras.revision = 2;
    let now = app.now();
    app.apply_live_snapshot(live, now);
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);
    assert!(app.v4l2_inspect_gen > gen_before_hotplug);

    // CaptureBlocked transition also resets V4L2 state and bumps generation.
    app.v4l2_inspect = V4l2InspectState::Loaded {
        controls: Vec::new(),
        checked_at: app.now(),
    };
    let gen_before_block = app.v4l2_inspect_gen;
    let mut blocked_live = live_test_snapshot();
    blocked_live.stage = irlume_common::live::LiveStage::CaptureBlocked;
    app.apply_live_snapshot(blocked_live, now);
    assert!(app.capture_blocked());
    assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);
    assert!(app.v4l2_inspect_gen > gen_before_block);
}

#[test]
fn overlay_focus_narrow_details_noop_segment_copy_and_ansi16_checks() {
    let _sock = dead_socket();
    use irlume_common::settings::SettingKey;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

    let mut app = camera_controls_app();
    let area = Rect::new(0, 0, 140, 38);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw_window(f)).unwrap();

    // 1. F4 is suppressed while Command Palette or Context Menu is open.
    app.toggle_command_palette();
    app.on_key(KeyCode::F(4));
    assert!(!app.show_live, "F4 must not open Live over Command Palette");

    // 2. Command Palette wheel outside overlay_rect does not move selection; inside does.
    term.draw(|f| app.draw_window(f)).unwrap();
    let pal_rect = app.overlay_rect.get().expect("palette rect");
    app.on_scroll(0, 0, area, 1);
    assert_eq!(app.palette.as_ref().map(|p| p.selected), Some(0));
    app.on_scroll(pal_rect.x + 2, pal_rect.y + 2, area, 1);
    assert_eq!(app.palette.as_ref().map(|p| p.selected), Some(1));
    app.palette = None;

    // 3. Context Menu blocks F4 and clears on terminal resize.
    app.context_menu = Some(ContextMenuState {
        key: SettingKey::RgbBlc,
        anchor_x: 10,
        anchor_y: 10,
        selected: 0,
    });
    app.on_key(KeyCode::F(4));
    assert!(!app.show_live, "F4 must not open Live over Context Menu");
    app.on_window_event(
        Event::Key(KeyEvent {
            code: KeyCode::Char('j'),
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: ratatui::crossterm::event::KeyEventState::NONE,
        }),
        Rect::new(0, 0, 100, 30),
    );
    assert!(
        app.context_menu.is_none(),
        "terminal resize must clear anchored Context Menu"
    );

    // 4. Camera-less host omits live InspectV4l2 from Command Palette while
    //    keeping saved Camera Controls settings reachable via settings-only
    //    navigation (`R2-PARITY-024`, never stranding screen outside self.visible).
    let mut no_cam = test_app();
    no_cam.advanced = true;
    no_cam.fp_present = true;
    no_cam.recompute_visible();
    assert!(!no_cam.visible.contains(&SC_CAMERA_CONTROLS));
    let entries = no_cam.palette_entries("");
    assert!(
        !entries
            .iter()
            .any(|(_, _, a)| matches!(a, PaletteAction::InspectV4l2)),
        "camera-less host must omit InspectV4l2 from Command Palette"
    );
    assert!(
        entries
            .iter()
            .any(|(_, _, a)| matches!(a, PaletteAction::JumpSetting(SettingKey::RgbBlc))),
        "camera-less host must keep saved Camera Controls settings searchable"
    );
    no_cam.execute_palette_action(PaletteAction::JumpSetting(SettingKey::RgbBlc));
    drain_loads(&mut no_cam);
    assert_eq!(no_cam.screen, SC_CAMERA_CONTROLS);
    assert!(
        no_cam.visible.contains(&SC_CAMERA_CONTROLS),
        "execute_palette_action must add SC_CAMERA_CONTROLS to self.visible so screen is never stranded"
    );

    // 5. Clicking already-active segment shows info toast without opening a no-op modal (L4).
    app.confirm = None;
    app.toasts.clear();
    app.request_setting_set(SettingKey::ProfileRgbFormat, "auto");
    assert!(
        app.confirm.is_none(),
        "already-active segment must not open modal"
    );
    assert!(
        app.toasts
            .back()
            .is_some_and(|t| t.message.contains("already set")),
        "expected friendly already-set toast"
    );

    // 6. GraceMs & RgbBlc copy accuracy & RestartDaemonOnly command alignment.
    assert!(
        views::settings_controls::setting_short_desc(SettingKey::GraceMs)
            .contains("15s login / 10s sudo")
    );
    assert!(
        views::settings_controls::setting_safety_note(SettingKey::GraceMs)
            .contains("15000 ms login/lock, 10000 ms sudo/polkit")
    );
    assert!(
        views::settings_controls::setting_short_desc(SettingKey::RgbBlc).contains("kill switch")
    );
    assert!(
        views::settings_controls::setting_short_desc(SettingKey::RgbBlc)
            .contains("backlight compensation")
    );
    assert!(!views::settings_controls::setting_short_desc(SettingKey::RgbBlc).contains("neutral"));
    assert!(
        views::settings_controls::setting_safety_note(SettingKey::RgbBlc)
            .contains("min(2, maximum)")
    );
    let blc_policy_note = views::settings_controls::setting_safety_note(SettingKey::RgbBlcPolicy);
    assert!(
        blc_policy_note.contains("RAII restore")
            && blc_policy_note.contains("two-sided PAD")
            && blc_policy_note.contains("rgb_blc=0")
            && !blc_policy_note.contains('\u{2014}'),
        "{blc_policy_note}"
    );
    let profile_blc_note = views::settings_controls::setting_safety_note(SettingKey::ProfileRgbBlc);
    assert!(
        profile_blc_note.contains("preferred_rgb_blc")
            && profile_blc_note.contains("IRLUME_PROFILE_RGB_BLC=0")
            && !profile_blc_note.contains('\u{2014}'),
        "{profile_blc_note}"
    );
    assert!(
        views::settings_controls::setting_short_desc(SettingKey::IrFaceRoiProactive)
            .contains("Round-1")
    );
    let proactive_note =
        views::settings_controls::setting_safety_note(SettingKey::IrFaceRoiProactive);
    assert!(
        proactive_note.contains("Round-1")
            && proactive_note.contains("Vote 1")
            && proactive_note.contains("ir_face_roi=0")
            && !proactive_note.contains('\u{2014}'),
        "{proactive_note}"
    );
    assert!(
        !views::settings_controls::setting_safety_note(SettingKey::FaceSensorPolicy)
            .contains("[c]")
    );
    app.open_restart_daemon_confirm();
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::RestartDaemonOnly)))
    ));
    let restart_body = app
        .confirm
        .as_ref()
        .map(|(b, _, _)| b.as_str())
        .unwrap_or("");
    assert!(
        restart_body.contains("sudo systemctl restart irlumed")
            && !restart_body.contains("systemctl enable"),
        "RestartDaemonOnly modal must match executed command:\n{restart_body}"
    );
    app.confirm = None;

    // 7. Narrow 80x24 SC_SETTINGS Enter expands inline Detail immediately below selected row.
    app.screen = SC_SETTINGS;
    app.settings_sel = 0;
    app.settings_details_expanded = false;
    app.on_key(KeyCode::Enter);
    assert!(app.settings_details_expanded);
    let narrow_text = draw_text_at(&app, 80, 24);
    assert!(
        narrow_text.contains("Detail: face_sensor_policy"),
        "Enter on narrow SC_SETTINGS must reveal inline detail immediately:\n{narrow_text}"
    );

    // 8. Ansi16 theme emits Color::Reset backgrounds across SC_CAMERA_CONTROLS and SC_SETTINGS (Nit 1).
    let ansi16 = theme::Theme::resolve(
        theme::ThemePolarity::AnsiFallback,
        theme::ColorDepth::Ansi16,
        false,
    );
    theme::with_test_theme(ansi16, || {
        let mut a16 = camera_controls_app();
        a16.restart_needed = true;
        a16.settings_read_only = Some("NixOS declarative symlink".into());
        for screen in [SC_CAMERA_CONTROLS, SC_SETTINGS] {
            a16.screen = screen;
            let mut t = Terminal::new(TestBackend::new(140, 38)).unwrap();
            t.draw(|f| a16.draw(f)).unwrap();
            for cell in &t.backend().buffer().content {
                assert_eq!(
                    cell.bg,
                    Color::Reset,
                    "Ansi16 screen {screen} leaked non-Reset bg {:?} on '{}'",
                    cell.bg,
                    cell.symbol()
                );
            }
        }
    });
}

#[test]
fn unobserved_settings_stay_unknown_and_refuse_toggle_until_snapshot_arrives() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::{SettingKey, SettingSource};

    let mut app = test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.screen = SC_CAMERA_CONTROLS;
    app.settings_snapshot = None;
    app.preferences = None;

    for key in [
        SettingKey::RgbBlc,
        SettingKey::RgbBlcPolicy,
        SettingKey::ProfileRgbFormat,
        SettingKey::ProfileRgbBlc,
        SettingKey::ParallelStreamStart,
        SettingKey::GraceMs,
        SettingKey::ModelCache,
    ] {
        let obs = app.setting_observation(key);
        assert_eq!(
            obs.source,
            SettingSource::Unknown,
            "unobserved {key:?} must stay Unknown before settings_snapshot arrives"
        );
        assert!(
            obs.effective_value.is_none(),
            "unobserved {key:?} must have effective_value = None"
        );
        app.confirm = None;
        app.request_setting_toggle(key);
        assert!(
            app.confirm.is_none(),
            "Space/toggle must refuse to guess a direction for unobserved {key:?}"
        );
    }

    // Rendered Camera Controls rows show `◐` / `[ ◐ ? ]` / `[ ◐ pending ]` rather than ON/OFF.
    let text = draw_text_at(&app, 140, 38);
    assert!(text.contains("[ ◐ ? ]"), "{text}");
    assert!(text.contains("[ ◐ pending ]"), "{text}");
    assert!(!text.contains("[ ● ON ]"), "must not fabricate ON:\n{text}");
    assert!(
        !text.contains("[ ○ OFF ]"),
        "must not fabricate OFF:\n{text}"
    );
}

#[test]
fn newer_light_load_preferences_are_not_masked_by_older_settings_snapshot() {
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::SettingKey;

    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    let t0 = app.now();
    let t_older_settings = t0 + Duration::from_secs(10);
    let t_newer_light = t0 + Duration::from_secs(15);
    let t_late_stale_settings = t0 + Duration::from_secs(12);
    app.clock_override = Some(t_newer_light);

    // 1. Daemon SettingsSnapshot lands at t=10 with enforce_biopolicy=0 and
    //    daemon env overrides on keys absent from light PreferencesState
    //    (`rgb_blc` and `model_cache`).
    let mut daemon_snap = synthetic_settings_snapshot();
    for (k, env_name) in [
        (SettingKey::RgbBlc, "IRLUME_RGB_BLC"),
        (SettingKey::ModelCache, "IRLUME_MODEL_CACHE"),
    ] {
        if let Some(obs) = daemon_snap
            .settings
            .iter_mut()
            .find(|s| s.key == k.as_str())
        {
            obs.source = irlume_common::settings::SettingSource::EnvOverride;
            obs.effective_value = Some("0".to_owned());
            obs.env_overridden = true;
            obs.active_env_var = Some(env_name.to_owned());
        }
    }
    let gen = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx, rx) = mpsc::channel();
    app.settings_load = Some(rx);
    tx.send(SettingsPollOutcome {
        generation: gen,
        snapshot: daemon_snap,
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: t_older_settings,
    })
    .unwrap();
    app.poll();
    assert_eq!(app.preference_state().enforce_biopolicy, Some(false));

    // 2. Newer light_load lands at t=15 observing an external update (enforce_biopolicy=true).
    let mut newer_prefs = preference_fixture(false);
    newer_prefs.enforce_biopolicy = Some(true);
    let light = LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(newer_prefs),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_newer_light), None, None],
    };
    app.apply_light(light);
    assert_eq!(
        app.preference_state().enforce_biopolicy,
        Some(true),
        "strictly newer light_load preferences must not be masked by older settings_snapshot"
    );
    assert_eq!(
        app.setting_observation(SettingKey::EnforceBiopolicy)
            .effective_value
            .as_deref(),
        Some("1"),
        "Inspector/setting_observation must reflect strictly newer light_load preferences"
    );
    let text = draw_text_at(&app, 140, 38);
    assert!(text.contains("ENFORCING"), "{text}");

    // 2b. Keys absent from light PreferencesState (`rgb_blc`, `model_cache`)
    //     must retain their daemon env-override provenance after the newer
    //     light poll so Inspector and confirmation warnings stay accurate.
    {
        let _env = EnvRestoreGuard::capture(&["IRLUME_RGB_BLC", "IRLUME_MODEL_CACHE"]);
        std::env::remove_var("IRLUME_RGB_BLC");
        std::env::remove_var("IRLUME_MODEL_CACHE");
        let blc_obs = app.setting_observation(SettingKey::RgbBlc);
        let cache_obs = app.setting_observation(SettingKey::ModelCache);
        assert_eq!(
            app.daemon_env_override(SettingKey::RgbBlc, &blc_obs)
                .as_deref(),
            Some("IRLUME_RGB_BLC"),
            "camera key absent from light PreferencesState must keep daemon override provenance"
        );
        assert_eq!(
            app.daemon_env_override(SettingKey::ModelCache, &cache_obs)
                .as_deref(),
            Some("IRLUME_MODEL_CACHE"),
            "model_cache absent from light PreferencesState must keep daemon override provenance"
        );
        app.screen = SC_CAMERA_CONTROLS;
        app.cam_ctrl_sel = 0;
        let cc_text = draw_text_at(&app, 140, 38);
        assert!(cc_text.contains("DAEMON DROP-IN"), "{cc_text}");
        app.on_key(KeyCode::Char(' '));
        let (body, _, _) = app
            .confirm
            .as_ref()
            .expect("daemon override on rgb_blc opens confirmation with warning");
        assert!(
            body.contains("IRLUME_RGB_BLC"),
            "confirmation must include daemon override warning: {body}"
        );
        app.confirm = None;
        app.screen = SC_SETTINGS;
    }

    // 3. A late-arriving older SettingsSnapshot (t=12 < t=15) must not regress
    // preference_state or overwrite Source::Preferences's fresher timestamp.
    let gen2 = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx2, rx2) = mpsc::channel();
    app.settings_load = Some(rx2);
    tx2.send(SettingsPollOutcome {
        generation: gen2,
        snapshot: synthetic_settings_snapshot(),
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: t_late_stale_settings,
    })
    .unwrap();
    app.poll();
    assert_eq!(app.preference_state().enforce_biopolicy, Some(true));
    assert_eq!(
        app.freshness.observation(Source::Preferences).last_success,
        Some(t_newer_light)
    );
}

#[test]
fn settings_category_switch_resets_scroll_to_top() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    let area = Rect::new(0, 0, 80, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();

    // Scroll down to bottom of `All` tab on 80x24.
    app.on_key(KeyCode::Char('G'));
    term.draw(|f| app.draw(f)).unwrap();
    let (_, _, scrolled, _) = app.page_view.get();
    assert!(
        scrolled > 0,
        "expected scrolled SC_SETTINGS before tab switch"
    );

    // Pressing `f` switches category and resets scroll back to top (0).
    app.on_key(KeyCode::Char('f'));
    term.draw(|f| app.draw(f)).unwrap();
    let (_, _, after_f, _) = app.page_view.get();
    assert_eq!(
        after_f, 0,
        "`f` category switch must scroll SC_SETTINGS to top"
    );
    let text = rendered(&term);
    assert!(
        text.contains("[ General & Security ]") || text.contains("[ Security ]"),
        "{text}"
    );

    // Scroll down again, then click `Performance & Cache` sub-tab -> scroll resets to 0.
    app.on_key(KeyCode::Char('G'));
    term.draw(|f| app.draw(f)).unwrap();
    let (_, _, scrolled2, _) = app.page_view.get();
    assert!(scrolled2 > 0);
    app.settings_tab = SettingsControlsTab::GeneralSecurity;
    app.settings_sel = 0;
    app.settings_reveal.set(true);
    term.draw(|f| app.draw(f)).unwrap();
    let perf_tab = target_rect(&app, |c| {
        matches!(c, Click::SettingsTab(SettingsControlsTab::PerformanceCache))
    })
    .expect("Performance & Cache tab hitbox");
    // Simulate scroll offset right before clicking the tab.
    let (sc, b, _, max) = app.page_view.get();
    app.page_view.set((sc, b, max, max));
    app.on_click(perf_tab.x, perf_tab.y, area);
    term.draw(|f| app.draw(f)).unwrap();
    let (_, _, after_click, _) = app.page_view.get();
    assert_eq!(
        after_click, 0,
        "Click::SettingsTab must scroll SC_SETTINGS to top"
    );
}

#[test]
fn extra_daemon_settings_keys_are_selectable_scrollable_and_readonly() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::{
        SettingApplyMode, SettingCategory, SettingObservation, SettingSafety, SettingSection,
        SettingSource, SettingValueKindWire,
    };

    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    if let Some(snap) = app.settings_snapshot.as_mut() {
        snap.settings.push(SettingObservation {
            key: "future_policy_gate".into(),
            section: SettingSection::Settings,
            category: SettingCategory::GeneralSecurity,
            value_kind: SettingValueKindWire::Bool,
            apply_mode: SettingApplyMode::Live,
            safety: SettingSafety::Standard,
            env_var: Some("IRLUME_FUTURE_POLICY_GATE".into()),
            source: SettingSource::File,
            effective_value: Some("1".into()),
            default_value: Some("0".into()),
            file_value: Some("1".into()),
            file_invalid: false,
            active_env_var: None,
            env_overridden: false,
            fail_closed: false,
        });
    }
    assert_eq!(app.settings_section_row_count(), 8);

    // Jump to last row (`G`) -> selects extra read-only daemon setting and shows it in Inspector.
    app.on_key(KeyCode::Char('G'));
    assert_eq!(app.settings_sel, 7);
    assert!(app.selected_setting_key().is_none());
    assert_eq!(
        app.selected_extra_settings_observation()
            .map(|o| o.key.as_str()),
        Some("future_policy_gate")
    );
    let text = draw_text_at(&app, 140, 38);
    assert!(text.contains("future_policy_gate"), "{text}");
    assert!(text.contains("Reported by a newer daemon"), "{text}");

    // Pressing Space on the read-only extra setting refuses mutation cleanly.
    app.on_key(KeyCode::Char(' '));
    assert!(app.confirm.is_none());
    assert!(
        app.toasts
            .back()
            .is_some_and(|t| t.message.contains("future_policy_gate")),
        "expected read-only toast for extra settings key"
    );
}

#[test]
fn daemon_override_veto_preserved_on_local_settings_fallback() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::SettingKey;

    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    // Simulate older daemon fallback where local settings_snapshot saw no env override,
    // while usable daemon `self.preferences` (from Health) reports overrides active.
    app.settings_origin = Some(SettingsOrigin::LocalOlderDaemon);
    app.settings_observed_at = None;
    let mut pref = preference_fixture(false);
    pref.consent_overridden = true;
    pref.biopolicy_overridden = true;
    app.preferences = Some(pref);
    app.preferences_observed_at = Some(app.now());

    for key in [
        SettingKey::PrivilegedFaceConsent,
        SettingKey::EnforceBiopolicy,
    ] {
        let obs = app.setting_observation(key);
        assert!(
            app.daemon_env_override(key, &obs).is_some(),
            "daemon_env_override must honor usable self.preferences on LocalOlderDaemon fallback for {key:?}"
        );
        app.confirm = None;
        app.request_setting_set(key, "1");
        assert!(
            app.confirm.is_none(),
            "request_setting_set must block {key:?} when daemon override active on fallback"
        );
        app.request_setting_reset(ConfigResetTarget::Key(key));
        assert!(
            app.confirm.is_none(),
            "request_setting_reset must block {key:?} when daemon override active on fallback"
        );
    }
}

#[test]
fn wide_inspector_enter_toggles_expanded_details_without_clipping() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.screen = SC_CAMERA_CONTROLS;
    app.cam_ctrl_sel = 0; // rgb_blc (has detailed multi-sentence safety note)
    app.cam_ctrl_details_expanded = false;

    // On a 120x26 wide viewport, the default split gives top_area limited rows;
    // pressing Enter expands top_area by tucking V4L2 into its 1-line header.
    let collapsed = draw_text_at(&app, 120, 26);
    assert!(
        collapsed.contains("On-demand camera diagnostics"),
        "{collapsed}"
    );

    app.on_key(KeyCode::Enter);
    assert!(app.cam_ctrl_details_expanded);
    let expanded = draw_text_at(&app, 120, 26);
    assert!(
        expanded.contains("V4L2 · Enter"),
        "wide Enter must tuck V4L2 panel into 1-line summary header:\n{expanded}"
    );
    assert!(
        expanded.contains("min(2,")
            && expanded.contains("maximum)")
            && expanded.contains("untouched"),
        "wide Enter must reveal full rgb_blc safety note without clipping:\n{expanded}"
    );
    assert!(
        expanded.contains("[p] Inspect V4L2"),
        "tucked V4L2 header must keep [p] Inspect V4L2 accessible:\n{expanded}"
    );

    // On a taller 140x38 viewport, Enter also fits both header and full safety note unclipped.
    let expanded_tall = draw_text_at(&app, 140, 38);
    assert!(
        expanded_tall.contains("RGB Backlight Compensation")
            && expanded_tall.contains("min(2,")
            && expanded_tall.contains("maximum)")
            && expanded_tall.contains("untouched"),
        "140x38 wide Enter must show full header + safety note:\n{expanded_tall}"
    );

    // Pressing Enter again restores the full V4L2 panel.
    app.on_key(KeyCode::Enter);
    assert!(!app.cam_ctrl_details_expanded);
    let restored = draw_text_at(&app, 120, 26);
    assert!(
        restored.contains("On-demand camera diagnostics"),
        "{restored}"
    );
}

#[test]
fn selection_clamps_to_last_compiled_key_when_extra_daemon_rows_disappear() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::{
        SettingApplyMode, SettingCategory, SettingObservation, SettingSafety, SettingSection,
        SettingSource, SettingValueKindWire,
    };

    let make_extra =
        |key: &str, section: SettingSection, category: SettingCategory| SettingObservation {
            key: key.into(),
            section,
            category,
            value_kind: SettingValueKindWire::Bool,
            apply_mode: SettingApplyMode::Live,
            safety: SettingSafety::Standard,
            env_var: None,
            source: SettingSource::File,
            effective_value: Some("1".into()),
            default_value: Some("0".into()),
            file_value: Some("1".into()),
            file_invalid: false,
            active_env_var: None,
            env_overridden: false,
            fail_closed: false,
        };

    let mut app = camera_controls_app();
    if let Some(snap) = app.settings_snapshot.as_mut() {
        snap.settings.push(make_extra(
            "future_cam_key",
            SettingSection::Camera,
            SettingCategory::CameraIr,
        ));
        snap.settings.push(make_extra(
            "future_settings_key",
            SettingSection::Settings,
            SettingCategory::GeneralSecurity,
        ));
    }

    // 1. Camera Controls: select trailing extra row, then remove it -> clamps to last compiled key.
    app.screen = SC_CAMERA_CONTROLS;
    app.on_key(KeyCode::Char('G'));
    assert_eq!(app.cam_ctrl_sel, app.camera_control_keys().len());
    assert_eq!(app.cam_ctrl_sel, 16);
    assert!(app.selected_setting_key().is_none());
    if let Some(snap) = app.settings_snapshot.as_mut() {
        snap.settings.retain(|o| o.key != "future_cam_key");
    }
    let last_cam = app.camera_control_keys().last().copied();
    assert_eq!(
        app.selected_setting_key(),
        last_cam,
        "clamped Camera Controls selection must land on last compiled key, matching rendering"
    );
    app.confirm = None;
    app.on_key(KeyCode::Char(' '));
    assert!(
        matches!(
            app.confirm,
            Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key, .. })))
                if Some(key) == last_cam
        ),
        "Space after trailing extra Camera Controls row disappears must target last compiled key"
    );
    app.confirm = None;

    // 2. Settings: select trailing extra row, then remove it -> clamps to last compiled key.
    app.screen = SC_SETTINGS;
    app.on_key(KeyCode::Char('G'));
    assert_eq!(app.settings_sel, 7);
    assert!(app.selected_setting_key().is_none());
    if let Some(snap) = app.settings_snapshot.as_mut() {
        snap.settings.retain(|o| o.key != "future_settings_key");
    }
    let last_set = app.settings_section_keys().last().copied();
    assert_eq!(
        app.selected_setting_key(),
        last_set,
        "clamped Settings selection must land on last compiled key, matching rendering"
    );
    app.on_key(KeyCode::Char(' '));
    assert!(
        matches!(
            app.confirm,
            Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key, .. })))
                if Some(key) == last_set
        ),
        "Space after trailing extra Settings row disappears must target last compiled key"
    );
}

#[test]
fn fresher_light_preferences_preserve_saved_file_provenance_when_value_matches() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{SettingKey, SettingSource};

    let mut app = camera_controls_app();
    let t0 = app.now();
    let t_snap = t0 + Duration::from_secs(10);
    let t_light = t0 + Duration::from_secs(15);
    app.clock_override = Some(t_light);

    // Daemon snapshot at t=10 explicitly saved default-valued `privileged_face_consent=1`.
    let mut snap = synthetic_settings_snapshot();
    if let Some(obs) = snap
        .settings
        .iter_mut()
        .find(|o| o.setting_key() == Some(SettingKey::PrivilegedFaceConsent))
    {
        obs.source = SettingSource::File;
        obs.file_value = Some("1".into());
        obs.effective_value = Some("1".into());
    }
    let gen = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx, rx) = mpsc::channel();
    app.settings_load = Some(rx);
    tx.send(SettingsPollOutcome {
        generation: gen,
        snapshot: snap,
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: t_snap,
    })
    .unwrap();
    app.poll();

    // Fresher light poll at t=15 reports matching `privileged_face_consent = Some(true)`.
    let mut pref = preference_fixture(false);
    pref.privileged_face_consent = Some(true);
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(pref),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_light), None, None],
    });
    assert!(app.preferences_strictly_newer_than_settings());

    let obs = app.setting_observation(SettingKey::PrivilegedFaceConsent);
    assert_eq!(obs.effective_value.as_deref(), Some("1"));
    assert_eq!(
        obs.source,
        SettingSource::File,
        "matching fresher light PreferencesState must preserve SettingSource::File provenance"
    );
    assert_eq!(obs.file_value.as_deref(), Some("1"));
}

#[test]
fn compact_inspector_enter_wraps_full_rgb_blc_safety_note_at_80x24_and_90x24() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.screen = SC_CAMERA_CONTROLS;
    app.cam_ctrl_sel = 0; // rgb_blc
    app.cam_ctrl_details_expanded = false;
    app.on_key(KeyCode::Enter);
    assert!(app.cam_ctrl_details_expanded);

    for (w, h) in [(80u16, 24u16), (90u16, 24u16)] {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| app.draw_window(f)).unwrap();
        let text = rendered(&term);
        assert!(
            text.contains("min(2,")
                && text.contains("maximum)")
                && text.contains("rgb_blc_policy")
                && text.contains("kill")
                && text.contains("switch")
                && text.contains("untouched")
                && text.contains("Takes")
                && text.contains("effect live."),
            "{w}x{h} expanded compact Inspector must wrap and reveal the full rgb_blc safety note:\n{text}"
        );
        assert!(
            text.contains("[p] Inspect V4L2"),
            "{w}x{h} expanded compact Inspector must keep [p] Inspect V4L2 visible:\n{text}"
        );
        assert!(
            target_rect(&app, |c| matches!(c, Click::InspectV4l2)).is_some(),
            "{w}x{h} expanded compact Inspector must keep Click::InspectV4l2 clickable"
        );
    }
}

#[test]
fn compact_inspector_enter_wraps_full_profile_rgb_blc_safety_note_at_80x24_and_90x24() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    app.screen = SC_CAMERA_CONTROLS;
    let idx = app
        .camera_control_keys()
        .iter()
        .position(|&k| k == irlume_common::settings::SettingKey::ProfileRgbBlc)
        .expect("profile_rgb_blc must be in camera controls");
    app.cam_ctrl_sel = idx;
    app.cam_ctrl_details_expanded = false;
    app.on_key(KeyCode::Enter);
    assert!(app.cam_ctrl_details_expanded);

    for (w, h) in [(80u16, 24u16), (90u16, 24u16)] {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| app.draw_window(f)).unwrap();
        let text = rendered(&term);
        assert!(
            text.contains("preferred_rgb_blc")
                && text.contains("IRLUME_PROFILE_RGB_BLC=0/ignore")
                && text.contains("compiled")
                && text.contains("auto.")
                && text.contains("Takes")
                && text.contains("effect live."),
            "{w}x{h} expanded compact Inspector must wrap and reveal the full profile_rgb_blc safety note:\n{text}"
        );
        assert!(
            text.contains("[p] Inspect V4L2"),
            "{w}x{h} expanded compact Inspector must keep [p] Inspect V4L2 visible:\n{text}"
        );
        assert!(
            target_rect(&app, |c| matches!(c, Click::InspectV4l2)).is_some(),
            "{w}x{h} expanded compact Inspector must keep Click::InspectV4l2 clickable"
        );
    }
}

#[test]
fn daemon_unavailable_blocks_consent_and_biopolicy_set_and_single_key_reset() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::SettingKey;

    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    // Simulate unreachable daemon with local fallback snapshot (where local
    // observation reported default values without seeing daemon drop-ins).
    app.settings_origin = Some(SettingsOrigin::LocalDaemonUnavailable);
    app.settings_observed_at = None;
    app.preferences = None;
    app.preferences_observed_at = None;
    app.freshness
        .observation_mut(Source::Preferences)
        .invalidate();
    assert!(!app.source_usable(Source::Preferences));

    for key in [
        SettingKey::PrivilegedFaceConsent,
        SettingKey::EnforceBiopolicy,
    ] {
        app.confirm = None;
        app.toasts.clear();
        app.request_setting_set(key, "0");
        assert!(
            app.confirm.is_none(),
            "daemon-unavailable guard must block request_setting_set for {key:?}"
        );
        let toast = app.toasts.back().expect("daemon-unavailable warning toast");
        assert_eq!(toast.kind, ToastKind::Warn);
        assert!(
            toast.message.contains("daemon observation unavailable"),
            "unexpected toast: {}",
            toast.message
        );

        app.confirm = None;
        app.toasts.clear();
        app.request_setting_reset(ConfigResetTarget::Key(key));
        assert!(
            app.confirm.is_none(),
            "daemon-unavailable guard must block single-key reset for {key:?}"
        );
        assert!(app
            .toasts
            .back()
            .is_some_and(|t| t.message.contains("daemon observation unavailable")));
    }
}

#[test]
fn v4l2_inspect_in_flight_gates_actions_surfaces_task_footer_and_allows_quit() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = camera_controls_app();
    let (_tx, rx) = mpsc::channel();
    app.v4l2_inspect = V4l2InspectState::Probing;
    app.v4l2_inspect_load = Some(V4l2InspectLoad::from_rx(rx));
    assert!(app.daemon_task_running());

    // Footer switches to in-flight task warning while V4L2 inspect holds the camera.
    let text = draw_text_at(&app, 140, 38);
    assert!(
        text.contains("quit · task keeps running"),
        "in-flight V4L2 inspect must show task-running footer:\n{text}"
    );

    // Other page mutations, Command Palette, and Context Menu are gated while running.
    app.on_key(KeyCode::Char(' '));
    assert!(app.confirm.is_none());
    app.toggle_command_palette();
    assert!(app.palette.is_none());
    app.on_right_click(10, 5, Rect::new(0, 0, 140, 38));
    assert!(app.context_menu.is_none());

    // Esc logs notice without quitting; `q` opens quit confirmation, `[y]` exits.
    app.on_key(KeyCode::Esc);
    assert!(!app.quit);
    app.on_key(KeyCode::Char('q'));
    assert!(!app.quit && matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
    app.on_key(KeyCode::Char('y'));
    assert!(app.quit);
}

#[test]
fn failed_light_preferences_poll_preserves_fresh_daemon_settings_snapshot() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{SettingKey, SettingSource};

    let mut app = camera_controls_app();
    let now = app.now();

    // Land a fresh daemon SettingsSnapshot with enforce_biopolicy=1.
    let mut snap = synthetic_settings_snapshot();
    if let Some(obs) = snap
        .settings
        .iter_mut()
        .find(|o| o.setting_key() == Some(SettingKey::EnforceBiopolicy))
    {
        obs.source = SettingSource::File;
        obs.file_value = Some("1".into());
        obs.effective_value = Some("1".into());
    }
    let gen = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx, rx) = mpsc::channel();
    app.settings_load = Some(rx);
    tx.send(SettingsPollOutcome {
        generation: gen,
        snapshot: snap,
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: now,
    })
    .unwrap();
    app.poll();

    // A subsequent light poll whose PreferencesStatus sub-query failed (`None`)
    // while daemon is up must NOT wipe the fresh daemon SettingsSnapshot.
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [Some(now), None, None, None],
    });
    assert!(app.preferences.is_none());
    assert!(app.preferences_observed_at.is_none());
    assert!(
        app.settings_snapshot.is_some(),
        "failed light Preferences poll must preserve fresh daemon SettingsSnapshot"
    );
    assert_eq!(app.settings_origin, Some(SettingsOrigin::Daemon));
    assert!(app.source_usable(Source::Preferences));
    assert_eq!(app.preference_state().enforce_biopolicy, Some(true));
}

#[test]
fn rgb_blc_policy_compact_details_render_full_guidance_at_80x24_and_90x24() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::SettingKey;

    let mut app = camera_controls_app();
    app.screen = SC_CAMERA_CONTROLS;
    let keys = app.camera_control_keys();
    let pol_idx = keys
        .iter()
        .position(|&k| k == SettingKey::RgbBlcPolicy)
        .expect("rgb_blc_policy in camera_controls_keys");
    app.cam_ctrl_sel = pol_idx;
    app.cam_ctrl_details_expanded = false;
    app.on_key(KeyCode::Enter);
    assert!(app.cam_ctrl_details_expanded);

    for (w, h) in [(80u16, 24u16), (90, 24)] {
        let text = draw_text_at(&app, w, h);
        let flat: String = text
            .replace('│', " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            flat.contains("two-sided PAD verification")
                && flat.contains("print/screen attacks")
                && flat.contains("rgb_blc=0 forces keep. Live.")
                && flat.contains("[p] Inspect V4L2"),
            "expanded compact details strip at {w}x{h} must render full RgbBlcPolicy guidance unclipped:\n{text}"
        );
    }
}

#[test]
fn rgb_blc_policy_default_auto_allows_explicit_save_while_saved_auto_is_noop() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use irlume_common::settings::{SettingKey, SettingSource};

    let mut app = camera_controls_app();
    app.screen = SC_CAMERA_CONTROLS;

    // 1. When rgb_blc_policy is at built-in Default (file_value == None), selecting
    //    `auto` must open the confirmation modal so operators can explicitly persist
    //    `rgb_blc_policy=auto` to override a matched cameras.d schema-v3 profile.
    if let Some(snap) = app.settings_snapshot.as_mut() {
        if let Some(obs) = snap
            .settings
            .iter_mut()
            .find(|o| o.setting_key() == Some(SettingKey::RgbBlcPolicy))
        {
            obs.source = SettingSource::Default;
            obs.file_value = None;
            obs.effective_value = Some("auto".into());
        }
    }
    app.confirm = None;
    app.toasts.clear();
    app.request_setting_set(SettingKey::RgbBlcPolicy, "auto");
    assert!(
        matches!(
            &app.confirm,
            Some((_, _, ConfirmAct::Sus(Suspend::ConfigSet { key, value, .. })))
                if *key == SettingKey::RgbBlcPolicy && value == "auto"
        ),
        "default rgb_blc_policy with file_value=None must allow explicit save of auto"
    );

    // 2. Once `rgb_blc_policy=auto` is already saved in settings.conf (file_value == Some("auto")),
    //    selecting `auto` again returns the no-op toast without opening a modal.
    if let Some(snap) = app.settings_snapshot.as_mut() {
        if let Some(obs) = snap
            .settings
            .iter_mut()
            .find(|o| o.setting_key() == Some(SettingKey::RgbBlcPolicy))
        {
            obs.source = SettingSource::File;
            obs.file_value = Some("auto".into());
            obs.effective_value = Some("auto".into());
        }
    }
    app.confirm = None;
    app.toasts.clear();
    app.request_setting_set(SettingKey::RgbBlcPolicy, "auto");
    assert!(
        app.confirm.is_none(),
        "saved rgb_blc_policy=auto must not open a redundant confirmation modal"
    );
    let toast = app
        .toasts
        .back()
        .expect("expected already-set toast for saved rgb_blc_policy=auto");
    assert_eq!(toast.message, "rgb_blc_policy is already set to auto");
}

#[test]
fn forbid_external_cameras_preserves_env_override_provenance_after_light_poll() {
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{SettingKey, SettingSource};

    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env = EnvRestoreGuard::capture(&[
        "IRLUME_FORBID_EXTERNAL_CAMERAS",
        "IRLUME_CAMERA_REQUIRE_FIXED",
    ]);
    std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
    std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");

    let mut app = camera_controls_app();
    app.screen = SC_CAMERA_CONTROLS;
    let t0 = app.now();
    let t_settings = t0 + Duration::from_secs(10);
    let t_light = t0 + Duration::from_secs(15);
    app.clock_override = Some(t_light);

    // 1. Worker::Settings delivers ForbidExternalCameras with EnvOverride
    //    (e.g. IRLUME_CAMERA_REQUIRE_FIXED=1 overriding settings.conf=0).
    let mut daemon_snap = synthetic_settings_snapshot();
    if let Some(obs) = daemon_snap
        .settings
        .iter_mut()
        .find(|s| s.key == SettingKey::ForbidExternalCameras.as_str())
    {
        obs.source = SettingSource::EnvOverride;
        obs.effective_value = Some("1".to_owned());
        obs.file_value = Some("0".to_owned());
        obs.env_overridden = true;
        obs.active_env_var = Some("IRLUME_CAMERA_REQUIRE_FIXED".to_owned());
    }
    let gen = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx, rx) = mpsc::channel();
    app.settings_load = Some(rx);
    tx.send(SettingsPollOutcome {
        generation: gen,
        snapshot: daemon_snap,
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: t_settings,
    })
    .unwrap();
    app.poll();

    // 2. Worker::Light polls afterward with matching forbid_external_cameras=Some(true).
    let mut prefs = preference_fixture(false);
    prefs.forbid_external_cameras = Some(true);
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(prefs),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_light), None, None],
    });

    let obs = app.setting_observation(SettingKey::ForbidExternalCameras);
    assert_eq!(
        obs.source,
        SettingSource::EnvOverride,
        "Worker::Light must not clobber ForbidExternalCameras EnvOverride provenance"
    );
    assert!(obs.env_overridden);
    assert_eq!(
        obs.active_env_var.as_deref(),
        Some("IRLUME_CAMERA_REQUIRE_FIXED")
    );
    assert_eq!(obs.file_value.as_deref(), Some("0"));
    assert_eq!(
        app.daemon_env_override(SettingKey::ForbidExternalCameras, &obs)
            .as_deref(),
        Some("IRLUME_CAMERA_REQUIRE_FIXED"),
        "daemon_env_override must remain active for ForbidExternalCameras after Worker::Light"
    );

    // 3. Same check when IRLUME_FORBID_EXTERNAL_CAMERAS=0 overrides settings.conf=1.
    let t_settings2 = t0 + Duration::from_secs(20);
    let t_light2 = t0 + Duration::from_secs(25);
    app.clock_override = Some(t_light2);
    let mut daemon_snap2 = synthetic_settings_snapshot();
    if let Some(obs) = daemon_snap2
        .settings
        .iter_mut()
        .find(|s| s.key == SettingKey::ForbidExternalCameras.as_str())
    {
        obs.source = SettingSource::EnvOverride;
        obs.effective_value = Some("0".to_owned());
        obs.file_value = Some("1".to_owned());
        obs.env_overridden = true;
        obs.active_env_var = Some("IRLUME_FORBID_EXTERNAL_CAMERAS".to_owned());
    }
    let gen2 = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx2, rx2) = mpsc::channel();
    app.settings_load = Some(rx2);
    tx2.send(SettingsPollOutcome {
        generation: gen2,
        snapshot: daemon_snap2,
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: t_settings2,
    })
    .unwrap();
    app.poll();

    let mut prefs2 = preference_fixture(false);
    prefs2.forbid_external_cameras = Some(false);
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(prefs2),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_light2), None, None],
    });
    let obs2 = app.setting_observation(SettingKey::ForbidExternalCameras);
    assert_eq!(obs2.source, SettingSource::EnvOverride);
    assert!(obs2.env_overridden);
    assert_eq!(
        obs2.active_env_var.as_deref(),
        Some("IRLUME_FORBID_EXTERNAL_CAMERAS")
    );
    assert_eq!(obs2.file_value.as_deref(), Some("1"));

    // 4. If Worker::Light observes a genuinely DIFFERENT effective value (e.g.
    //    daemon restarted without the env override), the fresh value wins.
    let t_light3 = t0 + Duration::from_secs(30);
    app.clock_override = Some(t_light3);
    let mut prefs3 = preference_fixture(false);
    prefs3.forbid_external_cameras = Some(true);
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(prefs3),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_light3), None, None],
    });
    let obs3 = app.setting_observation(SettingKey::ForbidExternalCameras);
    assert_eq!(obs3.effective_value.as_deref(), Some("1"));
    assert!(!obs3.env_overridden);

    // 5. If `settings_origin` is NOT `SettingsOrigin::Daemon` (e.g. local fallback),
    //    a matching `ForbidExternalCameras` EnvOverride in `settings_snapshot` must
    //    NOT be preserved across `Worker::Light`, keeping `setting_observation`
    //    strictly consistent with `daemon_env_override() == None`.
    let t_settings4 = t0 + Duration::from_secs(35);
    let t_light4 = t0 + Duration::from_secs(40);
    app.clock_override = Some(t_light4);
    let mut local_snap = synthetic_settings_snapshot();
    if let Some(obs) = local_snap
        .settings
        .iter_mut()
        .find(|s| s.key == SettingKey::ForbidExternalCameras.as_str())
    {
        obs.source = SettingSource::EnvOverride;
        obs.effective_value = Some("1".to_owned());
        obs.file_value = Some("0".to_owned());
        obs.env_overridden = true;
        obs.active_env_var = Some("IRLUME_CAMERA_REQUIRE_FIXED".to_owned());
    }
    let gen4 = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx4, rx4) = mpsc::channel();
    app.settings_load = Some(rx4);
    tx4.send(SettingsPollOutcome {
        generation: gen4,
        snapshot: local_snap,
        origin: SettingsOrigin::LocalDaemonUnavailable,
        read_only: None,
        observed_at: t_settings4,
    })
    .unwrap();
    app.poll();

    let mut prefs4 = preference_fixture(false);
    prefs4.forbid_external_cameras = Some(true);
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(prefs4),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_light4), None, None],
    });
    let obs4 = app.setting_observation(SettingKey::ForbidExternalCameras);
    assert_eq!(
        app.daemon_env_override(SettingKey::ForbidExternalCameras, &obs4),
        None
    );
    assert_ne!(
        obs4.source,
        SettingSource::EnvOverride,
        "non-Daemon settings_origin must not preserve stale EnvOverride on ForbidExternalCameras"
    );
    assert!(!obs4.env_overridden);
}

#[test]
fn overridden_biopolicy_and_consent_preserve_file_value_after_newer_light_poll() {
    use irlume_common::client::SettingsOrigin;
    use irlume_common::settings::{SettingKey, SettingSource};

    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _env =
        EnvRestoreGuard::capture(&["IRLUME_ENFORCE_BIOPOLICY", "IRLUME_PRIVILEGED_FACE_CONSENT"]);
    std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
    std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");

    let mut app = camera_controls_app();
    app.screen = SC_SETTINGS;
    let t0 = app.now();
    let t_settings = t0 + Duration::from_secs(10);
    let t_light = t0 + Duration::from_secs(15);
    app.clock_override = Some(t_light);

    // 1. Worker::Settings (Daemon) delivers daemon env overrides shadowing
    //    saved settings.conf entries for EnforceBiopolicy and PrivilegedFaceConsent.
    let mut daemon_snap = synthetic_settings_snapshot();
    if let Some(obs) = daemon_snap
        .settings
        .iter_mut()
        .find(|s| s.key == SettingKey::EnforceBiopolicy.as_str())
    {
        obs.source = SettingSource::EnvOverride;
        obs.effective_value = Some("1".to_owned());
        obs.file_value = Some("0".to_owned());
        obs.file_invalid = false;
        obs.fail_closed = false;
        obs.env_overridden = true;
        obs.active_env_var = Some("IRLUME_ENFORCE_BIOPOLICY".to_owned());
    }
    if let Some(obs) = daemon_snap
        .settings
        .iter_mut()
        .find(|s| s.key == SettingKey::PrivilegedFaceConsent.as_str())
    {
        obs.source = SettingSource::EnvOverride;
        obs.effective_value = Some("0".to_owned());
        obs.file_value = Some("1".to_owned());
        obs.file_invalid = true;
        obs.fail_closed = true;
        obs.env_overridden = true;
        obs.active_env_var = Some("IRLUME_PRIVILEGED_FACE_CONSENT".to_owned());
    }
    let gen = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx, rx) = mpsc::channel();
    app.settings_load = Some(rx);
    tx.send(SettingsPollOutcome {
        generation: gen,
        snapshot: daemon_snap,
        origin: SettingsOrigin::Daemon,
        read_only: None,
        observed_at: t_settings,
    })
    .unwrap();
    app.poll();

    // 2. Strictly newer Worker::Light ticks with matching overridden values.
    let mut prefs = preference_fixture(false);
    prefs.enforce_biopolicy = Some(true);
    prefs.biopolicy_overridden = true;
    prefs.privileged_face_consent = Some(false);
    prefs.consent_overridden = true;
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(prefs),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_light), None, None],
    });

    let bio = app.setting_observation(SettingKey::EnforceBiopolicy);
    assert_eq!(bio.source, SettingSource::EnvOverride);
    assert!(bio.env_overridden);
    assert_eq!(bio.effective_value.as_deref(), Some("1"));
    assert_eq!(
        bio.file_value.as_deref(),
        Some("0"),
        "overridden EnforceBiopolicy must preserve saved settings.conf file_value after Worker::Light"
    );

    let consent = app.setting_observation(SettingKey::PrivilegedFaceConsent);
    assert_eq!(consent.source, SettingSource::EnvOverride);
    assert!(consent.env_overridden);
    assert_eq!(consent.effective_value.as_deref(), Some("0"));
    assert_eq!(
        consent.file_value.as_deref(),
        Some("1"),
        "overridden PrivilegedFaceConsent must preserve saved settings.conf file_value after Worker::Light"
    );
    assert!(consent.file_invalid);
    assert!(consent.fail_closed);

    // 3. Selecting EnforceBiopolicy on SC_SETTINGS renders `enforce_biopolicy=0`
    //    in the right-hand Inspector, never `(not set in settings.conf)`.
    let bio_idx = app
        .settings_section_keys()
        .iter()
        .position(|&k| k == SettingKey::EnforceBiopolicy)
        .expect("EnforceBiopolicy row in Settings");
    app.settings_sel = bio_idx;
    let rendered = draw_text_at(&app, 140, 38);
    assert!(
        rendered.contains("enforce_biopolicy=0"),
        "Inspector must show shadowed settings.conf value:\n{rendered}"
    );
    assert!(
        !rendered.contains("(not set in settings.conf)"),
        "Inspector must not claim shadowed entry is absent:\n{rendered}"
    );

    // 4. Non-Daemon settings_origin must NOT preserve stale snapshot file_value.
    let t_settings2 = t0 + Duration::from_secs(20);
    let t_light2 = t0 + Duration::from_secs(25);
    app.clock_override = Some(t_light2);
    let mut local_snap = synthetic_settings_snapshot();
    if let Some(obs) = local_snap
        .settings
        .iter_mut()
        .find(|s| s.key == SettingKey::EnforceBiopolicy.as_str())
    {
        obs.source = SettingSource::EnvOverride;
        obs.effective_value = Some("1".to_owned());
        obs.file_value = Some("0".to_owned());
        obs.env_overridden = true;
        obs.active_env_var = Some("IRLUME_ENFORCE_BIOPOLICY".to_owned());
    }
    let gen2 = app.freshness.cycle(Worker::Settings).generation();
    assert!(app.freshness.cycle_mut(Worker::Settings).begin());
    let (tx2, rx2) = mpsc::channel();
    app.settings_load = Some(rx2);
    tx2.send(SettingsPollOutcome {
        generation: gen2,
        snapshot: local_snap,
        origin: SettingsOrigin::LocalDaemonUnavailable,
        read_only: None,
        observed_at: t_settings2,
    })
    .unwrap();
    app.poll();

    let mut prefs2 = preference_fixture(false);
    prefs2.enforce_biopolicy = Some(true);
    prefs2.biopolicy_overridden = true;
    app.apply_light(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: None,
        preferences: Some(prefs2),
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [None, Some(t_light2), None, None],
    });
    let bio_local = app.setting_observation(SettingKey::EnforceBiopolicy);
    assert_eq!(
        bio_local.file_value, None,
        "non-Daemon settings_origin must not preserve stale file_value on overridden EnforceBiopolicy"
    );
}

#[test]
fn pr4_preferences_compact_backend_reveal_and_offscreen_space_guard() {
    use irlume_common::settings::SettingKey;

    let _guard = dead_socket();
    let mut app = camera_controls_app();
    app.enter_screen(SC_SETTINGS);

    // VM-VIS-001: At 80x24 and 90x24, Preferences shows compact backend summary
    // AND immediately displays actionable settings above the fold on entry.
    for (w, h) in [(80u16, 24u16), (90u16, 24u16)] {
        let frame = draw_text_at(&app, w, h);
        assert!(
            frame.contains("Inference backend") && frame.contains("Face Sensor Policy"),
            "{w}x{h} Preferences must show backend summary and first actionable setting on entry:\n{frame}"
        );
    }

    // TUI-BUG-009: Select the bottom row (`ModelCache`), navigate away and return,
    // resize from 160x45 to 80x24, and toggle Activity: selected row is revealed.
    let keys = app.settings_section_keys();
    let mc_idx = keys
        .iter()
        .position(|&k| k == SettingKey::ModelCache)
        .expect("ModelCache present");
    app.settings_sel = mc_idx;
    let _ = draw_text_at(&app, 160, 45);
    app.enter_screen(SC_REPAIR);
    app.enter_screen(SC_SETTINGS);
    let returned = draw_text_at(&app, 80, 24);
    assert!(
        returned.contains("Model Cache"),
        "returning to Preferences at 80x24 must reveal selected Model Cache:\n{returned}"
    );

    // Resize from 160x45 to 80x24 reveals selected bottom row automatically.
    let _ = draw_text_at(&app, 160, 45);
    let shrunk = draw_text_at(&app, 80, 24);
    assert!(
        shrunk.contains("Model Cache"),
        "shrinking Preferences from 160x45 to 80x24 must reveal selected Model Cache:\n{shrunk}"
    );

    // Manual scroll away from selected row stays respected on ordinary refresh,
    // and Space while offscreen reveals the row first without opening Confirm.
    let (_, bounds, _, max) = app.page_view.get();
    assert!(max > 0);
    app.page_view.set((SC_SETTINGS, bounds, 0, max));
    app.settings_reveal.set(false);
    let scrolled_top = draw_text_at(&app, 80, 24);
    assert!(
        !scrolled_top.contains("Model Cache"),
        "manual scroll to top must stay at top on ordinary redraw:\n{scrolled_top}"
    );
    app.confirm = None;
    app.on_key(KeyCode::Char(' '));
    assert!(
        app.confirm.is_none(),
        "Space while selected row is offscreen must reveal first, never propose toggle blindly"
    );
    let revealed = draw_text_at(&app, 80, 24);
    assert!(
        revealed.contains("Model Cache"),
        "first Space must reveal the offscreen selected row:\n{revealed}"
    );
    // Second Space now that the row is visible opens the confirmation dialog.
    app.on_key(KeyCode::Char(' '));
    assert!(
        app.confirm.is_some(),
        "second Space on visible selected row must open confirmation modal"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_settings_filter_clear_and_tab_switch_preserve_selected_setting_key() {
    use irlume_common::settings::SettingKey;

    let _guard = dead_socket();
    // 1. Preferences: select ModelCache (`G`), filter "cache", clear via Esc,
    //    Click::ClearFilter, Backspace, zero-match "cachez" -> Backspace/Esc, and tab switch.
    let mut app = camera_controls_app();
    app.enter_screen(SC_SETTINGS);
    app.on_key(KeyCode::Char('G'));
    assert_eq!(app.selected_setting_key(), Some(SettingKey::ModelCache));

    // Filter "cache" -> Esc clears filter and preserves ModelCache.
    app.open_filter_bar();
    for ch in "cache".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    assert_eq!(app.selected_setting_key(), Some(SettingKey::ModelCache));
    app.on_key(KeyCode::Esc);
    assert!(app.active_filter_query().is_none());
    assert_eq!(
        app.selected_setting_key(),
        Some(SettingKey::ModelCache),
        "Esc clearing Preferences filter must preserve ModelCache instead of jumping to index 0"
    );

    // Filter "cache" -> Click::ClearFilter preserves ModelCache.
    app.open_filter_bar();
    for ch in "cache".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    app.clear_filter_bar();
    assert_eq!(
        app.selected_setting_key(),
        Some(SettingKey::ModelCache),
        "ClearFilter must preserve ModelCache"
    );

    // Filter "cachez" (0 matches) -> Backspace back to "cache" -> Esc preserves ModelCache.
    app.open_filter_bar();
    for ch in "cachez".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    assert!(app.settings_section_keys().is_empty());
    app.on_key(KeyCode::Backspace);
    assert_eq!(app.selected_setting_key(), Some(SettingKey::ModelCache));
    app.on_key(KeyCode::Esc);
    assert_eq!(app.selected_setting_key(), Some(SettingKey::ModelCache));

    // Tab switch All -> PerformanceCache -> All preserves ModelCache.
    app.on_key(KeyCode::Char('f'));
    app.on_key(KeyCode::Char('f'));
    assert_eq!(app.settings_tab, SettingsControlsTab::PerformanceCache);
    assert_eq!(
        app.selected_setting_key(),
        Some(SettingKey::ModelCache),
        "switching to Performance & Cache tab must keep ModelCache selected"
    );
    app.on_key(KeyCode::Char('f'));
    assert_eq!(app.settings_tab, SettingsControlsTab::All);
    assert_eq!(app.selected_setting_key(), Some(SettingKey::ModelCache));

    // 2. Camera Controls: select IgnoreLidState (`G`), filter "lid", Esc preserves it.
    app.enter_screen(SC_CAMERA_CONTROLS);
    app.on_key(KeyCode::Char('G'));
    let last_cam_key = app.selected_setting_key().expect("last camera control key");
    app.open_filter_bar();
    for ch in last_cam_key.as_str().chars() {
        app.on_key(KeyCode::Char(ch));
    }
    assert_eq!(app.selected_setting_key(), Some(last_cam_key));
    app.on_key(KeyCode::Esc);
    assert_eq!(
        app.selected_setting_key(),
        Some(last_cam_key),
        "clearing Camera Controls filter must preserve selected SettingKey"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_preferences_filter_badge_counts_visible_backend_matches() {
    let _guard = dead_socket();
    let mut app = camera_controls_app();
    app.enter_screen(SC_SETTINGS);

    // Search "litert" on All: backend matches, 0/7 settings -> "Backend + 0/7 settings".
    app.open_filter_bar();
    for ch in "litert".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let litert_all = draw_text_at(&app, 80, 24);
    assert!(
        litert_all.contains("Backend + 0/7 settings"),
        "searching 'litert' on Preferences All must count visible backend match:\n{litert_all}"
    );
    assert!(litert_all.contains("Inference backend"), "{litert_all}");

    // Search "onnx" on PerformanceCache tab: matches BOTH backend AND Prepacked ONNX Model Cache!
    app.clear_filter_bar();
    app.settings_tab = SettingsControlsTab::PerformanceCache;
    app.open_filter_bar();
    for ch in "onnx".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let onnx_perf = draw_text_at(&app, 80, 24);
    assert!(
        onnx_perf.contains("Backend + 1/2 settings"),
        "searching 'onnx' on Performance & Cache tab must count backend + 1/2 settings:\n{onnx_perf}"
    );

    // Search "litert" on PerformanceCache tab: matches backend + 0/2 settings.
    app.clear_filter_bar();
    app.open_filter_bar();
    for ch in "litert".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let litert_perf = draw_text_at(&app, 80, 24);
    assert!(
        litert_perf.contains("Backend + 0/2 settings"),
        "searching 'litert' on Performance & Cache tab must count backend + 0/2 settings:\n{litert_perf}"
    );

    // On GeneralSecurity tab, backend section is hidden, so "litert" shows plain 0/N without "Backend +".
    app.clear_filter_bar();
    app.settings_tab = SettingsControlsTab::GeneralSecurity;
    app.open_filter_bar();
    for ch in "litert".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let litert_sec = draw_text_at(&app, 80, 24);
    assert!(
        !litert_sec.contains("Backend +"),
        "General & Security tab hides backend section so badge must not claim Backend match:\n{litert_sec}"
    );

    // Search "cache" on All: matches setting without backend -> plain 1/7.
    app.clear_filter_bar();
    app.settings_tab = SettingsControlsTab::All;
    app.open_filter_bar();
    for ch in "cache".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let cache_all = draw_text_at(&app, 80, 24);
    assert!(
        cache_all.contains("1/7") && !cache_all.contains("Backend +"),
        "searching 'cache' should report plain 1/7:\n{cache_all}"
    );

    // Zero matches ("zzzz") reports 0/7 without "Backend +".
    app.clear_filter_bar();
    app.open_filter_bar();
    for ch in "zzzz".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    let zero_all = draw_text_at(&app, 80, 24);
    assert!(
        zero_all.contains("0/7") && !zero_all.contains("Backend +"),
        "zero-match query must report plain 0/7:\n{zero_all}"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_settings_right_click_clears_f6_and_filter_editing() {
    use irlume_common::settings::SettingKey;

    let _guard = dead_socket();
    for (screen, query, expected_key) in [
        (SC_SETTINGS, "cache", SettingKey::ModelCache),
        (SC_CAMERA_CONTROLS, "blc", SettingKey::RgbBlc),
    ] {
        let mut app = camera_controls_app();
        app.enter_screen(screen);
        app.on_key(KeyCode::F(6));
        assert!(app.action_focus.is_some());
        app.open_filter_bar();
        for ch in query.chars() {
            app.on_key(KeyCode::Char(ch));
        }
        assert!(app.filter_bar_editing());

        let area = Rect::new(0, 0, 120, 34);
        let _ = draw_text_at(&app, area.width, area.height);
        let (row_rect, _, _) = app
            .setting_row_hits
            .borrow()
            .iter()
            .copied()
            .find(|(_, k, _)| *k == expected_key)
            .expect("filtered setting row hitbox");

        app.on_right_click(row_rect.x + 2, row_rect.y, area);
        assert_eq!(app.context_menu.map(|m| m.key), Some(expected_key));
        assert!(
            app.action_focus.is_none(),
            "right-clicking setting row must clear F6 action focus"
        );
        assert!(
            !app.filter_bar_editing(),
            "right-clicking setting row must end filter editing"
        );
        assert_eq!(
            app.active_filter_query(),
            Some(query),
            "right-clicking setting row must preserve the active filter query"
        );

        // Esc dismisses menu and returns keyboard control cleanly to the clicked row.
        app.on_key(KeyCode::Esc);
        assert!(app.context_menu.is_none());
        assert_eq!(app.selected_setting_key(), Some(expected_key));
        drain_loads(&mut app);
        wait_live_done(&mut app);
    }
}

#[test]
fn pr4_preferences_sensor_policy_and_readiness_labels_match_everywhere() {
    let _guard = dead_socket();
    let mut app = camera_controls_app();
    app.enter_screen(SC_SETTINGS);

    let frame = draw_text_at(&app, 140, 56);
    assert!(
        frame.contains("[o] Sensor Policy") && frame.contains("[c] Readiness"),
        "Preferences buttons must use unified Sensor Policy / Readiness labels:\n{frame}"
    );
    assert!(
        !frame.contains("[o] IR-only") && !frame.contains("[c] Policy checks"),
        "Preferences buttons must not retain mismatched IR-only / Policy checks wording:\n{frame}"
    );

    let actions = app.screen_actions();
    assert!(actions
        .iter()
        .any(|(k, l)| *k == "o" && l.contains("Sensor Policy")));
    assert!(actions
        .iter()
        .any(|(k, l)| *k == "c" && l.contains("Readiness")));

    let help = app.help_body();
    assert!(
        help.contains("Sensor Policy") && help.contains("Readiness") && !help.contains("IR-only"),
        "Preferences Help must match unified Sensor Policy / Readiness labels:\n{help}"
    );

    // F6 focus caption uses the same label.
    app.on_key(KeyCode::F(6));
    let f6_frame = draw_text_at(&app, 140, 38);
    assert!(
        f6_frame.contains("Sensor Policy"),
        "F6 focus caption on Preferences must match Sensor Policy:\n{f6_frame}"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_context_menus_render_and_click_corner_close_at_all_edges() {
    use irlume_common::settings::SettingKey;

    let _guard = dead_socket();
    let area = Rect::new(0, 0, 100, 30);
    let edges = [(0u16, 0u16), (99, 0), (0, 29), (99, 29)];

    for (ax, ay) in edges {
        // 1. Settings context menu at all four edges.
        let mut app = camera_controls_app();
        app.screen = SC_CAMERA_CONTROLS;
        app.context_menu = Some(ContextMenuState {
            key: SettingKey::RgbBlc,
            anchor_x: ax,
            anchor_y: ay,
            selected: 0,
        });
        let text = draw_text_at(&app, area.width, area.height);
        assert!(
            text.contains("[×]"),
            "settings context menu at ({ax},{ay}) must render [×]:\n{text}"
        );
        let close_rect = target_rect(&app, |c| matches!(c, Click::DialogKey(KeyCode::Esc)))
            .expect("settings context menu must register corner [×] close hitbox");
        app.on_click(close_rect.x + 1, close_rect.y, area);
        assert!(
            app.context_menu.is_none(),
            "clicking [×] on settings context menu at ({ax},{ay}) must dismiss it"
        );

        // 2. Page context menu at all four edges.
        app.page_context_menu = Some(PageContextMenu {
            title: "Alice".into(),
            anchor_x: ax,
            anchor_y: ay,
            selected: 0,
            items: vec![PageContextMenuItem::key("Rename", "n", 'n')],
        });
        let ptext = draw_text_at(&app, area.width, area.height);
        assert!(
            ptext.contains("[×]"),
            "page context menu at ({ax},{ay}) must render [×]:\n{ptext}"
        );
        let pclose = target_rect(&app, |c| matches!(c, Click::DialogKey(KeyCode::Esc)))
            .expect("page context menu must register corner [×] close hitbox");
        app.on_click(pclose.x + 1, pclose.y, area);
        assert!(
            app.page_context_menu.is_none(),
            "clicking [×] on page context menu at ({ax},{ay}) must dismiss it"
        );
        drain_loads(&mut app);
    }
}

#[test]
fn pr4_review_filter_anchor_preserves_surviving_selection_and_primary_row_space_guard() {
    use irlume_common::settings::SettingKey;

    let _guard = dead_socket();

    // 1. Repro: start on FaceSensorPolicy (row 0), type /cache -> Enter -> Esc.
    //    Clearing the filter MUST keep ModelCache selected instead of snapping
    //    back to stale FaceSensorPolicy!
    let mut app = camera_controls_app();
    app.enter_screen(SC_SETTINGS);
    assert_eq!(
        app.selected_setting_key(),
        Some(SettingKey::FaceSensorPolicy)
    );
    app.open_filter_bar();
    for ch in "cache".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    assert_eq!(app.selected_setting_key(), Some(SettingKey::ModelCache));
    app.on_key(KeyCode::Enter);
    assert!(!app.filter_bar_editing());
    app.on_key(KeyCode::Esc);
    assert!(app.active_filter_query().is_none());
    assert_eq!(
        app.selected_setting_key(),
        Some(SettingKey::ModelCache),
        "/cache -> Enter -> Esc must keep ModelCache selected"
    );

    // 2. Repro: filter "m" -> right-click ModelCache -> Esc (menu) -> Esc (filter)
    //    must keep ModelCache selected.
    app.enter_screen(SC_SETTINGS);
    app.settings_sel = 0;
    app.open_filter_bar();
    app.on_key(KeyCode::Char('m'));
    let area = Rect::new(0, 0, 120, 34);
    let _ = draw_text_at(&app, area.width, area.height);
    let (mc_rect, _, _) = app
        .setting_row_hits
        .borrow()
        .iter()
        .copied()
        .find(|(_, k, _)| *k == SettingKey::ModelCache)
        .expect("ModelCache hitbox while filtering 'm'");
    app.on_right_click(mc_rect.x + 2, mc_rect.y, area);
    assert_eq!(
        app.context_menu.map(|m| m.key),
        Some(SettingKey::ModelCache)
    );
    assert!(app.settings_filter_anchor.is_none());
    app.on_key(KeyCode::Esc); // close context menu
    assert!(app.context_menu.is_none());
    app.on_key(KeyCode::Esc); // clear filter
    assert!(app.active_filter_query().is_none());
    assert_eq!(
        app.selected_setting_key(),
        Some(SettingKey::ModelCache),
        "right-click ModelCache under filter 'm' -> Esc -> Esc must stay on ModelCache"
    );

    // 3. Repro: Enter closing an empty filter bar clears settings_filter_anchor,
    //    and CameraControls scrollbar drag clears settings_filter_anchor.
    app.open_filter_bar();
    app.settings_filter_anchor = Some(views::settings_controls::SettingRowId::Key(
        SettingKey::FaceSensorPolicy,
    ));
    app.on_key(KeyCode::Enter);
    assert!(app.filter_bar.is_none());
    assert!(app.settings_filter_anchor.is_none());

    app.enter_screen(SC_CAMERA_CONTROLS);
    app.settings_filter_anchor = Some(views::settings_controls::SettingRowId::Key(
        SettingKey::RgbBlc,
    ));
    let cam_area = Rect::new(0, 0, 80, 24);
    let _ = draw_text_at(&app, cam_area.width, cam_area.height);
    let drag_track = app.drag_regions.borrow().iter().copied().find(|(_, t)| {
        matches!(
            t,
            DragTarget::PageScrollbar {
                kind: ScrollbarKind::CameraControls,
                ..
            }
        )
    });
    let (track, _) = drag_track.expect("CameraControls scrollbar track at 80x24");
    app.on_mouse_down(track.x, track.bottom().saturating_sub(1), cam_area);
    app.on_mouse_up(track.x, track.bottom().saturating_sub(1), cam_area);
    assert!(
        app.settings_filter_anchor.is_none(),
        "CameraControls scrollbar drag must clear settings_filter_anchor"
    );

    // 4. 1-row offscreen seam: scroll Preferences so line 1 (label + pill) of
    //    FaceSensorPolicy is scrolled offscreen while its line 2 description is
    //    still on screen; pressing Space must reveal rather than proposing toggle.
    app.enter_screen(SC_SETTINGS);
    app.settings_sel = 0;
    app.settings_reveal.set(false);
    let s_area = Rect::new(0, 0, 80, 24);
    let _ = draw_text_at(&app, s_area.width, s_area.height);
    let (sc, bounds, _, max) = app.page_view.get();
    assert_eq!(sc, SC_SETTINGS);
    assert!(max > 0);
    // Walk scroll from 0..=max to find the exact 1-row seam where line 2 of
    // FaceSensorPolicy is still in `setting_row_hits` while its primary line is offscreen.
    let mut tested_seam = false;
    for offset in 1..=max {
        app.page_view.set((SC_SETTINGS, bounds, offset, max));
        app.settings_reveal.set(false);
        let _ = draw_text_at(&app, s_area.width, s_area.height);
        let has_hit = app
            .setting_row_hits
            .borrow()
            .iter()
            .any(|(_, k, _)| *k == SettingKey::FaceSensorPolicy);
        let primary_vis = app.settings_selected_primary_visible.get();
        if has_hit && !primary_vis {
            tested_seam = true;
            app.confirm = None;
            app.on_key(KeyCode::Char(' '));
            assert!(
                app.confirm.is_none(),
                "Space when only description line is visible (primary line offscreen) must reveal first"
            );
            assert!(app.settings_reveal.get());
            break;
        }
    }
    assert!(
        tested_seam,
        "expected to hit the 1-row offscreen primary-line seam while scrolling Preferences at 80x24"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn v4l2_inspect_uses_120s_budget_cancels_on_invalidation_quit_and_drop_and_scrubs_errors() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::Ordering;

    assert_eq!(
        sheets::camera_diag_sheet::CAMERA_DIAG_TIMEOUT,
        Duration::from_secs(120)
    );

    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&["IRLUME_SOCKET"]);
    let sock = std::env::temp_dir().join(format!(
        "irlume-v4l2-cancel-scrub-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock);
    struct RemoveSock(std::path::PathBuf);
    impl Drop for RemoveSock {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _rm = RemoveSock(sock.clone());
    std::env::set_var("IRLUME_SOCKET", &sock);

    // 1. Invalidation, confirmed quit, and App drop each cancel an in-flight blocking
    //    CameraDiagnostics RPC promptly instead of hanging for the 120s diagnostics budget.
    for mode in ["invalidate", "quit", "drop"] {
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let (accepted_tx, accepted_rx) = mpsc::channel();
        let (eof_tx, eof_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let req: irlume_common::Request = serde_json::from_str(&line).unwrap();
            assert!(matches!(req, irlume_common::Request::CameraDiagnostics));
            accepted_tx.send(()).unwrap();
            let mut buf = [0u8; 16];
            let _ = reader.read(&mut buf);
            let _ = eof_tx.send(());
        });

        let mut app = camera_controls_app();
        inert_workers(&mut app);
        app.screen = SC_CAMERA_CONTROLS;
        app.start_v4l2_inspect();
        let cancel_flag = std::sync::Arc::clone(
            &app.v4l2_inspect_load
                .as_ref()
                .expect("in-flight V4L2 inspect handle")
                .cancel,
        );
        assert!(!cancel_flag.load(Ordering::Relaxed));
        accepted_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("worker must connect and send CameraDiagnostics");

        match mode {
            "invalidate" => {
                app.invalidate_v4l2_inspect();
                assert_eq!(app.v4l2_inspect, V4l2InspectState::Idle);
                assert!(app.v4l2_inspect_load.is_none());
            }
            "quit" => {
                app.on_key(KeyCode::Char('q'));
                assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
                app.on_key(KeyCode::Char('y'));
                assert!(app.quit);
                assert!(app.v4l2_inspect_load.is_none());
            }
            "drop" => {
                drop(app);
            }
            _ => unreachable!(),
        }

        assert!(
            cancel_flag.load(Ordering::Relaxed),
            "{mode}: cancel flag must be set"
        );
        eof_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap_or_else(|e| panic!("{mode}: worker failed to close socket on cancel: {e}"));
        server.join().unwrap();
    }

    // 2. Raw daemon error text with ANSI escapes and control bytes is scrubbed on receipt AND render.
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        let reply = irlume_common::Response::Error("camera\x1b[31m\x07 fault\nnext".into());
        let mut out = serde_json::to_vec(&reply).unwrap();
        out.push(b'\n');
        stream.write_all(&out).unwrap();
    });

    let mut app = camera_controls_app();
    inert_workers(&mut app);
    app.screen = SC_CAMERA_CONTROLS;
    app.start_v4l2_inspect();
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.v4l2_inspect_load.is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
        app.poll();
    }
    server.join().unwrap();
    match &app.v4l2_inspect {
        V4l2InspectState::Error(msg) => {
            assert!(
                !msg.contains('\x1b') && !msg.contains('\x07') && !msg.contains('\n'),
                "{msg:?}"
            );
            assert!(msg.contains("camera") && msg.contains("fault"), "{msg:?}");
        }
        other => panic!("expected scrubbed Error state, got {other:?}"),
    }

    // Defense-in-depth render scrubbing even when raw control chars sit in V4l2InspectState::Error.
    app.v4l2_inspect = V4l2InspectState::Error("raw\x1b[31m\x07err\nline".into());
    for (w, h) in [(140u16, 38u16), (80u16, 24u16)] {
        let rendered = draw_text_at(&app, w, h);
        assert!(
            !rendered.contains('\x1b') && !rendered.contains('\x07'),
            "{w}x{h} rendered control bytes:\n{rendered}"
        );
    }

    // 3. Older-daemon `Response::Error("bad request")` maps to the upgrade hint.
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        let reply = irlume_common::Response::Error("bad request".into());
        let mut out = serde_json::to_vec(&reply).unwrap();
        out.push(b'\n');
        stream.write_all(&out).unwrap();
    });
    app.start_v4l2_inspect();
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.v4l2_inspect_load.is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
        app.poll();
    }
    server.join().unwrap();
    assert!(
        matches!(
            &app.v4l2_inspect,
            V4l2InspectState::Error(msg) if msg.contains("requires a newer irlumed")
        ),
        "expected upgrade hint for bad request, got {:?}",
        app.v4l2_inspect
    );
}

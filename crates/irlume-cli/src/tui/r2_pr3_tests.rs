// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Regression tests covering Round 2 PR 3 findings
// (R2-TUI-BUG-001..018, R2-DIAG-BUG-001/003/011/019/023, R2-PARITY-001..034,
// VM-VIS-004/006, R2-VM-VIS-001..007, R2-VM-BACK-001, R2-TUI-UX-001/002).

#[test]
fn r2_tui_bug_001_cameras_context_menu_and_global_prompts_target_configured_pair() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.screen = SC_CAMERAS;
    app.pairs = vec![
        irlume_common::CameraPairInfo {
            rgb: "/dev/video0".into(),
            ir: "/dev/video2".into(),
            id: Some("1111:0001".into()),
            fixed: true,
            privacy: false,
            name: Some("Built-in IR".into()),
            identity: Some("1111:0001:sn1".into()),
            serial_present: true,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
        irlume_common::CameraPairInfo {
            rgb: "/dev/video4".into(),
            ir: "/dev/video6".into(),
            id: Some("2222:0002".into()),
            fixed: false,
            privacy: false,
            name: Some("USB Dock Cam".into()),
            identity: Some("2222:0002:sn2".into()),
            serial_present: true,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
    ];
    app.pairs_known = true;
    if let Some(h) = app.health.as_mut() {
        h.rgb_dev = Some("/dev/video0".into());
        h.ir_dev = Some("/dev/video2".into());
    }
    let now = app.now();
    app.mark_fixture_observations_fresh(now);

    // Selected pair is the NON-configured USB dock pair (index 1):
    // row context menu must NOT offer Tune Capture Mode or Inspect Qualification.
    app.cam_sel = 1;
    app.open_page_context_menu(PageRowHit::CameraPair(1), 10, 10);
    let unconf_labels: Vec<String> = app
        .page_context_menu
        .as_ref()
        .expect("context menu on pair 1")
        .items
        .iter()
        .map(|it| it.label.clone())
        .collect();
    assert!(
        !unconf_labels
            .iter()
            .any(|l| l.contains("Tune") || l.contains("Qualification")),
        "non-configured pair menu must omit Tune/Qualification: {unconf_labels:?}"
    );
    app.page_context_menu = None;

    // Selected pair IS the configured built-in pair (index 0):
    // row context menu DOES offer Tune Capture Mode & Inspect Qualification.
    app.cam_sel = 0;
    app.open_page_context_menu(PageRowHit::CameraPair(0), 10, 10);
    let conf_labels: Vec<String> = app
        .page_context_menu
        .as_ref()
        .expect("context menu on pair 0")
        .items
        .iter()
        .map(|it| it.label.clone())
        .collect();
    assert!(
        conf_labels.iter().any(|l| l.contains("Tune"))
            && conf_labels.iter().any(|l| l.contains("Qualification")),
        "configured pair menu must offer Tune and Qualification: {conf_labels:?}"
    );
    app.page_context_menu = None;

    // Global [t] and [c] while another pair is selected explicitly name the configured pair
    // and never switch cameras implicitly.
    app.cam_sel = 1;
    app.on_key(KeyCode::Char('t'));
    let (body, _, act) = app.confirm.as_ref().expect("tune confirm");
    assert!(matches!(act, ConfirmAct::Sus(Suspend::CameraTune)));
    assert!(
        body.contains("configured pair") && body.contains("Built-in IR"),
        "global [t] must name configured pair: {body}"
    );
    app.confirm = None;

    app.on_key(KeyCode::Char('c'));
    let (body, _, act) = app.confirm.as_ref().expect("qualification confirm");
    assert!(matches!(act, ConfirmAct::CameraQualification));
    assert!(
        body.contains("configured pair") && body.contains("Built-in IR"),
        "global [c] must name configured pair: {body}"
    );
}

#[test]
fn r2_diag_bug_001_and_parity_001_combined_debug_tracing_state() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.probes_landed = true;
    app.probes.debug_tracing = DebugTracingState::Inactive;
    if let Some(h) = app.health.as_mut() {
        h.debug_logging_active = Some(true);
    }
    app.run_checks();

    assert_eq!(
        app.effective_debug_tracing(),
        EffectiveDebugTracing::ActiveRuntimeOnly {
            dropin_unreadable: false
        }
    );
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "Debug tracing")
        .expect("runtime-only debug logging must warn in Diagnostics");
    assert_eq!(row.sev, Sev::Warn);
    assert!(matches!(row.fix, Fix::Root(RootFix::DisableDebugLogs)));

    let rendered = draw_text_at(&app, 140, 40);
    assert!(
        rendered.contains("Debug Logs (ON)") && !rendered.contains("Debug Logs (OFF)"),
        "button must show ON, never OFF:\n{rendered}"
    );

    app.on_key(KeyCode::Char('t'));
    let (_, verb, act) = app.confirm.as_ref().expect("toggle confirm");
    assert_eq!(*verb, "Turn off");
    assert!(matches!(act, ConfirmAct::Sus(Suspend::LogsDebug(false))));

    // Invalidating Source::Health drops stale debug_logging_active.
    app.confirm = None;
    app.invalidate_source(Source::Health);
    assert_ne!(
        app.effective_debug_tracing(),
        EffectiveDebugTracing::ActiveRuntimeOnly {
            dropin_unreadable: false
        }
    );

    // Pre-Worker::Light (`Freshness::default()`) and post-`invalidate_daemon_observations()`
    // with `daemon_up == false && daemon_reach == DaemonReach::Down` must remain
    // `Unobserved` rather than fabricating `NotRunning` / `Debug Logs (OFF)`.
    let mut pre_light = test_app();
    pre_light.advanced = true;
    pre_light.screen = SC_REPAIR;
    pre_light.freshness = Freshness::default();
    pre_light.daemon_up = false;
    pre_light.daemon_reach = crate::commands::DaemonReach::Down;
    assert_eq!(
        pre_light.daemon_debug_observation(),
        crate::logs::DaemonDebugObservation::Unobserved
    );
    let pre_rendered = draw_text_at(&pre_light, 140, 40);
    assert!(
        !pre_rendered.contains("Debug Logs (OFF)"),
        "unobserved pre-Light state must not claim Debug Logs (OFF):\n{pre_rendered}"
    );

    let mut inv = live_test_app();
    inv.advanced = true;
    inv.screen = SC_REPAIR;
    inv.daemon_up = false;
    inv.daemon_reach = crate::commands::DaemonReach::Down;
    inv.invalidate_daemon_observations();
    assert_eq!(
        inv.daemon_debug_observation(),
        crate::logs::DaemonDebugObservation::Unobserved
    );
    let inv_rendered = draw_text_at(&inv, 140, 40);
    assert!(
        !inv_rendered.contains("Debug Logs (OFF)"),
        "invalidated daemon state must not claim Debug Logs (OFF):\n{inv_rendered}"
    );
}

#[test]
fn r2_diag_bug_003_setup_unavailable_never_claims_nothing_enrolled() {
    let msg = attempts::cause_phrase(Some(irlume_common::OutcomeCause::SetupUnavailable));
    assert_eq!(msg, "Could not use the enrollment. Check Faces and Recovery.");
    assert!(!msg.to_ascii_lowercase().contains("nothing enrolled"));
}

#[test]
fn r2_parity_002_profile_delete_and_wipe_disclose_full_consequences() {
    let _sock = dead_socket();
    let mut app = live_test_app();
    app.screen = SC_PROFILES;
    app.profiles = vec![profile("main", &["s1"])];
    app.profiles_loaded = true;
    app.sel = 0;

    app.on_key(KeyCode::Char('d'));
    let (body, _, _) = app.confirm.as_ref().expect("Faces delete confirm");
    assert!(
        body.contains("last profile")
            && body.contains("template key")
            && body.contains("recovery passphrase")
            && body.contains("added cameras")
            && body.contains("wallet")
            && body.contains("retry state"),
        "Faces delete confirm missing scope: {body}"
    );

    // F2 --all dual-backend note and forget-model note.
    let del_all = actions::ACTIONS
        .iter()
        .find(|a| a.args == ["profiles", "delete", "--all"])
        .expect("delete --all F2 action");
    assert!(
        del_all.description.contains("Hybrid")
            && del_all.description.contains("LiteRT")
            && del_all.description.contains("template keys")
            && del_all.description.contains("recovery")
            && del_all.description.contains("Password remains available")
            && del_all.description.contains("wallet")
            && del_all.description.contains("retry state"),
        "delete --all description missing scope: {}",
        del_all.description
    );

    let forget_model = actions::ACTIONS
        .iter()
        .find(|a| a.args == ["profiles", "forget-model"])
        .expect("forget-model F2 action");
    assert!(
        forget_model.description.contains("last profile")
            && forget_model.description.contains("template key")
            && forget_model.description.contains("wallet"),
        "forget-model description missing scope: {}",
        forget_model.description
    );
}

#[test]
fn r2_tui_bug_002_003_004_006_007_008_009_010_pointer_modal_and_keyboard_physics() {
    let _sock = dead_socket();
    let area = Rect::new(0, 0, 120, 36);

    // BUG-002: Horizontal/zero-delta thumb drag in Command Palette keeps selection intact.
    let mut app = live_test_app();
    app.toggle_command_palette();
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    app.palette.as_mut().unwrap().selected = 2;
    let pal_drag = app
        .drag_regions
        .borrow()
        .iter()
        .find(|(_, t)| {
            matches!(
                t,
                DragTarget::ModalScrollbar {
                    kind: ScrollbarKind::CommandPalette,
                    ..
                }
            )
        })
        .cloned();
    let (track, DragTarget::ModalScrollbar { kind, max, .. }) =
        pal_drag.expect("CommandPalette must register ModalScrollbar drag region")
    else {
        unreachable!("matched ModalScrollbar above");
    };
    app.active_drag = Some(DragTarget::ModalScrollbar { kind, track, max });
    app.active_drag_anchor = Some(ScrollbarDragAnchor {
        grab_row: track.y,
        start_pos: 0,
        thumb_start_rel: 0,
        thumb_len: 2,
        max,
    });
    app.on_mouse_drag(track.x.saturating_add(5), track.y, area);
    assert_eq!(
        app.palette.as_ref().unwrap().selected,
        2,
        "zero-delta horizontal thumb drag must not retarget selection"
    );
    app.active_drag = None;
    app.active_drag_anchor = None;
    app.palette = None;

    // BUG-003 & BUG-009: LogsDrawer wheel back to tail re-enters Follow and selects newest;
    // resized drawer syncs scroll before scrollbar drag.
    let raw_lines: Vec<String> = (0..40)
        .map(|i| format!("12:00:{i:02} irlumed: event {i}"))
        .collect();
    let raw_refs: Vec<&str> = raw_lines.iter().map(String::as_str).collect();
    let mut drawer = sheets::logs_drawer::LogsDrawer::from_entries(&raw_refs, None);
    drawer.list_height.set(10);
    drawer.scroll_by(-5);
    assert!(!drawer.following);
    drawer.scroll_by(50);
    assert!(
        drawer.following,
        "scrolling back to tail must re-enter Follow"
    );
    assert_eq!(drawer.selected, 39);
    // BUG-009: simulate stale scroll > max after height growth.
    drawer.following = false;
    drawer.scroll = 35;
    drawer.list_height.set(20);
    let synced = drawer.sync_scroll_for_height(40, 20);
    assert!(
        synced <= 20,
        "sync_scroll_for_height must clamp stale scroll after resize: {synced}"
    );
    app.logs_drawer = Some(drawer);
    let _ = draw_text_at(&app, 100, 30);
    app.logs_drawer = None;

    // BUG-004: SupportReportSheet clears pending "still generating" feedback upon resolving.
    let (tx, rx) = mpsc::channel();
    let mut sr = sheets::support_report_sheet::SupportReportSheet::from_in_flight(rx, app.now());
    sr.feedback = Some(("Report is still generating…".into(), false));
    tx.send(Ok(sheets::support_report_sheet::SupportReportOutcome {
        display_path: "report.txt".into(),
        copy_path: Some("report.txt".into()),
        notice: "Saved".into(),
        after_report: String::new(),
        durability_warning: None,
        preview_lines: vec!["line 1".into(), "line 2".into()],
    }))
    .unwrap();
    let _ = sr.poll();
    assert!(
        sr.feedback.is_none(),
        "pending feedback must clear once SupportReportSheet resolves"
    );

    // BUG-006: Right-click with open ContextMenu dismisses instead of falling through.
    app.advanced = true;
    app.screen = SC_SETTINGS;
    term.draw(|f| app.draw(f)).unwrap();
    app.context_menu = Some(ContextMenuState {
        key: irlume_common::settings::SettingKey::GraceMs,
        anchor_x: 10,
        anchor_y: 8,
        selected: 0,
    });
    term.draw(|f| app.draw(f)).unwrap();
    app.on_right_click(1, 1, area);
    assert!(
        app.context_menu.is_none(),
        "right-click outside ContextMenu must dismiss without falling through"
    );

    // BUG-007: Compact 80x24 Ctrl+K renders vanished_notice in search hint row even with 0 matches.
    app.toggle_command_palette();
    if let Some(pal) = app.palette.as_mut() {
        pal.query = "zzzz-no-such-item".into();
        pal.vanished_notice = Some("That command is no longer available.".into());
    }
    let pal_text = draw_text_at(&app, 80, 24);
    assert!(
        pal_text.contains("no longer available"),
        "80x24 palette must surface vanished_notice even with 0 matches:\n{pal_text}"
    );
    app.palette = None;

    // BUG-008: Blocking Input modal scrolls overflowing prompt vertically while preserving caret edits.
    app.input = Some((
        (0..18)
            .map(|i| format!("Prompt paragraph line {i} explaining important confirmation details"))
            .collect::<Vec<_>>()
            .join("\n"),
        "hello".into(),
        Pending::EnrollName,
    ));
    let _ = draw_text_at(&app, 80, 24);
    assert!(
        app.dialog_view.get().1 > 0,
        "long input prompt should overflow at 80x24"
    );
    app.on_key(KeyCode::Down);
    assert!(
        app.dialog_scroll.get() > 0,
        "Down must scroll overflowing input prompt"
    );
    app.on_key(KeyCode::Up);
    assert_eq!(app.dialog_scroll.get(), 0);
    app.on_key(KeyCode::Home);
    app.on_key(KeyCode::Char('X'));
    assert_eq!(
        app.input.as_ref().map(|(_, b, _)| b.as_str()),
        Some("Xhello"),
        "Home must move horizontal text caret to start"
    );
    app.on_key(KeyCode::End);
    app.on_key(KeyCode::Char('Z'));
    assert_eq!(
        app.input.as_ref().map(|(_, b, _)| b.as_str()),
        Some("XhelloZ"),
        "End must move horizontal text caret to end"
    );
    app.input = None;

    // BUG-010: Visible toast consumes click before scrollbar drag regions.
    app.screen = SC_SETTINGS;
    app.show_toast("Toast priority check", false);
    term.draw(|f| app.draw(f)).unwrap();
    let toast_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(r, c)| matches!(c, Click::DismissToast(_)).then_some(*r))
        .expect("toast hitbox");
    app.register_drag(
        toast_rect,
        DragTarget::PageScrollbar {
            kind: ScrollbarKind::MoreActions,
            track: toast_rect,
            max: 10,
        },
    );
    app.on_mouse_down(toast_rect.x, toast_rect.y, area);
    assert!(
        app.active_drag.is_none(),
        "clicking a visible toast must not start an underlying scrollbar drag"
    );
}

#[test]
fn r2_tui_bug_005_vm_vis_007_clipboard_wording_pinned_terms() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _restore = EnvRestoreGuard::capture(&["TERM", "TMUX", "STY"]);
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    std::env::set_var("TERM", "xterm-256color");
    let mut app = test_app();
    app.copy_setting_cli_command(irlume_common::settings::SettingKey::GraceMs);
    assert!(
        app.toasts
            .back()
            .is_some_and(|t| t.message.contains("Clipboard request sent")),
        "OSC 52 path must report truthful 'Clipboard request sent'"
    );

    std::env::set_var("TERM", "dumb");
    let mut app_dumb = test_app();
    app_dumb.copy_setting_cli_command(irlume_common::settings::SettingKey::GraceMs);
    assert!(
        app_dumb
            .toasts
            .back()
            .is_some_and(|t| t.message.contains("clipboard unavailable")),
        "dumb TERM must report clipboard unavailable"
    );
}

#[test]
fn r2_tui_bug_011_to_018_low_polish_and_braille_free_linux_console() {
    let _sock = dead_socket();

    // BUG-011: DoctorSheet clears copy feedback on selection change.
    let mut doc = sheets::doctor_sheet::DoctorSheet::from_checks(
        "alice",
        vec![
            sheets::doctor_sheet::DoctorCheckRow {
                id: "a".into(),
                state: crate::doctor_report::State::Warn,
                reason: None,
                detail: Some("warn a".into()),
                fix_command: Some("sudo irlume a".into()),
            },
            sheets::doctor_sheet::DoctorCheckRow {
                id: "b".into(),
                state: crate::doctor_report::State::Fail,
                reason: None,
                detail: Some("fail b".into()),
                fix_command: Some("sudo irlume b".into()),
            },
        ],
    );
    doc.feedback = Some(("Clipboard request sent".into(), false));
    doc.move_selection(1);
    assert!(doc.feedback.is_none());

    // BUG-012 & R2-VM-VIS-004: Ended LogsDrawer suppresses Pause/Follow pill.
    let mut app = test_app();
    app.logs_drawer = Some(sheets::logs_drawer::LogsDrawer::from_entries(
        &["12:00:00 irlumed: ready"],
        None,
    ));
    let logs_frame = draw_text_at(&app, 100, 26);
    assert!(
        logs_frame.contains("Stream ended") && !logs_frame.contains("[Space] Pause"),
        "ended stream must show Stream ended without Pause pill:\n{logs_frame}"
    );
    app.logs_drawer = None;

    // BUG-013: Home/End jump in SupportReportSheet.
    let mut sr = sheets::support_report_sheet::SupportReportSheet::from_outcome(
        sheets::support_report_sheet::SupportReportOutcome {
            display_path: "report.txt".into(),
            copy_path: Some("report.txt".into()),
            notice: "Saved".into(),
            after_report: String::new(),
            durability_warning: None,
            preview_lines: (0..60).map(|i| format!("line {i}")).collect(),
        },
    );
    sr.scroll = 15;
    app.support_report_sheet = Some(sr);
    let _ = draw_text_at(&app, 100, 26);
    app.on_key(KeyCode::End);
    assert_eq!(
        app.support_report_sheet.as_ref().unwrap().scroll,
        app.support_report_sheet.as_ref().unwrap().max_scroll.get()
    );
    app.on_key(KeyCode::Home);
    assert_eq!(app.support_report_sheet.as_ref().unwrap().scroll, 0);
    app.support_report_sheet = None;

    // BUG-016: Right-clicking a different diagnostic check resets inspector_scroll.
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.repair = vec![
        Check {
            label: "One".into(),
            sev: Sev::Ok,
            detail: "ok".into(),
            fix: Fix::None,
        },
        Check {
            label: "Two".into(),
            sev: Sev::Warn,
            detail: "warn".into(),
            fix: Fix::None,
        },
    ];
    app.repair_sel = 0;
    app.inspector_scroll = 5;
    app.open_page_context_menu(PageRowHit::DiagnosticCheck(1), 10, 10);
    assert_eq!(app.repair_sel, 1);
    assert_eq!(app.inspector_scroll, 0);
    app.page_context_menu = None;

    // BUG-017: Mouse wheel over More Actions description rect scrolls description.
    app.on_key(KeyCode::F(2));
    let _ = draw_text_at(&app, 80, 24);
    app.more_actions_desc_max.set(5);
    let desc_rect = app.more_actions_desc_rect.get();
    assert!(
        desc_rect.width > 0 && desc_rect.height > 0,
        "More Actions description rect must be non-empty at 80x24: {desc_rect:?}"
    );
    app.on_scroll(desc_rect.x, desc_rect.y, Rect::new(0, 0, 80, 24), 1);
    assert!(app.more_actions_desc_scroll.get() > 0);
    app.more_actions = None;

    // BUG-018 & VM-VIS-004: TERM=linux emits zero Braille glyphs in viewfinder and
    // strips BOLD on REVERSED cells.
    let console_theme = theme::Theme::resolve_linux_console(theme::ColorDepth::Ansi16, false);
    theme::with_test_theme(console_theme, || {
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let report = good_report("Center your face in the frame");
        term.draw(|f| {
            framing_viewfinder::draw_canvas_guide(f, f.area(), &report, None);
        })
        .unwrap();
        let vf = rendered(&term);
        assert!(
            vf.contains("Framing guide"),
            "TERM=linux viewfinder must visibly draw the framing guide box:\n{vf}"
        );
        assert!(
            !vf.chars().any(|c| ('\u{2800}'..='\u{28FF}').contains(&c)),
            "TERM=linux viewfinder must emit zero Braille glyphs:\n{vf}"
        );
        let mut term2 = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let linux_app = test_app();
        term2.draw(|f| linux_app.draw(f)).unwrap();
        for cell in term2.backend().buffer().content() {
            if cell.modifier.contains(Modifier::REVERSED) {
                assert!(
                    !cell.modifier.contains(Modifier::BOLD),
                    "TERM=linux must never combine BOLD+REVERSED (yields low-contrast dark grey on VGA)"
                );
            }
        }
    });
}

#[test]
fn r2_vm_vis_001_002_005_006_and_back_001_live_vm_fixes() {
    let _sock = dead_socket();

    // R2-VM-VIS-001: No-TPM / no-unlock-hw host omits KeyringArm fix and never opens
    // password prompt over Cameras.
    let mut app = live_test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    app.reported_caps = app.caps;
    app.fp_present = false;
    app.fp.available = false;
    app.probes_landed = true;
    app.probes.tpm_present = false;
    app.keyring_armed = Some(false);
    app.recompute_visible();
    app.run_checks();
    assert!(
        !app.repair
            .iter()
            .any(|c| matches!(c.fix, Fix::Goto(GotoFix::KeyringArm))),
        "host without TPM/unlock hardware must not advertise KeyringArm fix"
    );
    app.repair = vec![Check {
        label: "Keyring seal".into(),
        sev: Sev::Warn,
        detail: "not armed".into(),
        fix: Fix::Goto(GotoFix::KeyringArm),
    }];
    app.screen = SC_REPAIR;
    app.apply_fix(0);
    assert_eq!(app.screen, SC_REPAIR);
    assert!(app.input.is_none());

    // R2-VM-VIS-002: Fast early number key '2' before probes/health settle defers via
    // launch_destination instead of silently jumping onto an unrelated screen.
    let mut startup = test_app();
    startup.freshness = Freshness::default();
    startup.probes_landed = false;
    startup.health = None;
    startup.daemon_up = false;
    startup.recompute_visible();
    startup.screen = SC_WELCOME;
    startup.on_key(KeyCode::Char('2'));
    assert_eq!(startup.screen, SC_WELCOME);
    assert_eq!(startup.launch_destination, Some((SC_WELCOME, SC_PROFILES)));

    // R2-DIAG-BUG-023 / R2-VM-BACK-001: Source-aware logs drawer args & token filtering.
    let auth_args =
        sheets::logs_drawer::journalctl_drawer_args_for(sheets::logs_drawer::LogSource::Auth);
    assert!(
        !auth_args.iter().any(|a| a == "-g"),
        "must not pre-drop lines with -g"
    );
    assert!(
        auth_args.iter().any(|a| a == "--all"),
        "logs drawer journalctl args must include --all so long messages are not null"
    );
    for ident in [
        "SYSLOG_IDENTIFIER=plasmalogin",
        "SYSLOG_IDENTIFIER=cosmic-greeter",
        "SYSLOG_IDENTIFIER=gdm-fingerprint",
        "SYSLOG_IDENTIFIER=sddm",
        "SYSLOG_IDENTIFIER=greetd",
        "SYSLOG_IDENTIFIER=ly",
        "SYSLOG_IDENTIFIER=cinnamon-screensaver",
        "SYSLOG_IDENTIFIER=hyprlock",
        "SYSLOG_IDENTIFIER=swaylock",
        "SYSLOG_IDENTIFIER=omarchy-lock-password",
        "SYSLOG_IDENTIFIER=su",
    ] {
        assert!(
            auth_args.iter().any(|a| a == ident),
            "Auth journalctl args must include {ident}"
        );
    }
    assert!(
        sheets::logs_drawer::is_relevant_journal_record_for(
            sheets::logs_drawer::LogSource::Auth,
            Some("irlumed.service"),
            None,
            None,
            "worker started with no regex word",
        ),
        "known irlumed.service unit must pass even without message keyword"
    );
    assert!(
        sheets::logs_drawer::is_relevant_journal_record_for(
            sheets::logs_drawer::LogSource::Auth,
            None,
            None,
            Some("lightdm"),
            "pam_irlume_view started preview session",
        ),
        "pam_irlume_view message token must be retained"
    );
    assert!(
        !sheets::logs_drawer::is_relevant_journal_record_for(
            sheets::logs_drawer::LogSource::Auth,
            None,
            None,
            Some("bash"),
            "running irlumedemo tool",
        ),
        "lookalike token irlumedemo must be excluded"
    );
    assert!(
        !sheets::logs_drawer::is_relevant_journal_record_for(
            sheets::logs_drawer::LogSource::Auth,
            None,
            None,
            Some("irlume-qa"),
            "unrelated synthetic harness line",
        ),
        "synthetic irlume-qa syslog identifier must not bypass filtering"
    );
    assert!(
        sheets::logs_drawer::is_relevant_journal_record_for(
            sheets::logs_drawer::LogSource::Helpers,
            None,
            None,
            Some("irlume-gkr-unlock"),
            "unlocking keyring",
        ),
        "Helpers view must show irlume-gkr-unlock records"
    );
    // Unified CLI/TUI journal filter parity: every allowlisted unit and
    // identifier in `crate::logs` must be represented in journalctl_drawer_args_for
    // so CLI `logs` and TUI `LogsDrawer` cannot drift apart again.
    let helper_args =
        sheets::logs_drawer::journalctl_drawer_args_for(sheets::logs_drawer::LogSource::Helpers);
    for unit in crate::logs::RELEVANT_UNITS {
        let unit_arg = format!("UNIT={unit}");
        assert!(
            auth_args.contains(&unit_arg),
            "Auth journalctl args missing {unit_arg}"
        );
        if unit.ends_with(".service") {
            let sys_arg = format!("_SYSTEMD_UNIT={unit}");
            assert!(
                auth_args.contains(&sys_arg),
                "Auth journalctl args missing {sys_arg}"
            );
        }
    }
    for ident in crate::logs::LOCAL_HELPER_IDENTIFIERS {
        let ident_arg = format!("SYSLOG_IDENTIFIER={ident}");
        assert!(
            auth_args.contains(&ident_arg),
            "Auth journalctl args missing {ident_arg}"
        );
        assert!(
            helper_args.contains(&ident_arg),
            "Helpers journalctl args missing {ident_arg}"
        );
    }
    for ident in crate::logs::CORE_IDENTIFIERS {
        let ident_arg = format!("SYSLOG_IDENTIFIER={ident}");
        assert!(
            auth_args.contains(&ident_arg),
            "Auth journalctl args missing {ident_arg}"
        );
    }
    for (unit, ident, msg) in [
        (None, Some("pam_kwallet6"), "unlocked kdewallet"),
        (
            Some("oo7-daemon.service"),
            Some("systemd"),
            "Started oo7 Secret Service",
        ),
        (None, Some("irlume-fprintd"), "fingerprint match"),
    ] {
        assert!(
            sheets::logs_drawer::is_relevant_journal_record_for(
                sheets::logs_drawer::LogSource::Auth,
                unit,
                unit,
                ident,
                msg,
            ),
            "TUI Auth must retain unit={unit:?} ident={ident:?}"
        );
        assert!(
            crate::logs::is_relevant_journal_record(unit, unit, ident, msg),
            "CLI logs must retain unit={unit:?} ident={ident:?}"
        );
    }
    assert!(
        sheets::logs_drawer::is_relevant_journal_record_for(
            sheets::logs_drawer::LogSource::Helpers,
            None,
            None,
            Some("pam_kwallet6"),
            "unlocked kdewallet",
        ) && sheets::logs_drawer::is_relevant_journal_record_for(
            sheets::logs_drawer::LogSource::Helpers,
            None,
            None,
            Some("irlume-fprintd"),
            "fingerprint match",
        )
    );
    for fake in ["irlume-qa", "irlume-qa-check"] {
        assert!(
            !sheets::logs_drawer::is_relevant_journal_record_for(
                sheets::logs_drawer::LogSource::Auth,
                None,
                None,
                Some(fake),
                "unrelated synthetic harness line",
            ),
            "TUI must reject synthetic {fake}"
        );
        assert!(
            !crate::logs::is_relevant_journal_record(
                None,
                None,
                Some(fake),
                "unrelated synthetic harness line",
            ),
            "CLI must reject synthetic {fake}"
        );
    }

    // R2-VM-VIS-005: 80x24 Session History never clips ↑/PgUp hint.
    let mut hist = test_app();
    hist.activity_history_open = true;
    hist.log('·', "sample entry");
    let hist_text = draw_text_at(&hist, 80, 24);
    assert!(
        !hist_text.contains("↑/Pg "),
        "80x24 Session History must not clip ↑/Pg:\n{hist_text}"
    );

    // R2-VM-VIS-006: Support Report truncates on a clean newline boundary and pins truncation notice.
    let raw = format!("first_line\nsecond_line\n{}", "token_line\n".repeat(4_000));
    let lines = sheets::support_report_sheet::preview_lines_from_text(&raw);
    assert!(
        lines.last().is_some_and(|l| l.contains("preview truncated")),
        "long support report must mark preview truncated"
    );
    assert!(
        lines[..lines.len() - 1]
            .iter()
            .all(|l| l == "first_line" || l == "second_line" || l == "token_line"),
        "preview truncation must cut on a clean line boundary, never mid-token"
    );
    let mut sr_app = test_app();
    let mut sr = sheets::support_report_sheet::SupportReportSheet::from_outcome(
        sheets::support_report_sheet::SupportReportOutcome {
            display_path: "report.txt".into(),
            copy_path: Some("report.txt".into()),
            notice: "Saved".into(),
            after_report: String::new(),
            durability_warning: None,
            preview_lines: lines,
        },
    );
    sr.feedback = Some(("Clipboard request sent".into(), false));
    sr_app.support_report_sheet = Some(sr);
    let sr_text = draw_text_at(&sr_app, 100, 26);
    assert!(
        sr_text.contains("Preview truncated") && sr_text.contains("Clipboard request sent"),
        "truncation warning must remain pinned alongside copy feedback:\n{sr_text}"
    );

    // VM-VIS-006: Empty wide Cameras inspector explains missing hardware and gates [s].
    let mut empty_cam = live_test_app();
    empty_cam.advanced = true;
    empty_cam.screen = SC_CAMERAS;
    empty_cam.pairs.clear();
    empty_cam.pairs_known = true;
    if let Some(live) = empty_cam.live.as_mut() {
        live.cameras.candidates.clear();
    }
    if let Some(h) = empty_cam.health.as_mut() {
        h.tier = "none".into();
        h.rgb_dev = None;
        h.ir_dev = None;
    }
    assert!(!empty_cam.has_ir_emitter_target());
    empty_cam.on_key(KeyCode::Char('s'));
    assert!(empty_cam.confirm.is_none());
    let cam_text = draw_text_at(&empty_cam, 148, 32);
    assert!(
        !cam_text.contains("select a camera to see its details"),
        "truly empty Cameras inspector must explain hardware prerequisites, not ask to select:\n{cam_text}"
    );
}

#[test]
fn r2_parity_003_004_005_007_009_010_011_013_015_016_017_019_diag_011_019() {
    let _sock = dead_socket();

    // R2-PARITY-003: AccessDenied vs Starting on Overview & Diagnostics.
    let mut acc = test_app();
    acc.daemon_up = false;
    acc.daemon_reach = crate::commands::DaemonReach::AccessDenied;
    assert_eq!(
        acc.overview_readiness(),
        views::overview::OverviewReadiness::DaemonAccessDenied
    );
    acc.run_checks();
    let drow = acc
        .repair
        .iter()
        .find(|c| c.label == "Daemon (irlumed)")
        .unwrap();
    assert!(!drow.detail.contains("running") && !drow.detail.contains("not responding"));

    // R2-PARITY-004: Non-store profile query failure is Unknown, never suggests backup restore.
    let mut qf = live_test_app();
    qf.enroll_query_failure = Some(crate::doctor::DaemonQueryFailure::PermissionRefused);
    qf.profiles_loaded = false;
    qf.run_checks();
    let erow = qf.repair.iter().find(|c| c.label == "Enrollment").unwrap();
    assert_eq!(erow.sev, Sev::Unknown);
    assert!(!erow.detail.contains("restore"));

    // R2-PARITY-005: Unconfirmed backend emits Inference runtime Unknown, never fabricates ONNX.
    let mut unk_be = live_test_app();
    unk_be.probes.active_backend = None;
    unk_be.run_checks();
    let rt = unk_be
        .repair
        .iter()
        .find(|c| c.label == "Inference runtime")
        .expect("Inference runtime row");
    assert_eq!(rt.sev, Sev::Unknown);
    assert!(!unk_be.repair.iter().any(|c| c.label == "ONNX Runtime"));

    // R2-PARITY-007 & R2-VM-VIS-003: DoctorSheet preserves CheckReason::RequiresAdmin
    // and avoids circular "Fix: irlume doctor".
    let admin_check = crate::doctor_report::Check {
        id: "tpm-keys",
        state: crate::doctor_report::State::Unknown,
        reason: Some(crate::doctor_report::CheckReason::RequiresAdmin),
        detail: Some("needs privileges".into()),
    };
    let generic_unknown = crate::doctor_report::Check {
        id: "some-unknown",
        state: crate::doctor_report::State::Unknown,
        reason: None,
        detail: Some("temporarily unobserved".into()),
    };
    let generic_warn = crate::doctor_report::Check {
        id: "some-warn",
        state: crate::doctor_report::State::Warn,
        reason: None,
        detail: Some("minor state drift".into()),
    };
    let rows = sheets::doctor_sheet::rows_from_report_for_user(
        vec![admin_check, generic_unknown, generic_warn],
        Vec::new(),
        Some("alice"),
    );
    assert_eq!(
        rows[0].fix_command.as_deref(),
        Some("sudo irlume doctor --user 'alice'")
    );
    assert_eq!(rows[1].fix_command, None);
    assert_eq!(
        rows[2].fix_command.as_deref(),
        Some("irlume doctor --user 'alice'")
    );
    let mut ds_app = test_app();
    ds_app.doctor_sheet = Some(sheets::doctor_sheet::DoctorSheet::from_checks("alice", rows));
    let ds_frame = draw_text_at(&ds_app, 120, 32);
    assert!(ds_frame.contains("Run as admin:") && ds_frame.contains("sudo irlume doctor"));
    ds_app.doctor_sheet.as_mut().unwrap().move_selection(2);
    let ds_frame2 = draw_text_at(&ds_app, 120, 32);
    assert!(
        ds_frame2.contains("Check again:") && !ds_frame2.contains("Fix: irlume doctor"),
        "generic warn fallback must render Check again, not circular Fix: irlume doctor:\n{ds_frame2}"
    );

    // R2-PARITY-009 & R2-DIAG-BUG-011: GNOME-token drift never offers KeyringReseal.
    let mut gkr = live_test_app();
    gkr.keyring_armed = Some(true);
    gkr.keyring_drift = Some(true);
    gkr.keyring_kind = Some(irlume_common::KeyringSecretKind::GnomeKeyringToken);
    gkr.run_checks();
    let seal = gkr.repair.iter().find(|c| c.label == "Keyring seal").unwrap();
    assert!(matches!(seal.fix, Fix::Manual(_)));
    gkr.screen = SC_KEYRING;
    gkr.on_key(KeyCode::Char('b'));
    assert!(
        gkr.confirm.is_none(),
        "GNOME token [b] must not offer no-op reseal confirm"
    );

    // R2-PARITY-010: Daemon-configured TPM without local /dev/tpm* stays consistent.
    let mut tpm_app = live_test_app();
    tpm_app.probes_landed = true;
    tpm_app.probes.tpm_present = false;
    tpm_app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    assert_eq!(tpm_app.tpm_presence(), TpmPresence::DaemonConfigured);

    // R2-PARITY-011: Recovery [s] blocked when TPM is observed absent.
    let mut no_tpm = live_test_app();
    no_tpm.advanced = true;
    no_tpm.screen = SC_RECOVERY;
    no_tpm.probes_landed = true;
    no_tpm.probes.tpm_present = false;
    no_tpm.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: false,
    });
    no_tpm.on_key(KeyCode::Char('s'));
    assert!(
        no_tpm.input.is_none(),
        "Recovery [s] must not open passphrase prompt when TPM is absent"
    );

    // R2-PARITY-013: Camera-less host with saved profiles keeps Faces & Recovery reachable.
    let mut maint = live_test_app();
    maint.advanced = true;
    maint.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    maint.reported_caps = maint.caps;
    maint.profiles = vec![profile("saved", &["s1"])];
    maint.recompute_visible();
    assert!(maint.visible.contains(&SC_PROFILES));
    assert!(maint.visible.contains(&SC_RECOVERY));

    // R2-PARITY-016, 017, 015 & R2-DIAG-BUG-019: PAM read states, NixOS write disable, AppArmor.
    let mut pam = live_test_app();
    pam.screen = SC_PAM;
    pam.is_nixos = true;
    pam.pam_cache = PamCache {
        rows: vec![
            ("gdm-password".into(), true, false),
            ("cosmic-greeter".into(), true, true),
        ],
        row_modes: vec![None, Some("on-demand")],
        row_read_states: vec![
            crate::pamwire::SurfaceReadState::Unreadable,
            crate::pamwire::SurfaceReadState::NonUtf8,
        ],
        selinux_present: false,
        selinux: None,
        apparmor_enabled: true,
        apparmor_profiled: false,
        apparmor_profile: observations::AppArmorProfilePresence::Absent,
        handoffs: Vec::new(),
    };
    if let Some(h) = pam.health.as_mut() {
        h.apparmor = Some("custom-mode".into());
    }
    let pam_text = draw_text_at(&pam, 120, 40);
    assert!(pam_text.contains("⚠ unverified"), "{pam_text}");
    assert!(pam_text.contains("Non-UTF-8"), "{pam_text}");
    assert!(pam_text.contains("COSMIC"), "{pam_text}");
    assert!(pam_text.contains("NixOS manages PAM declaratively"), "{pam_text}");
    assert!(
        !pam_text.contains("daemon confined (enforce)"),
        "unconfirmed AppArmor label must never claim enforce:\n{pam_text}"
    );
    pam.on_key(KeyCode::Char('w'));
    assert!(pam.confirm.is_none(), "NixOS must disable PAM write confirm");
}

#[test]
fn r2_parity_018_to_034_refresh_auth_diag_config_palette_f2_fp_gkr_secondary() {
    let _sock = dead_socket();

    // R2-PARITY-018 & 019: Refresh rejects non-primary profile; map_refresh_scan does not claim pruning.
    let mut faces = live_test_app();
    faces.screen = SC_PROFILES;
    faces.profiles = vec![profile("primary", &["s1"]), profile("second", &["s2"])];
    faces.profiles_loaded = true;
    faces.sel = faces
        .rows()
        .iter()
        .position(|r| matches!(r, Row::Profile(1)))
        .unwrap();
    faces.on_key(KeyCode::Char('R'));
    assert!(
        faces.confirm.is_none(),
        "refresh must reject non-primary profile"
    );
    let (_, msg) = map_refresh_scan(Response::Enrolled {
        profile: "primary".into(),
        added: 3,
        total: 8,
        created: false,
        room: Some(22),
        added_scans: Vec::new(),
        ambient_lit: Some(0),
        coverage: None,
    });
    assert!(
        msg.contains("3 scan(s)") && msg.contains("8 total") && !msg.contains("oldest scans pruned"),
        "map_refresh_scan must not unconditionally claim pruning: {msg}"
    );

    // R2-PARITY-020: Stored profiles with 0 compatible scans warn & block Overview Ready.
    let mut incompat = live_test_app();
    let mut p = profile("legacy", &["s1"]);
    p.live_recognizer = Some("embed:new".into());
    p.scans_by_recognizer.insert("embed:old".into(), 1);
    incompat.profiles = vec![p];
    incompat.profiles_loaded = true;
    incompat.probes_landed = true;
    incompat.probes.login_wired = true;
    incompat.run_checks();
    let er = incompat.repair.iter().find(|c| c.label == "Enrollment").unwrap();
    assert_eq!(er.sev, Sev::Warn);
    assert_ne!(
        incompat.overview_readiness(),
        views::overview::OverviewReadiness::Ready
    );

    // R2-PARITY-021: AuthTestSheet distinct PolicyRefused heading vs Not recognized.
    let deny = |cause| Response::AuthResult {
        granted: false,
        score: 0.0,
        live: false,
        reason: String::new(),
        refused_by_policy: matches!(cause, Some(irlume_common::OutcomeCause::Policy)),
        declined_by_gesture: false,
        cause,
        tier: None,
        situation: String::new(),
    };
    let pol = sheets::auth_test_sheet::outcome_from_reply(
        Ok(deny(Some(irlume_common::OutcomeCause::Policy))),
        200,
    );
    assert_eq!(
        pol.verdict,
        sheets::auth_test_sheet::AuthTestVerdict::PolicyRefused
    );
    let mut at_app = test_app();
    at_app.auth_test_sheet = Some(sheets::auth_test_sheet::AuthTestSheet::from_state(
        "alice",
        sheets::auth_test_sheet::AuthTestState::Done(pol),
    ));
    let at_text = draw_text_at(&at_app, 100, 26);
    assert!(at_text.contains("Blocked by policy") && !at_text.contains("Not recognized"));

    // R2-PARITY-022: CameraDiagSheet renders deltas, window span, tolerance, cumulative drops.
    let report = irlume_common::CameraDiagnosticsReport {
        rgb: irlume_common::CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(irlume_common::CameraStreamRateEvidence {
                role: "rgb".into(),
                requested_num: 1,
                requested_den: 30,
                accepted_num: 1,
                accepted_den: 30,
                floor_num: 15,
                floor_den: 1,
                tolerance_percent: 98,
                window_count: 30,
                window_span_us: 1_000_000,
                delivered_num: 30,
                delivered_den: 1,
                meets_floor: true,
                sequence_gap: 0,
                cumulative_drops: 2,
                clock: "monotonic".into(),
                source: "dqbuf".into(),
                latest_timestamp_us: 1_000_000,
                stream_epoch: 1,
                fourcc: Some("MJPG".into()),
                width: Some(640),
                height: Some(480),
                startup_ms: Some(120),
                ae_warmup_frames: None,
                ae_warmup_ms: None,
                parked_startup_buffers: None,
            }),
            rgb_controls: None,
        },
        ir: irlume_common::CameraRoleDiagnostic {
            known: false,
            state: "missing".into(),
            evidence: None,
            rgb_controls: None,
        },
        skew_us: None,
        capture_strategy: "burst".into(),
        illumination: None,
        comparisons: Vec::new(),
    };
    let mut cd_app = test_app();
    cd_app.camera_diag_sheet = Some(sheets::camera_diag_sheet::CameraDiagSheet::from_report(
        report,
    ));
    let cd_text = draw_text_at(&cd_app, 100, 32);
    assert!(
        cd_text.contains("30 deltas")
            && cd_text.contains("cumulative drops")
            && cd_text.contains("98%"),
        "CameraDiagSheet must show deltas, cumulative drops, and tolerance:\n{cd_text}"
    );

    // R2-PARITY-023: Custom grace_ms (0, 60001 rejected) & ResetAllSettings.
    let mut cfg = live_test_app();
    cfg.advanced = true;
    cfg.settings_snapshot = Some(irlume_common::SettingsSnapshot::default());
    cfg.settings_origin = Some(irlume_common::client::SettingsOrigin::Daemon);
    cfg.settings_observed_at = Some(cfg.now());
    cfg.open_custom_grace_ms_prompt();
    assert!(matches!(cfg.input, Some((_, _, Pending::GraceMs))));
    if let Some((_, buf, _)) = cfg.input.as_mut() {
        *buf = "0".into();
    }
    cfg.submit_input();
    assert!(matches!(
        &cfg.confirm,
        Some((
            _,
            _,
            ConfirmAct::Sus(Suspend::ConfigSet {
                key: irlume_common::settings::SettingKey::GraceMs,
                value,
                ..
            })
        )) if value == "0"
    ));
    cfg.confirm = None;
    cfg.open_custom_grace_ms_prompt();
    if let Some((_, buf, _)) = cfg.input.as_mut() {
        *buf = "60001".into();
    }
    cfg.submit_input();
    assert!(cfg.confirm.is_none() && matches!(cfg.input, Some((_, _, Pending::GraceMs))));
    cfg.input = None;
    cfg.execute_palette_action(PaletteAction::ResetAllSettings);
    assert!(matches!(
        &cfg.confirm,
        Some((
            body,
            _,
            ConfirmAct::Sus(Suspend::ConfigReset {
                target: ConfigResetTarget::All,
                needs_yes: true
            })
        )) if body.contains("config reset --all --yes")
    ));

    // R2-PARITY-025, 027, 028, 029, 030: F2 entries & logs -90s normalization.
    let logs_act = actions::ACTIONS
        .iter()
        .find(|a| a.args == ["logs"])
        .expect("logs F2 action");
    assert_eq!(
        logs_act.fields[0].validate_and_normalize_for(Some(logs_act), "-90s"),
        Ok("90s".to_string())
    );
    assert!(logs_act.fields[0]
        .validate_and_normalize_for(Some(logs_act), "--follow")
        .is_err());
    assert!(logs_act.fields[0]
        .validate_and_normalize_for(Some(logs_act), "-0s")
        .is_err());
    assert!(actions::ACTIONS
        .iter()
        .any(|a| a.args == ["login", "rollback", "--json"]));
    assert!(actions::ACTIONS
        .iter()
        .any(|a| a.args == ["split", "experimental", "status"]));
    assert!(actions::ACTIONS
        .iter()
        .any(|a| a.args == ["camera", "diagnostics", "--concurrent", "--compare-formats"]));
    assert!(actions::ACTIONS
        .iter()
        .any(|a| a.args == ["trace", "summary"] && a.root));

    // F2 "Run camera diagnostics (chosen RGB format)" must open Pending::ActionField
    // rather than being intercepted by the zero-field in-TUI CameraDiagSheet route.
    let rgb_fmt_act = actions::ACTIONS
        .iter()
        .find(|a| a.args == ["camera", "diagnostics"] && !a.fields.is_empty())
        .expect("camera diagnostics RGB format F2 action");
    let mut f2_rgb = live_test_app();
    f2_rgb.prepare_action(actions::Invocation {
        action: rgb_fmt_act,
        values: Vec::new(),
    });
    assert!(
        matches!(f2_rgb.input, Some((_, _, Pending::ActionField(_)))),
        "chosen RGB format F2 action must prompt for --rgb-format"
    );
    assert!(f2_rgb.confirm.is_none());
    if let Some((_, buf, _)) = f2_rgb.input.as_mut() {
        *buf = "MJPG".into();
    }
    f2_rgb.submit_input();
    match &f2_rgb.confirm {
        Some((body, _, ConfirmAct::Sus(Suspend::MoreAction(inv)))) => {
            let argv = inv.args(&f2_rgb.user);
            assert!(
                argv.windows(2).any(|w| w == ["--rgb-format", "mjpg"]),
                "expected normalized --rgb-format mjpg in argv: {argv:?}"
            );
            assert!(body.contains("--rgb-format"), "{body}");
        }
        _ => panic!("expected MoreAction confirm with --rgb-format"),
    }

    // R2-PARITY-026: 3 corrected setting descriptions.
    assert!(views::settings_controls::setting_safety_note(
        irlume_common::settings::SettingKey::FaceSensorPolicy
    )
    .contains("exits non-zero under Dual"));
    assert!(views::settings_controls::setting_safety_note(
        irlume_common::settings::SettingKey::EnforceBiopolicy
    )
    .contains("RGB-only login and polkit"));
    assert!(views::settings_controls::setting_safety_note(
        irlume_common::settings::SettingKey::PrivilegedGroupedPadEvidence
    )
    .contains("sequential or concurrent"));

    // R2-PARITY-031: Fingerprint-only method suppresses first-run face prompt even with camera.
    let mut fp_only = live_test_app();
    fp_only.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    fp_only.fp_present = true;
    fp_only.fp.available = true;
    fp_only.fp.method = "fingerprint".into();
    fp_only.fp.enrolled.clear();
    fp_only.profiles.clear();
    fp_only.profiles_loaded = true;
    fp_only.recompute_visible();
    fp_only.screen = SC_WELCOME;
    assert!(!fp_only.is_first_run());
    assert_eq!(fp_only.overview_primary(), ("9", "Open Fingerprint"));
    assert!(!fp_only
        .focus_actions()
        .iter()
        .any(|(k, _)| *k == "e" || *k == "i"));

    // R2-PARITY-033: Wallet [a] explains GNOME token delivery prerequisite before password input,
    // surfacing `why` directly without appending an unconditional PAM-wiring tail.
    let mut gkr_unwired = live_test_app();
    gkr_unwired.screen = SC_KEYRING;
    gkr_unwired.is_nixos = false;
    gkr_unwired.probes_landed = true;
    gkr_unwired.probes.login_wired = false;
    gkr_unwired.probes.token_arm_refusal =
        Some("Run `irlume keyring arm` from a GNOME session".into());
    gkr_unwired.on_key(KeyCode::Char('a'));
    assert!(
        gkr_unwired.input.is_none(),
        "known-unwired GNOME token must refuse before opening password prompt"
    );
    let refusal_toast = gkr_unwired
        .toasts
        .back()
        .map(|t| t.message.as_str())
        .unwrap_or("");
    assert!(
        refusal_toast.contains("from a GNOME session")
            && !refusal_toast.contains("Wire Login & Apps"),
        "refusal toast must preserve `why`'s own remediation cleanly: {refusal_toast}"
    );

    // R2-PARITY-034: Add Secondary with 2+ profiles prompts for target profile & emits --name.
    let mut multi = live_test_app();
    multi.advanced = true;
    multi.screen = SC_CAMERAS;
    multi.profiles = vec![profile("alice", &["s1"]), profile("bob", &["s2"])];
    multi.profiles_loaded = true;
    let now = multi.now();
    let mut snap = live_test_snapshot();
    snap.cameras.candidates[0].endpoint_paths = vec!["/dev/video4".into(), "/dev/video6".into()];
    multi.apply_live_snapshot(snap, now);
    multi.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video4".into(),
        ir: "/dev/video6".into(),
        id: Some("2222:0002".into()),
        fixed: false,
        privacy: false,
        name: Some("USB Pair".into()),
        identity: Some("2222:0002:sn".into()),
        serial_present: true,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    multi.cam_sel = 0;
    multi.on_key(KeyCode::Char('a'));
    assert!(matches!(
        multi.input,
        Some((_, _, Pending::SecondaryCameraProfile { .. }))
    ));
    if let Some((_, buf, _)) = multi.input.as_mut() {
        *buf = "bob".into();
    }
    multi.submit_input();
    match &multi.confirm {
        Some((_, _, ConfirmAct::Sus(Suspend::EnrollAddCamera { choice, profile }))) => {
            assert_eq!(profile.as_deref(), Some("bob"));
            let argv = workers::enroll_add_camera_args("testuser", choice, profile.as_deref())
                .expect("argv");
            assert!(
                argv.iter().any(|a| a == "--name=bob"),
                "expected single --name=bob arg: {argv:?}"
            );
            assert!(argv.iter().any(|a| a == "--camera-choice"));

            // Option-shaped stored profile names (e.g. `--reset`) must pass as
            // `--name=--reset` and parse cleanly without tripping `--reset`.
            let opt_argv = workers::enroll_add_camera_args("testuser", choice, Some("--reset"))
                .expect("option-shaped profile argv");
            assert!(
                opt_argv.iter().any(|a| a == "--name=--reset"),
                "expected --name=--reset single argv token: {opt_argv:?}"
            );
            let parsed = crate::enroll_cmd::parse_ordinary_enroll_args(&opt_argv)
                .expect("parse_ordinary_enroll_args must accept --name=--reset");
            assert_eq!(parsed.name.as_deref(), Some("--reset"));
            assert!(matches!(
                parsed.mode,
                crate::enroll_cmd::EnrollMode::AddCamera
            ));
        }
        _ => panic!("expected EnrollAddCamera confirmation with selected profile"),
    }
}

#[test]
fn r2_tui_ux_001_and_002_confirmation_scope_and_diagnostics_deep_link_recheck() {
    let _sock = dead_socket();

    // R2-TUI-UX-001: Confirmation modal includes safe target scope without raw /dev/video* paths,
    // and preserves full shared-prefix account names at 80 cols.
    let mut app = app_with_user("engineering-admin-account-long-beta");
    app.screen = SC_PROFILES;
    app.confirm = Some((
        "Delete profile?".into(),
        "Delete",
        ConfirmAct::Daemon(Request::DeleteProfile {
            user: "engineering-admin-account-long-beta".into(),
            profile: "main".into(),
        }),
    ));
    let text = draw_text_at(&app, 80, 24);
    assert!(
        text.contains("engineering-admin-account-long-beta"),
        "full shared-prefix account name must be visible at 80 cols:\n{text}"
    );
    app.confirm = Some((
        "Tune?".into(),
        "Tune",
        ConfirmAct::Sus(Suspend::CameraTune),
    ));
    let text2 = draw_text_at(&app, 80, 24);
    assert!(
        text2.contains("Configured pair:") && !text2.contains("/dev/video"),
        "scope line must use safe pair label with zero raw device paths:\n{text2}"
    );

    // R2-TUI-UX-002: Overview [d] deep-links to the first failing/warning check, and
    // confirming a repair shows "Checking again" until fresh observations settle.
    let mut diag = live_test_app();
    diag.advanced = true;
    diag.screen = SC_WELCOME;
    diag.repair = vec![
        Check {
            label: "Daemon".into(),
            sev: Sev::Ok,
            detail: "running".into(),
            fix: Fix::None,
        },
        Check {
            label: "Login wiring".into(),
            sev: Sev::Fail,
            detail: "not wired".into(),
            fix: Fix::Root(RootFix::LoginReconcile),
        },
    ];
    diag.on_key(KeyCode::Char('d'));
    assert_eq!(diag.screen, SC_REPAIR);
    assert_eq!(
        diag.repair_sel, 1,
        "Overview [d] must deep-link directly onto the failing Diagnostics check"
    );
    diag.apply_fix(1);
    assert!(diag.confirm.is_some());
    diag.on_key(KeyCode::Char('y'));
    assert!(
        diag.is_repair_rechecking("Login wiring"),
        "confirming a repair must arm Checking again state"
    );
    let recheck_text = draw_text_at(&diag, 120, 32);
    assert!(
        recheck_text.contains("Checking again"),
        "Diagnostics must render Checking again while waiting for fresh observations:\n{recheck_text}"
    );
    drain_loads(&mut diag);
    wait_live_done(&mut diag);
}

#[test]
fn r2_pr1759_settings_grace_ms_advertises_custom_shortcut_in_actions_and_page() {
    let _sock = dead_socket();
    use irlume_common::settings::SettingKey;

    let mut app = live_test_app();
    app.advanced = true;
    app.screen = SC_SETTINGS;
    app.settings_snapshot = Some(irlume_common::SettingsSnapshot::default());
    app.settings_origin = Some(irlume_common::client::SettingsOrigin::Daemon);
    app.settings_observed_at = Some(app.now());

    let keys = app.settings_section_keys();
    let grace_idx = keys
        .iter()
        .position(|k| *k == SettingKey::GraceMs)
        .expect("GraceMs present in Settings");
    let other_idx = keys
        .iter()
        .position(|k| *k != SettingKey::GraceMs)
        .expect("another setting present in Settings");

    // Non-GraceMs row: [e] must NOT be advertised in settings_screen_actions() or rendered page.
    app.settings_sel = other_idx;
    assert!(
        !app.settings_screen_actions().iter().any(|(k, _)| *k == "e"),
        "non-GraceMs row must omit [e] from settings_screen_actions()"
    );
    let other_frame = draw_text_at(&app, 140, 44);
    assert!(
        !other_frame.contains("[e] Custom Grace"),
        "non-GraceMs row must omit [e] Custom Grace from rendered Settings page:\n{other_frame}"
    );
    app.on_key(KeyCode::Char('e'));
    assert!(app.input.is_none());

    // GraceMs row: [e] MUST be advertised in BOTH settings_screen_actions() AND rendered page.
    app.settings_sel = grace_idx;
    assert!(
        app.settings_screen_actions().iter().any(|(k, _)| *k == "e"),
        "GraceMs row must advertise [e] in settings_screen_actions()"
    );
    assert!(
        app.screen_actions().iter().any(|(k, _)| *k == "e"),
        "GraceMs row must advertise [e] in screen_actions()"
    );
    let grace_frame = draw_text_at(&app, 140, 44);
    assert!(
        grace_frame.contains("[e] Custom Grace"),
        "GraceMs row must advertise [e] Custom Grace in rendered Settings page:\n{grace_frame}"
    );

    // Filtered view selecting GraceMs also advertises [e] Custom Grace in both places.
    app.filter_bar = Some(FilterBarState {
        screen: SC_SETTINGS,
        editing: false,
        input: widgets::text_input::TextInput::with_value("grace"),
    });
    app.settings_sel = 0;
    assert!(
        app.settings_screen_actions().iter().any(|(k, _)| *k == "e"),
        "filtered GraceMs row must advertise [e] in settings_screen_actions()"
    );
    let filtered_frame = draw_text_at(&app, 140, 44);
    assert!(
        filtered_frame.contains("[e] Custom Grace"),
        "filtered GraceMs row must advertise [e] Custom Grace on the page:\n{filtered_frame}"
    );

    app.on_key(KeyCode::Char('e'));
    assert!(
        matches!(app.input, Some((_, _, Pending::GraceMs))),
        "pressing [e] on GraceMs must open Pending::GraceMs input"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn r2_pr1759_diagnostics_recheck_waits_for_machine_worker_before_clearing() {
    let _sock = dead_socket();

    let mut app = live_test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.probes_landed = true;
    app.probes.reconcile_needed = true;
    app.run_checks();

    let login_idx = app
        .repair
        .iter()
        .position(|c| c.label == "Login connection" && c.sev == Sev::Fail)
        .expect("Login connection failure check");
    app.repair_sel = login_idx;
    app.apply_fix(login_idx);
    assert!(app.confirm.is_some());
    app.on_key(KeyCode::Char('y'));
    assert!(app.is_repair_rechecking("Login connection"));

    // Simulate post-repair refresh launching Light, Profiles, and Machine concurrently.
    let now = app.now();
    let (light_tx, light_rx) = mpsc::channel();
    let (prof_tx, prof_rx) = mpsc::channel();
    let (mach_tx, mach_rx) = mpsc::channel();
    app.light_load = Some(light_rx);
    app.profiles_load = Some(prof_rx);
    app.probes_load = Some(mach_rx);
    app.freshness.cycle_mut(Worker::Light).begin();
    app.freshness.cycle_mut(Worker::Profiles).begin();
    app.freshness.cycle_mut(Worker::Machine).begin();

    // 1. Light finishes first while Machine is still pending: Checking again must stay active
    //    and must not flash the stale `reconcile_needed` failure.
    let _ = light_tx.send(LightState {
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        capture_blocked: Some(false),
        health: Some(live_test_health()),
        preferences: None,
        keyring_armed: Some(false),
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
        observed_at: [Some(now), None, None, None],
    });
    app.poll();
    assert!(
        app.is_repair_rechecking("Login connection"),
        "Light completion alone must not clear Checking again for machine-probed Login connection"
    );
    // Category filtering must treat the rechecking check as Sev::Unknown (matching
    // summary counts and rendering) rather than raw Sev::Fail.
    let login_now = app
        .repair
        .iter()
        .position(|c| c.label == "Login connection")
        .expect("Login connection row present while rechecking");
    app.repair_tab = DiagnosticsTab::Failed;
    assert!(
        !app.filtered_repair_indices().contains(&login_now),
        "Failed filter must exclude a check that is currently Checking again"
    );
    app.repair_tab = DiagnosticsTab::Unknown;
    assert!(
        app.filtered_repair_indices().contains(&login_now),
        "Unknown filter must include a check that is currently Checking again"
    );
    app.repair_tab = DiagnosticsTab::All;
    let after_light = draw_text_at(&app, 120, 32);
    assert!(
        after_light.contains("Checking again")
            && !after_light.contains("distro PAM regeneration dropped"),
        "stale reconcile_needed failure must not flash after Light finishes:\n{after_light}"
    );

    // 2. Profiles finishes while Machine is still pending: Checking again must still stay active.
    let _ = prof_tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("default", &["s1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: true,
        require_eyes_open: false,
    });
    app.poll();
    assert!(
        app.is_repair_rechecking("Login connection"),
        "Profiles completion alone must not clear Checking again for machine-probed Login connection"
    );
    let after_profiles = draw_text_at(&app, 120, 32);
    assert!(
        after_profiles.contains("Checking again")
            && !after_profiles.contains("distro PAM regeneration dropped"),
        "stale reconcile_needed failure must not flash after Profiles finishes:\n{after_profiles}"
    );

    // 3. Machine finishes with reconcile_needed = false: Checking again clears cleanly.
    let fresh_probes = Probes {
        reconcile_needed: false,
        login_wired: true,
        ..Probes::default()
    };
    let _ = mach_tx.send(fresh_probes);
    app.poll();
    assert!(
        !app.is_repair_rechecking("Login connection"),
        "Machine completion must clear Checking again cleanly"
    );
    assert!(
        !app.repair.iter().any(|c| c.label == "Login connection"),
        "repaired Login connection check must be resolved once fresh Machine probes land"
    );

    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn r2_pr1759_logs_drawer_covers_all_pam_service_callers_and_filters_unrelated() {
    use sheets::logs_drawer::{journalctl_drawer_args_for, LogEntry, LogSource};

    let auth_args = journalctl_drawer_args_for(LogSource::Auth);

    // Every recognized PAM caller service in `irlume_common::pam_service::SERVICES`
    // must be selected upstream so `pam_irlume` logs inheriting that caller's
    // `SYSLOG_IDENTIFIER` are never dropped before downstream filtering.
    for &(service, _) in irlume_common::pam_service::SERVICES {
        let needle = format!("SYSLOG_IDENTIFIER={service}");
        assert!(
            auth_args.iter().any(|a| a == &needle),
            "Auth journalctl args missing pam_service caller {needle}"
        );
    }
    for required in [
        "gtklock",
        "waylock",
        "doas",
        "i3lock",
        "xscreensaver",
        "gnome-screensaver",
        "runuser",
        "runuser-l",
        "sudo-i",
        "su-l",
        "sddm-greeter",
        "gdm",
        "gdm3",
        "omarchy-lock-face",
        "sshd",
        "cockpit",
    ] {
        let needle = format!("SYSLOG_IDENTIFIER={required}");
        assert!(
            auth_args.iter().any(|a| a == &needle),
            "Auth journalctl args must include {needle}"
        );
    }

    // Downstream filtering must retain `pam_irlume` records emitted under these callers.
    for caller in [
        "gtklock",
        "waylock",
        "doas",
        "sddm-greeter",
        "gdm3",
        "sshd",
        "cockpit",
        "omarchy-lock-face",
    ] {
        let line = format!(
            r#"{{"__REALTIME_TIMESTAMP":"1767096007000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"{caller}","MESSAGE":"pam_irlume({caller}:auth): face auth refused (policy)"}}"#
        );
        let parsed = LogEntry::parse_stream_line_for(&line, LogSource::Auth);
        assert!(
            parsed.is_some(),
            "pam_irlume record under caller {caller} must be retained"
        );
    }

    // Downstream filtering must still reject unrelated lines from those same callers.
    for (caller, msg) in [
        ("sshd", "Accepted publickey for alice from 192.0.2.10 port 51234 ssh2"),
        ("doas", "alice ran command /usr/bin/id as root from /home/alice"),
        ("sudo", "pam_unix(sudo:session): session opened for user root"),
        ("gdm3", "GdmDisplay: Session never registered, failing"),
        ("gtklock", "Idle timeout reached; locking screen"),
    ] {
        let line = format!(
            r#"{{"__REALTIME_TIMESTAMP":"1767096008000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"{caller}","MESSAGE":"{msg}"}}"#
        );
        let parsed = LogEntry::parse_stream_line_for(&line, LogSource::Auth);
        assert!(
            parsed.is_none(),
            "unrelated {caller} line without irlume component must be rejected: {parsed:?}"
        );
    }
}

#[test]
fn r2_pr1759_wallet_refresh_fp_unknown_confirm_cancel_and_ping_timeout() {
    let _sock = dead_socket();

    // #2: Keep open Password Wallet visible across refresh (`r` clears keyring_armed to None).
    let mut wallet = live_test_app();
    wallet.advanced = true;
    wallet.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    wallet.reported_caps = wallet.caps;
    wallet.fp_present = false;
    wallet.keyring_armed = Some(true);
    wallet.recompute_visible();
    wallet.screen = SC_KEYRING;
    wallet.invalidate_source(Source::Wallet);
    assert_eq!(wallet.keyring_armed, None);
    wallet.recompute_visible();
    assert_eq!(
        wallet.screen, SC_KEYRING,
        "refresh clearing keyring_armed while on Wallet must not kick user back to Overview"
    );
    assert!(wallet.visible.contains(&SC_KEYRING));

    // #3: Unknown fingerprint probe must yield Sev::Unknown rather than Sev::Ok "none present".
    let mut fp_unk = live_test_app();
    fp_unk.daemon_up = true;
    fp_unk.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    fp_unk.reported_caps = fp_unk.caps;
    fp_unk.fp_present = false;
    fp_unk.fp.available = false;
    fp_unk.fp_known = false;
    fp_unk.probes.fp_present = None;
    fp_unk.keyring_armed = Some(false);
    fp_unk.run_checks();
    let seal_unk = fp_unk
        .repair
        .iter()
        .find(|c| c.label == "Keyring seal")
        .expect("Keyring seal check present");
    assert_eq!(
        seal_unk.sev,
        Sev::Unknown,
        "unknown fingerprint probe must report Sev::Unknown, not Ok 'none present': {}",
        seal_unk.detail
    );
    fp_unk.fp_known = true;
    fp_unk.probes.fp_present = Some(false);
    fp_unk.run_checks();
    let seal_ok = fp_unk
        .repair
        .iter()
        .find(|c| c.label == "Keyring seal")
        .expect("Keyring seal check present");
    assert_eq!(seal_ok.sev, Sev::Ok);
    assert!(seal_ok.detail.contains("none present"));

    // #4: Cancelling a repair confirmation or input modal clears pending_repair_label so a
    // subsequent unrelated confirmation never falsely arms "Checking again".
    let mut cancel_app = live_test_app();
    cancel_app.screen = SC_REPAIR;
    cancel_app.repair = vec![Check {
        label: "Login connection".into(),
        sev: Sev::Fail,
        detail: "needs reconcile".into(),
        fix: Fix::Root(RootFix::LoginReconcile),
    }];
    cancel_app.apply_fix(0);
    assert_eq!(
        cancel_app.pending_repair_label.as_deref(),
        Some("Login connection")
    );
    cancel_app.on_key(KeyCode::Esc);
    assert!(cancel_app.confirm.is_none());
    assert_eq!(
        cancel_app.pending_repair_label, None,
        "cancelling Confirm modal with Esc must clear pending_repair_label"
    );
    cancel_app.confirm = Some((
        "Unrelated action".into(),
        "Run",
        ConfirmAct::Sus(Suspend::Logs),
    ));
    cancel_app.on_key(KeyCode::Char('y'));
    assert!(
        !cancel_app.is_repair_rechecking("Login connection"),
        "confirming an unrelated modal after cancelling a repair must not mark it Checking again"
    );

    // #5: Ping timeout / unusable reply (`ping_proves_absent: false`) stays Unobserved
    // rather than fabricating NotRunning / Debug Logs (OFF).
    let mut timeout_app = live_test_app();
    timeout_app.advanced = true;
    timeout_app.screen = SC_REPAIR;
    timeout_app.probes_landed = true;
    timeout_app.probes.debug_tracing = DebugTracingState::Inactive;
    timeout_app.apply_light(LightState {
        capture_blocked: None,
        observed_at: [None; 4],
        daemon_up: false,
        reach: crate::commands::DaemonReach::Down,
        ping_proves_absent: false,
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    assert_eq!(
        timeout_app.daemon_debug_observation(),
        crate::logs::DaemonDebugObservation::Unobserved,
        "Ping timeout must stay Unobserved rather than NotRunning"
    );
    let timeout_ui = draw_text_at(&timeout_app, 140, 40);
    assert!(
        !timeout_ui.contains("Debug Logs (OFF)"),
        "Ping timeout must not claim Debug Logs (OFF):\n{timeout_ui}"
    );
    timeout_app.apply_light(LightState {
        capture_blocked: None,
        observed_at: [None; 4],
        daemon_up: false,
        reach: crate::commands::DaemonReach::Down,
        ping_proves_absent: true,
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    assert_eq!(
        timeout_app.daemon_debug_observation(),
        crate::logs::DaemonDebugObservation::NotRunning,
        "confirmed daemon absence must classify as NotRunning"
    );

    drain_loads(&mut wallet);
    wait_live_done(&mut wallet);
    drain_loads(&mut cancel_app);
    wait_live_done(&mut cancel_app);
    drain_loads(&mut timeout_app);
    wait_live_done(&mut timeout_app);
}

#[test]
fn r2_pr1759_configured_pair_confirm_invalidation_and_suspended_repair_rearm() {
    let _sock = dead_socket();

    // #8: Background Health changing configured camera pair invalidates open configured-pair
    // confirmation modal instead of silently retargeting it.
    let mut cam = live_test_app();
    cam.advanced = true;
    cam.pairs = vec![
        irlume_common::CameraPairInfo {
            rgb: "/dev/video0".into(),
            ir: "/dev/video2".into(),
            id: Some("1111:0001".into()),
            fixed: true,
            privacy: false,
            name: Some("Built-in IR".into()),
            identity: Some("1111:0001:sn1".into()),
            serial_present: true,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
        irlume_common::CameraPairInfo {
            rgb: "/dev/video4".into(),
            ir: "/dev/video6".into(),
            id: Some("2222:0002".into()),
            fixed: false,
            privacy: false,
            name: Some("USB Hello".into()),
            identity: Some("2222:0002:sn2".into()),
            serial_present: true,
            port_chain: None,
            descriptor_token: None,
            handle: None,
        },
    ];
    cam.pairs_known = true;
    if let Some(h) = cam.health.as_mut() {
        h.rgb_dev = Some("/dev/video0".into());
        h.ir_dev = Some("/dev/video2".into());
    }
    let fresh_now = cam.now();
    cam.mark_fixture_observations_fresh(fresh_now);
    cam.recompute_visible();
    cam.screen = SC_CAMERAS;
    cam.on_key(KeyCode::Char('t'));
    assert!(matches!(
        cam.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::CameraTune)))
    ));
    let snap = cam
        .configured_pair_confirmation
        .as_ref()
        .expect("CameraTune modal must capture configured pair snapshot");
    assert_eq!(snap.target.rgb_dev.as_deref(), Some("/dev/video0"));
    assert_eq!(snap.target.ir_dev.as_deref(), Some("/dev/video2"));
    assert_eq!(snap.target.pair_identity.as_deref(), Some("1111:0001:sn1"));
    assert_eq!(snap.target.pair_name.as_deref(), Some("Built-in IR"));
    assert!(snap.scope_label.contains("Built-in IR"));

    let now = cam.now();
    let mut changed_health = live_test_health();
    changed_health.rgb_dev = Some("/dev/video4".into());
    changed_health.ir_dev = Some("/dev/video6".into());
    cam.apply_light(LightState {
        capture_blocked: Some(false),
        observed_at: [Some(now), None, None, None],
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        health: Some(changed_health),
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    assert!(
        cam.confirm.is_none(),
        "background Health changing configured camera pair must cancel open CameraTune confirmation"
    );
    assert!(
        cam.error
            .as_deref()
            .is_some_and(|e| e.contains("configured camera pair changed")),
        "expected cancellation error, got: {:?}",
        cam.error
    );

    // #14: If a pre-repair worker completes before the suspended repair runs and clears
    // `repair_recheck`, `refresh_after_suspend` must unconditionally re-arm it.
    let mut app = live_test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.probes_landed = true;
    app.probes.reconcile_needed = true;
    app.run_checks();
    let idx = app
        .repair
        .iter()
        .position(|c| c.label == "Login connection")
        .expect("Login connection check present");
    app.apply_fix(idx);
    app.on_key(KeyCode::Char('y'));
    assert!(matches!(app.suspend, Some(Suspend::LoginReconcile)));
    assert!(app.is_repair_rechecking("Login connection"));

    // Simulate a pre-repair Machine probe landing during poll() before suspend executes.
    let (pre_tx, pre_rx) = mpsc::channel();
    app.probes_load = Some(pre_rx);
    assert!(app.freshness.cycle_mut(Worker::Machine).begin());
    let _ = pre_tx.send(Probes {
        reconcile_needed: true,
        ..Default::default()
    });
    app.poll();
    assert!(
        !app.is_repair_rechecking("Login connection"),
        "pre-repair Machine probe cleared initial recheck prior to suspend"
    );

    // Once the suspended repair returns and `refresh_after_suspend` runs, it must re-arm.
    let _ = app.suspend.take();
    app.refresh_after_suspend(false);
    assert!(
        app.is_repair_rechecking("Login connection"),
        "refresh_after_suspend must unconditionally re-arm Checking again for the repaired check"
    );

    drain_loads(&mut cam);
    wait_live_done(&mut cam);
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn r2_pr1759_reset_all_copy_candidate_filter_layout_and_v4l2_live_gate() {
    let _sock = dead_socket();

    // #9: `config reset --all` copy accurately scopes to registered keys leaving unrelated keys intact.
    let mut app = live_test_app();
    app.preferences = Some(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::Explicit(
            irlume_common::config::FaceSensorPolicy::Dual,
        ),
        privileged_face_consent: Some(true),
        enforce_biopolicy: Some(true),
        consent_overridden: false,
        biopolicy_overridden: false,
        forbid_external_cameras: Some(false),
    });
    let pref_now = app.now();
    app.mark_fixture_observations_fresh(pref_now);
    let pal_items = app.palette_entries("reset all settings");
    let (_, reset_preview, _) = pal_items
        .iter()
        .find(|(_, _, act)| *act == PaletteAction::ResetAllSettings)
        .expect("ResetAllSettings palette entry");
    assert!(
        reset_preview.contains("registered") && reset_preview.contains("unrelated keys"),
        "palette ResetAllSettings preview must note registered keys and unrelated keys: {reset_preview}"
    );
    app.request_setting_reset(ConfigResetTarget::All);
    let (body, _, _) = app
        .confirm
        .as_ref()
        .expect("ResetAllSettings confirmation modal");
    assert!(
        body.contains("registered keys") && body.contains("unrelated keys stay intact"),
        "ResetAllSettings confirm body must note registered keys and unrelated keys: {body}"
    );

    // #10 & #11: Multi-word candidate filtering via `filter_matches` + layout/scrollbar counts
    // computed from filtered candidates.
    let mut cand = live_test_app();
    cand.advanced = true;
    cand.pairs.clear();
    cand.pairs_known = true;
    let mut snap = live_test_snapshot();
    snap.cameras.candidates = (0..10)
        .map(|i| irlume_common::live_camera::CameraCandidate {
            instance_id: format!("usb-port-{i}"),
            generation: 1,
            endpoint_paths: vec![
                format!("/dev/video{}", i * 2),
                format!("/dev/video{}", i * 2 + 1),
            ],
        })
        .collect();
    cand.apply_live_snapshot(snap, cand.now());
    cand.screen = SC_CAMERAS;
    cand.filter_bar = Some(FilterBarState {
        screen: SC_CAMERAS,
        editing: false,
        input: widgets::text_input::TextInput::with_value("/dev/video0 /dev/video1"),
    });
    let matched = cand.filtered_camera_candidate_labels();
    assert_eq!(
        matched,
        vec!["/dev/video0 + /dev/video1".to_string()],
        "multi-word query must match candidate via shared filter_matches"
    );
    let cand_text = draw_text_at(&cand, 100, 24);
    assert_eq!(
        cand.cam_candidate_view.get().1,
        0,
        "single filtered candidate must have zero candidate scroll range"
    );
    assert!(
        !cand_text.contains("of 10"),
        "filtered candidate header must not report unfiltered count:\n{cand_text}"
    );

    // #12: No key hints embedded in filtered-empty Cameras header, empty Cameras inspector,
    // or stale added-camera rows/inspector on Faces.
    let mut keyfree = live_test_app();
    keyfree.advanced = true;
    keyfree.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("1111:0001".into()),
        fixed: true,
        privacy: false,
        name: Some("Built-in IR".into()),
        identity: Some("1111:0001:sn1".into()),
        serial_present: true,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    keyfree.pairs_known = true;
    keyfree.screen = SC_CAMERAS;
    keyfree.filter_bar = Some(FilterBarState {
        screen: SC_CAMERAS,
        editing: false,
        input: widgets::text_input::TextInput::with_value("zzzz-no-match"),
    });
    let empty_cam_header = draw_text_at(&keyfree, 140, 32);
    assert!(
        !empty_cam_header.contains("r refresh · d diagnostics · o controls"),
        "filtered-empty Cameras header must not embed key hints:\n{empty_cam_header}"
    );
    keyfree.filter_bar = None;
    keyfree.pairs.clear();
    let empty_cam_inspector = draw_text_at(&keyfree, 150, 34);
    assert!(
        !empty_cam_inspector.contains("Press [r]"),
        "empty Cameras inspector prose must not embed [r]:\n{empty_cam_inspector}"
    );
    let mut stale_faces = live_test_app();
    stale_faces.screen = SC_PROFILES;
    stale_faces.profiles_loaded = true;
    stale_faces.profiles = vec![profile("Alice", &["s1"])];
    let mut stale_group = camera_group("g1", &[("Alice", 5)], None);
    stale_group.stale = true;
    stale_faces.camera_groups = vec![stale_group];
    stale_faces.sel = 2; // added camera row
    let faces_text = draw_text_at(&stale_faces, 140, 36);
    assert!(
        !faces_text.contains("[d] or profiles") && !faces_text.contains("[d] here"),
        "stale added-camera rows and inspector must not embed [d] in prose:\n{faces_text}"
    );

    // #13: Opening Camera Controls offline via JumpSetting must NOT unlock live V4L2 inspect.
    let mut offline = test_app();
    offline.advanced = true;
    offline.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    offline.reported_caps = offline.caps;
    offline.pairs.clear();
    offline.live = None;
    offline.recompute_visible();
    offline.execute_palette_action(PaletteAction::JumpSetting(
        irlume_common::settings::SettingKey::RgbBlc,
    ));
    assert!(offline.visible.contains(&SC_CAMERA_CONTROLS));
    assert!(offline.camera_controls_available());
    assert!(
        !offline.live_camera_observed(),
        "offline Camera Controls visibility must not imply a live camera is observed"
    );
    assert!(
        !offline
            .palette_entries("inspect v4l2")
            .iter()
            .any(|(_, _, act)| *act == PaletteAction::InspectV4l2),
        "palette must omit live InspectV4l2 when no camera is observed"
    );
    offline.confirm = None;
    offline.toasts.clear();
    offline.execute_palette_action(PaletteAction::InspectV4l2);
    assert!(
        offline.confirm.is_none(),
        "offline InspectV4l2 execution must refuse instead of opening confirm modal"
    );
    assert!(offline
        .toasts
        .back()
        .is_some_and(|t| t.message.contains("requires a detected camera")));

    drain_loads(&mut cand);
    wait_live_done(&mut cand);
    drain_loads(&mut keyfree);
    wait_live_done(&mut keyfree);
    drain_loads(&mut offline);
    wait_live_done(&mut offline);
}

#[test]
fn r2_pr1759_logs_drawer_post_filter_history_helper_handoffs_and_ended_toggle() {
    use sheets::logs_drawer::{
        collect_initial_drawer_history, is_relevant_journal_record_for, journalctl_drawer_args_for,
        journalctl_drawer_follow_args_for, LogEntry, LogSource, LogStreamMsg, LogsDrawer,
        INITIAL_HISTORY_MATCHES, INITIAL_HISTORY_SCAN_CAP,
    };
    use std::sync::atomic::AtomicBool;

    // #17: 250 unrelated sudo lines before 5 older pam_irlume failures must NOT hide the
    // pam_irlume failures; history cap applies AFTER relevance filtering and preserves cursor.
    let mut rev_stream = String::new();
    for i in 0..250 {
        rev_stream.push_str(&format!(
            r#"{{"__CURSOR":"s=newest-{i}","__REALTIME_TIMESTAMP":"1767096200000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"pam_unix(sudo:session): session opened for user root ({i})"}}"#
        ));
        rev_stream.push('\n');
    }
    for i in (0..5).rev() {
        rev_stream.push_str(&format!(
            r#"{{"__CURSOR":"s=irlume-{i}","__REALTIME_TIMESTAMP":"1767096100000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"pam_irlume(sudo:auth): face attempt failed #{i}"}}"#
        ));
        rev_stream.push('\n');
    }
    let stop = AtomicBool::new(false);
    let mut reader = std::io::Cursor::new(rev_stream.as_bytes());
    let history = collect_initial_drawer_history(
        &mut reader,
        LogSource::Auth,
        &stop,
        INITIAL_HISTORY_MATCHES,
        INITIAL_HISTORY_SCAN_CAP,
    );
    assert_eq!(history.newest_cursor.as_deref(), Some("s=newest-0"));
    assert_eq!(
        history.entries_chrono.len(),
        5,
        "all 5 earlier pam_irlume lines must survive 250 newer unrelated sudo lines"
    );
    assert!(history.entries_chrono[0].text.contains("#0"));
    assert!(history.entries_chrono[4].text.contains("#4"));
    let follow_args =
        journalctl_drawer_follow_args_for(LogSource::Auth, history.newest_cursor.as_deref());
    assert!(follow_args.iter().any(|a| a == "-f"));
    assert!(follow_args.iter().any(|a| a == "--after-cursor=s=newest-0"));

    // #18: PAM-hosted helper hand-off failures (`gdm-password` / `lightdm`) are included in
    // `Helpers` across query args, relevance predicate, and drawer display filter.
    let helper_args = journalctl_drawer_args_for(LogSource::Helpers);
    assert!(
        helper_args.iter().any(|a| a == "SYSLOG_IDENTIFIER=gdm-password")
            && helper_args.iter().any(|a| a == "SYSLOG_IDENTIFIER=lightdm"),
        "Helpers query must include PAM host callers: {helper_args:?}"
    );
    assert!(
        is_relevant_journal_record_for(
            LogSource::Helpers,
            None,
            None,
            Some("gdm-password"),
            "gkr-pam: unable to locate daemon control file",
        ),
        "gdm-password gkr-pam handoff must match Helpers predicate"
    );
    assert!(
        is_relevant_journal_record_for(
            LogSource::Helpers,
            None,
            None,
            Some("lightdm"),
            "pam_irlume(lightdm:session): irlume-gkr-unlock failed with status 1",
        ),
        "lightdm irlume-gkr-unlock handoff must match Helpers predicate"
    );
    assert!(
        !is_relevant_journal_record_for(
            LogSource::Helpers,
            None,
            None,
            Some("gdm-password"),
            "pam_unix(gdm-password:session): session opened for user alice",
        ),
        "unrelated gdm-password line must not match Helpers predicate"
    );
    assert!(
        !is_relevant_journal_record_for(
            LogSource::Helpers,
            None,
            None,
            Some("irlumed"),
            "face match refused",
        ),
        "plain irlumed daemon line must not match Helpers predicate"
    );
    let mut static_drawer = LogsDrawer::from_entries(
        &[
            "12:00:01 gdm-password[42]: gkr-pam: unable to locate daemon control file",
            "12:00:02 lightdm[99]: pam_irlume(lightdm:session): irlume-gkr-unlock failed",
            "12:00:03 gdm-password[42]: pam_unix(gdm-password:session): session opened",
            "12:00:04 irlumed[7]: face match refused",
        ],
        None,
    );
    static_drawer.toggle_source();
    assert_eq!(static_drawer.source, LogSource::Helpers);
    assert_eq!(
        static_drawer.filtered_indices(),
        vec![0, 1],
        "Helpers display filter must retain PAM-hosted helper hand-offs and exclude unrelated lines"
    );

    // #19: Switching log source (`h`) after an `Ended`/errored stream clears prior records and
    // errors and restarts the stream for the new source.
    let (tx1, rx1) = mpsc::channel();
    let spawned_sources = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spawned_clone = std::sync::Arc::clone(&spawned_sources);
    let mut live = LogsDrawer::from_receiver_with_spawner(rx1, move |src| {
        spawned_clone.lock().unwrap().push(src);
        let (tx2, rx2) = mpsc::channel();
        let _ = tx2.send(LogStreamMsg::Line(LogEntry::parse(
            "12:01:00 irlume-gkr-unlock[55]: keyring unlocked",
        )));
        rx2
    });
    tx1.send(LogStreamMsg::Line(LogEntry::parse(
        "12:00:00 irlumed[1]: old auth entry",
    )))
    .unwrap();
    tx1.send(LogStreamMsg::Error("journalctl exited with status 1.".into()))
        .unwrap();
    tx1.send(LogStreamMsg::Ended).unwrap();
    live.poll();
    assert!(!live.streaming);
    assert_eq!(live.entries.len(), 1);
    assert!(live.stream_error.is_some());

    live.toggle_source();
    assert_eq!(live.source, LogSource::Helpers);
    assert!(
        live.streaming,
        "switching source after Ended must restart streaming"
    );
    assert!(
        live.stream_error.is_none() && live.permission_denied.is_none(),
        "switching source after Ended must clear prior stream errors"
    );
    assert_eq!(*spawned_sources.lock().unwrap(), vec![LogSource::Helpers]);
    live.poll();
    assert_eq!(live.entries.len(), 1);
    assert!(
        live.entries[0].text.contains("irlume-gkr-unlock"),
        "new source entries must replace stale records: {:?}",
        live.entries
    );
}

#[test]
fn r2_pr1759_round2_cameraless_refresh_poll_absent_mutation_scope_and_logs_phases() {
    use sheets::logs_drawer::{
        classify_phase1_outcome, collect_initial_drawer_history, journalctl_drawer_follow_args_for,
        LogEntry, LogSource, LogStreamMsg, LogsDrawer, Phase1Outcome, INITIAL_HISTORY_MATCHES,
        INITIAL_HISTORY_SCAN_CAP,
    };
    use std::sync::atomic::AtomicBool;

    let _sock = dead_socket();

    // #1: Keep camera-less Faces visible during post-action / `r` reload before Profiles settles.
    let mut faces = live_test_app();
    faces.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    faces.reported_caps = faces.caps;
    faces.profiles = vec![profile("Alice", &["s1"])];
    faces.profiles_loaded = true;
    faces.recompute_visible();
    faces.screen = SC_PROFILES;
    faces.invalidate_source(Source::Profiles);
    assert!(!faces.profiles_loaded && faces.profiles.is_empty());
    faces.recompute_visible();
    assert_eq!(
        faces.screen, SC_PROFILES,
        "camera-less Faces must stay open while profiles reload"
    );
    assert!(faces.visible.contains(&SC_PROFILES));
    // Once reload confirms zero profiles, camera-less Faces leaves cleanly.
    faces.profiles_loaded = true;
    faces.recompute_visible();
    assert_eq!(faces.screen, SC_WELCOME);

    // #2: Keep camera-less Recovery visible during `r` reload before Light restores self.recovery.
    let mut rec = live_test_app();
    rec.advanced = true;
    rec.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    rec.reported_caps = rec.caps;
    rec.profiles.clear();
    rec.profiles_loaded = true;
    rec.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    rec.recompute_visible();
    rec.screen = SC_RECOVERY;
    rec.invalidate_source(Source::Recovery);
    assert!(rec.recovery.is_none());
    rec.recompute_visible();
    assert_eq!(
        rec.screen, SC_RECOVERY,
        "camera-less Recovery must stay open while recovery state reloads"
    );
    assert!(rec.visible.contains(&SC_RECOVERY));
    // Once reload confirms no encrypted/recovery state, camera-less Recovery leaves cleanly.
    rec.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: true,
    });
    rec.recompute_visible();
    assert_eq!(rec.screen, SC_WELCOME);

    // #3: Full `poll()` (which runs `apply_light` AND `expire_observations`) must preserve
    // confirmed Ping daemon absence so stopped daemon + absent drop-in shows `Debug Logs (OFF)`
    // and allows `t` to offer Turn on.
    let mut stopped = live_test_app();
    stopped.advanced = true;
    stopped.screen = SC_REPAIR;
    stopped.probes_landed = true;
    stopped.probes.debug_tracing = DebugTracingState::Inactive;
    let (ltx, lrx) = mpsc::channel();
    stopped.light_load = Some(lrx);
    assert!(stopped.freshness.cycle_mut(Worker::Light).begin());
    let _ = ltx.send(LightState {
        capture_blocked: None,
        observed_at: [None; 4],
        daemon_up: false,
        reach: crate::commands::DaemonReach::Down,
        ping_proves_absent: true,
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    stopped.poll();
    assert!(
        stopped.daemon_absent_confirmed,
        "expire_observations during poll() must not wipe fresh ping_proves_absent"
    );
    assert_eq!(
        stopped.daemon_debug_observation(),
        crate::logs::DaemonDebugObservation::NotRunning
    );
    let stopped_ui = draw_text_at(&stopped, 140, 40);
    assert!(
        stopped_ui.contains("Debug Logs (OFF)"),
        "stopped daemon with absent drop-in must render Debug Logs (OFF):\n{stopped_ui}"
    );
    stopped.on_key(KeyCode::Char('t'));
    assert!(
        matches!(
            stopped.confirm,
            Some((_, "Turn on", ConfirmAct::Sus(Suspend::LogsDebug(true))))
        ),
        "t shortcut must open Turn on confirmation when daemon is confirmed stopped: {:?}",
        stopped.confirm.as_ref().map(|(_, v, _)| *v)
    );
    // Contrast: Ping timeout (`ping_proves_absent == false`) through full poll() stays Unobserved.
    stopped.confirm = None;
    let (ttx, trx) = mpsc::channel();
    stopped.light_load = Some(trx);
    assert!(stopped.freshness.cycle_mut(Worker::Light).begin());
    let _ = ttx.send(LightState {
        capture_blocked: None,
        observed_at: [None; 4],
        daemon_up: false,
        reach: crate::commands::DaemonReach::Down,
        ping_proves_absent: false,
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    stopped.poll();
    assert_eq!(
        stopped.daemon_debug_observation(),
        crate::logs::DaemonDebugObservation::Unobserved
    );

    // #5: `Request::BackendProfileMutation` renders `Account: <user>` instead of `Target: This computer`.
    let scope_act = ConfirmAct::Daemon(Request::BackendProfileMutation {
        generation: [0xAB; 16],
        mutation: irlume_common::BackendProfileMutation::DeleteProfile {
            user: "alice".into(),
            profile: "Main".into(),
        },
    });
    assert_eq!(
        stopped.confirm_target_scope_line(&scope_act).as_deref(),
        Some("Account: alice"),
        "generation-bound profile mutation must display its account target"
    );

    // #6: Phase 1 captures cursor even from non-matching records; completely empty journal omits `-n 0`.
    let unrelated_only = r#"{"__CURSOR":"s=nonmatch-top","__REALTIME_TIMESTAMP":"1767096200000000","PRIORITY":"6","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"pam_unix(sudo:session): session opened"}"#;
    let stop_flag = AtomicBool::new(false);
    let mut nonmatch_reader = std::io::Cursor::new(format!("{unrelated_only}\n").into_bytes());
    let nonmatch_hist = collect_initial_drawer_history(
        &mut nonmatch_reader,
        LogSource::Auth,
        &stop_flag,
        INITIAL_HISTORY_MATCHES,
        INITIAL_HISTORY_SCAN_CAP,
    );
    assert!(nonmatch_hist.entries_chrono.is_empty());
    assert_eq!(
        nonmatch_hist.newest_cursor.as_deref(),
        Some("s=nonmatch-top")
    );
    let cursor_follow =
        journalctl_drawer_follow_args_for(LogSource::Auth, nonmatch_hist.newest_cursor.as_deref());
    assert!(cursor_follow
        .iter()
        .any(|a| a == "--after-cursor=s=nonmatch-top"));
    let empty_follow = journalctl_drawer_follow_args_for(LogSource::Auth, None);
    assert!(
        empty_follow.iter().any(|a| a == "-b")
            && empty_follow.iter().any(|a| a == "--no-tail")
            && empty_follow.iter().any(|a| a == "-f")
            && !empty_follow.iter().any(|a| a == "-n"),
        "empty-journal Phase 2 follow must use -b --no-tail -f without -n 0 to avoid dropping inter-phase entries: {empty_follow:?}"
    );

    // #7: Benign stderr warning on exit 0 continues into Phase 2, fatal exit avoids duplicates,
    // and LogsDrawer::poll keeps streaming=true on Error until Ended arrives.
    assert_eq!(
        classify_phase1_outcome(false, false, Some(true), true),
        Phase1Outcome::Continue
    );
    assert_eq!(
        classify_phase1_outcome(false, false, Some(false), true),
        Phase1Outcome::AbortAlreadyReported
    );
    assert_eq!(
        classify_phase1_outcome(false, false, Some(false), false),
        Phase1Outcome::AbortWithExitStatus
    );
    assert_eq!(
        classify_phase1_outcome(true, false, Some(true), false),
        Phase1Outcome::AbortAlreadyReported
    );
    assert_eq!(
        classify_phase1_outcome(false, true, Some(false), false),
        Phase1Outcome::Continue
    );
    let (etx, erx) = mpsc::channel();
    let mut warn_drawer = LogsDrawer::from_receiver(erx);
    etx.send(LogStreamMsg::Error("benign journalctl stderr notice".into()))
        .unwrap();
    etx.send(LogStreamMsg::Line(LogEntry::parse(
        "12:00:01 irlumed[1]: still streaming after stderr notice",
    )))
    .unwrap();
    warn_drawer.poll();
    assert!(
        warn_drawer.streaming,
        "non-fatal stderr notice without Ended must keep streaming=true"
    );
    assert_eq!(warn_drawer.entries.len(), 1);
    etx.send(LogStreamMsg::Ended).unwrap();
    warn_drawer.poll();
    assert!(!warn_drawer.streaming);

    drain_loads(&mut faces);
    wait_live_done(&mut faces);
    drain_loads(&mut rec);
    wait_live_done(&mut rec);
    drain_loads(&mut stopped);
    wait_live_done(&mut stopped);
}

#[test]
fn r2_pr1759_round3_pam_read_states_hotplug_identity_and_unavailable_profiles_recheck() {
    let _sock = dead_socket();

    // #1: `pamwire::status_report_with_modes()` carries `read_states` aligned 1:1 with `rows` and `modes`.
    let pam_report = crate::pamwire::status_report_with_modes();
    assert_eq!(
        pam_report.read_states.len(),
        pam_report.rows.len(),
        "read_states must align 1:1 with PAM status rows"
    );
    assert_eq!(
        pam_report.modes.len(),
        pam_report.rows.len(),
        "modes must align 1:1 with PAM status rows"
    );

    // #2a: Hotplug swap reusing identical `/dev/video0` + `/dev/video2` paths invalidates
    // an open configured-pair confirmation when `LiveStatus` reports a new candidate instance.
    let mut swap_live = live_test_app();
    swap_live.advanced = true;
    swap_live.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("1111:0001".into()),
        fixed: false,
        privacy: false,
        name: Some("USB Cam A".into()),
        identity: Some("1111:0001:snA".into()),
        serial_present: true,
        port_chain: None,
        descriptor_token: Some("desc-A".into()),
        handle: Some("h-A".into()),
    }];
    swap_live.pairs_known = true;
    if let Some(h) = swap_live.health.as_mut() {
        h.rgb_dev = Some("/dev/video0".into());
        h.ir_dev = Some("/dev/video2".into());
    }
    let now = swap_live.now();
    swap_live.mark_fixture_observations_fresh(now);
    swap_live.recompute_visible();
    swap_live.screen = SC_CAMERAS;
    swap_live.on_key(KeyCode::Char('t'));
    assert!(matches!(
        swap_live.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::CameraTune)))
    ));
    let mut swapped_snap = live_test_snapshot();
    swapped_snap.cameras.revision += 1;
    swapped_snap.cameras.candidates[0].instance_id = "usb-cam-B".into();
    swapped_snap.cameras.candidates[0].generation += 1;
    swap_live.apply_live_snapshot(swapped_snap, now);
    assert!(
        swap_live.confirm.is_none(),
        "same-path hotplug changing LiveStatus camera candidate identity must cancel CameraTune confirm"
    );
    assert!(swap_live
        .error
        .as_deref()
        .is_some_and(|e| e.contains("configured camera pair changed")));

    // #2b: `ListCameras` returning a different camera identity/name on the same `/dev/video0` +
    // `/dev/video2` paths also invalidates an open configured-pair confirmation.
    let mut swap_list = live_test_app();
    swap_list.advanced = true;
    swap_list.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("1111:0001".into()),
        fixed: false,
        privacy: false,
        name: Some("USB Cam A".into()),
        identity: Some("1111:0001:snA".into()),
        serial_present: true,
        port_chain: None,
        descriptor_token: Some("desc-A".into()),
        handle: Some("h-A".into()),
    }];
    swap_list.pairs_known = true;
    if let Some(h) = swap_list.health.as_mut() {
        h.rgb_dev = Some("/dev/video0".into());
        h.ir_dev = Some("/dev/video2".into());
    }
    let now2 = swap_list.now();
    swap_list.mark_fixture_observations_fresh(now2);
    swap_list.recompute_visible();
    swap_list.screen = SC_CAMERAS;
    swap_list.on_key(KeyCode::Char('c'));
    assert!(matches!(
        swap_list.confirm,
        Some((_, _, ConfirmAct::CameraQualification))
    ));
    let (cam_tx, cam_rx) = mpsc::channel();
    swap_list.camera_load = Some(cam_rx);
    assert!(swap_list.freshness.cycle_mut(Worker::Cameras).begin());
    let _ = cam_tx.send(CameraListing {
        pairs: Some(vec![irlume_common::CameraPairInfo {
            rgb: "/dev/video0".into(),
            ir: "/dev/video2".into(),
            id: Some("2222:0002".into()),
            fixed: false,
            privacy: false,
            name: Some("USB Cam B".into()),
            identity: Some("2222:0002:snB".into()),
            serial_present: true,
            port_chain: None,
            descriptor_token: Some("desc-B".into()),
            handle: Some("h-B".into()),
        }]),
    });
    swap_list.poll();
    assert!(
        swap_list.confirm.is_none(),
        "same-path ListCameras identity/name swap must cancel CameraQualification confirm"
    );

    // #3: During a "Method wiring" repair recheck when a stale `Worker::Profiles` load is already
    // in flight and the daemon becomes unavailable, the invalidated replacement `Profiles` load
    // must launch once the stale load finishes so `"Checking again"` settles instead of sticking.
    let mut app = live_test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    // Start a pre-repair Profiles load so refresh_after_suspend invalidates it while in flight.
    let (stale_tx, stale_rx) = mpsc::channel();
    app.profiles_load = Some(stale_rx);
    assert!(app.freshness.cycle_mut(Worker::Profiles).begin());

    // Arm Method wiring repair recheck (needs Machine + Profiles) and simulate refresh_after_suspend
    // while the daemon is now unavailable (live = None -> daemon_idle = false).
    app.arm_repair_recheck("Method wiring".into());
    app.live = None;
    app.daemon_up = false;
    app.daemon_reach = crate::commands::DaemonReach::Down;
    app.freshness.observation_mut(Source::Live).invalidate();
    app.freshness.cycle_mut(Worker::Profiles).invalidate();
    // Machine settles with a fresh probe cycle while stale Profiles is still finishing.
    let (mach_tx, mach_rx) = mpsc::channel();
    app.probes_load = Some(mach_rx);
    assert!(app.freshness.cycle_mut(Worker::Machine).begin());
    let _ = mach_tx.send(Probes::default());
    app.poll();
    assert!(
        app.is_repair_rechecking("Method wiring"),
        "Method wiring must keep Checking again while Profiles has not settled"
    );

    // Now the stale pre-repair Profiles load finishes and is discarded; pending() stays true.
    let _ = stale_tx.send(ProfilesOutcome::Transport("stale pre-repair error".into()));
    app.poll();
    assert!(app.profiles_load.is_none());
    assert!(app.freshness.cycle(Worker::Profiles).pending());
    assert!(app.is_repair_rechecking("Method wiring"));

    // Even with daemon_idle == false (daemon unavailable), profiles_refresh_due MUST return true
    // and refresh_due MUST launch the replacement Profiles worker.
    let t = app.now();
    assert!(
        app.profiles_refresh_due(t, false),
        "queued post-repair Profiles replacement must be due even when daemon_idle is false"
    );
    app.refresh_due(t);
    assert!(
        app.profiles_load.is_some(),
        "refresh_due must spawn the replacement Profiles worker while daemon is unavailable"
    );

    // Once the replacement worker finishes against dead_socket(), Checking again clears cleanly.
    drain_loads(&mut app);
    wait_live_done(&mut app);
    assert!(
        !app.is_repair_rechecking("Method wiring"),
        "settling the replacement Profiles load against an unavailable daemon must clear Checking again"
    );

    drain_loads(&mut swap_live);
    wait_live_done(&mut swap_live);
    drain_loads(&mut swap_list);
    wait_live_done(&mut swap_list);
}

#[test]
fn logs_drawer_batched_poll_cached_filter_eviction_and_shared_scrollbar() {
    use sheets::logs_drawer::{
        LogEntry, LogLevelFilter, LogSource, LogStreamMsg, LogsDrawer, MAX_LOG_LINES,
    };

    let _sock = dead_socket();
    let (tx, rx) = mpsc::channel();
    let mut drawer = LogsDrawer::from_receiver(rx);
    drawer.list_height.set(10);

    // Push a batch of mixed entries through poll() and verify case-insensitive
    // filtering, level filtering, and Follow selection sync.
    for i in 0..80 {
        let line = if i % 4 == 0 {
            format!("12:00:00Z irlume-fprintd[10]: WARN TokenMatch-{i}")
        } else {
            format!("12:00:00Z irlumed[20]: INFO routine-{i}")
        };
        tx.send(LogStreamMsg::Line(LogEntry::parse(&line))).unwrap();
    }
    assert!(drawer.poll());
    assert_eq!(drawer.entries.len(), 80);
    assert_eq!(drawer.filtered_len(), 80);
    assert_eq!(drawer.selected, 79);

    drawer.apply_filter_change(|d| d.filter_query = "TOKENMATCH".into());
    assert_eq!(drawer.filtered_len(), 20);
    assert_eq!(drawer.selected, 19);
    assert!(drawer
        .selected_line()
        .is_some_and(|l| l.contains("TokenMatch-76")));

    // Pause on a retained entry, attach copy feedback, and push enough lines
    // via batched poll() to trigger ring-buffer evictions without evicting it.
    drawer.following = false;
    drawer.selected = 15; // TokenMatch-60
    let pinned_seq = drawer.selected_entry_seq().expect("pinned seq");
    let pinned_text = drawer.selected_line().unwrap().to_owned();
    drawer.feedback = Some(("Clipboard request sent (log line)".into(), false));

    // Fill past MAX_LOG_LINES (80 + 440 = 520 -> 20 evicted, 5 of them TokenMatch).
    for batch_idx in 0..4 {
        for j in 0..110 {
            let n = 80 + batch_idx * 110 + j;
            let line = if n % 4 == 0 {
                format!("12:01:00Z irlume-fprintd[10]: WARN TokenMatch-{n}")
            } else {
                format!("12:01:00Z irlumed[20]: INFO routine-{n}")
            };
            tx.send(LogStreamMsg::Line(LogEntry::parse(&line))).unwrap();
        }
        assert!(drawer.poll());
    }
    assert_eq!(drawer.entries.len(), MAX_LOG_LINES);
    assert_eq!(
        drawer.selected_entry_seq(),
        Some(pinned_seq),
        "paused selection must stay pinned on the same entry across batched evictions"
    );
    assert_eq!(drawer.selected_line(), Some(pinned_text.as_str()));
    assert!(
        drawer.feedback.is_some(),
        "copy feedback must persist while pinned entry stays selected"
    );

    // Filter + level + source cache invalidation stays accurate.
    drawer.set_level_filter(LogLevelFilter::Err);
    assert_eq!(drawer.filtered_len(), 0);
    drawer.set_level_filter(LogLevelFilter::Warn);
    assert_eq!(drawer.filtered_len(), 125);
    drawer.source = LogSource::Helpers;
    assert_eq!(drawer.filtered_len(), 125);
    drawer.apply_filter_change(|d| d.filter_query.clear());
    assert_eq!(drawer.filtered_len(), 125);

    // Shared draw_sheet_scrollbar renders and registers LogsDrawer drag + click hits.
    let mut app = live_test_app();
    app.logs_drawer = Some(drawer);
    let rendered = draw_text_at(&app, 100, 26);
    assert!(rendered.contains("Authentication Logs"), "{rendered}");
    assert!(
        app.drag_regions.borrow().iter().any(|(_, target)| matches!(
            target,
            DragTarget::ModalScrollbar {
                kind: ScrollbarKind::LogsDrawer,
                ..
            }
        )),
        "LogsDrawer must register shared scrollbar drag region"
    );
    assert!(
        app.click_targets
            .borrow()
            .iter()
            .any(|(_, click)| matches!(click, Click::ScrollLogsDrawer(_))),
        "LogsDrawer must register shared scrollbar click targets"
    );
    app.close_logs_drawer();
}

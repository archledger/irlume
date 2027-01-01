// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Wave 3 regression suite: InspectorPane, pose heatbars,
// latency Sparklines, Live PAM Plan Preview, DoctorSheet, CameraDiagSheet,
// SupportReportSheet, LogsDrawer, HalfBlock/Braille FramingViewfinder, AuthTestSheet,
// fuzzy categorized Ctrl+K Command Palette, WizardModal, shadow clamping, and worker cleanup.

#[test]
fn wave3_inspector_pane_hanging_indent_scrolling_and_scrollbar_drag() {
    use widgets::inspector_pane::format_kv_hanging;

    // 1. Two-column hanging-indent KV formatting aligns continuations under the value column.
    let lines = format_kv_hanging(
        "identity",
        "very long camera descriptor string that wraps cleanly across multiple inspector rows",
        10,
        36,
        Style::default(),
        Style::default(),
    );
    assert!(lines.len() >= 2, "expected multi-line wrapping: {lines:?}");
    let first: String = lines[0].spans.iter().map(|s| s.content.as_ref()).collect();
    let second: String = lines[1].spans.iter().map(|s| s.content.as_ref()).collect();
    assert!(first.starts_with("  identity    "), "{first:?}");
    assert!(
        second.starts_with("              "),
        "continuation must hang under value column, never col 0: {second:?}"
    );

    // 2. Scrollable Diagnostics InspectorPane responds to wheel, Alt+Up/Down, and scrollbar click.
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.repair = vec![Check {
        label: "Long Diagnostic Check".into(),
        sev: Sev::Fail,
        detail: "policy module missing and needs attention; ".repeat(24),
        fix: Fix::Root(RootFix::SelinuxLoad),
    }];
    app.repair_sel = 0;

    let area = Rect::new(0, 0, 120, 24);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let (insp_sc, insp_bounds, insp_scroll, insp_max) = app.inspector_view.get();
    assert_eq!(insp_sc, SC_REPAIR);
    assert!(
        insp_max > 0,
        "long diagnostic detail must overflow at 120x24"
    );
    assert_eq!(insp_scroll, 0);

    // Wheel scroll down inside inspector bounds updates inspector_scroll.
    app.on_scroll(insp_bounds.x + 2, insp_bounds.y + 1, area, 1);
    assert_eq!(app.inspector_scroll, 1);
    // Alt+Down scrolls inspector further; Alt+Up scrolls back.
    app.on_key_event(KeyCode::Down, KeyModifiers::ALT);
    assert_eq!(app.inspector_scroll, 2);
    app.on_key_event(KeyCode::Up, KeyModifiers::ALT);
    assert_eq!(app.inspector_scroll, 1);
    // Clicking scrollbar track jumps inspector_scroll.
    let sb_rect = target_rect(&app, |c| matches!(c, Click::ScrollInspector(p) if p > 0))
        .expect("inspector scrollbar click target");
    app.on_click(sb_rect.x, sb_rect.y, area);
    assert!(app.inspector_scroll > 0);
}

#[test]
fn wave3_wide_overview_faces_pam_and_cameras_inspectors() {
    use crate::pamwire::{PlannedChange, PlannedSurface};
    use irlume_common::{
        AttemptCamera, AttemptEntry, AttemptKind, AttemptRecord, AttemptResult, AttemptSurface,
        CameraAttempts, LightingBuckets, PosePitchBuckets, PoseYawBuckets, ProfileCoverage,
    };

    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.profiles_loaded = true;
    app.probes_landed = true;
    app.wall_override = Some(1_790_164_800);
    app.recompute_visible();

    let cam = AttemptCamera {
        model: "3277:0059".into(),
        port_chain: Some("1-2".into()),
        descriptor_token: Some("tok-1".into()),
        unit: None,
    };
    let make_attempt = |seq, ms, res| AttemptEntry {
        at: 1_790_164_800 - seq * 60,
        seq,
        kind: AttemptKind::Authenticate,
        surface: AttemptSurface::Lock,
        result: res,
        cause: None,
        elapsed_ms: ms + 120,
        capture_ms: Some(ms),
        camera: Some(cam.clone()),
    };
    app.attempts = Some(AttemptsReply::Loaded(Box::new(AttemptRecord {
        latest_authenticate: Some(make_attempt(3, 210, AttemptResult::Granted)),
        latest_identify: None,
        cameras: vec![
            CameraAttempts {
                camera: cam.clone(),
                attempts: vec![
                    make_attempt(3, 210, AttemptResult::Granted),
                    make_attempt(2, 180, AttemptResult::Granted),
                    make_attempt(1, 240, AttemptResult::Granted),
                ],
                connected: Some(true),
                name: Some("Integrated IR Camera".into()),
            },
            // Disconnected camera bucket must never bleed into connected camera timings.
            CameraAttempts {
                camera: AttemptCamera {
                    model: "3277:0059".into(),
                    port_chain: Some("9-9".into()),
                    descriptor_token: Some("tok-old".into()),
                    unit: None,
                },
                attempts: vec![make_attempt(9, 9999, AttemptResult::Failed)],
                connected: Some(false),
                name: Some("Replaced Camera".into()),
            },
        ],
    })));

    let mut prof = profile("Primary", &["s1", "s2", "s3", "s4"]);
    prof.coverage = Some(ProfileCoverage {
        total_scans: 4,
        max_scans: 30,
        classified_scans: 4,
        yaw: PoseYawBuckets {
            left: 1,
            center: 2,
            right: 1,
        },
        pitch: PosePitchBuckets {
            up: 1,
            level: 2,
            down: 1,
        },
        lighting: LightingBuckets {
            dim: 1,
            normal: 2,
            bright: 1,
        },
        yaw_bins_6: Some([0, 2, 1, 1, 2, 0]),
        pitch_bins_6: Some([1, 0, 2, 2, 0, 1]),
    });
    app.profiles = vec![prof];

    // 1. Overview wide inspector at 140x38 vs compact single-column at 80x24.
    app.screen = SC_WELCOME;
    let wide_ov = draw_text_at(&app, 140, 38);
    assert!(wide_ov.contains("System summary"), "{wide_ov}");
    assert!(wide_ov.contains("Recent sign-ins"), "{wide_ov}");
    let compact_ov = draw_text_at(&app, 80, 24);
    assert!(!compact_ov.contains("System summary"), "{compact_ov}");

    // 2. Faces wide inspector + 6-segment visual pose heatbars (color & NO_COLOR).
    app.screen = SC_PROFILES;
    let wide_faces = draw_text_at(&app, 140, 38);
    assert!(wide_faces.contains("Profile: Primary"), "{wide_faces}");
    assert!(
        wide_faces.contains("Pose & lighting coverage"),
        "{wide_faces}"
    );
    assert!(wide_faces.contains("░█▒▒█░  4/6"), "{wide_faces}");

    // 3. Login & Apps wide Live PAM Plan Preview Inspector.
    app.screen = SC_PAM;
    app.pam_plan = Some(crate::pamwire::PamPlanPreview {
        surfaces: vec![
            PlannedSurface {
                id: "sddm",
                role: "greeter",
                change: PlannedChange::Wire,
                state: "abc".into(),
                want: true,
                face_blocked: false,
                kept: false,
                adjustable: false,
            },
            PlannedSurface {
                id: "kde",
                role: "lock",
                change: PlannedChange::AlreadyCorrect,
                state: "def".into(),
                want: true,
                face_blocked: false,
                kept: false,
                adjustable: false,
            },
        ],
        unreadable: Vec::new(),
        is_nixos: false,
    });
    let wide_pam = draw_text_at(&app, 140, 38);
    assert!(wide_pam.contains("Live PAM plan preview"), "{wide_pam}");
    assert!(wide_pam.contains("sddm"), "{wide_pam}");
    assert!(wide_pam.contains("wire in place"), "{wide_pam}");
    assert!(wide_pam.contains("already wired"), "{wide_pam}");
    assert!(wide_pam.contains("Fail-safe guarantee"), "{wide_pam}");
    let narrow_pam = draw_text_at(&app, 80, 24);
    assert!(
        !narrow_pam.contains("Live PAM plan preview"),
        "{narrow_pam}"
    );

    // 4. Cameras wide inspector latency Sparkline computed from LastAttempts.
    let pair = irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("3277:0059".into()),
        fixed: true,
        privacy: false,
        name: Some("Integrated IR Camera".into()),
        identity: Some("3277:0059".into()),
        serial_present: true,
        port_chain: Some("1-2".into()),
        descriptor_token: Some("tok-1".into()),
        handle: None,
    };
    assert_eq!(app.camera_latency_samples(&pair), vec![240, 180, 210]);
    app.pairs = vec![pair];
    app.pairs_known = true;
    let live = visual_live_snapshot("ready", true);
    app.live = Some(live);
    app.screen = SC_CAMERAS;
    let wide_cams = draw_text_at(&app, 150, 40);
    assert!(wide_cams.contains("Capture latency"), "{wide_cams}");
    assert!(wide_cams.contains("avg 210 ms"), "{wide_cams}");
    assert!(
        !wide_cams.contains("9999"),
        "disconnected bucket leaked: {wide_cams}"
    );

    // Ensure off-thread PAM plan worker drains cleanly with zero leaks.
    app.mark_fixture_observations_fresh(app.now());
    app.refresh_pam_plan();
    drain_loads(&mut app);
}

#[test]
fn wave3_doctor_sheet_filter_chips_expand_and_osc52_copy() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use sheets::doctor_sheet::DoctorCheckRow;

    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old_term = std::env::var_os("TERM");
    let old_tmux = std::env::var_os("TMUX");
    let old_sty = std::env::var_os("STY");
    std::env::set_var("TERM", "xterm-256color");
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    let rows = vec![
        DoctorCheckRow::from_report_check(DoctorCheck {
            id: "daemon_service",
            state: DoctorState::Fail,
            detail: Some("irlumed stopped; run `sudo systemctl restart irlumed`".into()),
            reason: None,
        }),
        DoctorCheckRow::from_report_check(DoctorCheck {
            id: "models_cache",
            state: DoctorState::Warn,
            detail: Some("model cache stale".into()),
            reason: None,
        }),
        DoctorCheckRow::from_report_check(DoctorCheck {
            id: "platform_os",
            state: DoctorState::Pass,
            detail: Some("Arch Linux".into()),
            reason: None,
        }),
    ];
    app.doctor_sheet = Some(DoctorSheet::from_checks("alice", rows));
    assert!(app.any_overlay_open());

    let rendered_all = draw_text_at(&app, 120, 36);
    assert!(
        rendered_all.contains("Full Diagnostics (alice)"),
        "{rendered_all}"
    );
    assert!(rendered_all.contains("1 pass"), "{rendered_all}");
    assert!(rendered_all.contains("1 warn"), "{rendered_all}");
    assert!(rendered_all.contains("1 fail"), "{rendered_all}");

    // Filter chip [2] Fail keeps only failing checks.
    app.on_key(KeyCode::Char('2'));
    assert_eq!(
        app.doctor_sheet.as_ref().unwrap().filter,
        DoctorFilter::Fail
    );
    assert_eq!(
        app.doctor_sheet.as_ref().unwrap().filtered_indices().len(),
        1
    );

    // Enter expands details without mutating anything.
    app.on_key(KeyCode::Enter);
    assert!(app.doctor_sheet.as_ref().unwrap().expanded);
    assert!(app.confirm.is_none() && app.suspend.is_none());

    // [y] copies the extracted fix command via gated OSC 52.
    app.clipboard_output.clear();
    app.on_key(KeyCode::Char('y'));
    let osc = String::from_utf8_lossy(&app.clipboard_output);
    assert!(osc.contains("\x1b]52;c;"), "expected OSC 52 copy: {osc:?}");

    // Filter chip [3] Warn shows only warnings.
    app.on_key(KeyCode::Char('3'));
    assert_eq!(
        app.doctor_sheet.as_ref().unwrap().filter,
        DoctorFilter::Warn
    );
    assert_eq!(
        app.doctor_sheet.as_ref().unwrap().filtered_indices().len(),
        1
    );

    // Esc closes DoctorSheet and NEVER quits.
    app.on_key(KeyCode::Esc);
    assert!(app.doctor_sheet.is_none());
    assert!(!app.quit);

    match old_term {
        Some(v) => std::env::set_var("TERM", v),
        None => std::env::remove_var("TERM"),
    }
    if let Some(v) = old_tmux {
        std::env::set_var("TMUX", v);
    }
    if let Some(v) = old_sty {
        std::env::set_var("STY", v);
    }
}

#[test]
fn wave3_camera_diag_sheet_confirm_capture_blocked_running_and_render() {
    use irlume_common::{
        CameraDiagnosticsReport, CameraRoleDiagnostic, CameraStreamRateEvidence,
        RgbControlDiagnostic,
    };

    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.recompute_visible();
    app.screen = SC_CAMERAS;

    // 1. Cameras [d] must confirm and disclose camera open + temporary session control restore.
    app.on_key(KeyCode::Char('d'));
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::CameraDiagnostics))
    ));
    let body = app
        .confirm
        .as_ref()
        .map(|(b, _, _)| b.as_str())
        .unwrap_or("");
    assert!(body.contains("Opens the camera"), "{body}");
    assert!(body.contains("restored on close"), "{body}");

    // 2. capture_blocked() blocks upfront before opening confirmation.
    app.confirm = None;
    app.capture_blocked = true;
    app.on_key(KeyCode::Char('d'));
    assert!(app.confirm.is_none());
    assert!(app.error.is_some());
    app.error = None;
    // And blocks even if start_camera_diag_sheet is invoked directly on confirm.
    app.start_camera_diag_sheet();
    assert!(app.camera_diag_sheet.is_none());
    assert!(app.error.is_some());
    app.error = None;
    app.capture_blocked = false;

    // 3. F2 "Run camera diagnostics" routes to ConfirmAct::CameraDiagnostics while
    //    --concurrent and --compare-formats keep their Suspend::MoreAction routes.
    let human_diag = actions::ACTIONS
        .iter()
        .find(|a| a.args == ["camera", "diagnostics"])
        .unwrap();
    app.prepare_action(actions::Invocation {
        action: human_diag,
        values: Vec::new(),
    });
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::CameraDiagnostics))
    ));
    app.confirm = None;
    let concurrent = actions::ACTIONS
        .iter()
        .find(|a| a.args == ["camera", "diagnostics", "--concurrent"])
        .unwrap();
    app.prepare_action(actions::Invocation {
        action: concurrent,
        values: Vec::new(),
    });
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::MoreAction(_))))
    ));
    app.confirm = None;

    // 4. Running CameraDiagSheet participates in daemon_task_running() and cancels on Esc.
    let running = CameraDiagSheet::from_running(app.now());
    let cancel_flag = Arc::clone(&running.cancel);
    app.camera_diag_sheet = Some(running);
    assert!(app.daemon_task_running());
    app.on_key(KeyCode::Esc);
    assert!(app.camera_diag_sheet.is_none());
    assert!(cancel_flag.load(Ordering::Relaxed));
    assert!(!app.daemon_task_running());

    // 5. Ready report renders side-by-side RGB/IR metrics, warmup, skew, and RGB controls.
    let report = CameraDiagnosticsReport {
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
                startup_ms: Some(145),
                ae_warmup_frames: Some(4),
                ae_warmup_ms: Some(130),
            }),
            rgb_controls: Some(vec![RgbControlDiagnostic {
                key: "blc".into(),
                kind: "integer".into(),
                current: Some(1),
                default: 1,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: Vec::new(),
            }]),
        },
        ir: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(CameraStreamRateEvidence {
                role: "ir".into(),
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
                latest_timestamp_us: 1_004_500,
                stream_epoch: 1,
                fourcc: Some("GREY".into()),
                width: Some(640),
                height: Some(360),
                parked_startup_buffers: None,
                startup_ms: Some(88),
                ae_warmup_frames: None,
                ae_warmup_ms: None,
            }),
            rgb_controls: None,
        },
        skew_us: Some(4500),
        capture_strategy: "concurrent".into(),
        illumination: None,
        comparisons: Vec::new(),
    };
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(report));
    let wide = draw_text_at(&app, 120, 36);
    assert!(wide.contains("RATE FLOOR PASSED"), "{wide}");
    assert!(!wide.to_ascii_uppercase().contains("QUALIFIED"), "{wide}");
    assert!(wide.contains("YUYV 1280x720"), "{wide}");
    assert!(wide.contains("GREY 640x360"), "{wide}");
    assert!(wide.contains("145 ms"), "{wide}");
    assert!(wide.contains("4 frames (130 ms)"), "{wide}");
    assert!(wide.contains("4.5 ms"), "{wide}");
    assert!(wide.contains("blc=1(def=1,0..=2)"), "{wide}");
    // Compact stacked layout renders cleanly at 80x24 too.
    let compact = draw_text_at(&app, 80, 24);
    assert!(compact.contains("Camera Diagnostics"), "{compact}");
    assert!(compact.contains("RATE FLOOR PASSED"), "{compact}");
    assert!(
        !compact.to_ascii_uppercase().contains("QUALIFIED"),
        "{compact}"
    );
}

#[test]
fn wave3_support_report_sheet_spinner_preview_and_copy() {
    use sheets::support_report_sheet::SupportReportOutcome;

    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old_term = std::env::var_os("TERM");
    let old_tmux = std::env::var_os("TMUX");
    let old_sty = std::env::var_os("STY");
    std::env::set_var("TERM", "xterm-256color");
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.support_report_sheet = Some(SupportReportSheet::from_generating(app.now()));
    let spinning = draw_text_at(&app, 100, 28);
    assert!(
        spinning.contains("Collecting read-only support report"),
        "{spinning}"
    );

    app.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
        display_path: "~/irlume-support-20261226.txt".into(),
        copy_path: Some("/home/alice/irlume-support-20261226.txt".into()),
        notice: "Support report written to ~/irlume-support-20261226.txt".into(),
        after_report: String::new(),
        durability_warning: None,
        preview_lines: vec![
            "irlume support report (read-only)".into(),
            "platform: arch".into(),
            "camera_probe: disabled".into(),
        ],
    }));
    let ready = draw_text_at(&app, 100, 28);
    assert!(ready.contains("~/irlume-support-20261226.txt"), "{ready}");
    assert!(ready.contains("camera_probe: disabled"), "{ready}");
    assert!(ready.contains("[y] Copy path"), "{ready}");

    app.clipboard_output.clear();
    app.on_key(KeyCode::Char('y'));
    assert!(
        String::from_utf8_lossy(&app.clipboard_output).contains("\x1b]52;c;"),
        "expected OSC 52 sequence copying report path"
    );
    app.on_key(KeyCode::Esc);
    assert!(app.support_report_sheet.is_none());

    match old_term {
        Some(v) => std::env::set_var("TERM", v),
        None => std::env::remove_var("TERM"),
    }
    if let Some(v) = old_tmux {
        std::env::set_var("TMUX", v);
    }
    if let Some(v) = old_sty {
        std::env::set_var("STY", v);
    }
}

#[test]
fn wave3_logs_drawer_ring_buffer_filters_pause_copy_and_sudo_handoff() {
    use sheets::logs_drawer::{LogEntry, MAX_LOG_LINES};

    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old_term = std::env::var_os("TERM");
    let old_tmux = std::env::var_os("TMUX");
    let old_sty = std::env::var_os("STY");
    std::env::set_var("TERM", "xterm-256color");
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    let mut app = test_app();
    let mut drawer = LogsDrawer::from_entries(
        &[
            "Dec 26 04:00:01 host irlumed[1]: INFO daemon ready",
            "Dec 26 04:00:02 host irlumed[1]: WARN face refused by liveness",
            "Dec 26 04:00:03 host pam_irlume[2]: ERROR failed to open camera",
        ],
        None,
    );
    // 1. Bounded 500-line ring buffer.
    for i in 0..600 {
        drawer.push_entry(LogEntry::parse(&format!("irlumed line #{i}")));
    }
    assert_eq!(drawer.entries.len(), MAX_LOG_LINES);
    assert!(drawer.entries.back().unwrap().text.contains("line #599"));

    // 2. Severity level filtering + `/` text filter + Space pause/follow + OSC 52 copy.
    app.logs_drawer = Some(LogsDrawer::from_entries(
        &[
            "irlumed: INFO ready for auth",
            "irlumed: WARN timeout waiting for face",
            "pam_irlume: ERROR failed socket connect",
        ],
        None,
    ));
    app.on_key(KeyCode::Char('2')); // ERR only
    assert_eq!(
        app.logs_drawer.as_ref().unwrap().level_filter,
        LogLevelFilter::Err
    );
    assert_eq!(
        app.logs_drawer.as_ref().unwrap().filtered_indices().len(),
        1
    );
    app.on_key(KeyCode::Char('1')); // All
    assert_eq!(
        app.logs_drawer.as_ref().unwrap().filtered_indices().len(),
        3
    );

    // `/` opens inline text filter; first Esc clears filter instead of closing drawer.
    app.on_key(KeyCode::Char('/'));
    for ch in "timeout".chars() {
        app.on_key(KeyCode::Char(ch));
    }
    app.on_key(KeyCode::Enter);
    assert_eq!(
        app.logs_drawer.as_ref().unwrap().filtered_indices().len(),
        1
    );
    app.on_key(KeyCode::Esc);
    assert!(
        app.logs_drawer.is_some(),
        "first Esc must clear filter query first"
    );
    assert!(app.logs_drawer.as_ref().unwrap().filter_query.is_empty());

    // Space toggles LIVE / PAUSED.
    assert!(app.logs_drawer.as_ref().unwrap().following);
    app.on_key(KeyCode::Char(' '));
    assert!(!app.logs_drawer.as_ref().unwrap().following);

    // [y] copies selected log line via OSC 52.
    app.clipboard_output.clear();
    app.on_key(KeyCode::Char('y'));
    assert!(String::from_utf8_lossy(&app.clipboard_output).contains("\x1b]52;c;"));

    // [S] does nothing when permission_denied is None.
    app.on_key(KeyCode::Char('S'));
    assert!(app.confirm.is_none());
    assert!(app.logs_drawer.is_some());

    // Second Esc closes drawer cleanly without quitting.
    app.on_key(KeyCode::Esc);
    assert!(app.logs_drawer.is_none());
    assert!(!app.quit);

    // 3. Permission denied exposes graceful confirmed sudo handoff.
    app.logs_drawer = Some(LogsDrawer::from_entries(
        &[],
        Some("insufficient permissions"),
    ));
    let denied_view = draw_text_at(&app, 100, 28);
    assert!(
        denied_view.contains("Open logs as administrator (sudo)"),
        "{denied_view}"
    );
    app.on_key(KeyCode::Char('S'));
    assert!(app.logs_drawer.is_none());
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::Logs)))
    ));

    match old_term {
        Some(v) => std::env::set_var("TERM", v),
        None => std::env::remove_var("TERM"),
    }
    if let Some(v) = old_tmux {
        std::env::set_var("TMUX", v);
    }
    if let Some(v) = old_sty {
        std::env::set_var("STY", v);
    }
}

#[test]
fn wave3_framing_viewfinder_halfblock_braille_nocolor_and_reduce_motion() {
    use ratatui::symbols::Marker;

    // 1. TrueColor -> HalfBlock; Monochrome (NO_COLOR) & high_contrast -> Braille.
    theme::with_test_theme(
        theme::Theme::resolve(
            theme::ThemePolarity::Dark,
            theme::ColorDepth::TrueColor,
            false,
        ),
        || {
            assert_eq!(framing_viewfinder::canvas_marker(), Marker::HalfBlock);
        },
    );

    // Under Monochrome (NO_COLOR=1), canvas + telemetry strip emit ZERO non-Reset colors.
    theme::with_test_theme(
        theme::Theme::resolve(
            theme::ThemePolarity::AnsiFallback,
            theme::ColorDepth::Monochrome,
            false,
        ),
        || {
            assert_eq!(framing_viewfinder::canvas_marker(), Marker::Braille);
            let rep = good_report("Hold still");
            let mut term = Terminal::new(TestBackend::new(68, 24)).unwrap();
            term.draw(|f| {
                framing_viewfinder::draw_stack_with_telemetry(
                    f,
                    f.area(),
                    Line::raw("Hold still"),
                    vec![Line::raw("3 of 10 captured")],
                    vec![Line::raw("Profile 'demo'"), Line::raw("Embeddings only")],
                    framing_viewfinder::Guide::Frame(None),
                    Some(&rep),
                    Some((3, 10)),
                );
            })
            .unwrap();
            for cell in &term.backend().buffer().content {
                assert_eq!(cell.fg, Color::Reset, "NO_COLOR fg leak in viewfinder");
                assert_eq!(cell.bg, Color::Reset, "NO_COLOR bg leak in viewfinder");
            }
            let mono_text = rendered(&term);
            assert!(mono_text.contains("Framing: Ready"), "{mono_text}");
            assert!(mono_text.contains("Light: Good"), "{mono_text}");
            assert!(mono_text.contains("IR: Ready"), "{mono_text}");
            assert!(mono_text.contains("● ● ● ○ ○ ○ ○ ○ ○ ○"), "{mono_text}");
            assert!(
                !mono_text.contains("85"),
                "must not print raw numeric quality score: {mono_text}"
            );
        },
    );

    // 2. IRLUME_REDUCE_MOTION=1 renders text-only fallback in AuthTestSheet.
    let mut app = test_app();
    app.reduce_motion = true;
    app.auth_test_sheet = Some(AuthTestSheet::from_state(
        "alice",
        sheets::auth_test_sheet::AuthTestState::Running {
            started: app.now(),
            guidance: Some(irlume_common::AuthGuidance::MoveCloser),
        },
    ));
    let reduced = draw_text_at(&app, 100, 30);
    assert!(reduced.contains("Coaching: Move closer"), "{reduced}");
    assert!(
        !reduced.contains("Live viewfinder"),
        "reduce_motion must use text-only guide: {reduced}"
    );
}

#[test]
fn wave3_auth_test_sheet_eight_guidance_states_no_score_invariant_and_cancel() {
    use irlume_common::{AuthGuidance, AuthTier, OutcomeCause};
    use sheets::auth_test_sheet::{guidance_badge, outcome_from_reply, AuthTestState};

    let _sock = dead_socket();
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.recompute_visible();

    // 1. Faces [t] and F2 "Test authentication" route to ConfirmAct::AuthTest;
    //    Faces [t] without a camera surfaces an explicit error instead of opening confirm.
    app.screen = SC_PROFILES;
    app.confirm = None;
    app.on_key(KeyCode::Char('t'));
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::AuthTest))));
    let body = app
        .confirm
        .as_ref()
        .map(|(b, _, _)| b.as_str())
        .unwrap_or("");
    assert!(body.contains("Engages the camera"), "{body}");
    app.confirm = None;
    // Overview leaves bare [t] unbound (reachable via Ctrl+K / F2).
    app.screen = SC_WELCOME;
    app.on_key(KeyCode::Char('t'));
    assert!(app.confirm.is_none());
    // Camera-less Faces [t] sets an explicit error rather than opening a broken confirm.
    app.screen = SC_PROFILES;
    app.caps.rgb = false;
    app.on_key(KeyCode::Char('t'));
    assert!(app.confirm.is_none() && app.error.is_some());
    app.error = None;
    app.caps.rgb = true;
    app.confirm = None;
    let f2_auth = actions::ACTIONS
        .iter()
        .find(|a| a.args == ["auth", "test", "--events=jsonl", "--guidance=detailed"])
        .unwrap();
    app.prepare_action(actions::Invocation {
        action: f2_auth,
        values: Vec::new(),
    });
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::AuthTest))));

    // 2. capture_blocked() blocks upfront AND on confirm.
    app.confirm = None;
    app.capture_blocked = true;
    app.on_key(KeyCode::Char('t'));
    assert!(app.confirm.is_none() && app.error.is_some());
    app.error = None;
    app.start_auth_test_sheet();
    assert!(app.auth_test_sheet.is_none() && app.error.is_some());
    app.error = None;
    app.capture_blocked = false;

    // 3. All 8 live AuthGuidance states (+ Clear) render cleanly.
    for hint in [
        AuthGuidance::LookTowardCamera,
        AuthGuidance::HoldStill,
        AuthGuidance::MoveCloser,
        AuthGuidance::MoveFarther,
        AuthGuidance::CenterFace,
        AuthGuidance::SingleFaceOnly,
        AuthGuidance::TooDark,
        AuthGuidance::TooBright,
        AuthGuidance::Clear,
    ] {
        let (badge, _) = guidance_badge(hint);
        app.auth_test_sheet = Some(AuthTestSheet::from_state(
            "alice",
            AuthTestState::Running {
                started: app.now(),
                guidance: Some(hint),
            },
        ));
        assert!(app.daemon_task_running());
        let text = draw_text_at(&app, 100, 30);
        assert!(
            text.contains(badge),
            "missing badge {badge:?} for {hint:?}:\n{text}"
        );
    }

    // 4. Esc cancels active AuthTestSheet and sets cancel flag.
    let cancel = Arc::clone(&app.auth_test_sheet.as_ref().unwrap().cancel);
    app.on_key(KeyCode::Esc);
    assert!(app.auth_test_sheet.is_none());
    assert!(cancel.load(Ordering::Relaxed));

    // 5. ADR-0030 §5 strict no-score / no-threshold invariant on both Grant and Refusal.
    for reply in [
        Response::AuthResult {
            granted: true,
            score: 0.98765,
            live: true,
            reason: "cosine=0.98765 threshold=0.52 pad=0.01".into(),
            refused_by_policy: false,
            declined_by_gesture: false,
            situation: String::new(),
            cause: None,
            tier: Some(AuthTier::Secure),
        },
        Response::AuthResult {
            granted: false,
            score: 0.41234,
            live: false,
            reason: "cosine=0.41234 below threshold=0.55 spoof=0.89".into(),
            refused_by_policy: false,
            declined_by_gesture: false,
            situation: String::new(),
            cause: Some(OutcomeCause::BelowThreshold),
            tier: Some(AuthTier::Secure),
        },
    ] {
        let outcome = outcome_from_reply(Ok(reply), 1350);
        app.auth_test_sheet = Some(AuthTestSheet::from_state(
            "alice",
            AuthTestState::Done(outcome),
        ));
        let text = draw_text_at(&app, 100, 30);
        let lower = text.to_ascii_lowercase();
        for forbidden in [
            "0.98",
            "0.41",
            "0.52",
            "0.55",
            "0.89",
            "score",
            "threshold",
            "cosine",
            "spoof",
        ] {
            assert!(
                !lower.contains(forbidden),
                "AuthTestSheet leaked forbidden matcher token {forbidden:?}:\n{text}"
            );
        }
        assert!(
            text.contains("1.4 s"),
            "expected plain duration in:\n{text}"
        );
    }

    // 6. Pre-cancelled verify_with_detailed_guidance_cancellable returns ConnectionAborted immediately.
    let already_cancelled = AtomicBool::new(true);
    let err = irlume_common::client::verify_with_detailed_guidance_cancellable(
        "alice".into(),
        Duration::from_secs(5),
        &already_cancelled,
        |_| {},
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
}

#[test]
fn wave3_fuzzy_command_palette_scoring_categories_recent_and_sheets() {
    use sheets::command_palette::{fuzzy_match, PaletteCategory};

    // 1. Zero-dep fuzzy subsequence scorer + character indices.
    let (prefix_score, prefix_idx) = fuzzy_match("doc", "Full Diagnostics (Doctor)").unwrap();
    let (word_score, word_idx) = fuzzy_match("doc", "Doctor").unwrap();
    assert!(
        word_score > prefix_score,
        "prefix match must outscore late match"
    );
    assert_eq!(word_idx, vec![0, 1, 2]);
    assert!(!prefix_idx.is_empty());
    assert!(fuzzy_match("zzz", "Full Diagnostics").is_none());

    // 2. All 5 Wave 3 sheets appear with categories, badges, N/M counter, and preview footer.
    let mut app = test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    let (all_matches, total) = app.palette_matches("");
    assert_eq!(all_matches.len(), total);
    for wanted in [
        PaletteAction::OpenDoctorSheet,
        PaletteAction::OpenCameraDiagSheet,
        PaletteAction::OpenSupportReportSheet,
        PaletteAction::OpenLogsDrawer,
        PaletteAction::OpenAuthTestSheet,
    ] {
        assert!(
            all_matches.iter().any(|m| m.item.action == wanted),
            "missing Wave 3 sheet action {wanted:?} from Command Palette"
        );
    }

    // 3. Executing an action records it in MRU `Recent` category.
    app.record_palette_recent(PaletteAction::OpenDoctorSheet);
    let (with_recent, _) = app.palette_matches("");
    assert_eq!(with_recent[0].item.category, PaletteCategory::Recent);
    assert_eq!(with_recent[0].item.action, PaletteAction::OpenDoctorSheet);

    app.toggle_command_palette();
    let pal_text = draw_text_at(&app, 120, 36);
    assert!(pal_text.contains("── Recent ──"), "{pal_text}");
    assert!(pal_text.contains("── Sheets & Actions ──"), "{pal_text}");
    assert!(pal_text.contains("[in-TUI]"), "{pal_text}");
    assert!(
        pal_text.contains(&format!("{} / {}", with_recent.len(), total)),
        "{pal_text}"
    );
}

#[test]
fn wave3_wizard_modal_stepper_wide_narrow_and_enrollment_phases() {
    use widgets::wizard::{stepper_line, ENROLL_WIZARD_STEPS};

    let wide: String = stepper_line(ENROLL_WIZARD_STEPS, 1, 80)
        .spans
        .iter()
        .map(|s| s.content.as_ref())
        .collect();
    assert!(
        wide.contains("✓ 1. Name")
            && wide.contains("● 2. Frame")
            && wide.contains("○ 3. Capture")
            && wide.contains("○ 4. Done"),
        "{wide}"
    );

    let compact: String = stepper_line(ENROLL_WIZARD_STEPS, 2, 36)
        .spans
        .iter()
        .map(|s| s.content.as_ref())
        .collect();
    assert!(compact.contains("● 3. Capture"), "{compact}");
    assert!(Line::raw(&compact).width() <= 36, "{compact}");

    let ultra_narrow: String = stepper_line(ENROLL_WIZARD_STEPS, 3, 20)
        .spans
        .iter()
        .map(|s| s.content.as_ref())
        .collect();
    assert!(ultra_narrow.contains("Step 4/4: Done"), "{ultra_narrow}");

    // EnrollName modal renders step 1 cleanly.
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.daemon_up = true;
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('e'));
    let modal_text = draw_text_at(&app, 100, 30);
    assert!(modal_text.contains("Enroll Face"), "{modal_text}");
    assert!(modal_text.contains("1. Name"), "{modal_text}");
}

#[test]
fn wave3_all_sheets_clamp_strictly_inside_modal_bounds_with_shadow_at_80x24_and_90x24() {
    use sheets::auth_test_sheet::AuthTestState;
    use sheets::support_report_sheet::SupportReportOutcome;

    type SheetSetup = fn(&mut App);
    let cases: [(&str, SheetSetup); 6] = [
        ("DoctorSheet", |app| {
            app.doctor_sheet = Some(DoctorSheet::from_checks("alice", Vec::new()));
        }),
        ("CameraDiagSheet", |app| {
            app.camera_diag_sheet = Some(CameraDiagSheet::from_running(app.now()));
        }),
        ("SupportReportSheet", |app| {
            app.support_report_sheet =
                Some(SupportReportSheet::from_outcome(SupportReportOutcome {
                    display_path: "~/report.txt".into(),
                    copy_path: Some("/home/alice/report.txt".into()),
                    notice: "saved".into(),
                    after_report: String::new(),
                    durability_warning: None,
                    preview_lines: vec!["line 1".into()],
                }));
        }),
        ("LogsDrawer", |app| {
            app.logs_drawer = Some(LogsDrawer::from_entries(&["irlumed: INFO ok"], None));
        }),
        ("AuthTestSheet", |app| {
            app.auth_test_sheet = Some(AuthTestSheet::from_state(
                "alice",
                AuthTestState::Running {
                    started: app.now(),
                    guidance: Some(irlume_common::AuthGuidance::HoldStill),
                },
            ));
        }),
        ("CommandPalette", |app| {
            app.palette = Some(CommandPaletteState::default());
        }),
    ];

    for (name, setup) in &cases {
        for (w, h) in [(80, 24), (90, 24)] {
            let mut app = test_app();
            app.advanced = true;
            app.activity_open = true;
            app.recompute_visible();
            setup(&mut app);

            let area = Rect::new(0, 0, w, h);
            let bounds = app.modal_bounds(area);
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();
            let rect = app
                .overlay_rect
                .get()
                .unwrap_or_else(|| panic!("{name} at {w}x{h} must record overlay_rect"));
            assert!(
                rect.x >= bounds.x
                    && rect.y >= bounds.y
                    && rect.right().saturating_add(2) <= bounds.right()
                    && rect.bottom().saturating_add(1) <= bounds.bottom(),
                "{name} at {w}x{h} exceeded modal_bounds with shadow margin: rect={rect:?}, bounds={bounds:?}"
            );
        }
    }
}

#[test]
fn wave3_review_critical1_nan_inf_viewfinder_never_panics() {
    use irlume_common::{
        AuthGuidance, CameraDiagnosticsReport, CameraRoleDiagnostic, CameraStreamRateEvidence,
        PositionReport,
    };

    for (b, y, p, f_frac) in [
        (f32::NAN, f32::NAN, f32::NAN, f32::NAN),
        (
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::INFINITY,
            f32::INFINITY,
        ),
        (f32::NEG_INFINITY, 0.0, f32::NAN, f32::NEG_INFINITY),
    ] {
        let rep = PositionReport {
            face: true,
            centered: false,
            well_framed: false,
            face_frac: f_frac,
            yaw_asym: y,
            pitch_frac: p,
            brightness: b,
            ir_ok: true,
            quality: 50,
            guidance: "Hold still".into(),
            viewfinder: None,
        };
        for depth in [theme::ColorDepth::TrueColor, theme::ColorDepth::Monochrome] {
            theme::with_test_theme(
                theme::Theme::resolve(theme::ThemePolarity::Dark, depth, false),
                || {
                    let mut term = Terminal::new(TestBackend::new(68, 24)).unwrap();
                    term.draw(|f| {
                        framing_viewfinder::draw_stack_with_telemetry(
                            f,
                            f.area(),
                            Line::raw("Hold still"),
                            vec![Line::raw("1 of 10 captured")],
                            vec![Line::raw("Profile 'demo'")],
                            framing_viewfinder::Guide::Frame(None),
                            Some(&rep),
                            Some((1, 10)),
                        );
                    })
                    .unwrap();
                    let text = rendered(&term);
                    assert!(
                        text.contains("Light: Waiting"),
                        "expected Waiting for {b:?}:\n{text}"
                    );
                },
            );
        }
    }

    // Auth viewfinder + CameraDiagSheet 0/0 FPS floor never panic.
    let mut term = Terminal::new(TestBackend::new(72, 20)).unwrap();
    term.draw(|f| {
        framing_viewfinder::draw_auth_viewfinder(
            f,
            f.area(),
            Some(AuthGuidance::Unknown),
            true,
            false,
        );
    })
    .unwrap();
    let mut app = test_app();
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "fail".into(),
            evidence: Some(CameraStreamRateEvidence {
                role: "rgb".into(),
                requested_num: 0,
                requested_den: 0,
                accepted_num: 0,
                accepted_den: 0,
                floor_num: 0,
                floor_den: 0,
                tolerance_percent: 98,
                window_count: 0,
                window_span_us: 0,
                delivered_num: 0,
                delivered_den: 0,
                meets_floor: false,
                sequence_gap: 0,
                cumulative_drops: 0,
                clock: "monotonic".into(),
                source: "end_of_frame".into(),
                latest_timestamp_us: 0,
                stream_epoch: 0,
                fourcc: None,
                width: None,
                height: None,
                parked_startup_buffers: None,
                startup_ms: None,
                ae_warmup_frames: None,
                ae_warmup_ms: None,
            }),
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
            known: false,
            state: "missing".into(),
            evidence: None,
            rgb_controls: None,
        },
        skew_us: None,
        capture_strategy: "sequential".into(),
        illumination: None,
        comparisons: Vec::new(),
    }));
    let _ = draw_text_at(&app, 100, 30);
}

#[test]
fn wave3_review_critical2_doctor_passive_no_camera_open_and_med13_guards() {
    use crate::doctor_report::{Mode as DoctorMode, Report as DoctorReport, State as DoctorState};
    use sheets::doctor_sheet::extract_fix_command;

    let _sock = dead_socket();
    // Run passive doctor with explicit ir_pair=false AND ir_pair=true so both
    // branches verify zero crate::caps() / /dev/video* probes.
    let mut report = DoctorReport::new(DoctorMode::Collect);
    let _ = crate::doctor::doctor_run_passive_tui(
        &mut report,
        &["--user".into(), "alice".into()],
        false,
    );
    let checks = report.into_checks();
    for id in [
        "camera-nodes",
        "ir-node-access",
        "camera-profiles",
        "rgb-usb-streaming",
        "ir-stream-hello-minimum",
        "rgb-stream-hello-minimum",
    ] {
        let row = checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing passive check {id}"));
        assert_eq!(row.state, DoctorState::Info, "passive check {id} must be Info");
        if matches!(
            id,
            "camera-nodes"
                | "ir-node-access"
                | "ir-stream-hello-minimum"
                | "rgb-stream-hello-minimum"
        ) {
            let detail = row.detail.as_deref().unwrap_or("");
            assert!(
                detail.contains("never opens camera devices") && detail.contains("Cameras [d]"),
                "passive check {id} missing guidance: {detail:?}"
            );
        }
    }
    let ir_cal = checks
        .iter()
        .find(|c| c.id == "ir-calibration")
        .expect("missing ir-calibration check");
    assert_eq!(
        ir_cal.state,
        DoctorState::Info,
        "passive ir_pair=false must keep ir-calibration Info without calling crate::caps()"
    );
    let mut report_ir = DoctorReport::new(DoctorMode::Collect);
    let _ = crate::doctor::doctor_run_passive_tui(
        &mut report_ir,
        &["--user".into(), "alice".into()],
        true,
    );
    assert!(
        report_ir
            .into_checks()
            .iter()
            .any(|c| c.id == "ir-calibration"),
        "passive ir_pair=true must emit ir-calibration without calling crate::caps()"
    );

    // Medium 13: extract_fix_command rejects shell metacharacters in backtick candidates.
    for dangerous in [
        "run `sudo irlume doctor; rm -rf /`",
        "run `irlume status | tee /tmp/x`",
        "run `sudo systemctl restart irlumed && id`",
        "run `irlume doctor > /tmp/out`",
        "run `irlume status $(id)`",
    ] {
        let got = extract_fix_command("daemon_service", Some(dangerous), DoctorState::Fail);
        assert_eq!(
            got.as_deref(),
            Some("sudo systemctl restart irlumed"),
            "dangerous candidate must be rejected: {dangerous:?} -> {got:?}"
        );
    }

    // Medium 13: DoctorSheet [r] is ignored while already loading.
    let mut app = test_app();
    let (tx, rx) = mpsc::channel();
    let mut loading_sheet = DoctorSheet::from_checks("alice", Vec::new());
    loading_sheet.loading = true;
    loading_sheet.rx = Some(rx);
    app.doctor_sheet = Some(loading_sheet);
    app.on_key(KeyCode::Char('r'));
    // Original receiver must still be attached (not replaced by a duplicate worker).
    assert!(app.doctor_sheet.as_ref().unwrap().loading);
    tx.send(Vec::new()).unwrap();
    drain_loads(&mut app);
    assert!(!app.doctor_sheet.as_ref().unwrap().loading);
}

#[test]
fn wave3_review_critical3_pam_plan_nixos_unreadable_and_already_correct() {
    use crate::pamwire::{PamPlanPreview, PlannedChange, PlannedSurface, Wants};

    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_PAM;

    // 1. NixOS declarative notice never fabricates mutating Wire claims.
    app.pam_plan = Some(PamPlanPreview {
        surfaces: Vec::new(),
        unreadable: Vec::new(),
        is_nixos: true,
    });
    let nix = draw_text_at(&app, 140, 38);
    assert!(nix.contains("NixOS manages PAM declaratively"), "{nix}");
    assert!(!nix.contains("would change on Wire"), "{nix}");
    assert!(!nix.contains("already wired"), "{nix}");
    assert!(
        !nix.contains("Un-wire restores the previous state"),
        "NixOS must omit local Un-wire transaction claim:\n{nix}"
    );

    // 2. Unreadable /etc/pam.d stacks surface distinctly from NotInstalled.
    app.pam_plan = Some(PamPlanPreview {
        surfaces: Vec::new(),
        unreadable: vec!["sddm", "kde"],
        is_nixos: false,
    });
    let unreadable = draw_text_at(&app, 140, 38);
    assert!(
        unreadable.contains("Could not read 2 PAM stack(s)"),
        "{unreadable}"
    );
    assert!(unreadable.contains("◐ unreadable"), "{unreadable}");
    assert!(unreadable.contains("root)"), "{unreadable}");
    assert!(
        !unreadable.contains("No supported PAM login surfaces detected"),
        "{unreadable}"
    );

    // 3. writes == 0 with NotWired / NoAnchor / KeepEditedOverride must NEVER
    //    falsely claim "All N detected login surface(s) are already wired."
    let surface = |id: &'static str, change: PlannedChange, kept: bool| PlannedSurface {
        id,
        role: "greeter",
        change,
        state: "x".into(),
        want: false,
        face_blocked: false,
        kept,
        adjustable: false,
    };
    app.pam_plan = Some(PamPlanPreview {
        surfaces: vec![
            surface("sddm", PlannedChange::NotWired, false),
            surface("kde", PlannedChange::NoAnchor, false),
            surface("gdm-password", PlannedChange::KeepEditedOverride, true),
        ],
        unreadable: Vec::new(),
        is_nixos: false,
    });
    let non_wired = draw_text_at(&app, 140, 38);
    assert!(
        !non_wired.contains("are already wired"),
        "must not falsely report already wired:\n{non_wired}"
    );

    // 4. All AlreadyCorrect surfaces with 0 unreadable reports all wired accurately.
    app.pam_plan = Some(PamPlanPreview {
        surfaces: vec![surface("sddm", PlannedChange::AlreadyCorrect, false)],
        unreadable: Vec::new(),
        is_nixos: false,
    });
    let all_wired = draw_text_at(&app, 140, 38);
    assert!(
        all_wired.contains("All 1 detected login surface(s) are")
            && all_wired.contains("already wired."),
        "{all_wired}"
    );

    // 5. Parameterized plan_with_wants runs purely from explicit Wants without OnceLock.
    let zero_wants = Wants {
        face_login: false,
        face_lock: false,
        fp_keyring: false,
    };
    let pure_plan = crate::pamwire::plan_with_wants(true, false, false, zero_wants);
    assert!(
        pure_plan.iter().all(|s| !s.want),
        "zero wants must request no wiring"
    );
}

#[test]
fn wave3_review_high4_and_med14_support_report_durability_warning_and_bg_detach() {
    use sheets::support_report_sheet::SupportReportOutcome;

    let mut app = test_app();
    app.screen = SC_REPAIR;

    // 1. Durability warning renders inside SupportReportSheet (no raw eprintln!).
    app.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
        display_path: "~/report.txt".into(),
        copy_path: Some("/home/alice/report.txt".into()),
        notice: "Support report written to ~/report.txt".into(),
        after_report: String::new(),
        durability_warning: Some("parent directory fsync unsupported".into()),
        preview_lines: vec!["line 1".into()],
    }));
    let text = draw_text_at(&app, 100, 28);
    assert!(
        text.contains("Durability warning: parent directory fsync unsupported"),
        "{text}"
    );

    // 2. Esc while Generating detaches receiver into support_report_bg and logs/toasts on completion.
    let (tx, rx) = mpsc::channel();
    let mut sheet = SupportReportSheet::from_generating(app.now());
    sheet.rx = Some(rx);
    app.support_report_sheet = Some(sheet);
    app.on_key(KeyCode::Esc);
    assert!(app.support_report_sheet.is_none());
    assert!(app.support_report_bg.is_some());
    assert!(app.is_visually_active());

    tx.send(Ok(SupportReportOutcome {
        display_path: "~/bg-report.txt".into(),
        copy_path: Some("/home/alice/bg-report.txt".into()),
        notice: "Support report written to ~/bg-report.txt".into(),
        after_report: String::new(),
        durability_warning: Some("tmpfs dir sync skipped".into()),
        preview_lines: vec!["ok".into()],
    }))
    .unwrap();
    app.poll();
    assert!(app.support_report_bg.is_none());
    let recent = app.activity.recent_lines(5);
    assert!(
        recent
            .iter()
            .any(|(_, line)| line.contains("~/bg-report.txt")),
        "missing bg completion notice in Activity: {recent:?}"
    );
    assert!(
        recent
            .iter()
            .any(|(_, line)| line.contains("tmpfs dir sync skipped")),
        "missing durability warning in Activity: {recent:?}"
    );
    assert!(!app.toasts.is_empty());
}

#[test]
fn wave3_review_high5_high6_high9_overlay_isolation_running_quit_and_paste() {
    use sheets::auth_test_sheet::AuthTestState;

    let mut app = test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.screen = SC_CAMERA_CONTROLS;

    // 1. Open DoctorSheet: right-click, Shift+F10, and Ctrl+K stay blocked (no stacking).
    app.doctor_sheet = Some(DoctorSheet::from_checks("alice", Vec::new()));
    let area = Rect::new(0, 0, 120, 36);
    app.on_right_click(10, 10, area);
    assert!(app.context_menu.is_none() && app.page_context_menu.is_none());
    app.open_context_menu_for_selection();
    assert!(app.context_menu.is_none() && app.page_context_menu.is_none());
    app.on_key_event(KeyCode::Char('k'), KeyModifiers::CONTROL);
    assert!(
        app.palette.is_none(),
        "Ctrl+K must stay blocked while sheet is open"
    );

    // 2. High 9: on_paste while DoctorSheet is open must NOT leak into a hidden page filter bar.
    app.filter_bar = Some(FilterBarState {
        screen: SC_CAMERA_CONTROLS,
        input: widgets::TextInput::new(),
        editing: true,
    });
    app.on_paste("leaked-query");
    assert!(
        app.filter_bar.as_ref().unwrap().input.is_empty(),
        "paste leaked into page filter bar behind active sheet"
    );
    app.doctor_sheet = None;

    // 3. High 9: on_paste routes into LogsDrawer `/` filter when filter_active is true.
    let mut drawer = LogsDrawer::from_entries(&["irlumed: INFO ready"], None);
    drawer.filter_active = true;
    app.logs_drawer = Some(drawer);
    app.on_paste("ready");
    assert_eq!(app.logs_drawer.as_ref().unwrap().filter_query, "ready");
    assert!(app.filter_bar.as_ref().unwrap().input.is_empty());
    app.close_logs_drawer();
    app.filter_bar = None;

    // 4. High 6 & Med 12: running CameraDiagSheet / AuthTestSheet block backdrop dismiss,
    //    hide [×], set background_idle() == false, and route plain 'q' to ConfirmAct::Quit.
    for is_auth in [false, true] {
        app.confirm = None;
        app.close_active_sheets();
        if is_auth {
            app.auth_test_sheet = Some(AuthTestSheet::from_state(
                "alice",
                AuthTestState::Running {
                    started: app.now(),
                    guidance: Some(irlume_common::AuthGuidance::HoldStill),
                },
            ));
        } else {
            app.camera_diag_sheet = Some(CameraDiagSheet::from_running(app.now()));
        }
        assert!(app.running_daemon_sheet_open());
        assert!(!app.dismissible_overlay_open());
        assert!(!app.background_idle());

        let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let text = rendered(&term);
        assert!(
            !text.contains("[×]"),
            "running daemon sheet must hide [×] close button:\n{text}"
        );
        // Outside click must NOT abort running camera/auth sheet.
        app.on_click(0, 0, area);
        assert!(app.running_daemon_sheet_open());

        // Plain 'q' opens ConfirmAct::Quit with cancellation copy.
        app.on_key(KeyCode::Char('q'));
        assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
        let body = app
            .confirm
            .as_ref()
            .map(|(b, _, _)| b.as_str())
            .unwrap_or("");
        assert!(body.contains("cancellation"), "{body}");
        app.confirm = None;
    }

    // 5. Unavailable palette action is NOT recorded in MRU Recent.
    app.close_active_sheets();
    app.caps = irlume_camera::Caps::default();
    app.reported_caps = app.caps;
    app.fp_present = false;
    app.recompute_visible();
    app.palette_recent.clear();
    app.execute_palette_action(PaletteAction::GotoScreen(SC_FINGERPRINT));
    assert!(
        app.palette_recent.is_empty(),
        "unavailable screen must not be recorded in palette_recent"
    );
}

#[test]
fn wave3_review_high7_logs_drawer_bounded_line_bidi_streaming_and_no_echo() {
    use sheets::logs_drawer::{read_bounded_line, LogEntry, LogStreamMsg, MAX_LOG_LINE_BYTES};
    use std::io::Cursor;

    // 1. Bounded line reading caps an oversized 10 KiB line and still reads the following line.
    let mut payload = "A".repeat(10 * 1024);
    payload.push('\n');
    payload.push_str("second line ok\n");
    let mut cursor = Cursor::new(payload.into_bytes());
    let first = read_bounded_line(&mut cursor, MAX_LOG_LINE_BYTES)
        .unwrap()
        .unwrap();
    assert!(first.ends_with("… (truncated)"));
    assert!(first.len() <= MAX_LOG_LINE_BYTES + 32);
    let second = read_bounded_line(&mut cursor, MAX_LOG_LINE_BYTES)
        .unwrap()
        .unwrap();
    assert_eq!(second, "second line ok");
    assert!(read_bounded_line(&mut cursor, MAX_LOG_LINE_BYTES)
        .unwrap()
        .is_none());

    // 2. LogEntry::parse strips Unicode BiDi override/isolate controls.
    let parsed = LogEntry::parse("irlumed: \u{202E}spoof\u{2066}ok\u{200F}\u{061C}");
    assert!(!parsed.text.contains('\u{202E}'));
    assert!(!parsed.text.contains('\u{2066}'));
    assert!(!parsed.text.contains('\u{200F}'));
    assert!(!parsed.text.contains('\u{061C}'));
    assert!(parsed.text.contains("spoofok"));

    // 3. Non-fatal PermissionDenied keeps streaming == true until Ended; Error surfaces text.
    let (tx, rx) = mpsc::channel();
    let mut drawer = LogsDrawer::from_receiver(rx);
    tx.send(LogStreamMsg::PermissionDenied(
        "Hint: user not in systemd-journal".into(),
    ))
    .unwrap();
    drawer.poll();
    assert!(drawer.permission_denied.is_some());
    assert!(
        drawer.streaming,
        "non-fatal permission hint must keep streaming until Ended"
    );
    tx.send(LogStreamMsg::Error("journalctl failed with exit 1".into()))
        .unwrap();
    tx.send(LogStreamMsg::Ended).unwrap();
    drawer.poll();
    assert!(!drawer.streaming);
    assert_eq!(
        drawer.stream_error.as_deref(),
        Some("journalctl failed with exit 1")
    );

    // 4. Low/Nit: when OSC 52 is unavailable, copying a log line does NOT echo raw log text into Activity.
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old_term = std::env::var_os("TERM");
    std::env::set_var("TERM", "dumb");
    let mut app = test_app();
    app.logs_drawer = Some(LogsDrawer::from_entries(
        &["irlumed: SENSITIVE_DEBUG_PAYLOAD_XYZ"],
        None,
    ));
    app.on_key(KeyCode::Char('y'));
    let recent = app.activity.recent_lines(5);
    assert!(
        !recent
            .iter()
            .any(|(_, line)| line.contains("SENSITIVE_DEBUG_PAYLOAD_XYZ")),
        "raw log line must never be echoed into Session Activity: {recent:?}"
    );
    match old_term {
        Some(v) => std::env::set_var("TERM", v),
        None => std::env::remove_var("TERM"),
    }
}

#[test]
fn wave3_review_high8_command_palette_dedup_unicode_and_scrollbar_no_snapback() {
    use sheets::command_palette::{fuzzy_match, PaletteCategory};

    // 1. Unicode case-folding handles multi-char expansions cleanly (`İ` -> 'i' + '\u{307}').
    let (sc, idxs) = fuzzy_match("i", "İrlume").expect("Unicode case-fold match");
    assert!(sc > 0 && idxs == vec![0], "sc={sc} idxs={idxs:?}");

    // 2. Deduplicating Recent guarantees N <= M and each action appears once.
    let mut app = test_app();
    app.advanced = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    app.record_palette_recent(PaletteAction::OpenDoctorSheet);
    app.record_palette_recent(PaletteAction::OpenLogsDrawer);
    let (matches, total) = app.palette_matches("");
    assert_eq!(
        matches.len(),
        total,
        "deduplicated Recent must never inflate N above M"
    );
    assert_eq!(
        matches
            .iter()
            .filter(|m| m.item.action == PaletteAction::OpenDoctorSheet)
            .count(),
        1
    );
    assert_eq!(matches[0].item.category, PaletteCategory::Recent);

    // 3. Clicking/dragging CommandPalette scrollbar moves selection into view (zero snap-back).
    app.toggle_command_palette();
    let area = Rect::new(0, 0, 100, 28);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    app.scroll_command_palette_to(10);
    let after_scroll = app.palette_scroll.get();
    let after_sel = app.palette.as_ref().unwrap().selected;
    assert!(after_scroll > 0 && after_sel > 0);
    // Re-drawing MUST keep the scrolled offset (no snap-back to 0).
    term.draw(|f| app.draw(f)).unwrap();
    assert_eq!(
        app.palette_scroll.get(),
        after_scroll,
        "palette scrollbar snapped back after redraw"
    );
}

#[test]
fn wave3_review_med11_med15_med16_auth_inspector_devices_and_cam_diag() {
    use irlume_common::{
        AttemptCamera, AttemptEntry, AttemptKind, AttemptRecord, AttemptResult, AttemptSurface,
        AuthTier, CameraAttempts, CameraDiagnosticsReport, CameraPairInfo, CameraRoleDiagnostic,
        CameraStreamRateEvidence, RgbControlDiagnostic,
    };
    use sheets::auth_test_sheet::{outcome_from_reply, AuthTestState};
    use sheets::camera_diag_sheet::format_fps_floor;
    use widgets::inspector_pane::wrap_styled_line;

    // 1. Med 11: AuthTestSheet displays "Auth tier" (not "Matched profile"),
    //    handles declined_by_gesture before BelowThreshold, and maps arbitrary Response::Error.
    let grant = outcome_from_reply(
        Ok(Response::AuthResult {
            granted: true,
            score: 0.9,
            live: true,
            reason: String::new(),
            refused_by_policy: false,
            declined_by_gesture: false,
            situation: String::new(),
            cause: None,
            tier: Some(AuthTier::Secure),
        }),
        420,
    );
    assert_eq!(grant.tier.as_deref(), Some("Secure (IR-verified)"));
    let mut app = test_app();
    app.auth_test_sheet = Some(AuthTestSheet::from_state(
        "alice",
        AuthTestState::Done(grant),
    ));
    let done_text = draw_text_at(&app, 100, 30);
    assert!(done_text.contains("Auth tier"), "{done_text}");
    assert!(!done_text.contains("Matched profile"), "{done_text}");

    let gesture = outcome_from_reply(
        Ok(Response::AuthResult {
            granted: false,
            score: 0.0,
            live: false,
            reason: String::new(),
            refused_by_policy: false,
            declined_by_gesture: true,
            situation: String::new(),
            cause: None,
            tier: None,
        }),
        300,
    );
    assert_eq!(gesture.reason, "declined by gesture");

    let custom_err = outcome_from_reply(
        Ok(Response::Error("camera pipeline busy\x1b[31m!".into())),
        100,
    );
    assert!(custom_err.reason.contains("camera pipeline busy"));
    assert!(!custom_err.reason.contains('\x1b'));

    // 2. Med 15: wrap_styled_line preserves distinct per-span styles across wrapped rows.
    let styled_line = Line::from(vec![
        Span::styled("  WARN ", Style::new().fg(Color::Yellow)),
        Span::styled(
            "this is a long secondary span that must wrap cleanly while keeping cyan style",
            Style::new().fg(Color::Cyan),
        ),
    ]);
    let wrapped = wrap_styled_line(&styled_line, 2, 28);
    assert!(
        wrapped.len() >= 3,
        "expected >=3 wrapped lines: {wrapped:?}"
    );
    assert!(
        wrapped[0]
            .spans
            .iter()
            .any(|s| s.content.contains("WARN") && s.style.fg == Some(Color::Yellow)),
        "first span style lost: {:?}",
        wrapped[0]
    );
    assert!(
        wrapped[1]
            .spans
            .iter()
            .any(|s| s.style.fg == Some(Color::Cyan)),
        "second span style lost on continuation: {:?}",
        wrapped[1]
    );

    // 3. Med 15: inspector_scroll resets to 0 on move_sel_to_end and Click::Select.
    app.auth_test_sheet = None;
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.repair = vec![
        Check {
            label: "Check A".into(),
            sev: Sev::Ok,
            detail: "ok".into(),
            fix: Fix::None,
        },
        Check {
            label: "Check B".into(),
            sev: Sev::Warn,
            detail: "warn".into(),
            fix: Fix::None,
        },
    ];
    app.inspector_scroll = 5;
    app.move_sel_to_end(true);
    assert_eq!(app.inspector_scroll, 0);

    // 4. Med 15 & Low/Nit: twin same-model cameras without identity tokens do not cross-attribute.
    let make_pair = |rgb: &str, ir: &str| CameraPairInfo {
        rgb: rgb.into(),
        ir: ir.into(),
        id: Some("046d:085e".into()),
        fixed: false,
        privacy: false,
        name: Some("Twin Cam".into()),
        identity: Some("046d:085e".into()),
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    };
    let twin1 = make_pair("/dev/video0", "/dev/video2");
    let twin2 = make_pair("/dev/video4", "/dev/video6");
    app.pairs = vec![twin1.clone(), twin2];
    app.attempts = Some(AttemptsReply::Loaded(Box::new(AttemptRecord {
        latest_authenticate: None,
        latest_identify: None,
        cameras: vec![CameraAttempts {
            camera: AttemptCamera {
                model: "046d:085e".into(),
                port_chain: None,
                descriptor_token: None,
                unit: None,
            },
            attempts: vec![AttemptEntry {
                at: 1_790_164_800,
                seq: 1,
                kind: AttemptKind::Authenticate,
                surface: AttemptSurface::Lock,
                result: AttemptResult::Granted,
                cause: None,
                elapsed_ms: 500,
                capture_ms: Some(300),
                camera: None,
            }],
            connected: Some(true),
            name: Some("Twin Cam".into()),
        }],
    })));
    assert!(
        app.camera_latency_samples(&twin1).is_empty(),
        "ambiguous twin cameras without identity tokens must not cross-attribute samples"
    );

    // 5. Med 16: format_fps_floor preserves fractional floors (7.5 -> "7.5", 15.0 -> "15")
    //    and CameraDiagSheet sanitizes rgb_controls via printable().
    assert_eq!(format_fps_floor(7.5), "7.5");
    assert_eq!(format_fps_floor(15.0), "15");
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(CameraStreamRateEvidence {
                role: "rgb".into(),
                requested_num: 1,
                requested_den: 15,
                accepted_num: 1,
                accepted_den: 15,
                floor_num: 15,
                floor_den: 2,
                tolerance_percent: 98,
                window_count: 8,
                window_span_us: 500_000,
                delivered_num: 15,
                delivered_den: 1,
                meets_floor: true,
                sequence_gap: 0,
                cumulative_drops: 0,
                clock: "monotonic".into(),
                source: "end_of_frame".into(),
                latest_timestamp_us: 1000,
                stream_epoch: 1,
                fourcc: Some("YUYV".into()),
                width: Some(640),
                height: Some(480),
                parked_startup_buffers: None,
                startup_ms: Some(100),
                ae_warmup_frames: None,
                ae_warmup_ms: None,
            }),
            rgb_controls: Some(vec![RgbControlDiagnostic {
                key: "blc\x1b[31m".into(),
                kind: "integer".into(),
                current: Some(1),
                default: 0,
                minimum: 0,
                maximum: 2,
                step: 1,
                flags: Vec::new(),
            }]),
        },
        ir: CameraRoleDiagnostic {
            known: false,
            state: "missing".into(),
            evidence: None,
            rgb_controls: None,
        },
        skew_us: None,
        capture_strategy: "concurrent".into(),
        illumination: None,
        comparisons: Vec::new(),
    }));
    let diag_wide = draw_text_at(&app, 120, 36);
    assert!(diag_wide.contains("15.0/7.5 fps"), "{diag_wide}");
    assert!(
        !diag_wide.contains('\x1b'),
        "control escape leaked: {diag_wide:?}"
    );
}

#[test]
fn wave3_review_round2_pam_plan_invalidation_redispatch_and_no_loop() {
    use crate::pamwire::PamPlanPreview;

    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_PAM;
    let now = app.now();
    app.daemon_up = true;
    app.health = Some(HealthInfo {
        tier: "none".into(),
        rgb_dev: None,
        ir_dev: None,
        mesh: false,
        adapter: false,
        rgb_pad: None,
        ir_pad: None,
        version: "test".into(),
        apparmor: None,
        split_trust: None,
        model_cache: None,
        debug_logging_active: Some(false),
    });
    app.mark_fixture_observations_fresh(now);
    // Mark unrelated background workers recently finished so `refresh_due(now)`
    // isolates `Worker::PamPlan` without failing against `dead_socket()`.
    for worker in [
        Worker::Live,
        Worker::Light,
        Worker::Machine,
        Worker::Apps,
        Worker::Attempts,
        Worker::Profiles,
        Worker::Cameras,
        Worker::Settings,
    ] {
        app.freshness.cycle_mut(worker).begin();
        let _ = app.freshness.cycle_mut(worker).finish(now);
    }

    // 1. In-flight Worker::PamPlan invalidated before completion must NOT publish
    //    stale results, must re-dispatch cleanly via poll() / refresh_due().
    app.freshness.cycle_mut(Worker::PamPlan).begin();
    let (tx_stale, rx_stale) = mpsc::channel();
    app.pam_plan_load = Some(rx_stale);
    app.freshness.cycle_mut(Worker::PamPlan).invalidate();
    tx_stale
        .send(PamPlanPreview {
            surfaces: Vec::new(),
            unreadable: vec!["stale_surface"],
            is_nixos: false,
        })
        .unwrap();
    app.poll();
    assert!(
        app.pam_plan.is_none(),
        "stale invalidated PamPlan must never be published"
    );
    assert!(
        app.pam_plan_load.is_some(),
        "invalidated PamPlan finishing on SC_PAM must immediately re-dispatch"
    );
    drain_loads(&mut app);
    assert!(!app.freshness.cycle(Worker::PamPlan).pending());

    // 2. When invalidated while off SC_PAM, entering/being on SC_PAM dispatches via refresh_due()
    //    and once landed, repeated refresh_due() calls with unchanged state do NOT re-spawn.
    app.freshness.cycle_mut(Worker::PamPlan).invalidate();
    assert!(app.freshness.cycle(Worker::PamPlan).pending());
    assert!(app.pam_plan_load.is_none());
    app.refresh_due(now);
    assert!(
        app.pam_plan_load.is_some(),
        "refresh_due() on SC_PAM must dispatch pending Worker::PamPlan"
    );
    drain_loads(&mut app);
    assert!(!app.freshness.cycle(Worker::PamPlan).pending());
    app.refresh_due(now);
    assert!(
        app.pam_plan_load.is_none(),
        "unchanged state must not cause a PamPlan reload loop"
    );

    // 3. Updating camera availability with changed caps invalidates Worker::PamPlan,
    //    while repeating with identical caps does NOT re-invalidate.
    app.caps = irlume_camera::Caps {
        rgb: true,
        ir_pair: true,
    };
    app.update_camera_availability();
    assert!(
        app.freshness.cycle(Worker::PamPlan).pending(),
        "caps change must invalidate Worker::PamPlan"
    );
    // Clear pending and call update_camera_availability() again with unchanged caps.
    app.freshness.cycle_mut(Worker::PamPlan).begin();
    assert!(app.freshness.cycle_mut(Worker::PamPlan).finish(now));
    assert!(!app.freshness.cycle(Worker::PamPlan).pending());
    app.update_camera_availability();
    assert!(
        !app.freshness.cycle(Worker::PamPlan).pending(),
        "unchanged caps must not re-invalidate Worker::PamPlan"
    );

    // 4. probes_load landing with changed fp/pam_cache invalidates Worker::PamPlan
    //    (which immediately dispatches on SC_PAM), while landing again with identical
    //    probes neither invalidates nor re-spawns Worker::PamPlan.
    let mut changed_probes = app.probes.clone();
    changed_probes.fp_present = Some(true);
    changed_probes.fp.available = !app.fp.available;
    changed_probes.fp.method = "fingerprint".into();
    let (tx_p1, rx_p1) = mpsc::channel();
    app.freshness.cycle_mut(Worker::Machine).begin();
    app.probes_load = Some(rx_p1);
    tx_p1.send(changed_probes.clone()).unwrap();
    app.poll();
    assert!(
        app.freshness.cycle(Worker::PamPlan).pending(),
        "probes change must invalidate Worker::PamPlan"
    );
    app.refresh_due(now);
    assert!(
        app.pam_plan_load.is_some(),
        "refresh_due() must dispatch invalidated Worker::PamPlan"
    );
    drain_loads(&mut app);
    assert!(!app.freshness.cycle(Worker::PamPlan).pending());

    let (tx_p2, rx_p2) = mpsc::channel();
    app.freshness.cycle_mut(Worker::Machine).begin();
    app.probes_load = Some(rx_p2);
    tx_p2.send(changed_probes).unwrap();
    app.poll();
    assert!(
        app.pam_plan_load.is_none() && !app.freshness.cycle(Worker::PamPlan).pending(),
        "identical probes landing again must not re-invalidate or re-spawn Worker::PamPlan"
    );
}

#[test]
fn wave3_kvm_qa_polish_dedup_progress_hanging_verdict_and_faces_initial_sel() {
    use sheets::auth_test_sheet::{AuthTestOutcome, AuthTestState, AuthTestVerdict};

    // 1. Enrollment framing guide prints "3 of 10 captured" exactly once (no duplicate bar/count).
    let rep = good_report("Hold still");
    let mut term = Terminal::new(TestBackend::new(68, 24)).unwrap();
    term.draw(|f| {
        framing_viewfinder::draw_stack_with_telemetry(
            f,
            f.area(),
            Line::raw("Hold still"),
            vec![Line::raw("[━━━━━━━─────────────────]   3 of 10 captured")],
            vec![Line::raw("Profile 'Jordan'"), Line::raw("Embeddings only")],
            framing_viewfinder::Guide::Frame(None),
            Some(&rep),
            Some((3, 10)),
        );
    })
    .unwrap();
    let enrolled_view = rendered(&term);
    assert_eq!(
        enrolled_view.matches("3 of 10 captured").count(),
        1,
        "scan count must appear cleanly once:\n{enrolled_view}"
    );
    assert!(enrolled_view.contains("Framing: Ready"), "{enrolled_view}");
    assert!(
        enrolled_view.contains("● ● ● ○ ○ ○ ○ ○ ○ ○"),
        "{enrolled_view}"
    );

    // 2. AuthTestSheet Done Result uses hanging indent under value column when wrapping
    //    (both on compact 64x24 and when a longer verdict reason wraps at 80x24).
    let mut app = test_app();
    app.auth_test_sheet = Some(AuthTestSheet::from_state(
        "alice",
        AuthTestState::Done(AuthTestOutcome {
            verdict: AuthTestVerdict::Recognized,
            tier: Some("Secure (IR-verified)".into()),
            reason: "Face recognized under your configured login sensor policy.".into(),
            elapsed_ms: 1400,
        }),
    ));
    let narrow_sheet = draw_text_at(&app, 64, 24);
    let result_row_idx = narrow_sheet
        .lines()
        .position(|l| l.contains("Result") && l.contains("Face recognized"))
        .expect("Result row in AuthTestSheet");
    let cont_line = narrow_sheet
        .lines()
        .nth(result_row_idx + 1)
        .expect("wrapped continuation row for Result");
    let result_inner = cont_line
        .split('│')
        .nth(1)
        .expect("inside sheet border");
    assert!(
        result_inner.starts_with("                ") && result_inner.trim().contains("policy."),
        "wrapped Result continuation must hang under value column, not col 0: {cont_line:?}"
    );
    app.auth_test_sheet = Some(AuthTestSheet::from_state(
        "alice",
        AuthTestState::Done(AuthTestOutcome {
            verdict: AuthTestVerdict::Refused,
            tier: None,
            reason: "Face did not match under the configured dual RGB and IR login sensor policy."
                .into(),
            elapsed_ms: 1800,
        }),
    ));
    let std_sheet = draw_text_at(&app, 80, 24);
    let std_row_idx = std_sheet
        .lines()
        .position(|l| l.contains("Result") && l.contains("Face did not match"))
        .expect("Result row in 80x24 AuthTestSheet");
    let std_cont = std_sheet
        .lines()
        .nth(std_row_idx + 1)
        .expect("wrapped continuation row at 80x24");
    let std_inner = std_cont.split('│').nth(1).expect("inside sheet border");
    assert!(
        std_inner.starts_with("                ") && std_inner.trim().contains("policy."),
        "80x24 wrapped Result continuation must hang under value column: {std_cont:?}"
    );

    // 3. Direct `--page faces` initial profiles_load with non-zero backend_generation
    //    keeps row 0 selected so the wide Faces Inspector populates immediately.
    let _sock = dead_socket();
    let mut faces_app = test_app();
    faces_app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    faces_app.reported_caps = faces_app.caps;
    faces_app.recompute_visible();
    faces_app.screen = SC_PROFILES;
    assert_eq!(faces_app.sel, 0);
    assert!(faces_app.profile_generation.is_none());
    let (tx, rx) = mpsc::channel();
    faces_app.freshness.cycle_mut(Worker::Profiles).begin();
    faces_app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: Some([42; 16]),
        profiles: vec![profile("Jordan", &["s1", "s2"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: true,
        require_eyes_open: false,
    })
    .unwrap();
    faces_app.poll();
    assert_eq!(
        faces_app.sel, 0,
        "initial load must select row 0 instead of parking past the end"
    );
    let wide_faces = draw_text_at(&faces_app, 140, 38);
    assert!(
        wide_faces.contains("Profile: Jordan"),
        "Faces wide Inspector must populate immediately on first load:\n{wide_faces}"
    );
}

#[test]
fn wave3_pr1693_group_a_logs_redaction_paused_eviction_error_banner_and_status_tags() {
    use sheets::logs_drawer::{LogEntry, LogStreamMsg, MAX_LOG_LINES};

    // 1. All 6 real daemon/auth biometric log formats are redacted BEFORE storage,
    //    rendering, filtering, or OSC 52 copying (ADR-0030 §5).
    let samples = [
        (
            "irlumed: face auth 'alice': granted=true live=true score=0.842 (matched)",
            &["0.842"][..],
        ),
        ("irlumed: pad-vit: p_spoof 0.042", &["0.042"][..]),
        (
            "irlumed: pad-vit: 5-frame median >= 0.55; downgrading Live to Spoof",
            &["0.55"][..],
        ),
        (
            "irlumed: match(fusion): p=0.912 grant=true (rgb 0.871 bright 120 / ir 0.803 bright 140)",
            &["0.912", "0.871", "0.803"][..],
        ),
        (
            "irlumed: attempt: no face; face_frac=0.00 yaw=0.10 glint=n/a ir_bright=140 rgb_bright=0 score=0.73",
            &["0.73"][..],
        ),
        (
            "irlumed: liveness(ir-only/dark): Live (ok); ir_bright=120 ir_center_edge_ratio=1.65 glint=true ambient=30 ir_pad_p_fake=Some(0.031) rgb_frame_mean=80",
            &["1.65", "0.031"][..],
        ),
    ];
    let raw_lines: Vec<&str> = samples.iter().map(|(line, _)| *line).collect();
    let drawer = LogsDrawer::from_entries(&raw_lines, None);
    for (idx, (_, forbidden)) in samples.iter().enumerate() {
        let stored = &drawer.entries[idx].text;
        assert!(stored.contains("[redacted]"), "expected redaction in {stored:?}");
        for leak in *forbidden {
            assert!(
                !stored.contains(leak),
                "biometric value {leak:?} survived in LogEntry: {stored:?}"
            );
        }
    }
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old_term = std::env::var_os("TERM");
    let old_tmux = std::env::var_os("TMUX");
    let old_sty = std::env::var_os("STY");
    std::env::set_var("TERM", "xterm-256color");
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    let mut app = test_app();
    app.logs_drawer = Some(drawer);
    let rendered_logs = draw_text_at(&app, 110, 28);
    for (_, forbidden) in &samples {
        for leak in *forbidden {
            assert!(
                !rendered_logs.contains(leak),
                "biometric value {leak:?} leaked into rendered LogsDrawer:\n{rendered_logs}"
            );
        }
    }
    // Copying the selected line via OSC 52 copies ONLY the redacted string.
    app.clipboard_output.clear();
    app.on_key(KeyCode::Char('y'));
    let osc = String::from_utf8_lossy(&app.clipboard_output).into_owned();
    assert!(osc.contains("\x1b]52;c;"), "expected OSC 52 payload");
    let selected = app
        .logs_drawer
        .as_ref()
        .unwrap()
        .selected_line()
        .unwrap()
        .to_string();
    assert!(!selected.contains("1.65") && !selected.contains("0.031"));
    assert!(selected.contains("[redacted]"));

    match old_term {
        Some(v) => std::env::set_var("TERM", v),
        None => std::env::remove_var("TERM"),
    }
    if let Some(v) = old_tmux {
        std::env::set_var("TMUX", v);
    }
    if let Some(v) = old_sty {
        std::env::set_var("STY", v);
    }

    // 2. Paused LogsDrawer preserves selection and scroll target across 500-line eviction.
    let mut ring = LogsDrawer::from_entries(&[], None);
    for i in 0..MAX_LOG_LINES {
        ring.push_entry(LogEntry::parse(&format!("irlumed: INFO seq-{i}")));
    }
    ring.following = false;
    ring.selected = 25;
    ring.scroll = 20;
    let pinned_text = ring.selected_line().unwrap().to_string();
    assert!(pinned_text.contains("seq-25"));
    for i in 0..10 {
        ring.push_entry(LogEntry::parse(&format!("irlumed: INFO extra-{i}")));
    }
    assert_eq!(ring.selected, 15);
    assert_eq!(ring.scroll, 10);
    assert_eq!(
        ring.selected_line().unwrap(),
        pinned_text,
        "paused selection must stay pinned to the exact same entry after eviction"
    );

    // 3. Dedicated stream error banner renders even when retained entries exist,
    //    and title badge reflects LIVE / PAUSED / ENDED / ERROR accurately.
    let (tx, rx) = mpsc::channel();
    let mut live_drawer = LogsDrawer::from_receiver(rx);
    tx.send(LogStreamMsg::Line(LogEntry::parse("irlumed: INFO retained line")))
        .unwrap();
    live_drawer.poll();
    app.logs_drawer = Some(live_drawer);
    let live_view = draw_text_at(&app, 100, 26);
    assert!(live_view.contains("Authentication Logs (LIVE)"), "{live_view}");

    app.logs_drawer.as_mut().unwrap().following = false;
    let paused_view = draw_text_at(&app, 100, 26);
    assert!(
        paused_view.contains("Authentication Logs (PAUSED)"),
        "{paused_view}"
    );

    tx.send(LogStreamMsg::Error("journalctl exited with status 1".into()))
        .unwrap();
    tx.send(LogStreamMsg::Ended).unwrap();
    app.logs_drawer.as_mut().unwrap().poll();
    let err_view = draw_text_at(&app, 100, 26);
    assert!(err_view.contains("Authentication Logs (ERROR)"), "{err_view}");
    assert!(
        err_view.contains("Log stream error: journalctl exited with status 1"),
        "error banner must render alongside retained entries:\n{err_view}"
    );
    assert!(
        err_view.contains("retained line"),
        "retained log entries must remain visible under the error banner:\n{err_view}"
    );

    // Ended cleanly without error shows ENDED, never LIVE.
    app.logs_drawer = Some(LogsDrawer::from_entries(&["irlumed: INFO done"], None));
    let ended_view = draw_text_at(&app, 100, 26);
    assert!(
        ended_view.contains("Authentication Logs (ENDED)"),
        "{ended_view}"
    );
    assert!(!ended_view.contains("(LIVE)"), "{ended_view}");
}

#[test]
fn wave3_pr1693_group_b_auth_viewfinder_honest_clear_budget_and_verdict_enum() {
    use irlume_common::{AuthGuidance, OperationErrorCode, Response};
    use sheets::auth_test_sheet::{
        guidance_badge, outcome_from_reply, AuthTestState, AuthTestVerdict, AUTH_TEST_BUDGET,
    };

    // 1. AUTH_TEST_BUDGET covers grace_ms=60000 overrides (120 s).
    assert_eq!(AUTH_TEST_BUDGET, Duration::from_secs(120));

    // 2. draw_auth_viewfinder NEVER synthesizes RGB/IR sensor gauges from AuthGuidance
    //    and treats Clear as neutral verification progress (never "Framed").
    let (clear_title, _) = guidance_badge(AuthGuidance::Clear);
    assert!(!clear_title.contains("Framed"), "{clear_title}");
    assert!(clear_title.contains("Checking"), "{clear_title}");

    for reduce_motion in [false, true] {
        for hint in [
            None,
            Some(AuthGuidance::HoldStill),
            Some(AuthGuidance::Clear),
            Some(AuthGuidance::TooDark),
            Some(AuthGuidance::TooBright),
            Some(AuthGuidance::MoveCloser),
        ] {
            let mut term = Terminal::new(TestBackend::new(72, 16)).unwrap();
            term.draw(|f| {
                framing_viewfinder::draw_auth_viewfinder(f, f.area(), hint, true, reduce_motion);
            })
            .unwrap();
            let view = rendered(&term);
            for fabricated in [
                "IR: Active",
                "IR: Glare",
                "IR: Assisting",
                "IR: Checking",
                "Light: Good",
                "Light: Bright",
                "Light: Dim",
                "Light: Checking",
            ] {
                assert!(
                    !view.contains(fabricated),
                    "fabricated sensor telemetry {fabricated:?} leaked for {hint:?} (reduce_motion={reduce_motion}):\n{view}"
                );
            }
        }
    }

    // 3. AuthTestVerdict distinguishes Recognized / Refused / Cancelled / Incomplete.
    let unreachable = outcome_from_reply(
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        )),
        120,
    );
    assert_eq!(unreachable.verdict, AuthTestVerdict::Incomplete);
    let timed_out = outcome_from_reply(
        Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
        120_000,
    );
    assert_eq!(timed_out.verdict, AuthTestVerdict::Incomplete);
    let op_err = outcome_from_reply(
        Ok(Response::OperationError {
            code: OperationErrorCode::CameraBusy,
            cause: None,
            retryable: true,
        }),
        200,
    );
    assert_eq!(op_err.verdict, AuthTestVerdict::Incomplete);
    let cancelled = outcome_from_reply(
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "cancelled",
        )),
        80,
    );
    assert_eq!(cancelled.verdict, AuthTestVerdict::Cancelled);

    let mut app = test_app();
    app.auth_test_sheet = Some(AuthTestSheet::from_state(
        "alice",
        AuthTestState::Done(unreachable),
    ));
    let inc_view = draw_text_at(&app, 90, 26);
    assert!(inc_view.contains("Did not complete"), "{inc_view}");
    assert!(!inc_view.contains("Not recognized"), "{inc_view}");

    app.auth_test_sheet = Some(AuthTestSheet::from_state(
        "alice",
        AuthTestState::Done(cancelled),
    ));
    let can_view = draw_text_at(&app, 90, 26);
    assert!(can_view.contains("Cancelled"), "{can_view}");
    assert!(!can_view.contains("Not recognized"), "{can_view}");
}

#[test]
fn wave3_pr1693_group_c_pam_unobserved_stale_alt_up_faces_and_overview_unknown() {
    use crate::pamwire::{PamPlanPreview, PlannedChange, PlannedSurface};

    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_PAM;

    // 1. Unavailable observations must NOT spawn a guessed-false PAM plan preview.
    assert!(!app.pam_plan_observations_usable());
    app.refresh_pam_plan();
    assert!(
        app.pam_plan_load.is_none(),
        "must not compute a definite PAM plan while observations are unavailable"
    );
    let unavail = draw_text_at(&app, 140, 38);
    assert!(
        unavail.contains("PAM plan preview unavailable until")
            && unavail.contains("daemon and hardware observations"),
        "{unavail}"
    );

    // When daemon health names rgb_dev but live inventory has not confirmed presence,
    // observations are still unusable so we never preview removing PAM lines.
    let now = app.now();
    app.daemon_up = true;
    app.mark_fixture_observations_fresh(now);
    app.health = Some(HealthInfo {
        tier: "secure".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: Some("/dev/video2".into()),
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
    app.live = None;
    assert_eq!(app.face_camera_presence(), None);
    assert!(!app.pam_plan_observations_usable());
    app.refresh_pam_plan();
    assert!(app.pam_plan_load.is_none());

    // 2. Cached PAM plan while refreshing or waiting for observations carries explicit label.
    app.pam_plan = Some(PamPlanPreview {
        surfaces: vec![PlannedSurface {
            id: "sddm",
            role: "login",
            change: PlannedChange::AlreadyCorrect,
            state: "abc".into(),
            want: true,
            face_blocked: false,
            kept: false,
            adjustable: false,
        }],
        unreadable: Vec::new(),
        is_nixos: false,
    });
    app.freshness.cycle_mut(Worker::PamPlan).invalidate();
    let stale_view = draw_text_at(&app, 140, 38);
    assert!(
        stale_view.contains("Previous preview"),
        "cached PAM plan must be labeled while stale/refreshing:\n{stale_view}"
    );

    // 3. Alt+Up scrolls immediately from the clamped rendered offset after a resize shrinks max.
    app.inspector_scroll = 25;
    app.inspector_view
        .set((SC_PAM, Rect::new(70, 3, 60, 20), 4, 4));
    app.on_key_event(KeyCode::Up, KeyModifiers::ALT);
    assert_eq!(
        app.inspector_scroll, 3,
        "Alt+Up must decrement from clamped offset (4 -> 3), not stale 25 -> 24"
    );

    // 4. Faces wide split reflows guidance prose cleanly and marks live_recognizer == None
    //    as unavailable rather than showing total stored scans as active.
    app.caps = irlume_camera::Caps {
        rgb: true,
        ir_pair: true,
    };
    app.reported_caps = app.caps;
    app.recompute_visible();
    let mut prof = profile("Alice", &["s1", "s2", "s3"]);
    prof.live_recognizer = None;
    app.profiles = vec![prof];
    app.profiles_loaded = true;
    app.screen = SC_PROFILES;
    app.sel = 0;
    let wide_faces = draw_text_at(&app, 140, 38);
    assert!(
        wide_faces.contains("unavailable (recognizer") && wide_faces.contains("not reported)"),
        "live_recognizer == None must not claim stored scans match:\n{wide_faces}"
    );
    assert!(
        wide_faces.contains("unreliable.") && wide_faces.contains("second profile."),
        "Faces guidance prose must wrap cleanly in wide split instead of clipping:\n{wide_faces}"
    );

    // 5. Overview Inspector keeps Sev::Unknown distinct from healthy checks.
    app.screen = SC_WELCOME;
    app.probes_landed = true;
    app.repair = vec![
        Check {
            label: "Daemon".into(),
            sev: Sev::Ok,
            detail: "running".into(),
            fix: Fix::None,
        },
        Check {
            label: "TPM".into(),
            sev: Sev::Unknown,
            detail: "needs root".into(),
            fix: Fix::None,
        },
        Check {
            label: "SELinux".into(),
            sev: Sev::Unknown,
            detail: "unobserved".into(),
            fix: Fix::None,
        },
    ];
    let wide_overview = draw_text_at(&app, 140, 38);
    assert!(
        wide_overview.contains("2 unknown checks"),
        "Overview must surface Sev::Unknown count instead of claiming healthy:\n{wide_overview}"
    );
    assert!(
        !wide_overview.contains("all checks healthy"),
        "{wide_overview}"
    );
}

#[test]
fn wave3_pr1693_group_d_cam_diag_doctor_notes_bg_scroll_support_toctou_and_global_q() {
    use crate::doctor_report::{Check as DoctorCheck, Report as DoctorReport, State as DoctorState};
    use crate::where_to_report::{OtherAccounts, ReportRun};
    use irlume_common::{
        CameraDiagnosticsReport, CameraRoleDiagnostic, CameraStreamRateEvidence, Response,
    };
    use sheets::auth_test_sheet::{AuthTestOutcome, AuthTestState, AuthTestVerdict};
    use sheets::camera_diag_sheet::map_camera_diag_reply;
    use sheets::doctor_sheet::{rows_from_report, DoctorCheckRow};
    use sheets::support_report_sheet::{preview_lines_from_text, SupportReportOutcome};

    // 1. CameraDiagSheet maps Response::Error("bad request") to version guidance.
    let bad_req = map_camera_diag_reply(Ok(Response::Error("bad request".into())));
    assert_eq!(
        bad_req.unwrap_err(),
        "Camera diagnostics requires a newer irlumed."
    );

    // 2. CameraDiagSheet falls back to scrollable stacked layout when long wrapped
    //    evidence lines would clip side-by-side at 66-76 content cols.
    let mut app = test_app();
    let long_ev = CameraStreamRateEvidence {
        role: "rgb".into(),
        requested_num: 30,
        requested_den: 1,
        accepted_num: 30,
        accepted_den: 1,
        floor_num: 15,
        floor_den: 1,
        tolerance_percent: 98,
        window_count: 30,
        window_span_us: 1_000_000,
        delivered_num: 30,
        delivered_den: 1,
        meets_floor: true,
        sequence_gap: 0,
        cumulative_drops: 0,
        clock: "CLOCK_MONOTONIC_RAW".into(),
        source: "v4l2-kernel-driver-timestamps".into(),
        latest_timestamp_us: 1_000_000,
        stream_epoch: 1,
        fourcc: Some("YUYV".into()),
        width: Some(1280),
        height: Some(720),
        parked_startup_buffers: None,
        startup_ms: Some(140),
        ae_warmup_frames: Some(5),
        ae_warmup_ms: Some(160),
    };
    let mut ir_ev = long_ev.clone();
    ir_ev.role = "ir".into();
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(long_ev),
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(ir_ev),
            rgb_controls: None,
        },
        skew_us: Some(1200),
        capture_strategy: "concurrent".into(),
        illumination: None,
        comparisons: Vec::new(),
    }));
    // Render at 80x24 where side-by-side wrapping would overflow, then scroll down
    // and verify the stacked fallback exposes `clock` / `source` without clipping.
    let _ = draw_text_at(&app, 80, 24);
    let max_s = app.camera_diag_sheet.as_ref().unwrap().max_scroll.get();
    assert!(
        max_s > 0,
        "overflowing side-by-side evidence must fall back to scrollable stacked view"
    );
    app.camera_diag_sheet.as_mut().unwrap().scroll = max_s;
    let scrolled_cam = draw_text_at(&app, 80, 24);
    assert!(
        scrolled_cam.contains("v4l2-kernel-driver-timestamps")
            || scrolled_cam.contains("Pre-tuning RGB controls"),
        "{scrolled_cam}"
    );
    app.camera_diag_sheet = None;

    // 3. DoctorSheet retains non-check `dout!` warning advisories without stdout writes
    //    and extracts `fix:` remediation commands safely.
    let mut report = DoctorReport::new_collecting_notes();
    report.check("fingerprint-reader", DoctorState::Pass);
    crate::dout!(
        report,
        "  ⚠ the reader is held by a stale fprintd claim (finger prompts will not appear); fix: sudo systemctl restart fprintd"
    );
    crate::dout!(
        report,
        "  [doctor] informational non-warning status line"
    );
    let (checks, notes) = report.into_checks_and_notes();
    let merged = rows_from_report(checks, notes);
    let advisory = merged
        .iter()
        .find(|r| r.id == "diagnostic-advisory")
        .expect("non-check dout! warning must be retained for DoctorSheet");
    assert_eq!(advisory.state, DoctorState::Warn);
    assert_eq!(
        advisory.fix_command.as_deref(),
        Some("sudo systemctl restart fprintd")
    );

    // 4. Dismissing loading DoctorSheet keeps receiver in doctor_sheet_bg and re-opening
    //    reattaches instead of spawning overlapping doctor sweeps.
    let (tx_doc, rx_doc) = mpsc::channel();
    app.doctor_sheet = Some(DoctorSheet::from_in_flight(app.user.clone(), rx_doc));
    app.on_key(KeyCode::Esc);
    assert!(app.doctor_sheet.is_none());
    assert!(app.doctor_sheet_bg.is_some());
    app.open_doctor_sheet();
    assert!(
        app.doctor_sheet_bg.is_none(),
        "re-opening DoctorSheet for same user must reattach doctor_sheet_bg"
    );
    assert!(app.doctor_sheet.as_ref().unwrap().loading);
    tx_doc
        .send(vec![DoctorCheckRow::from_report_check(DoctorCheck {
            id: "tpm-lockout",
            state: DoctorState::Warn,
            detail: Some(
                "Line one of a very long TPM diagnosis. ".repeat(14)
                    + "TAIL_MARKER_REACHABLE `sudo irlume doctor`",
            ),
            reason: None,
        })])
        .unwrap();
    app.poll();
    assert!(!app.doctor_sheet.as_ref().unwrap().loading);

    // 5. DoctorSheet detail pane scrolls via Alt+Down / PgDn / mouse wheel and resets on selection change.
    app.on_key(KeyCode::Enter); // expand
    let before = draw_text_at(&app, 80, 24);
    assert!(before.contains("more (Alt+↑↓)"), "{before}");
    let dmax = app.doctor_sheet.as_ref().unwrap().detail_max_scroll.get();
    assert!(dmax > 0);
    app.on_key_event(KeyCode::Down, KeyModifiers::ALT);
    assert_eq!(app.doctor_sheet.as_ref().unwrap().detail_scroll, 1);
    app.on_key(KeyCode::PageDown);
    assert!(app.doctor_sheet.as_ref().unwrap().detail_scroll > 1);
    app.doctor_sheet.as_mut().unwrap().detail_scroll = dmax;
    let scrolled_detail = draw_text_at(&app, 80, 24);
    assert!(
        scrolled_detail.contains("TAIL_MARKER_REACHABLE")
            || scrolled_detail.contains("sudo irlume doctor"),
        "{scrolled_detail}"
    );
    app.doctor_sheet = None;

    // 6. SupportReportSheet preview comes strictly from committed text (zero TOCTOU reopen),
    //    surfaces `after_support_report(who)` notice, guards unfinished `support_report_bg`,
    //    and prompts on `q` while writing.
    let preview = preview_lines_from_text("line A\nline B\x1b[31m!\n");
    assert_eq!(preview.len(), 2);
    assert_eq!(preview[0], "line A");
    assert!(!preview[1].contains('\x1b') && preview[1].contains("line B"));
    let after_root = crate::where_to_report::after_support_report(ReportRun::Root {
        other_accounts: OtherAccounts::Authentications,
        probe: false,
    });
    app.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
        display_path: "~/root-report.txt".into(),
        copy_path: Some("/root/root-report.txt".into()),
        notice: "saved".into(),
        after_report: after_root,
        durability_warning: None,
        preview_lines: vec!["COMMITTED_PREVIEW_LINE".into()],
    }));
    let sr_view = draw_text_at(&app, 96, 28);
    assert!(
        sr_view.contains("This report was made as root"),
        "after_support_report account-scope notice must render inside sheet:\n{sr_view}"
    );
    app.support_report_sheet = None;

    let (tx_sr, rx_sr) = mpsc::channel();
    app.support_report_sheet = Some(SupportReportSheet::from_in_flight(rx_sr, app.now()));
    // Pressing 'q' while generating asks explicitly before quitting.
    app.on_key(KeyCode::Char('q'));
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
    assert!(app
        .confirm
        .as_ref()
        .unwrap()
        .0
        .contains("support report is still being written"));
    app.confirm = None;
    // Esc detaches into support_report_bg; pressing 'q' still asks explicitly;
    // starting SupportReportSheet again reattaches instead of overwriting!
    app.on_key(KeyCode::Esc);
    assert!(app.support_report_bg.is_some());
    app.on_key(KeyCode::Char('q'));
    assert!(matches!(app.confirm, Some((_, _, ConfirmAct::Quit))));
    app.confirm = None;
    app.start_support_report_sheet();
    assert!(
        app.support_report_bg.is_none() && app.support_report_sheet.is_some(),
        "re-invoking support report while background job runs must reattach instead of dropping it"
    );
    drop(tx_sr);
    app.poll();
    app.support_report_sheet = None;

    // 7. Global `q` quit works across ALL 5 finished sheets, while `/` filter in LogsDrawer
    //    still accepts literal 'q' as text input.
    type FinishedSheetSetup = fn(&mut App);
    let finished_sheets: [(&str, FinishedSheetSetup); 5] = [
        ("DoctorSheet", |a| {
            a.doctor_sheet = Some(DoctorSheet::from_checks("alice", Vec::new()));
        }),
        ("CameraDiagSheet", |a| {
            a.camera_diag_sheet = Some(CameraDiagSheet::from_report(CameraDiagnosticsReport {
                rgb: CameraRoleDiagnostic {
                    known: false,
                    state: "missing".into(),
                    evidence: None,
                    rgb_controls: None,
                },
                ir: CameraRoleDiagnostic {
                    known: false,
                    state: "missing".into(),
                    evidence: None,
                    rgb_controls: None,
                },
                skew_us: None,
                capture_strategy: "none".into(),
                illumination: None,
                comparisons: Vec::new(),
            }));
        }),
        ("SupportReportSheet", |a| {
            a.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
                display_path: "~/r.txt".into(),
                copy_path: Some("/home/alice/r.txt".into()),
                notice: "saved".into(),
                after_report: String::new(),
                durability_warning: None,
                preview_lines: vec!["ok".into()],
            }));
        }),
        ("LogsDrawer", |a| {
            a.logs_drawer = Some(LogsDrawer::from_entries(&["irlumed: INFO ok"], None));
        }),
        ("AuthTestSheet", |a| {
            a.auth_test_sheet = Some(AuthTestSheet::from_state(
                "alice",
                AuthTestState::Done(AuthTestOutcome {
                    verdict: AuthTestVerdict::Recognized,
                    tier: None,
                    reason: "ok".into(),
                    elapsed_ms: 100,
                }),
            ));
        }),
    ];
    for (name, setup) in finished_sheets {
        let mut qa = test_app();
        setup(&mut qa);
        qa.on_key(KeyCode::Char('q'));
        assert!(qa.quit, "global 'q' must quit from finished {name}");
    }
    // Literal 'q' inside LogsDrawer `/` filter types 'q' instead of quitting.
    let mut lf = test_app();
    lf.logs_drawer = Some(LogsDrawer::from_entries(&["irlumed: INFO queue"], None));
    lf.on_key(KeyCode::Char('/'));
    lf.on_key(KeyCode::Char('q'));
    assert!(!lf.quit);
    assert_eq!(lf.logs_drawer.as_ref().unwrap().filter_query, "q");
}

#[test]
fn wave3_pr1693_r2_pam_plan_fp_reader_probe_and_cached_nixos() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_PAM;
    app.is_nixos = false;
    let now = app.now();
    app.daemon_up = true;
    app.health = Some(HealthInfo {
        tier: "none".into(),
        rgb_dev: None,
        ir_dev: None,
        mesh: false,
        adapter: false,
        rgb_pad: None,
        ir_pad: None,
        version: "test".into(),
        apparmor: None,
        split_trust: None,
        model_cache: None,
        debug_logging_active: Some(false),
    });
    app.mark_fixture_observations_fresh(now);
    assert!(app.pam_plan_observations_usable());

    // 1. When fprintd probe times out (`fp_present: None`), Source::Machine stays
    //    usable while Source::FingerprintReader becomes unusable: PAM plan must NOT run.
    let timed_out_probes = Probes {
        fp_present: None,
        fp: FpInfo {
            available: false,
            method: "auto".into(),
            ..FpInfo::default()
        },
        ..Probes::default()
    };
    let (tx_to, rx_to) = mpsc::channel();
    app.freshness.cycle_mut(Worker::Machine).begin();
    app.probes_load = Some(rx_to);
    tx_to.send(timed_out_probes).unwrap();
    app.poll();
    assert!(app.source_usable(Source::Machine));
    assert!(!app.source_usable(Source::FingerprintReader));
    assert!(!app.fp_known);
    assert!(
        !app.pam_plan_observations_usable(),
        "timed-out fingerprint reader probe must block definite PAM plan preview"
    );
    app.refresh_pam_plan();
    assert!(app.pam_plan_load.is_none());

    // 2. When a fresh fingerprint reader probe lands (`fp_present: Some(true)`),
    //    Source::FingerprintReader becomes usable again and PAM plan dispatches.
    let ok_probes = Probes {
        fp_present: Some(true),
        fp: FpInfo {
            available: true,
            method: "fingerprint".into(),
            ..FpInfo::default()
        },
        ..Probes::default()
    };
    let (tx_ok, rx_ok) = mpsc::channel();
    app.freshness.cycle_mut(Worker::Machine).begin();
    app.probes_load = Some(rx_ok);
    tx_ok.send(ok_probes).unwrap();
    app.poll();
    assert!(app.source_usable(Source::FingerprintReader));
    assert!(app.fp_known);
    assert!(app.pam_plan_observations_usable());
    app.refresh_pam_plan();
    assert!(app.pam_plan_load.is_some());
    drain_loads(&mut app);

    // 3. Cached `app.is_nixos` flag controls NixOS exception without reading
    //    `/etc/os-release` during render.
    let mut nix_app = test_app();
    nix_app.daemon_up = false;
    nix_app.health = None;
    nix_app.is_nixos = false;
    assert!(!nix_app.pam_plan_observations_usable());
    nix_app.is_nixos = true;
    assert!(nix_app.pam_plan_observations_usable());
}

#[test]
fn wave3_pr1693_r2_inspector_geometry_cleared_on_shrink_to_narrow() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.probes_landed = true;
    app.repair = (0..18)
        .map(|i| Check {
            label: format!("Check {i}"),
            sev: if i == 0 { Sev::Fail } else { Sev::Ok },
            detail: if i == 0 {
                "Long diagnostic detail text ".repeat(14)
            } else {
                format!("Check {i} detail ok")
            },
            fix: Fix::None,
        })
        .collect();
    app.repair_sel = 0;

    // 1. Wide render (120x24): Diagnostics splits with overflowing InspectorPane.
    let wide = Rect::new(0, 0, 120, 24);
    let mut term_wide = Terminal::new(TestBackend::new(wide.width, wide.height)).unwrap();
    term_wide.draw(|f| app.draw(f)).unwrap();
    let (insp_sc, former_bounds, _, insp_max) = app.inspector_view.get();
    assert_eq!(insp_sc, SC_REPAIR);
    assert!(insp_max > 0, "inspector must overflow at 120x24");
    assert!(former_bounds.width > 0 && former_bounds.height > 0);

    // 2. Shrink terminal to 110x24 (below wide Diagnostics split threshold):
    //    Inspector is not rendered, so inspector_view geometry MUST be cleared.
    let narrow = Rect::new(0, 0, 110, 24);
    let mut term_narrow = Terminal::new(TestBackend::new(narrow.width, narrow.height)).unwrap();
    term_narrow.draw(|f| app.draw(f)).unwrap();
    let (cleared_sc, cleared_rect, _, cleared_max) = app.inspector_view.get();
    assert_eq!(cleared_sc, usize::MAX);
    assert_eq!(cleared_rect, Rect::default());
    assert_eq!(cleared_max, 0);

    // 3. Mouse wheel over coordinates that previously fell inside the Inspector
    //    must scroll the full-width Diagnostics page instead of being swallowed.
    let (page_sc, page_bounds, before_scroll, page_max) = app.page_view.get();
    assert_eq!(page_sc, SC_REPAIR);
    assert!(page_max > 0, "Diagnostics page must overflow at 110x24");
    assert_eq!(before_scroll, 0);
    let wheel_x = former_bounds
        .x
        .clamp(page_bounds.x, page_bounds.right().saturating_sub(1));
    let wheel_y = former_bounds
        .y
        .clamp(page_bounds.y, page_bounds.bottom().saturating_sub(1));
    app.on_scroll(wheel_x, wheel_y, narrow, 1);
    let (_, _, after_scroll, _) = app.page_view.get();
    assert!(
        after_scroll > before_scroll,
        "wheel over former inspector coords must scroll Diagnostics page (before={before_scroll}, after={after_scroll})"
    );
}

#[test]
fn wave3_pr1693_r2_auth_operational_causes_and_session_lock_exclusion() {
    use crate::machine::{SessionGuard, SessionRefusal};
    use irlume_common::{OutcomeCause, Response};
    use sheets::auth_test_sheet::{
        outcome_from_reply, outcome_from_session_refusal, AuthTestState, AuthTestVerdict,
    };

    // 1. Operational AuthResult causes map to Incomplete, Cancelled -> Cancelled,
    //    and assessment/policy causes -> Refused.
    let make_deny = |cause: Option<OutcomeCause>| Response::AuthResult {
        granted: false,
        score: 0.0,
        live: false,
        reason: String::new(),
        refused_by_policy: matches!(cause, Some(OutcomeCause::Policy)),
        declined_by_gesture: false,
        situation: String::new(),
        cause,
        tier: None,
    };
    for op_cause in [
        OutcomeCause::Configuration,
        OutcomeCause::DaemonStarting,
        OutcomeCause::CameraUnavailable,
        OutcomeCause::CameraInUse,
        OutcomeCause::SetupUnavailable,
        OutcomeCause::CaptureBlocked,
        OutcomeCause::StartupTimedOut,
        OutcomeCause::TimedOut,
        OutcomeCause::PrivacyShutter,
        OutcomeCause::LidClosed,
        OutcomeCause::NotEnrolledOnThisCamera,
        OutcomeCause::Other,
    ] {
        let out = outcome_from_reply(Ok(make_deny(Some(op_cause))), 250);
        assert_eq!(
            out.verdict,
            AuthTestVerdict::Incomplete,
            "{op_cause:?} must map to Incomplete, not Refused"
        );
    }
    for policy_cause in [
        OutcomeCause::Policy,
        OutcomeCause::MethodNotAvailable,
        OutcomeCause::RetryThrottled,
    ] {
        let out = outcome_from_reply(Ok(make_deny(Some(policy_cause))), 250);
        assert_eq!(
            out.verdict,
            AuthTestVerdict::PolicyRefused,
            "{policy_cause:?} must map to PolicyRefused, not Refused/Not recognized"
        );
    }
    assert_eq!(
        outcome_from_reply(Ok(make_deny(Some(OutcomeCause::Cancelled))), 100).verdict,
        AuthTestVerdict::Cancelled
    );
    for refused_cause in [
        Some(OutcomeCause::NoFace),
        Some(OutcomeCause::LivenessRefused),
        Some(OutcomeCause::BelowThreshold),
        Some(OutcomeCause::Unknown),
        None,
    ] {
        let out = outcome_from_reply(Ok(make_deny(refused_cause)), 250);
        assert_eq!(
            out.verdict,
            AuthTestVerdict::Refused,
            "{refused_cause:?} must stay Refused"
        );
    }

    // 2. SessionRefusal maps cleanly to Incomplete with actionable guidance.
    let busy = outcome_from_session_refusal(SessionRefusal::Busy);
    assert_eq!(busy.verdict, AuthTestVerdict::Incomplete);
    assert!(busy.reason.contains("already active"), "{}", busy.reason);
    let unavail = outcome_from_session_refusal(SessionRefusal::Unavailable);
    assert_eq!(unavail.verdict, AuthTestVerdict::Incomplete);
    assert!(unavail.reason.contains("session lock"), "{}", unavail.reason);

    // 3. Holding the real per-user SessionGuard in a private XDG_RUNTIME_DIR
    //    causes AuthTestSheet::spawn to return Incomplete (busy) and release on drop.
    let _sock = dead_socket();
    let old_xdg = std::env::var_os("XDG_RUNTIME_DIR");
    let dir = std::env::temp_dir().join(format!(
        "irlume-wave3-session-lock-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::env::set_var("XDG_RUNTIME_DIR", &dir);

    let guard = SessionGuard::acquire().expect("sandbox runtime dir acquires session lock");
    let mut sheet = AuthTestSheet::spawn("alice".into(), Instant::now());
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut finished = None;
    while finished.is_none() && Instant::now() < deadline {
        finished = sheet.poll();
        if finished.is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let outcome = finished.expect("busy AuthTestSheet must finish promptly");
    assert_eq!(outcome.verdict, AuthTestVerdict::Incomplete);
    assert!(
        outcome.reason.contains("already active"),
        "expected session-busy reason, got: {}",
        outcome.reason
    );
    assert!(matches!(sheet.state, AuthTestState::Done(_)));

    // Dropping the external guard frees the lock cleanly.
    drop(guard);
    assert!(
        SessionGuard::acquire().is_ok(),
        "session lock must be available again after holder drops"
    );

    match old_xdg {
        Some(v) => std::env::set_var("XDG_RUNTIME_DIR", v),
        None => std::env::remove_var("XDG_RUNTIME_DIR"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave3_pr1693_r2_logs_drawer_positional_match_redaction() {
    use sheets::logs_drawer::{redact_biometric_measurements, LogEntry};

    // Real emitted templates from crates/irlume-auth/src/lib.rs.
    let biometric_cases = [
        (
            "irlumed: match(rgb): best 0.812 vs thr 0.550 (8 scans, best profile 'alice')",
            &["0.812", "0.550"][..],
            &["8 scans", "best profile 'alice'"][..],
        ),
        (
            "irlumed: match(rgb): 0.812 >= thr 0.550 DEFERRED (sequential-schedule pair; IR-identity arms only, ADR-0014)",
            &["0.812", "0.550"][..],
            &["DEFERRED", "ADR-0014"][..],
        ),
        (
            "irlumed: match(ir-fallback): 0.741 vs thr 0.620 (adapter=true)",
            &["0.741", "0.620"][..],
            &["adapter=true"][..],
        ),
        (
            "irlumed: match(ir-centroid): 0.790 vs thr 0.600",
            &["0.790", "0.600"][..],
            &["match(ir-centroid):"][..],
        ),
        (
            "irlumed: match(ir/dark): best 0.784 vs thr 0.650 (6 scans, adapter=false, calib_centroid=Some(0.791))",
            &["0.784", "0.650", "0.791"][..],
            &["6 scans", "adapter=false"][..],
        ),
        (
            "irlumed: match(ir/dark centroid): 0.791 vs thr 0.610",
            &["0.791", "0.610"][..],
            &["match(ir/dark centroid):"][..],
        ),
        (
            "irlumed: gate(per-user IR center/edge floor): live 1.18 vs floor 1.35",
            &["1.18", "1.35"][..],
            &["gate(per-user IR center/edge floor):"][..],
        ),
        (
            "irlumed: face auth 'alice': granted=true live=true score=0.842 (match: alice (ir-fallback, dim light; rgb 0.42<0.55))",
            &["0.842", "0.42", "0.55"][..],
            &["granted=true", "live=true"][..],
        ),
        (
            "irlumed: pad-ir: dark path p_fake 0.721 >= 0.50; denying",
            &["0.721", "0.50"][..],
            &["denying"][..],
        ),
    ];

    for (raw, forbidden, preserved) in biometric_cases {
        let entry = LogEntry::parse(raw);
        assert!(
            entry.text.contains("[redacted]"),
            "expected [redacted] in {:?}",
            entry.text
        );
        for leak in forbidden {
            assert!(
                !entry.text.contains(leak),
                "biometric value {leak:?} survived in {:?}",
                entry.text
            );
        }
        for keep in preserved {
            assert!(
                entry.text.contains(keep),
                "non-biometric token {keep:?} was clobbered in {:?}",
                entry.text
            );
        }
    }

    // Ordinary timing and frame-rate diagnostics stay intact.
    let timing = "irlumed: verify 'alice' total 450ms; delivered 30.0 fps (12ms startup, floor 15.0 fps)";
    assert_eq!(redact_biometric_measurements(timing), timing);
}

#[test]
fn wave3_pr1693_r2_support_report_wrapped_header_and_non_utf8_copy_disabled() {
    use sheets::support_report_sheet::{exact_copyable_path, SupportReportOutcome};
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

    // 1. At 80x24 with a 74-char saved path AND durability warning, wrapped header
    //    measurement ensures BOTH full path tail and durability warning stay visible
    //    while preview remains scrollable.
    let mut app = test_app();
    let long_path = "~/very-long-workspace-subdir/nested-reports/irlume-support-20261226-123456-TAIL99.txt";
    let preview_lines: Vec<String> = (1..=30)
        .map(|i| format!("report preview line {i:02}"))
        .collect();
    app.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
        display_path: long_path.into(),
        copy_path: Some(format!("/home/alice/{}", &long_path[2..])),
        notice: "saved".into(),
        after_report: String::new(),
        durability_warning: Some("parent directory fsync unsupported on tmpfs".into()),
        preview_lines,
    }));
    let view_80 = draw_text_at(&app, 80, 24);
    assert!(
        view_80.contains("TAIL99.txt"),
        "wrapped long Saved path must not be clipped at 80x24:\n{view_80}"
    );
    assert!(
        view_80.contains("Durability warning:") && view_80.contains("tmpfs"),
        "durability warning must remain visible below wrapped Saved path at 80x24:\n{view_80}"
    );
    assert!(
        app.support_report_sheet.as_ref().unwrap().max_scroll.get() > 0,
        "preview body must remain scrollable at 80x24"
    );

    // 2. Non-UTF-8 Unix path returns None from exact_copyable_path, disables [y]
    //    Copy path in footer, and never emits lossy OSC 52 bytes.
    let raw_non_utf8 = OsString::from_vec(b"/tmp/irlume-\xff-support.txt".to_vec());
    let non_utf8_path = std::path::PathBuf::from(raw_non_utf8);
    assert_eq!(exact_copyable_path(&non_utf8_path), None);
    assert_eq!(
        exact_copyable_path(std::path::Path::new("/tmp/ok-report.txt")).as_deref(),
        Some("/tmp/ok-report.txt")
    );

    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old_term = std::env::var_os("TERM");
    let old_tmux = std::env::var_os("TMUX");
    let old_sty = std::env::var_os("STY");
    std::env::set_var("TERM", "xterm-256color");
    std::env::remove_var("TMUX");
    std::env::remove_var("STY");

    app.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
        display_path: "/tmp/irlume-\u{FFFD}-support.txt".into(),
        copy_path: exact_copyable_path(&non_utf8_path),
        notice: "saved".into(),
        after_report: String::new(),
        durability_warning: None,
        preview_lines: vec!["ok".into()],
    }));
    let non_utf8_view = draw_text_at(&app, 90, 26);
    assert!(
        non_utf8_view.contains("Copy path unavailable (non-UTF-8)"),
        "{non_utf8_view}"
    );
    assert!(
        !non_utf8_view.contains("[y] Copy path"),
        "non-UTF-8 path must not show active Copy path button:\n{non_utf8_view}"
    );
    assert!(
        target_rect(&app, |c| matches!(c, Click::SupportReportCopyPath)).is_none(),
        "non-UTF-8 path must not register clickable SupportReportCopyPath target"
    );
    app.clipboard_output.clear();
    app.on_key(KeyCode::Char('y'));
    assert!(
        app.clipboard_output.is_empty(),
        "pressing 'y' on non-UTF-8 path must emit zero OSC 52 bytes"
    );

    match old_term {
        Some(v) => std::env::set_var("TERM", v),
        None => std::env::remove_var("TERM"),
    }
    if let Some(v) = old_tmux {
        std::env::set_var("TMUX", v);
    }
    if let Some(v) = old_sty {
        std::env::set_var("STY", v);
    }
}

#[test]
fn wave3_pr1693_r3_camera_diag_does_not_overclaim_qualification() {
    use irlume_common::{
        CameraDiagnosticsReport, CameraRoleDiagnostic, CameraStreamRateEvidence,
    };

    let make_ev = |role: &str, meets_floor: bool| CameraStreamRateEvidence {
        role: role.into(),
        requested_num: 1,
        requested_den: 30,
        accepted_num: 1,
        accepted_den: 30,
        floor_num: 15,
        floor_den: 1,
        tolerance_percent: 98,
        window_count: 10,
        window_span_us: 333_000,
        delivered_num: if meets_floor { 30 } else { 10 },
        delivered_den: 1,
        meets_floor,
        sequence_gap: 0,
        cumulative_drops: 0,
        clock: "monotonic".into(),
        source: "end_of_frame".into(),
        latest_timestamp_us: 1_000_000,
        stream_epoch: 1,
        fourcc: Some("YUYV".into()),
        width: Some(640),
        height: Some(480),
        parked_startup_buffers: None,
        startup_ms: Some(90),
        ae_warmup_frames: None,
        ae_warmup_ms: None,
    };

    let mut app = test_app();
    app.screen = SC_CAMERAS;

    // 1. Paired RGB+IR rate pass must report rate-floor pass and never claim QUALIFIED.
    let paired = CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(make_ev("rgb", true)),
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(make_ev("ir", true)),
            rgb_controls: None,
        },
        skew_us: Some(4_500),
        capture_strategy: "concurrent".into(),
        illumination: None,
        comparisons: Vec::new(),
    };
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(paired));
    let paired_80 = draw_text_at(&app, 80, 24);
    assert!(paired_80.contains("RATE FLOOR PASSED"), "{paired_80}");
    assert!(
        !paired_80.to_ascii_uppercase().contains("QUALIFIED"),
        "rate diagnostics must never claim capture qualification:\n{paired_80}"
    );

    // 2. RGB-only run (ir.known = false) must also say RATE FLOOR PASSED and never QUALIFIED.
    let rgb_only = CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(make_ev("rgb", true)),
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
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
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(rgb_only));
    let rgb_only_view = draw_text_at(&app, 100, 28);
    assert!(
        rgb_only_view.contains("RATE FLOOR PASSED"),
        "{rgb_only_view}"
    );
    assert!(
        !rgb_only_view.to_ascii_uppercase().contains("QUALIFIED"),
        "RGB-only rate diagnostics must never claim capture qualification:\n{rgb_only_view}"
    );

    // 3. Defense-in-depth: if `meets_floor` is false even with state "measured", do not pass.
    let mismatched = CameraDiagnosticsReport {
        rgb: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(make_ev("rgb", false)),
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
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
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(mismatched));
    let fail_view = draw_text_at(&app, 100, 28);
    assert!(
        !fail_view.contains("RATE FLOOR PASSED"),
        "unmet floor must not show RATE FLOOR PASSED:\n{fail_view}"
    );
    assert!(
        !fail_view.contains("PASS (meets floor)"),
        "unmet floor must not show PASS (meets floor) on the role line:\n{fail_view}"
    );
    assert!(
        fail_view.contains("FAIL (under floor)"),
        "unmet floor must show FAIL (under floor) on the role line:\n{fail_view}"
    );
}

#[test]
fn wave3_pr1693_r3_doctor_sheet_preserves_glyphless_explanations() {
    use crate::doctor_report::{Report as DoctorReport, State as DoctorState};
    use sheets::doctor_sheet::rows_from_report;

    let mut report = DoctorReport::new_collecting_notes();

    // Pass/Info checks with glyphless notes must not become noisy warnings.
    crate::dout!(report, "[doctor] Secure Boot: enabled ✓");
    report.check("secure-boot", DoctorState::Pass);
    report.check("ort-dylib-path", DoctorState::Info);
    crate::dout!(report, "[doctor] ORT_DYLIB_PATH: (unset)");

    // Boundary 1: fingerprint-reader (Pass) + standalone fprintd advisory + pam-faillock (Warn pre-note using ⠿).
    crate::dout!(report, "[doctor] fingerprint reader: present ✓");
    report.check("fingerprint-reader", DoctorState::Pass);
    crate::dout!(
        report,
        "  ⚠ the reader is held by a stale fprintd claim (finger prompts will not appear); fix: sudo systemctl restart fprintd"
    );
    crate::dout!(
        report,
        "  ⠿ pam_faillock (alice): 3 recent failed login(s) recorded. Clear it: faillock --user alice --reset"
    );
    report.check("pam-faillock", DoctorState::Warn);

    // Paired pre-note shared by templates (structured Pass) and recovery-passphrase (detail-less Warn).
    crate::dout!(
        report,
        "[doctor] templates (alice): ENCRYPTED ✓ · recovery passphrase not set (run `irlume recovery setup`)"
    );
    report.check_detail(
        "templates",
        DoctorState::Pass,
        "template key observation complete",
    );
    report.check("recovery-passphrase", DoctorState::Warn);

    // Boundary 2: polkit-helper-sandbox (Pass) + standalone glyphless Bitwarden Fix note + keyring-secrets (Unknown).
    crate::dout!(report, "[doctor] polkit helper sandbox: OK ✓");
    report.check("polkit-helper-sandbox", DoctorState::Pass);
    crate::dout!(
        report,
        "[doctor] Bitwarden is installed but its polkit action is not; its biometric unlock\n     falls back to the password. Fix: sudo irlume bitwarden setup --apply"
    );
    report.check("keyring-secrets", DoctorState::Unknown);

    // Pre-notes for camera-groups (Warn): skip healthy group, retain stale group.
    crate::dout!(report, "[doctor] camera group usb-1 is healthy");
    crate::dout!(
        report,
        "[doctor] camera group usb-2: stale (primary changed; re-add the camera)"
    );
    report.check("camera-groups", DoctorState::Warn);

    // Real ir-calibration Warn (detail: None) followed by its exact glyphless dout! note.
    report.check("ir-calibration", DoctorState::Warn);
    crate::dout!(
        report,
        "[doctor] alice's face enrollment predates the per-user IR center/edge floor\n     \
         (an anti-print check that new IR enrollments fit automatically).\n     \
         Re-enroll to activate it: the TUI Profiles tab, or `sudo irlume enroll`."
    );

    // Boundary 3: pam-regeneration-guard (Warn post-note) + install-hygiene (Warn pre-notes).
    report.check("pam-regeneration-guard", DoctorState::Warn);
    crate::dout!(
        report,
        "[doctor] ⚠ authselect manages this host's PAM stacks, but the irlume-reconcile.path\n     \
         self-heal watcher is not active; a future regeneration could silently drop\n     \
         face login. Enable it: sudo systemctl enable --now irlume-reconcile.path"
    );
    crate::dout!(
        report,
        "[doctor] ⚠ stray file(s) next to the managed irlume files (likely backups):"
    );
    crate::dout!(report, "       /usr/bin/irlume.bak");
    report.check("install-hygiene", DoctorState::Warn);

    let (checks, notes) = report.into_checks_and_notes();
    let rows = rows_from_report(checks, notes);

    // 1. ir-calibration keeps its full glyphless explanation and extracts `sudo irlume enroll`.
    let ir_cal = rows
        .iter()
        .find(|r| r.id == "ir-calibration")
        .expect("ir-calibration row present");
    let ir_detail = ir_cal
        .detail
        .as_deref()
        .expect("ir-calibration must retain glyphless explanation");
    assert!(
        ir_detail.contains("predates the per-user IR center/edge floor")
            && ir_detail.contains("sudo irlume enroll"),
        "{ir_detail}"
    );
    assert_eq!(ir_cal.fix_command.as_deref(), Some("sudo irlume enroll"));

    // 2. pam-faillock gets its own ⠿ explanation and exact reset command, while stale fprintd stays advisory.
    let faillock = rows
        .iter()
        .find(|r| r.id == "pam-faillock")
        .expect("pam-faillock row present");
    assert!(
        faillock
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("3 recent failed login(s)")),
        "{:?}",
        faillock.detail
    );
    assert_eq!(
        faillock.fix_command.as_deref(),
        Some("faillock --user alice --reset")
    );

    // 3. recovery-passphrase gets its shared pre-note and extracts `irlume recovery setup`.
    let rec = rows
        .iter()
        .find(|r| r.id == "recovery-passphrase")
        .expect("recovery-passphrase row present");
    assert!(
        rec.detail
            .as_deref()
            .is_some_and(|d| d.contains("recovery passphrase not set")),
        "{:?}",
        rec.detail
    );
    assert_eq!(rec.fix_command.as_deref(), Some("irlume recovery setup"));

    // 4. camera-groups skips healthy note and keeps stale group reason.
    let cg = rows
        .iter()
        .find(|r| r.id == "camera-groups")
        .expect("camera-groups row present");
    let cg_detail = cg.detail.as_deref().expect("camera-groups detail");
    assert!(cg_detail.contains("usb-2: stale"), "{cg_detail}");
    assert!(!cg_detail.contains("usb-1 is healthy"), "{cg_detail}");

    // 5. pam-regeneration-guard and install-hygiene do not cross-contaminate across shared boundary.
    let guard = rows
        .iter()
        .find(|r| r.id == "pam-regeneration-guard")
        .expect("pam-regeneration-guard row");
    assert!(
        guard
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("irlume-reconcile.path") && !d.contains("stray")),
        "{:?}",
        guard.detail
    );
    assert_eq!(
        guard.fix_command.as_deref(),
        Some("sudo systemctl enable --now irlume-reconcile.path")
    );
    let hygiene = rows
        .iter()
        .find(|r| r.id == "install-hygiene")
        .expect("install-hygiene row");
    assert!(
        hygiene
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("stray file") && d.contains("/usr/bin/irlume.bak")),
        "{:?}",
        hygiene.detail
    );

    // 6. keyring-secrets (Unknown, note-less) must NOT steal the Bitwarden advisory.
    let ks = rows
        .iter()
        .find(|r| r.id == "keyring-secrets")
        .expect("keyring-secrets row");
    assert_eq!(ks.detail, None);

    // 7. Only the two genuine standalone advisories (stale fprintd + Bitwarden Fix) become advisory rows.
    let advisories: Vec<&sheets::doctor_sheet::DoctorCheckRow> = rows
        .iter()
        .filter(|r| r.id == "diagnostic-advisory")
        .collect();
    assert_eq!(advisories.len(), 2, "{advisories:?}");
    assert!(advisories
        .iter()
        .any(|a| a.fix_command.as_deref() == Some("sudo systemctl restart fprintd")));
    assert!(advisories
        .iter()
        .any(|a| a.fix_command.as_deref() == Some("sudo irlume bitwarden setup --apply")));

    // 8. Rendering DoctorSheet on the ir-calibration row shows the explanation and exact fix.
    let mut app = test_app();
    let ir_idx = rows
        .iter()
        .position(|r| r.id == "ir-calibration")
        .expect("ir-calibration index");
    let mut sheet = DoctorSheet::from_checks("alice", rows);
    sheet.selected = ir_idx;
    sheet.expanded = true;
    app.doctor_sheet = Some(sheet);
    let view = draw_text_at(&app, 100, 28);
    assert!(
        view.contains("predates the per-user IR center/edge floor"),
        "{view}"
    );
    assert!(view.contains("Fix: sudo irlume enroll"), "{view}");
    assert!(!view.contains("No additional details reported"), "{view}");

    // 9. Multi-overlay `install-hygiene` stops `extract_fix_command` cleanly at
    //    the `" · "` note delimiter and rejects shell metacharacters like `(` / `"` / `\`.
    let mut overlay_report = DoctorReport::new_collecting_notes();
    crate::dout!(
        overlay_report,
        "[doctor] ⚠ /usr/bin/irlume differs from the packaged file: a hand-installed build is\n     \
         overlaying the package, and the next package update will silently replace it.\n     \
         Restore the packaged build with: sudo dnf reinstall irlume"
    );
    crate::dout!(
        overlay_report,
        "[doctor] ⚠ /usr/bin/irlumed differs from the packaged file: a hand-installed build is\n     \
         overlaying the package, and the next package update will silently replace it.\n     \
         Restore the packaged build with: sudo dnf reinstall irlume"
    );
    overlay_report.check("install-hygiene", DoctorState::Warn);
    let (ov_checks, ov_notes) = overlay_report.into_checks_and_notes();
    let ov_rows = rows_from_report(ov_checks, ov_notes);
    let ov_hygiene = ov_rows
        .iter()
        .find(|r| r.id == "install-hygiene")
        .expect("multi-overlay install-hygiene row");
    assert_eq!(
        ov_hygiene.fix_command.as_deref(),
        Some("sudo dnf reinstall irlume")
    );
    assert_eq!(
        sheets::doctor_sheet::extract_fix_command(
            "install-hygiene",
            Some("Fix: sudo irlume doctor (injected)"),
            DoctorState::Warn,
        ),
        Some("irlume doctor".into()),
        "parentheses in candidate fix command must be rejected by is_safe_cli_fix"
    );
    assert_eq!(
        sheets::doctor_sheet::extract_fix_command(
            "install-hygiene",
            Some("Fix: sudo irlume \"doctor\""),
            DoctorState::Warn,
        ),
        Some("irlume doctor".into()),
        "quotes in candidate fix command must be rejected by is_safe_cli_fix"
    );
}

#[test]
fn wave3_passive_doctor_emits_usb_streaming_mipi_entries_and_uses_daemon_health_rgb_dev() {
    use crate::doctor_report::{Report as DoctorReport, State as DoctorState};
    use irlume_camera::census::{CensusClass, CensusEntry, CensusVerdict};
    use sheets::doctor_sheet::rows_from_report;

    let _sock = dead_socket();

    // 1. Daemon Health.rgb_dev is read passively without opening `/dev/video*`.
    let sock_path = std::env::temp_dir().join(format!(
        "irlume-passive-doctor-health-{}.sock",
        std::process::id()
    ));
    let handle = serve_one(
        &sock_path,
        |req| matches!(req, Request::Health),
        Response::Health {
            tier: "secure".into(),
            rgb_dev: Some("/dev/video42".into()),
            ir_dev: Some("/dev/video44".into()),
            mesh: true,
            adapter: false,
            rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
            ir_pad: Some(irlume_common::PadModelStatus::Loaded),
            version: env!("CARGO_PKG_VERSION").into(),
            apparmor: None,
            split_trust: Some(false),
            model_cache: None,
            capture_blocked: Some(false),
            debug_logging_active: None,
        },
        Duration::ZERO,
    );
    let pair = crate::doctor::passive_daemon_rgb_pair();
    let seen_req = handle.join().unwrap();
    assert!(matches!(seen_req, Request::Health));
    assert_eq!(
        pair,
        Some(("/dev/video42".to_string(), "/dev/video44".to_string())),
        "passive doctor must read Health.rgb_dev/ir_dev from running daemon"
    );

    // 2. Passive MIPI/ISP census entries and always-on `rgb-usb-streaming` +
    //    `camera-profiles` checks are emitted without opening any video node.
    let mipi_entries = vec![CensusEntry {
        node: None,
        class: CensusClass::MipiIpu { generation: "IPU6" },
        verdict: CensusVerdict::Unsupported("MIPI pipeline; use a UVC camera"),
        privacy_engaged: None,
        evidence: vec!["PCI driver intel-ipu6".into()],
    }];
    let mut report = DoctorReport::new_collecting_notes();
    crate::doctor::report_passive_tui_camera_checks(&mut report, &mipi_entries, pair.as_ref());
    let (checks, notes) = report.into_checks_and_notes();

    let cam_nodes = checks
        .iter()
        .find(|c| c.id == "camera-nodes")
        .expect("camera-nodes check");
    assert_eq!(cam_nodes.state, DoctorState::Info);
    let cam_detail = cam_nodes.detail.as_deref().unwrap_or("");
    assert!(
        cam_detail.contains("IPU6") && cam_detail.contains("PCI driver intel-ipu6"),
        "passive MIPI/ISP census entry must appear in camera-nodes detail: {cam_detail:?}"
    );
    assert!(
        notes.iter().any(|n| n.text.contains("IPU6")),
        "passive MIPI/ISP census entry must also be recorded in doctor notes"
    );

    let usb_stream = checks
        .iter()
        .find(|c| c.id == "rgb-usb-streaming")
        .expect("always-on rgb-usb-streaming check");
    assert_eq!(usb_stream.state, DoctorState::Info);

    assert!(
        checks.iter().any(|c| c.id == "camera-profiles"),
        "camera-profiles check must be emitted"
    );

    let rows = rows_from_report(checks, notes);
    let cam_row = rows
        .iter()
        .find(|r| r.id == "camera-nodes")
        .expect("DoctorSheet camera-nodes row");
    assert!(
        cam_row
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("IPU6")),
        "DoctorSheet must preserve passive MIPI/ISP advisory on camera-nodes row: {:?}",
        cam_row.detail
    );
    assert!(
        rows.iter().any(|r| r.id == "rgb-usb-streaming"),
        "DoctorSheet must surface rgb-usb-streaming check"
    );
}

#[test]
fn wave3_passive_doctor_never_sends_capture_mode_status_or_camera_requests() {
    use crate::doctor_report::{Report as DoctorReport, State as DoctorState};
    use irlume_common::settings::{SettingsFileState, SettingsSnapshot, SETTINGS_SNAPSHOT_SCHEMA};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    let _sock = dead_socket();
    let sock_path = std::env::temp_dir().join(format!(
        "irlume-passive-doctor-no-cam-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::env::set_var("IRLUME_SOCKET", &sock_path);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let seen = Arc::new(std::sync::Mutex::new(Vec::<Request>::new()));
    let seen_srv = Arc::clone(&seen);
    let sock_clean = sock_path.clone();

    let server = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut line = String::new();
                    let read_ok = {
                        let mut reader = BufReader::new(&stream);
                        reader.read_line(&mut line).is_ok()
                    };
                    if !read_ok || line.trim().is_empty() {
                        continue;
                    }
                    let req: Request = match serde_json::from_str(&line) {
                        Ok(r) => r,
                        Err(_) => continue,
                    };
                    seen_srv.lock().unwrap().push(req.clone());
                    let resp = match req {
                        Request::Health => Response::Health {
                            tier: "secure".into(),
                            rgb_dev: Some("/dev/video42".into()),
                            ir_dev: Some("/dev/video44".into()),
                            mesh: true,
                            adapter: false,
                            rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
                            ir_pad: Some(irlume_common::PadModelStatus::Loaded),
                            version: env!("CARGO_PKG_VERSION").into(),
                            apparmor: None,
                            split_trust: Some(false),
                            model_cache: None,
                            capture_blocked: Some(false),
                            debug_logging_active: None,
                        },
                        Request::SettingsStatus => Response::SettingsStatus(SettingsSnapshot {
                            schema_version: SETTINGS_SNAPSHOT_SCHEMA,
                            file_state: SettingsFileState::Readable,
                            settings: Vec::new(),
                        }),
                        Request::ListProfiles { .. } => Response::Enrollment {
                            backend_generation: None,
                            profiles: vec![profile("Default", &["scan-1"])],
                            require_eyes_open: false,
                            closure_calibrated: false,
                            ir_ratio_calibrated: false,
                            camera_groups: Vec::new(),
                            camera_store_error: None,
                            primary_camera: None,
                        },
                        Request::CaptureModeStatus => Response::CaptureModeStatus {
                            mode: "concurrent".into(),
                            source: "default".into(),
                            qualification_state: "unqualified_no_authority".into(),
                            qualification_reason: None,
                            runtime_degradation: None,
                            rgb: "/dev/video42".into(),
                            ir: Some("/dev/video44".into()),
                            runtime_context: None,
                            qualification_context: None,
                        },
                        _ => Response::Error("not supported in test mock".into()),
                    };
                    let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
        drop(listener);
        let _ = std::fs::remove_file(&sock_clean);
    });

    // 1. Direct passive doctor sweep must never issue CaptureModeStatus or any
    //    Class::Camera / Class::Pam request, and must mark `capture-mode` as
    //    skipped in passive TUI view.
    let mut report = DoctorReport::new_collecting_notes();
    let _ = crate::doctor::doctor_run_passive_tui(
        &mut report,
        &["--user".to_string(), "alice".to_string()],
        true,
    );
    let (checks, _notes) = report.into_checks_and_notes();
    let cap_mode = checks
        .iter()
        .find(|c| c.id == "capture-mode")
        .expect("capture-mode check must be emitted");
    assert_eq!(
        cap_mode.state, DoctorState::Info,
        "passive capture-mode must be Info, got state={:?} detail={:?}",
        cap_mode.state, cap_mode.detail
    );
    assert_eq!(
        cap_mode.detail.as_deref(),
        Some(
            "skipped in passive TUI view (never opens camera devices); see Cameras or run `sudo irlume doctor`"
        ),
        "unexpected passive capture-mode detail: {:?}",
        cap_mode.detail
    );

    // 2. Opening DoctorSheet when local probe caps.ir_pair is false (e.g.
    //    non-UVC / capture-blocked host) but daemon-reported caps.ir_pair is
    //    true must still treat IR pair as present for `ir-calibration`.
    let mut app = test_app();
    app.user = "alice".into();
    app.caps = irlume_camera::Caps {
        rgb: true,
        ir_pair: false,
    };
    app.reported_caps = irlume_camera::Caps {
        rgb: true,
        ir_pair: true,
    };
    app.doctor_sheet_runner = None;
    app.open_doctor_sheet();
    let deadline = Instant::now() + Duration::from_secs(10);
    while app
        .doctor_sheet
        .as_ref()
        .is_some_and(|sheet| sheet.loading)
        && Instant::now() < deadline
    {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }

    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();

    let sheet = app.doctor_sheet.as_ref().expect("doctor sheet open");
    assert!(!sheet.loading, "doctor sheet should finish collecting");
    let ir_cal = sheet
        .checks
        .iter()
        .find(|row| row.id == "ir-calibration")
        .expect("ir-calibration row present");
    assert_eq!(
        ir_cal.state, DoctorState::Warn,
        "reported_caps.ir_pair=true must keep uncalibrated ir-calibration at Warn, got {ir_cal:?}"
    );

    let recorded = seen.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|r| matches!(r, Request::Health)),
        "expected passive doctor to query Request::Health against mock daemon, got {recorded:?}"
    );
    for req in &recorded {
        let is_camera_or_pam = matches!(
            req,
            Request::CaptureModeStatus
                | Request::CameraDiagnostics
                | Request::CameraDiagnosticsWithOptions(_)
                | Request::ListCameras
                | Request::Identify
                | Request::IdentifyFor { .. }
                | Request::VerifyTest { .. }
                | Request::PositionSample { .. }
                | Request::PositionSession { .. }
                | Request::Enroll { .. }
                | Request::EnrollOn { .. }
                | Request::EnrollSplitOn { .. }
                | Request::EnrollmentSession { .. }
                | Request::AddScan { .. }
                | Request::RefreshScan { .. }
                | Request::AddCameraGroup { .. }
                | Request::AddCameraGroupOn { .. }
                | Request::AddSplitCameraGroupOn { .. }
                | Request::SetupIrEmitter { .. }
                | Request::TuneCaptureMode { .. }
                | Request::SelfTest { .. }
                | Request::SupportProbe { .. }
                | Request::Authenticate { .. }
        );
        assert!(
            !is_camera_or_pam,
            "passive doctor must NEVER send CaptureModeStatus or any camera/PAM request, saw {req:?}"
        );
    }
}

#[test]
fn wave3_doctor_sheet_synthesizes_selinux_load_command() {
    use crate::doctor_report::State as DoctorState;
    use sheets::doctor_sheet::extract_fix_command;

    assert_eq!(
        extract_fix_command("selinux", None, DoctorState::Warn).as_deref(),
        Some("sudo irlume selinux load")
    );
    assert_eq!(
        extract_fix_command("selinux-policy", None, DoctorState::Fail).as_deref(),
        Some("sudo irlume selinux load")
    );
}

#[test]
fn wave3_doctor_sheet_footer_renders_untruncated_esc_close() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use sheets::doctor_sheet::DoctorCheckRow;

    let mut app = test_app();
    app.doctor_sheet = Some(DoctorSheet::from_checks(
        "alice",
        vec![DoctorCheckRow::from_report_check(DoctorCheck {
            id: "platform",
            state: DoctorState::Pass,
            detail: Some("Arch Linux".into()),
            reason: None,
        })],
    ));

    let wide = draw_text_at(&app, 120, 40);
    assert!(
        wide.contains(
            "↑↓ select · Enter expand · Alt+↑↓ detail · 1-4 filter · y copy fix · r re-run · Esc close"
        ),
        "120x40 DoctorSheet footer must render full untruncated hint:\n{wide}"
    );
    assert!(
        wide.contains("Esc close") && !wide.contains("Esc clo…"),
        "120x40 DoctorSheet footer must not clip Esc close:\n{wide}"
    );

    let narrow = draw_text_at(&app, 80, 24);
    assert!(
        narrow.contains("Esc close") && !narrow.contains("Esc clo…"),
        "80x24 DoctorSheet footer must keep Esc close untruncated:\n{narrow}"
    );
}

#[test]
fn wave3_camera_diag_sheet_requests_structured_errors_with_legacy_fallback_and_renders_illumination_and_parked(
) {
    use irlume_common::{
        CameraCaptureStats, CameraDiagnosticsReport, CameraIlluminationNode,
        CameraIlluminationState, CameraRoleDiagnostic, CameraStreamRateEvidence,
        OperationErrorCode,
    };
    use sheets::camera_diag_sheet::CameraDiagState;
    use std::io::Write;

    let _sock = dead_socket();

    // 1. Live spawn sends `CameraDiagnosticsWithOptions { structured_errors: true, .. }`
    //    so structured `OperationErrorCode` phrases are actually reached.
    let sock_path = std::env::temp_dir().join(format!(
        "irlume-cam-diag-structured-{}.sock",
        std::process::id()
    ));
    let handle = serve_one(
        &sock_path,
        |req| {
            matches!(
                req,
                Request::CameraDiagnostics | Request::CameraDiagnosticsWithOptions(_)
            )
        },
        Response::OperationError {
            code: OperationErrorCode::CameraBusy,
            retryable: true,
            cause: None,
        },
        Duration::ZERO,
    );
    let mut sheet = CameraDiagSheet::spawn(Instant::now());
    let deadline = Instant::now() + Duration::from_secs(3);
    while sheet.is_running() && Instant::now() < deadline {
        sheet.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    let seen_req = handle.join().unwrap();
    assert!(
        matches!(
            &seen_req,
            Request::CameraDiagnosticsWithOptions(opts) if opts.structured_errors
        ),
        "expected CameraDiagnosticsWithOptions with structured_errors=true, got {seen_req:?}"
    );
    match &sheet.state {
        CameraDiagState::Failed(msg) => {
            assert_eq!(msg, "Camera is in use by another app. Close it and retry.");
        }
        other => panic!("expected structured CameraBusy failure, got {}", match other {
            CameraDiagState::Running { .. } => "Running",
            CameraDiagState::Ready(_) => "Ready",
            CameraDiagState::Failed(_) => "Failed",
        }),
    }

    // 2. Older daemon that rejects `CameraDiagnosticsWithOptions` with
    //    `Response::Error("bad request")` gracefully falls back to legacy
    //    `Request::CameraDiagnostics`.
    let sample_report = CameraDiagnosticsReport {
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
                window_count: 15,
                window_span_us: 500_000,
                delivered_num: 30,
                delivered_den: 1,
                meets_floor: true,
                sequence_gap: 0,
                cumulative_drops: 1,
                clock: "monotonic".into(),
                source: "end_of_frame".into(),
                latest_timestamp_us: 1_000_000,
                stream_epoch: 1,
                fourcc: Some("YUYV".into()),
                width: Some(1280),
                height: Some(720),
                parked_startup_buffers: Some(3),
                startup_ms: Some(120),
                ae_warmup_frames: Some(4),
                ae_warmup_ms: Some(110),
            }),
            rgb_controls: None,
        },
        ir: CameraRoleDiagnostic {
            known: true,
            state: "measured".into(),
            evidence: Some(CameraStreamRateEvidence {
                role: "ir".into(),
                requested_num: 1,
                requested_den: 30,
                accepted_num: 1,
                accepted_den: 30,
                floor_num: 15,
                floor_den: 1,
                tolerance_percent: 98,
                window_count: 15,
                window_span_us: 500_000,
                delivered_num: 30,
                delivered_den: 1,
                meets_floor: true,
                sequence_gap: 0,
                cumulative_drops: 0,
                clock: "monotonic".into(),
                source: "end_of_frame".into(),
                latest_timestamp_us: 1_002_000,
                stream_epoch: 1,
                fourcc: Some("GREY".into()),
                width: Some(640),
                height: Some(360),
                parked_startup_buffers: Some(2),
                startup_ms: Some(90),
                ae_warmup_frames: None,
                ae_warmup_ms: Some(75),
            }),
            rgb_controls: None,
        },
        skew_us: Some(2_000),
        capture_strategy: "concurrent".into(),
        illumination: Some(CameraIlluminationState {
            node: CameraIlluminationNode::Present,
            frames_classified: Some(12),
            frames_lit: Some(6),
            ambient_observed: Some(true),
            capture_stats: Some(CameraCaptureStats {
                exposure_time_100ns: Some(125_000),
                iso_speed: Some(200),
                sensor_framerate_num: Some(30),
                sensor_framerate_den: Some(1),
            }),
            metadata_inverted: Some(true),
        }),
        comparisons: Vec::new(),
    };
    let legacy_sock = std::env::temp_dir().join(format!(
        "irlume-cam-diag-legacy-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&legacy_sock);
    let listener = std::os::unix::net::UnixListener::bind(&legacy_sock).unwrap();
    std::env::set_var("IRLUME_SOCKET", &legacy_sock);
    let report_for_server = sample_report.clone();
    let legacy_sock_clean = legacy_sock.clone();
    let legacy_server = std::thread::spawn(move || {
        let (mut s1, _, _) = accept_wanted(&listener, |r| {
            matches!(r, Request::CameraDiagnosticsWithOptions(_))
        });
        writeln!(
            s1,
            "{}",
            serde_json::to_string(&Response::Error("bad request".into())).unwrap()
        )
        .unwrap();
        let (mut s2, _, _) =
            accept_wanted(&listener, |r| matches!(r, Request::CameraDiagnostics));
        writeln!(
            s2,
            "{}",
            serde_json::to_string(&Response::CameraDiagnostics(Box::new(report_for_server)))
                .unwrap()
        )
        .unwrap();
        drop(listener);
        let _ = std::fs::remove_file(&legacy_sock_clean);
    });
    let mut legacy_sheet = CameraDiagSheet::spawn(Instant::now());
    let deadline = Instant::now() + Duration::from_secs(3);
    while legacy_sheet.is_running() && Instant::now() < deadline {
        legacy_sheet.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    legacy_server.join().unwrap();
    assert!(
        matches!(legacy_sheet.state, CameraDiagState::Ready(_)),
        "older daemon rejecting CameraDiagnosticsWithOptions must fall back to legacy CameraDiagnostics"
    );

    // 3. Rendered sheet surfaces `parked_startup_buffers` and `report.illumination`
    //    (including capture stats and metadata_inverted warning).
    let mut app = test_app();
    app.camera_diag_sheet = Some(CameraDiagSheet::from_report(sample_report));
    let wide = draw_text_at(&app, 120, 42);
    assert!(wide.contains("3 startup buffers"), "wide RGB parked: {wide}");
    assert!(wide.contains("2 startup buffers"), "wide IR parked: {wide}");
    assert!(
        wide.contains("75 ms"),
        "wide IR AE warmup (None, Some(ms)) must render: {wide}"
    );
    assert!(
        wide.contains("metadata node present"),
        "wide illumination node: {wide}"
    );
    assert!(
        wide.contains("12 classified, 6 lit, ambient observed"),
        "wide illumination counts: {wide}"
    );
    assert!(wide.contains("Exposure: 12.5 ms"), "wide exposure: {wide}");
    assert!(wide.contains("ISO 200"), "wide ISO: {wide}");
    assert!(
        wide.contains("Illumination metadata inverted"),
        "wide inverted warning: {wide}"
    );

    // 4. Narrow 80x24 viewport stacks content cleanly with a working scrollbar
    //    so parked startup buffers, AE warmup, and illumination stay reachable.
    let narrow_top = draw_text_at(&app, 80, 24);
    let max_scroll = app
        .camera_diag_sheet
        .as_ref()
        .expect("camera diag sheet")
        .max_scroll
        .get();
    assert!(
        max_scroll > 0,
        "80x24 narrow viewport must overflow into scrollable content:\n{narrow_top}"
    );
    let mut narrow_pages = vec![narrow_top];
    for _ in 0..=max_scroll {
        app.on_key(KeyCode::Down);
        narrow_pages.push(draw_text_at(&app, 80, 24));
    }
    let narrow_all = narrow_pages.join("\n");
    for needle in [
        "3 startup buffers",
        "2 startup buffers",
        "75 ms",
        "metadata node present",
        "Exposure: 12.5 ms",
        "Illumination metadata inverted",
    ] {
        assert!(
            narrow_all.contains(needle),
            "80x24 narrow scroll must reach {needle:?}:\n{narrow_all}"
        );
    }
}

#[test]
fn wave3_doctor_sheet_failed_worker_shows_explicit_failure_with_retry_under_all_filter() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use sheets::doctor_sheet::DoctorCheckRow;

    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;

    // Disconnected worker receiver (e.g. worker panicked before sending rows).
    let (tx, rx) = std::sync::mpsc::channel();
    drop(tx);
    app.doctor_sheet = Some(DoctorSheet::from_in_flight("alice".into(), rx));
    app.poll();

    let sheet = app.doctor_sheet.as_ref().expect("doctor sheet open");
    assert!(!sheet.loading);
    assert_eq!(sheet.filter, DoctorFilter::All);
    assert!(sheet.error.is_some(), "disconnected worker must record failure");

    let rendered = draw_text_at(&app, 100, 28);
    assert!(
        rendered.contains("Diagnostics collection failed"),
        "summary must report collection failure instead of zero counts:\n{rendered}"
    );
    assert!(
        rendered.contains("Diagnostics collection ended without returning results."),
        "list area must show failure prose:\n{rendered}"
    );
    assert!(
        rendered.contains("r re-run"),
        "footer must show re-run action:\n{rendered}"
    );
    assert!(
        !rendered.contains("Press r to retry"),
        "failure prose must not embed key names:\n{rendered}"
    );
    assert!(
        !rendered.contains("No checks match this filter."),
        "failed worker must never render as an empty filter match:\n{rendered}"
    );

    // Pressing 'r' retries and replaces the error state with live results.
    app.doctor_sheet_runner = Some(|_| {
        vec![DoctorCheckRow::from_report_check(DoctorCheck {
            id: "platform_os",
            state: DoctorState::Pass,
            detail: Some("Arch Linux".into()),
            reason: None,
        })]
    });
    app.on_key(KeyCode::Char('r'));
    drain_loads(&mut app);
    let retried = draw_text_at(&app, 100, 28);
    assert!(retried.contains("1 pass"), "retry must recover:\n{retried}");
    assert!(
        app.doctor_sheet.as_ref().unwrap().error.is_none(),
        "successful retry must clear error"
    );
}

#[test]
fn wave3_doctor_sheet_expanding_bottom_visible_row_keeps_selection_in_view() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use sheets::doctor_sheet::DoctorCheckRow;

    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    let rows: Vec<DoctorCheckRow> = (0..18)
        .map(|i| {
            DoctorCheckRow::from_report_check(DoctorCheck {
                id: "check",
                state: DoctorState::Pass,
                detail: Some(format!("ROW-MARKER-{i:02}")),
                reason: None,
            })
        })
        .collect();
    app.doctor_sheet = Some(DoctorSheet::from_checks("alice", rows));

    // Initial render establishes list height.
    let _ = draw_text_at(&app, 100, 24);
    let initial_h = app.doctor_sheet.as_ref().unwrap().list_height.get();
    assert!((3..18).contains(&initial_h), "initial_h={initial_h}");

    // Navigate to the bottom visible row (index initial_h - 1).
    let bottom_idx = initial_h - 1;
    for _ in 0..bottom_idx {
        app.on_key(KeyCode::Down);
    }
    assert_eq!(app.doctor_sheet.as_ref().unwrap().selected, bottom_idx);
    let marker = format!("ROW-MARKER-{bottom_idx:02}");
    let before = draw_text_at(&app, 100, 24);
    assert!(
        before.contains(&marker),
        "bottom row {marker} must be visible before expand:\n{before}"
    );

    // Press Enter to expand detail pane (shrinking list height from initial_h by 2).
    app.on_key(KeyCode::Enter);
    assert!(app.doctor_sheet.as_ref().unwrap().expanded);
    let after = draw_text_at(&app, 100, 24);
    let sheet = app.doctor_sheet.as_ref().unwrap();
    let shrunk_h = sheet.list_height.get();
    assert!(
        shrunk_h < initial_h,
        "expanding detail pane must shrink list height ({shrunk_h} < {initial_h})"
    );
    let offset = sheet.scroll.get();
    assert!(
        (offset..offset + shrunk_h).contains(&bottom_idx),
        "selected row {bottom_idx} scrolled out of visible window {offset}..{} after Enter",
        offset + shrunk_h
    );
    assert!(
        after.contains(&marker),
        "selected row {marker} must remain visible after Enter expansion:\n{after}"
    );

    // Also verify shrinking the terminal viewport keeps the selected row in view.
    let resized = draw_text_at(&app, 100, 18);
    let sheet = app.doctor_sheet.as_ref().unwrap();
    let smaller_h = sheet.list_height.get();
    let resized_off = sheet.scroll.get();
    assert!(
        (resized_off..resized_off + smaller_h).contains(&bottom_idx),
        "selected row {bottom_idx} scrolled out of visible window {resized_off}..{} after resize",
        resized_off + smaller_h
    );
    assert!(
        resized.contains(&marker),
        "selected row {marker} must remain visible after viewport shrink:\n{resized}"
    );
}

#[test]
fn c5_02_sheets_and_context_menus_render_unbroken_top_borders() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use irlume_common::settings::SettingKey;
    use sheets::doctor_sheet::DoctorCheckRow;

    // 1. Sheet frame (DoctorSheet) must have unbroken `─` fill between title and `[×]`.
    let mut app = visual_fixture(SC_WELCOME);
    app.doctor_sheet = Some(DoctorSheet::from_checks(
        "alice",
        vec![DoctorCheckRow::from_report_check(DoctorCheck {
            id: "platform",
            state: DoctorState::Pass,
            detail: Some("Arch Linux".into()),
            reason: None,
        })],
    ));
    let wide = draw_text_at(&app, 120, 36);
    let top_row = wide
        .lines()
        .find(|line| line.contains("╭ Full Diagnostics (alice) "))
        .expect("DoctorSheet top border row");
    assert!(
        top_row.contains("╭ Full Diagnostics (alice) ──") && top_row.contains("── [×] ╮"),
        "DoctorSheet top border must use unbroken horizontal line, not right-padded spaces:\n{top_row}"
    );

    // 2. Settings context menu must have unbroken `─` fill after its short title.
    app.doctor_sheet = None;
    app.screen = SC_CAMERA_CONTROLS;
    app.context_menu = Some(ContextMenuState {
        key: SettingKey::RgbBlc,
        anchor_x: 10,
        anchor_y: 8,
        selected: 0,
    });
    let menu_text = draw_text_at(&app, 120, 36);
    let menu_top = menu_text
        .lines()
        .find(|line| line.contains("╭ rgb_blc "))
        .expect("settings context menu top row");
    assert!(
        menu_top.contains("╭ rgb_blc ──") && menu_top.contains("── [×] ╮"),
        "settings context menu top border must be unbroken with corner close:\n{menu_top}"
    );

    // 3. Page context menu must have unbroken `─` fill after its title.
    app.context_menu = None;
    app.page_context_menu = Some(PageContextMenu {
        title: "Alice".into(),
        anchor_x: 12,
        anchor_y: 10,
        selected: 0,
        items: vec![PageContextMenuItem::key("Rename", "n", 'n')],
    });
    let page_menu_text = draw_text_at(&app, 120, 36);
    let page_top = page_menu_text
        .lines()
        .find(|line| line.contains("╭ Alice "))
        .expect("page context menu top row");
    assert!(
        page_top.contains("╭ Alice ──") && page_top.contains("── [×] ╮"),
        "page context menu top border must be unbroken with corner close:\n{page_top}"
    );
}

#[test]
fn c5_03_logs_drawer_ignores_multiline_systemd_hint_continuations() {
    use sheets::logs_drawer::{classify_journalctl_stderr_line, LogStreamMsg};
    use std::sync::atomic::AtomicBool;

    let saw_hint = AtomicBool::new(false);
    let saw_hard_perm = AtomicBool::new(false);
    let saw_err = AtomicBool::new(false);

    let line1 = classify_journalctl_stderr_line(
        "Hint: You are currently not seeing messages from other users and the system.",
        &saw_hint,
        &saw_hard_perm,
        &saw_err,
    );
    assert!(matches!(line1, Some(LogStreamMsg::PermissionDenied(_))));
    assert!(!saw_hard_perm.load(Ordering::Relaxed));

    let line2 = classify_journalctl_stderr_line(
        "Users in groups 'adm', 'systemd-journal', 'wheel' can see all messages.",
        &saw_hint,
        &saw_hard_perm,
        &saw_err,
    );
    assert!(
        line2.is_none(),
        "second Hint continuation line must not emit a fatal Error"
    );

    let line3 = classify_journalctl_stderr_line(
        "Pass -q to turn off this notice.",
        &saw_hint,
        &saw_hard_perm,
        &saw_err,
    );
    assert!(
        line3.is_none(),
        "third Hint continuation line must not emit a fatal Error"
    );

    // Genuine non-hint error AFTER a non-fatal Hint notice must still surface.
    let real_err = classify_journalctl_stderr_line(
        "Failed to iterate journal: Input/output error",
        &saw_hint,
        &saw_hard_perm,
        &saw_err,
    );
    assert!(
        matches!(real_err, Some(LogStreamMsg::Error(_))),
        "genuine error after non-fatal Hint must still emit LogStreamMsg::Error"
    );

    // Hard permission denial AFTER a preceding nonfatal Hint must still emit the hard-denial message.
    let seq_hint = AtomicBool::new(false);
    let seq_hard = AtomicBool::new(false);
    let seq_err = AtomicBool::new(false);
    let first_hint = classify_journalctl_stderr_line(
        "Hint: You are currently not seeing messages from other users and the system.",
        &seq_hint,
        &seq_hard,
        &seq_err,
    );
    assert!(matches!(first_hint, Some(LogStreamMsg::PermissionDenied(_))));
    let follow_hard = classify_journalctl_stderr_line(
        "Failed to open system journal: Permission denied",
        &seq_hint,
        &seq_hard,
        &seq_err,
    );
    assert!(
        matches!(
            follow_hard,
            Some(LogStreamMsg::PermissionDenied(ref m)) if m.contains("Permission denied")
        ),
        "hard permission denial after nonfatal Hint must still emit PermissionDenied"
    );
    assert!(seq_hard.load(Ordering::Relaxed));

    // Hard permission denial sets saw_hard_perm and suppresses redundant stderr errors.
    let hard_hint = AtomicBool::new(false);
    let hard_perm = AtomicBool::new(false);
    let hard_err = AtomicBool::new(false);
    let hard1 = classify_journalctl_stderr_line(
        "Failed to open system journal: Permission denied",
        &hard_hint,
        &hard_perm,
        &hard_err,
    );
    assert!(matches!(hard1, Some(LogStreamMsg::PermissionDenied(_))));
    assert!(hard_perm.load(Ordering::Relaxed));
    let hard2 = classify_journalctl_stderr_line(
        "some trailing stderr detail",
        &hard_hint,
        &hard_perm,
        &hard_err,
    );
    assert!(hard2.is_none());

    // Feed through a live LogsDrawer receiver and confirm no ERROR banner/title.
    let (tx, rx) = mpsc::sync_channel(8);
    if let Some(msg) = line1 {
        tx.send(msg).unwrap();
    }
    tx.send(LogStreamMsg::Line(sheets::logs_drawer::LogEntry::parse(
        "Dec 27 05:00:00 host irlumed[1]: INFO authentication ok",
    )))
    .unwrap();
    let mut drawer = LogsDrawer::from_receiver(rx);
    drawer.poll();
    assert!(drawer.permission_denied.is_some());
    assert!(drawer.stream_error.is_none());

    let mut app = test_app();
    app.logs_drawer = Some(drawer);
    let rendered_drawer = draw_text_at(&app, 110, 30);
    assert!(
        rendered_drawer.contains("Authentication Logs (LIVE)"),
        "drawer must stay LIVE rather than ERROR:\n{rendered_drawer}"
    );
    assert!(
        !rendered_drawer.contains("Log stream error"),
        "drawer must not display fake stream error banner:\n{rendered_drawer}"
    );
}

#[test]
fn c5_04_preferences_biopolicy_override_hides_controls_warns_and_ignores_empty_env() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = std::env::var_os("IRLUME_ENFORCE_BIOPOLICY");
    std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

    let mut app = test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.screen = SC_SETTINGS;
    app.preferences = Some(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
        privileged_face_consent: Some(true),
        enforce_biopolicy: Some(true),
        consent_overridden: false,
        biopolicy_overridden: true,
        forbid_external_cameras: Some(false),
    });
    app.mark_fixture_observations_fresh(Instant::now());
    app.recompute_visible();

    let text = draw_text_at(&app, 120, 54);
    assert!(
        text.contains("Daemon environment override controls biopolicy"),
        "override explanation must render:\n{text}"
    );
    assert!(
        !text.contains("[b] turn it off"),
        "overridden biopolicy must not render actionable [b] row:\n{text}"
    );
    assert!(
        !app.click_targets
            .borrow()
            .iter()
            .any(|(_, click)| matches!(click, Click::Key(KeyCode::Char('b')))),
        "overridden biopolicy must not register clickable 'b' targets"
    );
    assert!(
        !app.screen_actions().iter().any(|(k, _)| *k == "b"),
        "overridden biopolicy must be omitted from screen_actions() / footer / F6"
    );

    app.on_key(KeyCode::Char('b'));
    assert!(app.confirm.is_none(), "pressing 'b' while overridden must not open confirm");
    assert!(
        app.toasts
            .iter()
            .any(|t| t.kind == ToastKind::Warn && t.message.contains("biopolicy")),
        "pressing 'b' while overridden must surface a warning toast: {:?}",
        app.toasts
    );

    // Empty local env var must NOT be treated as an active override.
    std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", "");
    app.preferences.as_mut().unwrap().biopolicy_overridden = false;
    app.toasts.clear();
    let text_empty = draw_text_at(&app, 120, 54);
    assert!(
        text_empty.contains("[b] Biopolicy"),
        "empty IRLUME_ENFORCE_BIOPOLICY=\"\" must not disable biopolicy action:\n{text_empty}"
    );
    app.on_key(KeyCode::Char('b'));
    assert!(
        matches!(app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::Biopolicy(false))))),
        "empty IRLUME_ENFORCE_BIOPOLICY=\"\" must allow confirmation modal"
    );

    match saved {
        Some(v) => std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", v),
        None => std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY"),
    }
}

#[test]
fn c5_05_overview_primary_aligns_with_headline_under_advisory_warnings() {
    let mut app = live_test_app();
    app.daemon_up = true;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["s1"])];
    app.probes_landed = true;
    app.probes.login_wired = false;
    app.probes.face_login_wired = Some(false);
    app.repair = vec![Check {
        label: "Secure Boot".into(),
        sev: Sev::Warn,
        detail: "advisory".into(),
        fix: Fix::None,
    }];

    // Enrolled + unwired + benign advisory => primary CTA must match "Finish login setup".
    assert_eq!(app.overview_primary(), ("w", "Connect Login"));
    let text = draw_text_at(&app, 120, 34);
    assert!(text.contains("Finish login setup"), "{text}");
    assert!(text.contains("Connect Login"), "{text}");

    // Once login is wired, the advisory warning promotes Diagnostics.
    app.probes.login_wired = true;
    app.probes.face_login_wired = Some(true);
    assert_eq!(app.overview_primary(), ("d", "Open Diagnostics"));

    // Hard failure still takes top priority even when login is unwired.
    app.probes.login_wired = false;
    app.probes.face_login_wired = Some(false);
    app.repair.push(Check {
        label: "Daemon".into(),
        sev: Sev::Fail,
        detail: "failed".into(),
        fix: Fix::None,
    });
    assert_eq!(app.overview_primary(), ("d", "Open Diagnostics"));

    // Unobserved profiles (profiles_loaded = false) with no warnings must not recommend Enroll.
    let mut unobserved = live_test_app();
    unobserved.daemon_up = true;
    unobserved.caps.rgb = true;
    unobserved.profiles_loaded = false;
    unobserved.profiles.clear();
    unobserved.repair.clear();
    assert_eq!(unobserved.overview_primary(), ("r", "Refresh Status"));
}

#[test]
fn c5_06_high_contrast_emits_zero_modifier_dim_across_all_screens_sheets_and_modals() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use irlume_common::settings::SettingKey;
    use sheets::doctor_sheet::DoctorCheckRow;
    use sheets::support_report_sheet::SupportReportOutcome;

    let hc = theme::Theme::resolve(
        theme::ThemePolarity::Dark,
        theme::ColorDepth::Monochrome,
        true,
    );
    assert!(hc.high_contrast);

    let assert_zero_dim = |label: &str, app: &App| {
        let mut term = Terminal::new(TestBackend::new(130, 36)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let buf = term.backend().buffer();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                let cell = &buf[(x, y)];
                assert!(
                    !cell.modifier.contains(Modifier::DIM),
                    "{label}: cell ({x},{y}) '{}' leaked Modifier::DIM in --high-contrast",
                    cell.symbol()
                );
            }
        }
    };

    theme::with_test_theme(hc, || {
        // Every screen (focused and unfocused window).
        for screen in [
            SC_WELCOME,
            SC_PROFILES,
            SC_KEYRING,
            SC_RECOVERY,
            SC_PAM,
            SC_REPAIR,
            SC_CAMERAS,
            SC_CAMERA_CONTROLS,
            SC_SETTINGS,
        ] {
            let mut app = visual_fixture(screen);
            app.advanced = true;
            app.recompute_visible();
            assert_zero_dim(&format!("screen {screen}"), &app);
            app.window_focused = false;
            assert_zero_dim(&format!("unfocused screen {screen}"), &app);
        }

        // All 6 sheets + modals + context menus + enrollment progress bar.
        let mut app = visual_fixture(SC_WELCOME);
        app.advanced = true;
        app.recompute_visible();

        app.doctor_sheet = Some(DoctorSheet::from_checks(
            "alice",
            vec![DoctorCheckRow::from_report_check(DoctorCheck {
                id: "platform",
                state: DoctorState::Pass,
                detail: Some("Arch Linux".into()),
                reason: None,
            })],
        ));
        assert_zero_dim("DoctorSheet", &app);
        app.doctor_sheet = None;

        app.auth_test_sheet = Some(AuthTestSheet::from_state(
            "alice",
            sheets::auth_test_sheet::AuthTestState::Running {
                started: app.now(),
                guidance: Some(irlume_common::AuthGuidance::CenterFace),
            },
        ));
        assert_zero_dim("AuthTestSheet", &app);
        app.auth_test_sheet = None;

        app.camera_diag_sheet = Some(CameraDiagSheet::from_running(app.now()));
        assert_zero_dim("CameraDiagSheet", &app);
        app.camera_diag_sheet = None;

        app.logs_drawer = Some(LogsDrawer::from_entries(
            &(0..30)
                .map(|i| format!("Dec 27 05:00:{i:02} host irlumed[1]: INFO line {i}"))
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            None,
        ));
        assert_zero_dim("LogsDrawer", &app);
        app.logs_drawer = None;

        app.support_report_sheet = Some(SupportReportSheet::from_outcome(SupportReportOutcome {
            display_path: "~/irlume-support.txt".into(),
            copy_path: Some("/home/alice/irlume-support.txt".into()),
            notice: "ok".into(),
            after_report: "share".into(),
            durability_warning: None,
            preview_lines: (0..30).map(|i| format!("line {i}")).collect(),
        }));
        assert_zero_dim("SupportReportSheet", &app);
        app.support_report_sheet = None;

        app.toggle_command_palette();
        assert_zero_dim("CommandPalette", &app);
        app.palette = None;

        app.show_help = true;
        assert_zero_dim("HelpModal", &app);
        app.show_help = false;

        app.show_live = true;
        assert_zero_dim("F4LiveModal", &app);
        app.show_live = false;

        app.more_actions = Some((String::new(), 0));
        assert_zero_dim("MoreActionsModal", &app);
        app.more_actions = None;

        app.confirm = Some((
            "Proceed?".into(),
            "Confirm",
            ConfirmAct::Sus(Suspend::LoginEnable),
        ));
        assert_zero_dim("ConfirmModal", &app);
        app.confirm = None;

        app.context_menu = Some(ContextMenuState {
            key: SettingKey::RgbBlc,
            anchor_x: 10,
            anchor_y: 8,
            selected: 0,
        });
        assert_zero_dim("ContextMenu", &app);
        app.context_menu = None;

        let (_tx, enroll) = fake_enroll(3, 10);
        app.screen = SC_PROFILES;
        app.enroll = Some(enroll);
        assert_zero_dim("EnrollmentProgress", &app);
        app.enroll = None;
    });
}

#[test]
fn c5_07_handoff_defers_while_camera_sheet_or_dialog_owns_ui_and_pam_copy_is_accurate() {
    use std::io::Write as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    let _sock = dead_socket();
    let mut app = test_app();
    app.caps.rgb = true;
    app.reported_caps.rgb = true;
    app.recompute_visible();
    inert_workers(&mut app);

    let dir = std::env::temp_dir().join(format!(
        "irlume-c5-07-handoff-{}-{}",
        std::process::id(),
        app_unique_tag()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("h.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    app.handoff_listener = Some(listener);

    let send = |payload: &str| {
        let mut s = UnixStream::connect(&sock_path).unwrap();
        s.write_all(payload.as_bytes()).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
    };

    // 1. Active AuthTestSheet defers navigation and retains only the latest destination.
    app.screen = SC_PROFILES;
    app.auth_test_sheet = Some(AuthTestSheet::from_state(
        "alice",
        sheets::auth_test_sheet::AuthTestState::Running {
            started: app.now(),
            guidance: Some(irlume_common::AuthGuidance::CenterFace),
        },
    ));
    send("goto:cameras\n");
    send("goto:settings\n");
    app.drain_handoff();
    assert!(
        app.auth_test_sheet.is_some(),
        "handoff must not interrupt an active AuthTestSheet"
    );
    assert_eq!(app.screen, SC_PROFILES);
    assert_eq!(
        app.pending_handoff,
        Some(SC_SETTINGS),
        "only the latest deferred destination is retained"
    );

    // Closing the sheet lets drain_handoff apply the deferred destination.
    app.auth_test_sheet = None;
    app.drain_handoff();
    assert_eq!(app.screen, SC_SETTINGS);
    assert_eq!(app.pending_handoff, None);

    // 2. Confirmation modal also defers handoff until dismissed, and applying clears non-blocking overlays.
    app.confirm = Some((
        "Confirm?".into(),
        "Confirm",
        ConfirmAct::Sus(Suspend::LoginEnable),
    ));
    app.show_help = true;
    send("goto:recovery\n");
    app.drain_handoff();
    assert!(app.confirm.is_some());
    assert_eq!(app.screen, SC_SETTINGS);
    assert_eq!(app.pending_handoff, Some(SC_RECOVERY));
    app.confirm = None;
    app.poll();
    assert_eq!(app.screen, SC_RECOVERY);
    assert_eq!(app.pending_handoff, None);
    assert!(!app.show_help, "handoff navigation must dismiss non-blocking overlays");

    // 2b. Unavailable screen (fingerprint without reader) logs reason instead of flashing.
    send("goto:fingerprint\n");
    app.drain_handoff();
    assert_eq!(
        app.screen, SC_RECOVERY,
        "unavailable handoff target must not flash off the current screen"
    );
    assert!(
        app.activity
            .iter()
            .any(|(_, msg)| msg.contains("fingerprint") && msg.contains("no fingerprint reader")),
        "unavailable handoff target must log hidden_section_reason"
    );

    // 2c. In-flight V4L2 inspect task defers handoff navigation.
    let (_v4l2_tx, v4l2_rx) = mpsc::channel();
    app.v4l2_inspect_load = Some(V4l2InspectLoad::from_rx(v4l2_rx));
    assert!(app.handoff_navigation_deferred());
    app.v4l2_inspect_load = None;

    // 2d. A newer immediate Goto(B) after a dialog closes supersedes an older
    //     queued pending_handoff = Some(A) instead of snapping back to A.
    app.confirm = Some((
        "Confirm?".into(),
        "Confirm",
        ConfirmAct::Sus(Suspend::LoginEnable),
    ));
    send("goto:settings\n");
    app.drain_handoff();
    assert_eq!(app.pending_handoff, Some(SC_SETTINGS));
    app.confirm = None;
    send("goto:cameras\n");
    app.drain_handoff();
    assert_eq!(
        app.screen, SC_CAMERAS,
        "newer immediate handoff must supersede stale queued pending_handoff"
    );
    assert_eq!(
        app.pending_handoff, None,
        "stale pending_handoff must be cleared when superseded"
    );

    // 3. Login & Apps Inspector copy describes Disconnect accurately without raw [x] or "No lockout".
    let mut pam_app = visual_fixture(SC_PAM);
    pam_app.pam_plan = Some(crate::pamwire::PamPlanPreview {
        is_nixos: false,
        surfaces: Vec::new(),
        unreadable: Vec::new(),
    });
    let pam_text = draw_text_at(&pam_app, 130, 38);
    assert!(
        pam_text.contains("Disconnect removes managed irlume PAM")
            && pam_text.contains("wiring across configured scopes."),
        "Login & Apps Inspector must describe Disconnect accurately:\n{pam_text}"
    );
    assert!(
        !pam_text.contains("No lockout can occur"),
        "Login & Apps Inspector must not make unconditional lockout claim:\n{pam_text}"
    );
    assert!(
        !pam_text.contains("reversible transaction") && !pam_text.contains("[x] Disconnect"),
        "Login & Apps Inspector must not promise transaction rollback or embed raw [x] in prose:\n{pam_text}"
    );

    drain_loads(&mut app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn c5_08_p2_interactions_and_polish_regressions() {
    use crate::doctor_report::{Check as DoctorCheck, State as DoctorState};
    use irlume_common::settings::SettingSource;
    use sheets::doctor_sheet::DoctorCheckRow;
    use sheets::support_report_sheet::SupportReportOutcome;
    use std::os::unix::process::ExitStatusExt as _;

    let _sock = dead_socket();

    // 1. VM2-B9: Cameras screen schedules Worker::Attempts and reads preference_state().
    let mut due_app = test_app();
    due_app.screen = SC_CAMERAS;
    assert!(
        due_app.attempts_refresh_due(Instant::now()),
        "SC_CAMERAS must schedule Worker::Attempts refresh"
    );
    let mut cam_app = visual_fixture(SC_CAMERAS);
    cam_app.preferences = None;
    cam_app.settings_origin = Some(irlume_common::client::SettingsOrigin::Daemon);
    let mut snap = synthetic_settings_snapshot();
    if let Some(obs) = snap
        .settings
        .iter_mut()
        .find(|s| s.key == "forbid_external_cameras")
    {
        obs.source = SettingSource::File;
        obs.file_value = Some("1".into());
        obs.effective_value = Some("1".into());
    }
    cam_app.settings_snapshot = Some(snap);
    cam_app.pairs = vec![irlume_common::CameraPairInfo {
        name: Some("USB BRIO".into()),
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: None,
        fixed: false,
        privacy: false,
        identity: None,
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    cam_app.mark_fixture_observations_fresh(cam_app.now());
    let cam_text = draw_text_at(&cam_app, 120, 32);
    assert!(
        cam_text.contains("blocked by policy"),
        "Cameras screen must read forbid_external_cameras via preference_state():\n{cam_text}"
    );

    // 2. VM2-B10: Overview Inspector does not stick on "checking…" when daemon stopped & no load.
    let mut stopped_app = test_app();
    stopped_app.daemon_up = false;
    stopped_app.profiles_loaded = false;
    stopped_app.profiles_load = None;
    stopped_app.advanced = true;
    stopped_app.recompute_visible();
    let stopped_text = draw_text_at(&stopped_app, 130, 36);
    assert!(
        stopped_text.contains("unknown (daemon stopped)"),
        "stopped daemon with idle profiles_load must not show 'checking…':\n{stopped_text}"
    );
    assert!(!stopped_text.contains("profiles  checking"), "{stopped_text}");

    // 3. VM2-B11 / OC3-B11: CommandPalette wraps 2-line preview cleanly without 1-line clip.
    let mut pal_app = visual_fixture(SC_WELCOME);
    pal_app.toggle_command_palette();
    if let Some(pal) = pal_app.palette.as_mut() {
        pal.query = "Auth Test".into();
        pal.selected = 0;
    }
    let pal_text = draw_text_at(&pal_app, 100, 30);
    assert!(
        pal_text.contains("Open the live verification coaching overlay honoring your login sensor")
            && pal_text.contains("policy (asks first)."),
        "CommandPalette 2-line wrapped preview must show full Auth Test description:\n{pal_text}"
    );

    // 4. OC3-B3: Clicking visible letter action while editing filter ends editing without typing into filter.
    let mut flt_app = visual_fixture(SC_REPAIR);
    flt_app.open_filter_bar();
    flt_app.on_key(KeyCode::Char('d'));
    assert!(flt_app.filter_bar_editing());
    assert_eq!(flt_app.active_filter_query(), Some("d"));
    let area = Rect::new(0, 0, 120, 34);
    let _ = draw_text_at(&flt_app, area.width, area.height);
    let r_rect = flt_app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            (matches!(click, Click::Key(KeyCode::Char('r'))) && rect.y >= 4).then_some(*rect)
        })
        .expect("Recheck action clickable on Diagnostics");
    flt_app.on_click(r_rect.x, r_rect.y, area);
    assert!(
        !flt_app.filter_bar_editing(),
        "clicking page action must end filter editing"
    );
    assert_eq!(
        flt_app.active_filter_query(),
        Some("d"),
        "clicking [r] must preserve query 'd' instead of appending 'r'"
    );
    drain_loads(&mut flt_app);
    wait_live_done(&mut flt_app);

    // 5. OC3-B4: LogsDrawer Follow mode synchronizes selected_line() after filter round-trip.
    let mut log_lines: Vec<String> = (0..30)
        .map(|i| format!("Dec 27 05:00:{i:02} host irlumed[1]: INFO event {i}"))
        .collect();
    log_lines[5] = "Dec 27 05:00:05 host irlumed[1]: ERROR lone error".into();
    let refs: Vec<&str> = log_lines.iter().map(String::as_str).collect();
    let mut drawer = LogsDrawer::from_entries(&refs, None);
    assert!(drawer.following);
    drawer.set_level_filter(LogLevelFilter::Err);
    assert_eq!(
        drawer.selected_line(),
        Some("Dec 27 05:00:05 host irlumed[1]: ERROR lone error")
    );
    drawer.set_level_filter(LogLevelFilter::All);
    assert_eq!(
        drawer.selected_line(),
        Some("Dec 27 05:00:29 host irlumed[1]: INFO event 29"),
        "returning to All while following must sync selection to newest entry"
    );

    // 6. OC3-B5: clip_columns(0) returns empty; narrow dragged Preferences pane never clips clickable segments.
    assert_eq!(clip_columns("Auth Grace Window", 0), "");
    let mut pref_app = camera_controls_app();
    pref_app.screen = SC_SETTINGS;
    pref_app.split_ratio_pct = Some(35);
    let pref_text = draw_text_at(&pref_app, 118, 24);
    assert!(
        !pref_text.contains("[ Def | 10s | 15s | 20s | 3…"),
        "narrow dragged Preferences pane must switch to compact control instead of clipping:\n{pref_text}"
    );
    for (rect, click) in pref_app.click_targets.borrow().iter() {
        if matches!(click, Click::SettingSet(_, _) | Click::SettingToggle(_)) {
            assert!(
                rect.right() <= 118,
                "setting control hitbox {rect:?} must stay completely inside pane"
            );
        }
    }

    // Custom non-preset value (e.g. grace_ms=7500) in narrow compact pill must render the
    // formatted effective value (`[ ▸ 7.5s ]`), never falsely falling back to `[ ▸ Def ]`.
    if let Some(snap) = pref_app.settings_snapshot.as_mut() {
        if let Some(obs) = snap.settings.iter_mut().find(|s| s.key == "grace_ms") {
            obs.source = SettingSource::File;
            obs.file_value = Some("7500".into());
            obs.effective_value = Some("7500".into());
        }
    }
    pref_app.settings_tab = SettingsControlsTab::PerformanceCache;
    let custom_grace_text = draw_text_at(&pref_app, 118, 36);
    assert!(
        custom_grace_text.contains("[ ▸ 7.5s ]"),
        "narrow compact pill must show actual custom grace_ms=7500 value:\n{custom_grace_text}"
    );
    assert!(
        !custom_grace_text.contains("[ ▸ Def ]"),
        "narrow compact pill must not fall back to Def for custom grace_ms=7500:\n{custom_grace_text}"
    );

    // 7. OC3-B6: Settings Inspectors support continuous scrolling via inspector_view and Alt+Down/Up.
    let mut insp_app = camera_controls_app();
    insp_app.screen = SC_CAMERA_CONTROLS;
    insp_app.activity_open = true;
    insp_app.cam_ctrl_sel = 1; // rgb_blc_policy (long description)
    let _ = draw_text_at(&insp_app, 118, 24);
    let (sc, bounds, scroll0, max0) = insp_app.inspector_view.get();
    assert_eq!(sc, SC_CAMERA_CONTROLS);
    assert!(bounds.width > 0 && bounds.height > 0, "inspector_view bounds must be populated");
    assert!(max0 >= 2, "short Inspector must overflow enough to test intermediate scroll: max={max0}");
    assert_eq!(scroll0, 0);
    insp_app.on_key_event(KeyCode::Down, KeyModifiers::ALT);
    assert_eq!(insp_app.inspector_scroll, 1, "Alt+Down must step smoothly to offset 1");
    insp_app.on_key_event(KeyCode::Down, KeyModifiers::ALT);
    assert_eq!(insp_app.inspector_scroll, 2, "Alt+Down must step smoothly to offset 2");
    insp_app.on_key_event(KeyCode::Up, KeyModifiers::ALT);
    assert_eq!(insp_app.inspector_scroll, 1, "Alt+Up must step smoothly back to offset 1");

    // 8. OC3-B8: DoctorSheet counts and filters Unknown separately from Warn.
    let mut doc_sheet = DoctorSheet::from_checks(
        "alice",
        vec![
            DoctorCheckRow::from_report_check(DoctorCheck {
                id: "pass_check",
                state: DoctorState::Pass,
                detail: Some("ok".into()),
                reason: None,
            }),
            DoctorCheckRow::from_report_check(DoctorCheck {
                id: "warn_check",
                state: DoctorState::Warn,
                detail: Some("advisory".into()),
                reason: None,
            }),
            DoctorCheckRow::from_report_check(DoctorCheck {
                id: "unk_check",
                state: DoctorState::Unknown,
                detail: Some("needs root".into()),
                reason: None,
            }),
        ],
    );
    assert_eq!(doc_sheet.counts(), (1, 1, 0, 1, 0));
    doc_sheet.set_filter(DoctorFilter::Warn);
    assert_eq!(doc_sheet.filtered_indices(), vec![1]);
    doc_sheet.set_filter(DoctorFilter::Unknown);
    assert_eq!(doc_sheet.filtered_indices(), vec![2]);

    // 9. OC3-B9: Sheet scroll offsets normalize against reduced max_scroll after resize.
    let mut sr_sheet = SupportReportSheet::from_outcome(SupportReportOutcome {
        display_path: "~/r.txt".into(),
        copy_path: None,
        notice: "ok".into(),
        after_report: "share".into(),
        durability_warning: None,
        preview_lines: (0..40).map(|i| format!("line {i}")).collect(),
    });
    sr_sheet.max_scroll.set(20);
    sr_sheet.scroll = 20;
    // Simulate viewport enlargement reducing max_scroll to 5.
    sr_sheet.max_scroll.set(5);
    sr_sheet.scroll_by(-1);
    assert_eq!(
        sr_sheet.scroll, 4,
        "single upward scroll after enlargement must decrement from clamped max (5 -> 4)"
    );

    let mut doc_resize = DoctorSheet::from_checks("alice", vec![]);
    doc_resize.detail_max_scroll.set(12);
    doc_resize.detail_scroll = 12;
    doc_resize.detail_max_scroll.set(3);
    doc_resize.scroll_detail_by(-1);
    assert_eq!(doc_resize.detail_scroll, 2);

    // 10. OC3-B12: Failed Suspend::Uninstall keeps TUI open with error; success sets quit = true.
    let mut fail_uninst = test_app();
    fail_uninst.mock_sudo_status = Some(Box::new(|_| Ok(std::process::ExitStatus::from_raw(256))));
    fail_uninst.run_suspended_action(Suspend::Uninstall);
    assert!(
        !fail_uninst.quit,
        "failed uninstall must keep TUI open so user sees error modal"
    );
    assert!(fail_uninst.error.is_some());
    drain_loads(&mut fail_uninst);
    wait_live_done(&mut fail_uninst);

    let mut ok_uninst = test_app();
    ok_uninst.mock_sudo_status = Some(Box::new(|_| Ok(std::process::ExitStatus::from_raw(0))));
    ok_uninst.run_suspended_action(Suspend::Uninstall);
    assert!(ok_uninst.quit, "successful uninstall must set quit = true");
    drain_loads(&mut ok_uninst);
    wait_live_done(&mut ok_uninst);

    // 11. VM2-B12: Wallet labels align at 12 cols and Advanced toast fits cleanly without clipping.
    let mut wallet_app = visual_fixture(SC_KEYRING);
    wallet_app.keyring_armed = Some(true);
    let wallet_text = draw_text_at(&wallet_app, 120, 34);
    assert!(wallet_text.contains("  state     "), "{wallet_text}");
    assert!(wallet_text.contains("  sealed    "), "{wallet_text}");
    assert!(wallet_text.contains("  PCR check "), "{wallet_text}");
    assert!(wallet_text.contains("  TPM       "), "{wallet_text}");
    assert!(wallet_text.contains("  binding   "), "{wallet_text}");

    let mut mode_app = test_app();
    mode_app.set_advanced(true, false);
    let toast_msg = &mode_app.toasts.back().expect("mode toast").message;
    assert!(
        toast_msg.len() <= 50,
        "Advanced-mode toast must fit comfortably without clipping: {toast_msg:?}"
    );

    // 12. Security review M7/M8: newer daemon SettingsSnapshot wins over stale PreferencesState override;
    //     compact strip expansion scopes strictly to the current screen's flag.
    let mut ov_app = camera_controls_app();
    let t_old = ov_app.now();
    let t_new = t_old + Duration::from_secs(5);
    ov_app.preferences = Some(irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
        privileged_face_consent: Some(true),
        enforce_biopolicy: Some(true),
        consent_overridden: false,
        biopolicy_overridden: true,
        forbid_external_cameras: Some(false),
    });
    ov_app.preferences_observed_at = Some(t_old);
    ov_app.settings_observed_at = Some(t_new);
    ov_app.settings_origin = Some(irlume_common::client::SettingsOrigin::Daemon);
    let bio_obs = ov_app.setting_observation(irlume_common::settings::SettingKey::EnforceBiopolicy);
    assert_eq!(
        ov_app.daemon_env_override(irlume_common::settings::SettingKey::EnforceBiopolicy, &bio_obs),
        None,
        "strictly newer daemon SettingsSnapshot must not be overridden by stale PreferencesState"
    );

    ov_app.screen = SC_CAMERA_CONTROLS;
    ov_app.cam_ctrl_details_expanded = false;
    ov_app.settings_details_expanded = true;
    let narrow_cam = draw_text_at(&ov_app, 80, 24);
    assert!(
        !narrow_cam.contains("CLI: sudo irlume config"),
        "SC_SETTINGS expansion flag must not expand SC_CAMERA_CONTROLS compact strip:\n{narrow_cam}"
    );

    // 13. Overview Inspector Profiles fallback matches DaemonReach::Starting and AccessDenied.
    let mut reach_app = test_app();
    reach_app.daemon_up = false;
    reach_app.profiles_loaded = false;
    reach_app.profiles_load = None;
    reach_app.advanced = true;
    reach_app.recompute_visible();

    reach_app.daemon_reach = crate::commands::DaemonReach::Starting;
    let starting_text = draw_text_at(&reach_app, 130, 36);
    assert!(
        starting_text.contains("unknown (daemon starting)"),
        "Starting daemon must show matching Profiles fallback:\n{starting_text}"
    );

    reach_app.daemon_reach = crate::commands::DaemonReach::AccessDenied;
    let denied_text = draw_text_at(&reach_app, 130, 36);
    assert!(
        denied_text.contains("unknown (access denied)"),
        "AccessDenied daemon must show matching Profiles fallback:\n{denied_text}"
    );

    // 14. Settings Inspector scroll resets to 0 on `f` tab switch, inline filter, right-click, and scrollbar click.
    let mut reset_app = camera_controls_app();
    reset_app.screen = SC_CAMERA_CONTROLS;
    reset_app.inspector_scroll = 4;
    reset_app.on_key(KeyCode::Char('f'));
    assert_eq!(reset_app.inspector_scroll, 0, "'f' on Camera Controls must reset inspector_scroll");

    reset_app.screen = SC_SETTINGS;
    reset_app.inspector_scroll = 4;
    reset_app.on_key(KeyCode::Char('f'));
    assert_eq!(reset_app.inspector_scroll, 0, "'f' on Preferences must reset inspector_scroll");

    reset_app.screen = SC_CAMERA_CONTROLS;
    reset_app.cam_ctrl_tab = CameraControlsTab::All;
    reset_app.inspector_scroll = 4;
    reset_app.open_filter_bar();
    reset_app.on_key(KeyCode::Char('i'));
    assert_eq!(reset_app.inspector_scroll, 0, "inline filter change must reset inspector_scroll");
    reset_app.clear_filter_bar();

    let cam_area = Rect::new(0, 0, 120, 24);
    reset_app.cam_ctrl_sel = 0;
    let _ = draw_text_at(&reset_app, cam_area.width, cam_area.height);
    let second_row_hit = reset_app
        .setting_row_hits
        .borrow()
        .iter()
        .find(|(_, _, idx)| *idx == 1)
        .map(|(rect, _, _)| *rect)
        .expect("second camera control row hit");
    reset_app.inspector_scroll = 4;
    reset_app.on_right_click(second_row_hit.x, second_row_hit.y, cam_area);
    assert_eq!(reset_app.cam_ctrl_sel, 1);
    assert_eq!(
        reset_app.inspector_scroll, 0,
        "right-clicking another setting must reset inspector_scroll"
    );
    reset_app.context_menu = None;

    let sb_click = reset_app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            matches!(click, Click::ScrollCameraControls(pos) if *pos != reset_app.cam_ctrl_sel)
                .then_some(*rect)
        })
        .expect("Camera Controls scrollbar click target");
    reset_app.inspector_scroll = 4;
    reset_app.on_click(sb_click.x, sb_click.y, cam_area);
    assert_eq!(
        reset_app.inspector_scroll, 0,
        "Camera Controls scrollbar jump to another setting must reset inspector_scroll"
    );

    // 15. Wide overflowing Diagnostics preserves single-line fix tags without double-wrapping.
    let mut diag_app = live_test_app();
    diag_app.advanced = true;
    diag_app.recompute_visible();
    diag_app.screen = SC_REPAIR;
    diag_app.repair = (0..18)
        .map(|i| Check {
            label: format!("Check {i:02}"),
            sev: Sev::Warn,
            detail: "long diagnostic detail text that reaches right up to the available row width"
                .into(),
            fix: Fix::Root(RootFix::RestartDaemon),
        })
        .collect();
    let diag_text = draw_text_at(&diag_app, 120, 24);
    assert!(
        diag_text
            .lines()
            .any(|l| l.contains("Check 00") && l.contains("[ Fix (sudo) ]")),
        "wide overflowing Diagnostics check row must keep fix tag on a single line:\n{diag_text}"
    );

    // 16. Narrow short Faces (74x8) still renders the short account-sharing fact line even when tips overflow.
    let mut short_faces = test_app();
    short_faces.daemon_up = true;
    short_faces.profiles_loaded = true;
    short_faces.profiles = vec![profile("Alice", &["s1"])];
    let short_area = Rect::new(0, 0, 74, 8);
    let mut short_term =
        Terminal::new(TestBackend::new(short_area.width, short_area.height)).unwrap();
    short_term
        .draw(|f| short_faces.draw_profiles(f, short_area))
        .unwrap();
    let short_text = rendered(&short_term);
    assert!(
        short_text.contains("One profile per person sharing this Linux account (up to 3)."),
        "short narrow Faces (74x8) must still render account-sharing fact line:\n{short_text}"
    );
}

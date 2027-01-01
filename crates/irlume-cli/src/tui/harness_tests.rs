// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Shared test fixtures, fake daemon helpers, and rendering helpers.

/// Make navigation side-effect-free in tests: `enter_screen` fires
/// refresh workers (light poll, probes, profiles, cameras, keyring
/// diagnostic, attempt record) that send REAL daemon requests on
/// background threads,
/// which can outlive this test's isolation window and land on a later
/// test's mock socket (observed as its server loop breaking early).
/// Pre-filling each worker receiver makes every refresh early-return.
fn inert_workers(app: &mut App) {
    let (_t, r) = mpsc::channel();
    app.light_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.probes_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.profiles_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.camera_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.keyring_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.attempts_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.settings_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.reconnect_load = Some(r);
    let (_t, r) = mpsc::channel();
    app.pam_plan_load = Some(r);
}

fn app_with_user(user: &str) -> App {
    let mut a = test_app();
    a.user = user.into();
    a
}

fn test_app() -> App {
    let caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    let mut app = App {
        backend: BackendPreferences {
            observe: Some(Arc::new(|| {
                backend_fixture(None, None, LiteRtEligibility::Unconfirmed)
            })),
            observe_tier: Some(Arc::new(|| None)),
            ..BackendPreferences::default()
        },
        mock_sudo_status: None,
        freshness: Freshness::default(),
        clock_override: None,
        wall_override: None,
        usable_sources: [false; 14],
        show_live: false,
        live: None,
        live_load: None,
        live_epoch: None,
        capture_blocked: false,
        unbound_health_fault: false,
        camera_epoch: None,
        classified_epoch: None,
        camera_confirmation: None,
        selected_camera_choice: None,
        selected_profile_identity: None,
        faces_expanded: Default::default(),
        faces_expanded_parked: None,
        qualification_load: None,
        identify_checked_at: None,
        user: "testuser".into(),
        screen: SC_WELCOME,
        sel: 0,
        handoff_listener: None,
        pending_handoff: None,
        launch_destination: None,
        profiles: Vec::new(),
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        cam_details: false,
        keyring_refresh_queued: false,
        keyring_running_generation: 0,
        keyring_armed: None,
        keyring_policy: None,
        keyring_drift: None,
        keyring_checked_at: None,
        keyring_load: None,
        keyring_generation: 0,
        keyring_kind: None,
        attempts: None,
        attempts_load: None,
        nodes: Vec::new(),
        pairs: Vec::new(),
        pairs_known: false,
        capture_mode: None,
        roles_epoch: None,
        camera_load: None,
        camera_refresh_requested: false,
        activity: activity::Activity::default(),
        input: None,
        confirm: None,
        mouse_select: false,
        mouse_output: Vec::new(),
        pointer: None,
        action_click: None,
        overlay_rect: std::cell::Cell::new(None),
        dialog_lock_hint: false,
        input_reveal: false,
        toasts: std::collections::VecDeque::new(),
        pending_toast: None,
        log_seq: 0,
        toast_seq: 0,
        click_targets: std::cell::RefCell::new(Vec::new()),
        window_area: std::cell::Cell::new(None),
        dialog_view: std::cell::Cell::new((Rect::default(), 0)),
        dialog_scroll: std::cell::Cell::new(0),
        page_view: std::cell::Cell::new((usize::MAX, Rect::default(), 0, 0)),
        show_help: false,
        more_actions: None,
        sections: None,
        action_focus: None,
        action_reveal: std::cell::Cell::new(false),
        hub_sel: 0,
        op: None,
        enroll: None,
        enrollment_result: None,
        enroll_merge: None,
        fp: FpInfo::default(),
        recovery: None,
        suspend: None,
        resume_enroll: None,
        resume_enroll_generation: None,
        resume_new_enroll_on_load: None,
        identify_result: None,
        repair: Vec::new(),
        repair_recheck: None,
        pending_repair_label: None,
        suspended_repair_label: None,
        configured_pair_confirmation: None,
        repair_sel: 0,
        repair_tab: DiagnosticsTab::All,
        repair_expanded: false,
        pam_sel: 0,
        pam_reveal: std::cell::Cell::new(false),
        pam_show_uninstalled: false,
        repair_reveal: std::cell::Cell::new(false),
        repair_click: None,
        cam_sel: 0,
        heavy: None,
        heavy_known: true,
        heavy_load: None,
        heavy_at: std::time::Instant::now(),
        error: None,
        daemon_up: false,
        daemon_reach: crate::commands::DaemonReach::Down,
        light_reach: crate::commands::DaemonReach::Down,
        daemon_absent_confirmed: true,
        enroll_error: None,
        enroll_query_failure: None,
        health: None,
        preferences: None,
        preferences_observed_at: None,
        settings_snapshot: None,
        settings_origin: None,
        settings_observed_at: None,
        settings_read_only: None,
        settings_load: None,
        restart_needed: false,
        cam_ctrl_tab: CameraControlsTab::All,
        cam_ctrl_sel: 0,
        cam_ctrl_scroll: std::cell::Cell::new(0),
        cam_ctrl_page_h: std::cell::Cell::new(1),
        cam_ctrl_details_expanded: false,
        settings_tab: SettingsControlsTab::All,
        settings_sel: 0,
        settings_reveal: std::cell::Cell::new(false),
        settings_last_area: std::cell::Cell::new((0, 0)),
        settings_selected_primary_visible: std::cell::Cell::new(false),
        settings_filter_anchor: None,
        settings_details_expanded: false,
        v4l2_inspect: V4l2InspectState::Idle,
        v4l2_inspect_gen: 0,
        v4l2_inspect_load: None,
        palette: None,
        context_menu: None,
        page_context_menu: None,
        setting_row_hits: std::cell::RefCell::new(Vec::new()),
        page_row_hits: std::cell::RefCell::new(Vec::new()),
        nav_back: Vec::new(),
        nav_forward: Vec::new(),
        window_focused: true,
        reconnect_deadline: None,
        reconnect_next_probe: None,
        reconnect_load: None,
        split_ratio_pct: None,
        split_divider_click: None,
        active_drag: None,
        active_drag_anchor: None,
        split_drag_moved: false,
        drag_regions: std::cell::RefCell::new(Vec::new()),
        drag_thumbs: std::cell::RefCell::new(Vec::new()),
        dialog_scroll_layer: std::cell::Cell::new(None),
        help_scroll: std::cell::Cell::new(0),
        input_cursor: std::cell::Cell::new(TextCursor::default()),
        more_actions_cursor: std::cell::Cell::new(TextCursor::default()),
        more_actions_scroll: std::cell::Cell::new(0),
        more_actions_page_h: std::cell::Cell::new(8),
        more_actions_desc_scroll: std::cell::Cell::new(0),
        more_actions_desc_max: std::cell::Cell::new(0),
        more_actions_desc_rect: std::cell::Cell::new(Rect::default()),
        cam_page_mode: std::cell::Cell::new((false, 0)),
        cam_summary_scroll: std::cell::Cell::new(0),
        cam_candidate_scroll: std::cell::Cell::new(0),
        cam_candidate_view: std::cell::Cell::new((Rect::default(), 0)),
        palette_cursor: std::cell::Cell::new(TextCursor::default()),
        palette_scroll: std::cell::Cell::new(0),
        palette_page_h: std::cell::Cell::new(10),
        palette_recent: Vec::new(),
        inspector_scroll: 0,
        inspector_view: std::cell::Cell::new((usize::MAX, Rect::default(), 0, 0)),
        inspector_pane_rect: std::cell::Cell::new((usize::MAX, Rect::default())),
        pam_plan: None,
        pam_plan_load: None,
        is_nixos: crate::nixos::host_is_nixos(),
        doctor_sheet: None,
        doctor_sheet_bg: None,
        camera_diag_sheet: None,
        support_report_sheet: None,
        support_report_bg: None,
        logs_drawer: None,
        auth_test_sheet: None,
        doctor_sheet_runner: Some(|_| Vec::new()),
        filter_bar: None,
        filter_bar_scroll: std::cell::Cell::new(0),
        clipboard_output: Vec::new(),
        act_scroll: 0,
        activity_open: false,
        activity_history_open: false,
        reduce_motion: false,
        visible: App::compute_visible(&caps, VisibilityInputs::default(), &[]),
        advanced: false,
        advanced_session_override: false,
        checklist_dismissed: false,
        high_contrast_pref: false,
        ui_prefs_path: None,
        reported_caps: caps,
        known_uvc_paths: Vec::new(),
        caps,
        fp_present: false,
        fp_known: true,
        profiles_load: None,
        profiles_loaded: false,
        ir_ratio_calibrated: None,
        require_eyes_open: false,
        profile_generation: None,
        input_profile_generation: None,
        probes: Probes::default(),
        probes_load: None,
        probes_landed: false,
        light_load: None,
        pam_cache: PamCache::default(),
        fp_coverage: Vec::new(),
        spin: 0,
        quit: false,
    };
    app.mark_fixture_observations_fresh(Instant::now());
    app
}

/// A running-op placeholder whose worker never answers (the receiver stays
/// empty). The sender is returned so the channel stays open for the test.
fn fake_op() -> (mpsc::Sender<(bool, String)>, Op) {
    let (tx, rx) = mpsc::channel();
    (
        tx,
        Op {
            label: "Identify".into(),
            tag: OpTag::Identify,
            rx,
        },
    )
}

fn fake_enroll(base: usize, target: usize) -> (mpsc::Sender<WMsg>, EnrollUi) {
    let (tx, rx) = mpsc::channel();
    (
        tx,
        EnrollUi {
            generation: None,
            session_merge: None,
            rx,
            stop: Arc::new(AtomicBool::new(false)),
            profile: "p".into(),
            last: None,
            viewfinder: None,
            phase: EnrollmentPhase::default(),
            capture_started_at: None,
            saw_capture_framing: false,
            camera_pair_at_start: None,
            capture_framing: None,
            count: None,
            stalled: None,
            captured: 0,
            target,
            base,
            ambient_base: 0,
            improve: false,
        },
    )
}

/// Flatten a TestBackend buffer into one string (rows joined by newlines)
/// for substring assertions on rendered output.
fn rendered(term: &Terminal<TestBackend>) -> String {
    let buf = term.backend().buffer();
    let mut out = String::new();
    for (i, cell) in buf.content.iter().enumerate() {
        if i > 0 && i % buf.area.width as usize == 0 {
            out.push('\n');
        }
        out.push_str(cell.symbol());
    }
    out
}

/// Hold ENV_LOCK and point IRLUME_SOCKET at a nonexistent path for the
/// guard's lifetime. Every test that can trigger a daemon request (directly
/// or on a worker thread) must hold one: a dev box may be running a REAL
/// irlumed, and e.g. Request::Identify would fire its camera.
struct DeadSocket {
    _lock: std::sync::MutexGuard<'static, ()>,
    old: Option<std::ffi::OsString>,
}

fn dead_socket() -> DeadSocket {
    let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old = std::env::var_os("IRLUME_SOCKET");
    std::env::set_var("IRLUME_SOCKET", "/nonexistent/irlume-test.sock");
    DeadSocket { _lock: lock, old }
}

impl Drop for DeadSocket {
    fn drop(&mut self) {
        match self.old.take() {
            Some(v) => std::env::set_var("IRLUME_SOCKET", v),
            None => std::env::remove_var("IRLUME_SOCKET"),
        }
    }
}

/// Drive poll() until the async op finishes (its worker thread answers with
/// the dead-socket connect error). Must be called while a DeadSocket guard
/// is held so the worker cannot race onto a real socket.
fn wait_op_done(app: &mut App) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while app.op.is_some() && std::time::Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.op.is_none(), "async op never finished");
    drain_loads(app);
}

/// Drive poll() until every in-flight background load (including `live_load`
/// and `qualification_load`) has answered so no worker outlives the test's
/// `IRLUME_SOCKET` / `ENV_LOCK` guard.
fn wait_live_done(app: &mut App) {
    drain_loads(app);
}

/// Drive poll() until the guided-enroll worker ends (dead socket → Err).
fn wait_enroll_done(app: &mut App) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while app.enroll.is_some() && std::time::Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.enroll.is_none(), "enroll worker never finished");
    drain_loads(app);
}

/// Wait for every in-flight background load to land (or the budget to
/// run out), so a test that triggered spawns does not leak workers into
/// the NEXT test's environment: a leaked worker reads IRLUME_SOCKET at
/// request time and connects to whatever socket that test set up.
fn drain_loads(app: &mut App) {
    if let Some(drawer) = app.logs_drawer.as_mut() {
        drawer.stop_and_reap();
    }
    if let Some(sheet) = app.camera_diag_sheet.as_ref() {
        sheet.cancel.store(true, Ordering::Relaxed);
    }
    if let Some(sheet) = app.auth_test_sheet.as_ref() {
        sheet.cancel.store(true, Ordering::Relaxed);
    }
    if let Some(load) = app.v4l2_inspect_load.as_ref() {
        load.cancel.store(true, Ordering::Relaxed);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while (app.live_load.is_some()
        || app.qualification_load.is_some()
        || app.light_load.is_some()
        || app.backend.load.is_some()
        || app.backend.tier_load.is_some()
        || app.probes_load.is_some()
        || app.profiles_load.is_some()
        || app.camera_load.is_some()
        || app.heavy_load.is_some()
        || app.keyring_load.is_some()
        || app.attempts_load.is_some()
        || app.settings_load.is_some()
        || app.v4l2_inspect_load.is_some()
        || app.reconnect_load.is_some()
        || app.pam_plan_load.is_some()
        || app.doctor_sheet.as_ref().is_some_and(|s| s.rx.is_some())
        || app.doctor_sheet_bg.is_some()
        || app
            .camera_diag_sheet
            .as_ref()
            .is_some_and(|s| s.rx.is_some())
        || app
            .support_report_sheet
            .as_ref()
            .is_some_and(|s| s.rx.is_some())
        || app.support_report_bg.is_some()
        || app.auth_test_sheet.as_ref().is_some_and(|s| s.rx.is_some()))
        && std::time::Instant::now() < deadline
    {
        app.poll();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        app.live_load.is_none()
            && app.qualification_load.is_none()
            && app.light_load.is_none()
            && app.backend.load.is_none()
            && app.backend.tier_load.is_none()
            && app.probes_load.is_none()
            && app.profiles_load.is_none()
            && app.camera_load.is_none()
            && app.heavy_load.is_none()
            && app.keyring_load.is_none()
            && app.attempts_load.is_none()
            && app.settings_load.is_none()
            && app.v4l2_inspect_load.is_none()
            && app.reconnect_load.is_none()
            && app.pam_plan_load.is_none()
            && app.doctor_sheet.as_ref().is_none_or(|s| s.rx.is_none())
            && app.doctor_sheet_bg.is_none()
            && app
                .camera_diag_sheet
                .as_ref()
                .is_none_or(|s| s.rx.is_none())
            && app
                .support_report_sheet
                .as_ref()
                .is_none_or(|s| s.rx.is_none())
            && app.support_report_bg.is_none()
            && app.auth_test_sheet.as_ref().is_none_or(|s| s.rx.is_none()),
        "background loads must finish before releasing the test socket (live={} qual={} light={} backend={} tier={} probes={} profiles={} camera={} heavy={} keyring={} attempts={} settings={} v4l2={} reconnect={} pam_plan={} doctor={} doctor_bg={} cam_diag={} sr={} sr_bg={} auth={})",
        app.live_load.is_some(),
        app.qualification_load.is_some(),
        app.light_load.is_some(),
        app.backend.load.is_some(),
        app.backend.tier_load.is_some(),
        app.probes_load.is_some(),
        app.profiles_load.is_some(),
        app.camera_load.is_some(),
        app.heavy_load.is_some(),
        app.keyring_load.is_some(),
        app.attempts_load.is_some(),
        app.settings_load.is_some(),
        app.v4l2_inspect_load.is_some(),
        app.reconnect_load.is_some(),
        app.pam_plan_load.is_some(),
        app.doctor_sheet.as_ref().is_some_and(|s| s.rx.is_some()),
        app.doctor_sheet_bg.is_some(),
        app.camera_diag_sheet.as_ref().is_some_and(|s| s.rx.is_some()),
        app.support_report_sheet.as_ref().is_some_and(|s| s.rx.is_some()),
        app.support_report_bg.is_some(),
        app.auth_test_sheet.as_ref().is_some_and(|s| s.rx.is_some()),
    );
}

/// Accept connections on a fake daemon's `listener` until one sends a
/// request that `wanted` accepts, and return that connection, a reader
/// on it and the request line. IRLUME_SOCKET is process-wide, so a
/// background worker another test left running can connect first:
/// every other request gets an error reply and is skipped. Panics
/// after 10 s without a wanted request.
fn accept_wanted(
    listener: &std::os::unix::net::UnixListener,
    wanted: fn(&Request) -> bool,
) -> (
    std::os::unix::net::UnixStream,
    std::io::BufReader<std::os::unix::net::UnixStream>,
    String,
) {
    use std::io::{BufRead, Write};
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut skipped = Vec::new();
    loop {
        assert!(
            Instant::now() < deadline,
            "no wanted request within 10 s; skipped {skipped:?}"
        );
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(error) => panic!("fake daemon accept failed: {error}; skipped {skipped:?}"),
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        if serde_json::from_str::<Request>(&line).is_ok_and(|request| wanted(&request)) {
            return (stream, reader, line);
        }
        let refusal = Response::Error("fake daemon: not the request under test".into());
        let _ = writeln!(stream, "{}", serde_json::to_string(&refusal).unwrap());
        skipped.push(line);
    }
}

/// Point IRLUME_SOCKET at a fake daemon on `path` for the one request
/// a test is about, taken with `accept_wanted`: it answers `reply`
/// after `delay` and returns the request. The socket is removed as
/// soon as that request arrives, so a refresh after it finds no socket
/// and fails fast instead of queueing here.
fn serve_one(
    path: &std::path::Path,
    wanted: fn(&Request) -> bool,
    reply: Response,
    delay: Duration,
) -> std::thread::JoinHandle<Request> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
    std::env::set_var("IRLUME_SOCKET", path);
    let path = path.to_owned();
    std::thread::spawn(move || {
        let (mut stream, _, line) = accept_wanted(&listener, wanted);
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        std::thread::sleep(delay);
        writeln!(stream, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
        serde_json::from_str(&line).unwrap()
    })
}

/// The fake daemon replies with an error to a request it was not set
/// up for and keeps waiting; the wanted request gets the reply, and
/// the socket is gone once it has.
#[test]
fn fake_daemon_refuses_other_requests_and_serves_the_wanted_one() {
    let _guard = dead_socket();
    let path = std::env::temp_dir().join(format!(
        "irlume-tui-fake-daemon-{}.sock",
        std::process::id()
    ));
    let server = serve_one(
        &path,
        |request| matches!(request, Request::ListCameras),
        Response::Cameras(vec![]),
        Duration::ZERO,
    );
    let other = crate::daemon_request(&Request::KeyringInfo {
        user: "testuser".into(),
    });
    assert!(matches!(other, Ok(Response::Error(_))), "{other:?}");
    let wanted = crate::daemon_request(&Request::ListCameras);
    assert!(
        matches!(&wanted, Ok(Response::Cameras(cameras)) if cameras.is_empty()),
        "{wanted:?}"
    );
    assert!(matches!(server.join().unwrap(), Request::ListCameras));
    assert!(!path.exists(), "the socket outlived the wanted request");
}

/// Render the full frame at 120x50 and return the flattened text.
fn draw_text(app: &App) -> String {
    let mut term = Terminal::new(TestBackend::new(120, 50)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    rendered(&term)
}

/// The first rendered line containing `needle`, for row-scoped assertions:
/// a badge must be tied to ITS row, not merely found somewhere on screen.
fn row_with<'a>(text: &'a str, needle: &str) -> &'a str {
    text.lines()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no line contains '{needle}':\n{text}"))
}

fn profile(name: &str, scans: &[&str]) -> ProfileSummary {
    ProfileSummary {
        name: name.into(),
        scans: scans.iter().map(|s| s.to_string()).collect(),
        scans_by_recognizer: Default::default(),
        live_recognizer: None,
        ir: None,
        scan_captured_at: Vec::new(),
        coverage: None,
    }
}

/// An added camera group (ADR-0024) with one entry per (profile,
/// scans), each captured at `captured_at` (undated when `None`).
fn camera_group(
    id: &str,
    entries: &[(&str, usize)],
    captured_at: Option<u64>,
) -> irlume_common::CameraGroupSummary {
    irlume_common::CameraGroupSummary {
        id: id.into(),
        rgb: Some("0000:0001".into()),
        ir: Some("0000:0001".into()),
        connected: true,
        selected: false,
        stale: false,
        generation: 1,
        profiles: entries
            .iter()
            .map(
                |(profile, scans)| irlume_common::CameraGroupProfileSummary {
                    profile: (*profile).into(),
                    scans: *scans,
                    capture_target_met: *scans >= ENROLL_SCANS,
                    calibration_fittable: false,
                    compatible_rgb_candidates: *scans,
                    compatible_ir_pairs: 0,
                    calibrated: false,
                    first_captured_at: captured_at,
                    last_captured_at: captured_at,
                },
            )
            .collect(),
        connected_handle: None,
    }
}

fn check_row(label: &str, sev: Sev, fix: Fix) -> Check {
    Check {
        label: label.into(),
        sev,
        detail: format!("{label} detail"),
        fix,
    }
}

fn good_report(guidance: &str) -> PositionReport {
    PositionReport {
        face: true,
        face_frac: 0.3,
        centered: true,
        yaw_asym: 0.1,
        pitch_frac: 0.5,
        brightness: 120.0,
        ir_ok: true,
        quality: 85,
        well_framed: true,
        guidance: guidance.into(),
        viewfinder: None,
    }
}

fn test_cue(report: PositionReport) -> WMsg {
    WMsg::Cue {
        report,
        sampled_at: Instant::now(),
    }
}

// Regression: f00f316. A long modal body must be fully visible: the box
// grows to the wrapped line count instead of clipping at the old fixed
// height of 5 (three body rows).
/// Click text as displayed, independently of the registered hit targets.
fn click_text(app: &mut App, text: &str) {
    let mut term = Terminal::new(TestBackend::new(120, 50)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let screen = rendered(&term);
    let (y, x) = screen
        .lines()
        .enumerate()
        .find_map(|(y, line)| {
            line.find(text)
                .map(|byte| (y, line[..byte].chars().count()))
        })
        .unwrap_or_else(|| panic!("missing {text:?}:\n{screen}"));
    app.on_click(x as u16, y as u16, Rect::new(0, 0, 120, 50));
}

/// The whole frame at `width`x`height`, flattened.
fn draw_text_at(app: &App, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    rendered(&term)
}

/// Where the last frame put the first click target `wanted` accepts.
fn target_rect(app: &App, wanted: impl Fn(Click) -> bool) -> Option<Rect> {
    app.click_targets
        .borrow()
        .iter()
        .find(|(_, click)| wanted(*click))
        .map(|(rect, _)| *rect)
}

/// Every `[k]` the page draws at `width`x`height` (one ASCII letter or
/// digit in brackets), as the key and the cell of its `[`. The frame's
/// click targets stay in `app.click_targets`.
fn page_keys(app: &App, width: u16, height: u16) -> Vec<(char, u16, u16)> {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let area = page_area(app, width, height);
    let buffer = term.backend().buffer();
    let mut keys = Vec::new();
    for y in area.y..area.bottom() {
        for x in area.x..area.right().saturating_sub(2) {
            let mut key = buffer[(x + 1, y)].symbol().chars();
            if let (Some(k), None) = (key.next(), key.next()) {
                if k.is_ascii_alphanumeric()
                    && buffer[(x, y)].symbol() == "["
                    && buffer[(x + 2, y)].symbol() == "]"
                {
                    keys.push((k, x, y));
                }
            }
        }
    }
    keys
}

/// The key of the click target `on_click` would use at a cell (the
/// first containing it); `None` for no target or a non-key target.
fn key_at(app: &App, x: u16, y: u16) -> Option<KeyCode> {
    app.click_targets
        .borrow()
        .iter()
        .find(|(rect, _)| rect.contains((x, y).into()))
        .and_then(|(_, click)| match click {
            Click::Key(key) => Some(*key),
            _ => None,
        })
}

fn preference_fixture(ir_only: bool) -> irlume_common::PreferencesState {
    irlume_common::PreferencesState {
        face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::Explicit(
            if ir_only {
                irlume_common::config::FaceSensorPolicy::IrOnlyExperimental
            } else {
                irlume_common::config::FaceSensorPolicy::Dual
            },
        ),
        privileged_face_consent: Some(false),
        enforce_biopolicy: Some(true),
        consent_overridden: false,
        biopolicy_overridden: false,
        forbid_external_cameras: None,
    }
}

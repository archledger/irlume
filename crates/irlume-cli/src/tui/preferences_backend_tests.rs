// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Inference backend selection, Preferences toggles, focus/color invariants, and screen-wide sweeps.

fn backend_fixture(
    selected: Option<Backend>,
    reply: Option<irlume_common::backend_status::BackendStatus>,
    litert: LiteRtEligibility,
) -> BackendSnapshot {
    let configured = selected.map(backend_selection);
    let active = configured.filter(|selected| reply.is_some_and(|r| r.confirmed(*selected)));
    BackendSnapshot {
        observation: BackendObservation {
            configured: configured.ok_or(SelectionError::Invalid),
            selection_stable: configured.is_some(),
            active,
            starting: reply == Some(irlume_common::backend_status::BackendStatus::starting()),
            query_error: reply.is_none().then_some(std::io::ErrorKind::NotFound),
            reported: reply,
        },
        litert,
    }
}

fn backend_selection(backend: Backend) -> irlume_common::backend::Selection {
    match backend {
        Backend::Hybrid => irlume_common::backend::Selection::default(),
        Backend::LiteRt => irlume_common::backend::Selection {
            backend,
            generation: [7; 16],
        },
    }
}

#[test]
fn preferences_caption_counts_the_backend_observation() {
    use irlume_common::backend_status::BackendStatus;
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    let now = Instant::now();
    app.clock_override = Some(now);
    app.mark_fixture_observations_fresh(now - Duration::from_secs(2));
    let snapshot = || {
        backend_fixture(
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(backend_selection(Backend::Hybrid))),
            LiteRtEligibility::NeedsPreflight,
        )
    };
    app.backend.snapshot = Some((now - Duration::from_secs(4), snapshot()));
    let caption = app.page_observation();
    assert!(caption.contains("observations ≤4s old"), "{caption}");
    assert!(
        app.live_details()
            .lines()
            .any(|line| line == "Backend status: checked 4s ago"),
        "{}",
        app.live_details()
    );

    app.backend.snapshot = Some((now - Duration::from_secs(11), snapshot()));
    let caption = app.page_observation();
    assert!(
        caption.contains("some observations unavailable") && !caption.contains('≤'),
        "fresh preferences must not hide a stale backend row: {caption}"
    );
    assert!(
        app.live_details()
            .lines()
            .any(|line| line == "Backend status: unavailable; last successful check 11s ago"),
        "{}",
        app.live_details()
    );
    // A stale read being replaced says so, as the other sources do.
    let (_reading, load) = mpsc::channel();
    app.backend.load = Some(load);
    assert!(
        app.live_details()
            .lines()
            .any(|line| line
                == "Backend status: unavailable; last successful check 11s ago; updating"),
        "{}",
        app.live_details()
    );
    // The first read is still pending.
    app.backend.snapshot = None;
    let caption = app.page_observation();
    assert!(
        caption.contains("some observations unavailable") && !caption.contains('≤'),
        "{caption}"
    );
    assert!(
        app.live_details()
            .lines()
            .any(|line| line == "Backend status: checking…"),
        "{}",
        app.live_details()
    );
    // The backend clock belongs to Preferences alone.
    app.screen = SC_PROFILES;
    let caption = app.page_observation();
    assert!(caption.contains("observations ≤2s old"), "{caption}");
}

fn backend_tui_key(app: &mut App, key: KeyCode, width: u16, height: u16) {
    use ratatui::crossterm::event::{KeyEvent, KeyModifiers};
    app.on_window_event(
        Event::Key(KeyEvent::new(key, KeyModifiers::NONE)),
        Rect::new(0, 0, width, height),
    );
}

fn backend_tui_frame(app: &App, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|frame| app.draw_window(frame)).unwrap();
    rendered(&term)
}

#[test]
fn backend_tui_confirms_fixed_admin_invocation() {
    use irlume_common::backend_status::BackendStatus;
    use std::os::unix::process::ExitStatusExt as _;
    use std::sync::atomic::AtomicUsize;
    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    app.user = "--user-not-an-argument".into();
    app.preferences = Some(preference_fixture(false));
    let old = backend_selection(Backend::Hybrid);
    app.backend.snapshot = Some((
        app.now(),
        backend_fixture(
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(old)),
            LiteRtEligibility::NeedsPreflight,
        ),
    ));
    let launches = Arc::new(AtomicUsize::new(0));
    let calls = launches.clone();
    app.mock_sudo_status = Some(Box::new(move |cmd| {
        let exe = App::self_exe();
        let args: Vec<_> = cmd.get_args().collect();
        let fixed = ["auth", "backend", "set", "litert", "--yes"];
        if crate::is_root() {
            assert_eq!(cmd.get_program(), exe.as_str());
            assert_eq!(args, fixed);
        } else {
            let program = std::path::Path::new(cmd.get_program());
            assert!(
                program.is_absolute()
                    && program.file_name() == Some(std::ffi::OsStr::new("sudo")),
                "expected fixed-path sudo, got {program:?}"
            );
            assert_eq!(args[0], exe.as_str());
            assert_eq!(args[1..], fixed);
        }
        calls.fetch_add(1, Ordering::Relaxed);
        Ok(std::process::ExitStatus::from_raw(0))
    }));
    let (w, h) = (80, 24);
    backend_tui_frame(&app, w, h);
    backend_tui_key(&mut app, KeyCode::Enter, w, h);
    assert!(app.confirm.is_none() && app.suspend.is_none());
    backend_tui_key(&mut app, KeyCode::Char('?'), w, h);
    assert!(app.help_body().contains("Inference backend"));
    backend_tui_key(&mut app, KeyCode::Esc, w, h);

    backend_tui_key(&mut app, KeyCode::F(6), w, h);
    for _ in 0..8 {
        if app.focused_action().is_some_and(|(key, _)| key == "s") {
            break;
        }
        backend_tui_key(&mut app, KeyCode::Down, w, h);
    }
    assert_eq!(
        app.focused_action().map(|(key, _)| key),
        Some("s"),
        "the backend action is missing from the Preferences keyboard walk"
    );
    let focused = backend_tui_frame(&app, w, h);
    assert!(focused.contains("[s] Select LiteRT"), "{focused}");
    eprintln!("80x24 focused action\n{focused}");
    backend_tui_key(&mut app, KeyCode::Enter, w, h);
    let dialog = backend_tui_frame(&app, w, h);
    assert!(dialog.contains("every account"), "{dialog}");
    assert!(dialog.contains("face sign-in"), "{dialog}");
    assert!(dialog.contains("own backend"), "{dialog}");
    assert!(dialog.contains("missing or invalid"), "{dialog}");
    assert!(dialog.contains("Verify password sign-in"), "{dialog}");
    eprintln!("80x24 confirmation\n{dialog}");
    backend_tui_key(&mut app, KeyCode::Enter, w, h);
    assert!(app.suspend.is_none());
    backend_tui_key(&mut app, KeyCode::Esc, w, h);
    assert!(app.confirm.is_none() && app.suspend.is_none());
    assert_eq!(launches.load(Ordering::Relaxed), 0);

    // A pre-action reply, even a ready reply, cannot land after the
    // command. The replacement can report pending even on exit 0.
    let (tx, rx) = mpsc::channel();
    assert!(app.backend.cycle.begin());
    app.backend.load = Some(rx);
    app.backend.observe = Some(Arc::new(|| {
        backend_fixture(
            Some(Backend::LiteRt),
            Some(BackendStatus::starting()),
            LiteRtEligibility::NeedsPreflight,
        )
    }));
    backend_tui_key(&mut app, KeyCode::Char(' '), w, h);
    backend_tui_key(&mut app, KeyCode::Char('y'), w, h);
    let action = app.suspend.take().expect("confirmed fixed action");
    assert!(matches!(action, Suspend::BackendSwitch(Backend::LiteRt)));
    assert_eq!(launches.load(Ordering::Relaxed), 0);
    app.run_suspended_action(action);
    app.refresh_after_suspend(true);
    assert_eq!(launches.load(Ordering::Relaxed), 1);
    let after = backend_tui_frame(&app, 120, 40);
    assert!(after.contains("Configured: checking"), "{after}");
    assert!(!after.contains("Active: Hybrid"), "{after}");
    tx.send((
        app.now(),
        backend_fixture(
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(old)),
            LiteRtEligibility::NeedsPreflight,
        ),
    ))
    .unwrap();
    app.poll();
    assert!(app.backend.snapshot.is_none(), "discard the old reply");
    drain_loads(&mut app);
    let pending = backend_tui_frame(&app, 120, 40);
    assert!(pending.contains("Configured: LiteRT"), "{pending}");
    assert!(
        pending.contains("Active: unconfirmed (engine starting)"),
        "{pending}"
    );
    assert!(!pending.contains("Active: LiteRT"), "{pending}");
    eprintln!("120x40 after successful command, restart pending\n{pending}");
}

#[test]
fn backend_tui_refreshes_after_delayed_successful_return() {
    check_delayed_backend_reentry(0);
}

#[test]
fn backend_tui_refreshes_after_delayed_failed_return() {
    check_delayed_backend_reentry(1);
}

fn check_delayed_backend_reentry(exit: i32) {
    use irlume_common::backend_status::BackendStatus;
    use std::os::unix::process::ExitStatusExt as _;

    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    let start = app.now();
    app.clock_override = Some(start);
    app.backend.snapshot = Some((
        start,
        backend_fixture(
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(backend_selection(Backend::Hybrid))),
            LiteRtEligibility::NeedsPreflight,
        ),
    ));
    app.backend.observe = Some(Arc::new(|| {
        backend_fixture(
            Some(Backend::LiteRt),
            Some(BackendStatus::ready(backend_selection(Backend::LiteRt))),
            LiteRtEligibility::NeedsPreflight,
        )
    }));
    app.mock_sudo_status = Some(Box::new(move |cmd| {
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            &args[args.len() - 5..],
            ["auth", "backend", "set", "litert", "--yes"]
        );
        Ok(std::process::ExitStatus::from_raw(exit << 8))
    }));
    let (w, h) = (80, 24);
    backend_tui_frame(&app, w, h);
    backend_tui_key(&mut app, KeyCode::Char('s'), w, h);
    backend_tui_key(&mut app, KeyCode::Char('y'), w, h);
    let action = app.suspend.take().expect("explicit keyboard confirmation");
    app.run_suspended_action(action);
    let requested_while_cooked = app.backend.load.is_some();

    // The cooked terminal waits for Enter after the child has exited.
    // Move the clock past the full observation age before re-entry.
    let returned = start + BackendPreferences::MAX_AGE + Duration::from_secs(2);
    app.clock_override = Some(returned);
    app.refresh_after_suspend(true);
    assert!(app.light_load.is_none() && app.live_load.is_none() && app.profiles_load.is_none());
    if exit != 0 {
        assert!(app.error.is_some());
        backend_tui_key(&mut app, KeyCode::Esc, w, h);
    }
    let checking = backend_tui_frame(&app, w, h);
    assert!(checking.contains("Configured: checking"), "{checking}");
    assert!(!checking.contains("engine ready"), "{checking}");
    eprintln!("80x24 re-entry checking after exit {exit}\n{checking}");
    drain_loads(&mut app);
    let fresh = backend_tui_frame(&app, w, h);
    assert!(fresh.contains("Configured: LiteRT"), "{fresh}");
    assert!(
        fresh.contains("Active: LiteRT (engine ready; not a face sign-in check)"),
        "{fresh}"
    );
    assert_eq!(
        app.backend.snapshot.as_ref().map(|(at, _)| *at),
        Some(returned)
    );
    assert!(
        !requested_while_cooked,
        "the passive worker must wait for terminal re-entry"
    );
    eprintln!("80x24 re-entry fresh after exit {exit}\n{fresh}");
}

#[test]
fn backend_tui_discards_expired_ready_reply_and_reloads_without_waiting() {
    use irlume_common::backend_status::BackendStatus;

    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    let started = app.now();
    app.clock_override = Some(started + BackendPreferences::MAX_AGE);
    let (tx, rx) = mpsc::channel();
    assert!(app.backend.cycle.begin());
    app.backend.load = Some(rx);
    app.backend.observe = Some(Arc::new(|| {
        backend_fixture(
            Some(Backend::LiteRt),
            Some(BackendStatus::starting()),
            LiteRtEligibility::NeedsPreflight,
        )
    }));
    tx.send((
        started,
        backend_fixture(
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(backend_selection(Backend::Hybrid))),
            LiteRtEligibility::NeedsPreflight,
        ),
    ))
    .unwrap();
    app.poll();
    assert!(
        app.backend.load.is_some(),
        "an expired result must start its replacement without waiting for the normal interval"
    );
    assert!(
        app.backend.snapshot.is_none(),
        "do not publish the expired ready result"
    );
    drain_loads(&mut app);
    let fresh = backend_tui_frame(&app, 80, 24);
    assert!(fresh.contains("Configured: LiteRT"), "{fresh}");
    assert!(
        fresh.contains("Active: unconfirmed (engine starting)"),
        "{fresh}"
    );
    eprintln!("80x24 replacement for expired ready reply\n{fresh}");
}

#[test]
fn backend_tui_unsupported_without_reply_does_not_imply_daemon_failure() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    app.backend.snapshot = Some((
        app.now(),
        backend_fixture(Some(Backend::Hybrid), None, LiteRtEligibility::Unsupported),
    ));
    let (w, h) = (80, 24);
    let initial = backend_tui_frame(&app, w, h);
    assert!(initial.contains("Configured: Hybrid"), "{initial}");
    assert!(
        initial.contains("Active: unconfirmed (not reported on this install)"),
        "{initial}"
    );
    assert!(!initial.contains("daemon absent, older"), "{initial}");
    assert!(!initial.contains("Active: Hybrid"), "{initial}");
    eprintln!("80x24 unsupported install without sideband\n{initial}");
    backend_tui_key(&mut app, KeyCode::F(6), w, h);
    for _ in 0..8 {
        if app.focused_action().is_some_and(|(key, _)| key == "s") {
            break;
        }
        backend_tui_key(&mut app, KeyCode::Down, w, h);
    }
    let focused = backend_tui_frame(&app, w, h);
    assert!(focused.contains("LiteRT: unsupported install"), "{focused}");
    assert!(focused.contains("[s] Change unavailable"), "{focused}");
    assert!(!focused.contains("explicit set commands"), "{focused}");
    backend_tui_key(&mut app, KeyCode::Enter, w, h);
    assert!(app.confirm.is_none() && app.suspend.is_none());
    let inspected = backend_tui_frame(&app, w, h);
    assert!(
        inspected.contains("LiteRT is unsupported on this install"),
        "{inspected}"
    );
    eprintln!("80x24 unsupported details via focused Enter\n{inspected}");
}

/// The Preferences page with the LiteRT tier `tier` beside a Hybrid
/// selection that needs the CLI preflight, drawn wide enough that no
/// line wraps.
fn backend_page_with_tier(tier: Option<TierLine>) -> String {
    backend_page_with(LiteRtEligibility::NeedsPreflight, tier)
}

/// [`backend_page_with_tier`] with the install's LiteRT eligibility
/// `litert`.
fn backend_page_with(litert: LiteRtEligibility, tier: Option<TierLine>) -> String {
    use irlume_common::backend_status::BackendStatus;
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    let snapshot = backend_fixture(
        Some(Backend::Hybrid),
        Some(BackendStatus::ready(backend_selection(Backend::Hybrid))),
        litert,
    );
    app.backend.snapshot = Some((app.now(), snapshot));
    app.backend.tier = Some((app.now(), tier));
    draw_text_at(&app, 220, 60)
}

const BACKEND_LOCK_NOTE: &str = "  The package manager's lock is not checked here; preflight takes it and refuses as busy while it is held.";

#[test]
fn backend_page_shows_the_admitted_label_beside_the_choice() {
    let text = backend_page_with_tier(Some(TierLine::Tier {
        tier: Tier::Admitted,
        unperformed: vec![crate::backend_systemd::Unperformed {
            check: "LightDM private view",
            file: "/run/irlume-lightdm/policy.json".into(),
        }],
    }));
    assert!(
        text.contains("  LiteRT: selection requires CLI preflight; admitted, not yet live-qualified on this system."),
        "{text}"
    );
    assert!(text.contains(BACKEND_LOCK_NOTE.trim_start()), "{text}");
    assert!(
        text.contains("Not checked here (needs root): LightDM private view (/run/irlume-lightdm/policy.json); preflight, run by root, checks it."),
        "{text}"
    );
    assert!(text.contains("[s] Select LiteRT"), "{text}");
}

#[test]
fn backend_page_shows_no_label_when_qualified() {
    let text = backend_page_with_tier(Some(TierLine::Tier {
        tier: Tier::Qualified,
        unperformed: Vec::new(),
    }));
    assert!(
        row_with(&text, "LiteRT: selection requires CLI preflight")
            .contains("LiteRT: selection requires CLI preflight.  "),
        "{text}"
    );
    assert!(!text.contains("live-qualified"), "{text}");
    assert!(text.contains(BACKEND_LOCK_NOTE.trim_start()), "{text}");
    // No tier read at all draws the line as it was.
    let text = backend_page_with_tier(None);
    assert!(
        text.contains("LiteRT: selection requires CLI preflight."),
        "{text}"
    );
    assert!(!text.contains("live-qualified"), "{text}");
    assert!(!text.contains("lock is not checked"), "{text}");
}

#[test]
fn backend_page_shows_the_refusal_when_not_admitted() {
    let text = backend_page_with_tier(Some(TierLine::NotAdmitted {
        property: "Manager.Version".to_owned(),
        detail: "263.1-1-arch".to_owned(),
    }));
    assert!(
        text.contains("LiteRT: not admitted on this system (Manager.Version: 263.1-1-arch)."),
        "{text}"
    );
    // The eligibility line draws the refusal, and the line after it
    // does not draw it again.
    assert_eq!(
        text.matches("not admitted on this system").count(),
        1,
        "{text}"
    );
    assert!(!text.contains("admitted,"), "{text}");
    assert!(!text.contains("lock is not checked"), "{text}");
}

/// The eligibility lines that draw no tier label, each with its text.
const UNLABELLED: [(LiteRtEligibility, &str); 3] = [
    (
        LiteRtEligibility::Unsupported,
        "  LiteRT: unsupported install (needs an admitted system and capable base package).",
    ),
    (
        LiteRtEligibility::MissingPayload,
        "  LiteRT: optional payload missing (needs matching package).",
    ),
    (
        LiteRtEligibility::Unconfirmed,
        "  LiteRT: eligibility unconfirmed.",
    ),
];

/// The package-lock note and the checks status skipped belong to a drawn
/// tier label, so a line that draws none draws no notes either.
#[test]
fn backend_page_draws_the_tier_notes_only_beside_a_tier_label() {
    for (litert, line) in UNLABELLED {
        let text = backend_page_with(
            litert,
            Some(TierLine::Tier {
                tier: Tier::Admitted,
                unperformed: vec![crate::backend_systemd::Unperformed {
                    check: "daemon executable",
                    file: "/usr/bin/irlumed".into(),
                }],
            }),
        );
        assert!(text.contains(line.trim_start()), "{litert:?}: {text}");
        assert!(!text.contains("lock is not checked"), "{litert:?}: {text}");
        assert!(!text.contains("Not checked here"), "{litert:?}: {text}");
        assert!(!text.contains("admitted,"), "{litert:?}: {text}");
    }
}

/// A refusal is a fact about the system, shown after the eligibility
/// line whatever that line says.
#[test]
fn backend_page_shows_a_refusal_whatever_the_eligibility() {
    let refusal = "LiteRT: not admitted on this system (display-manager.service: no admitted display-manager row for this family: arch).";
    for (litert, line) in UNLABELLED {
        let text = backend_page_with(
            litert,
            Some(TierLine::NotAdmitted {
                property: "display-manager.service".to_owned(),
                detail: "no admitted display-manager row for this family: arch".to_owned(),
            }),
        );
        let eligibility = text.find(line.trim_start());
        let refused = text.find(refusal);
        assert!(
            eligibility.is_some() && refused.is_some() && eligibility < refused,
            "{litert:?}: {text}"
        );
        assert_eq!(text.matches(refusal).count(), 1, "{litert:?}: {text}");
        assert!(!text.contains("lock is not checked"), "{litert:?}: {text}");
    }
}

/// A busy system manager is shown as unconfirmed admission whatever the
/// install's eligibility, once, after the eligibility line.
#[test]
fn backend_page_shows_unconfirmed_admission_whatever_the_eligibility() {
    let unconfirmed = "LiteRT: admission unconfirmed on this system (Manager.NJobs: 1 job queued).";
    let busy = || {
        Some(TierLine::Unconfirmed {
            property: "Manager.NJobs".to_owned(),
            detail: "1 job queued".to_owned(),
        })
    };
    for (litert, line) in UNLABELLED {
        let text = backend_page_with(litert, busy());
        let eligibility = text.find(line.trim_start());
        let shown = text.find(unconfirmed);
        assert!(
            eligibility.is_some() && shown.is_some() && eligibility < shown,
            "{litert:?}: {text}"
        );
        assert_eq!(text.matches(unconfirmed).count(), 1, "{litert:?}: {text}");
        assert!(!text.contains("lock is not checked"), "{litert:?}: {text}");
    }
    // Where the selection needs preflight the eligibility line itself
    // carries it, and nothing draws it again.
    let text = backend_page_with(LiteRtEligibility::NeedsPreflight, busy());
    assert_eq!(text.matches(unconfirmed).count(), 1, "{text}");
}

/// The tier runs the status admission, so Preferences reads it when the
/// page is entered and then at most once a minute; the five-second
/// cycle re-reads only the eligibility and the observation.
#[test]
fn backend_tier_is_read_on_entry_and_not_on_the_five_second_cycle() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let _guard = dead_socket();
    let mut app = test_app();
    let start = app.now();
    app.clock_override = Some(start);
    let observed = Arc::new(AtomicUsize::new(0));
    let tiers = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&observed);
    app.backend.observe = Some(Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        backend_fixture(None, None, LiteRtEligibility::Unconfirmed)
    }));
    let counted = Arc::clone(&tiers);
    app.backend.observe_tier = Some(Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        None
    }));
    app.enter_screen(SC_SETTINGS);
    wait_live_done(&mut app);
    assert_eq!(observed.load(Ordering::SeqCst), 1);
    assert_eq!(tiers.load(Ordering::SeqCst), 1, "read on entry");

    // Eleven five-second cycles inside the first minute.
    for cycle in 1..=11 {
        app.clock_override = Some(start + Duration::from_millis(5_100 * cycle));
        app.refresh_due(app.now());
        wait_live_done(&mut app);
    }
    assert!(observed.load(Ordering::SeqCst) >= 11, "{observed:?}");
    assert_eq!(tiers.load(Ordering::SeqCst), 1, "not on the cycle");

    app.clock_override = Some(start + BackendPreferences::TIER_INTERVAL);
    app.refresh_due(app.now());
    wait_live_done(&mut app);
    assert_eq!(tiers.load(Ordering::SeqCst), 2, "once a minute");
}

/// While the terminal is handed over nothing polls, so a tier read
/// before then, drawn or still running, can be minutes old on return.
/// Return supersedes it as entry does: a tier older than the interval
/// is not drawn, and the read still running never lands.
#[test]
fn backend_tier_from_before_a_suspension_is_not_drawn_after_it() {
    use irlume_common::backend_status::BackendStatus;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    for backend_switch in [false, true] {
        let _guard = dead_socket();
        let mut app = test_app();
        let start = app.now();
        app.clock_override = Some(start);
        app.backend.observe = Some(Arc::new(|| {
            backend_fixture(
                Some(Backend::Hybrid),
                Some(BackendStatus::ready(backend_selection(Backend::Hybrid))),
                LiteRtEligibility::NeedsPreflight,
            )
        }));
        // The first read answers at once; the second and third wait for
        // their own release, with a bound so a failing test still ends.
        let (release_second, second) = mpsc::channel::<()>();
        let (release_third, third) = mpsc::channel::<()>();
        let waits = [Mutex::new(second), Mutex::new(third)];
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::clone(&calls);
        app.backend.observe_tier = Some(Arc::new(move || {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            if let Some(wait) = call.checked_sub(1).and_then(|at| waits.get(at)) {
                let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(10));
            }
            Some(TierLine::NotAdmitted {
                property: "Manager.Version".to_owned(),
                detail: if call == 2 { "after" } else { "before" }.to_owned(),
            })
        }));
        let landed = |app: &mut App| {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while app.backend.tier_load.is_some() && std::time::Instant::now() < deadline {
                app.poll();
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(app.backend.tier_load.is_none(), "the tier read landed");
        };
        app.enter_screen(SC_SETTINGS);
        wait_live_done(&mut app);
        landed(&mut app);
        let text = draw_text_at(&app, 220, 60);
        assert!(text.contains("(Manager.Version: before)"), "{text}");

        // The second read starts on time and is still running when the
        // terminal is handed over.
        app.clock_override = Some(start + BackendPreferences::TIER_INTERVAL);
        app.refresh_due(app.now());
        assert!(app.backend.tier_load.is_some(), "the second read runs");
        // Reads are numbered as their workers run, so the second must be
        // running before the third starts.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while started.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            started.load(Ordering::SeqCst),
            2,
            "the second read is running"
        );

        app.clock_override = Some(start + 3 * BackendPreferences::TIER_INTERVAL);
        app.refresh_after_suspend(backend_switch);
        let reading = app.backend.tier_load.is_some();
        let drawn = app.backend.tier(app.now()).cloned();
        let text = draw_text_at(&app, 220, 60);
        release_second.send(()).unwrap();
        release_third.send(()).unwrap();
        wait_live_done(&mut app);
        landed(&mut app);
        assert!(reading, "{backend_switch}: a read starts on return");
        assert_eq!(drawn, None, "{backend_switch}: {text}");
        assert!(!text.contains("(Manager.Version: before)"), "{text}");
        // The read still running when the terminal was handed over
        // never lands: the one started on return does.
        for _ in 0..20 {
            app.poll();
            std::thread::sleep(Duration::from_millis(5));
        }
        let text = draw_text_at(&app, 220, 60);
        assert!(
            text.contains("(Manager.Version: after)"),
            "{backend_switch}: {text}"
        );
    }
}

/// A tier stays drawn while the next read, due at the interval, runs,
/// and is drawn only up to its maximum age: one whose read started that
/// long ago is not drawn, also while a read runs, and a read whose
/// worker failed leaves no tier. The failed read still schedules the
/// next one at the interval, not at once.
#[test]
fn backend_tier_is_not_drawn_once_expired_or_failed() {
    use irlume_common::backend_status::BackendStatus;
    let _guard = dead_socket();
    let mut app = test_app();
    let start = app.now();
    app.screen = SC_SETTINGS;
    app.backend.observe_tier = Some(Arc::new(|| None));
    let refusal = "not admitted on this system (Manager.Version: 263.1-1-arch)";
    let tier = || {
        Some(TierLine::NotAdmitted {
            property: "Manager.Version".to_owned(),
            detail: "263.1-1-arch".to_owned(),
        })
    };
    // The observation is fresh at every draw; only the tier ages.
    let draw = |app: &mut App, at: Instant| {
        app.clock_override = Some(at);
        app.backend.snapshot = Some((
            at,
            backend_fixture(
                Some(Backend::Hybrid),
                Some(BackendStatus::ready(backend_selection(Backend::Hybrid))),
                LiteRtEligibility::NeedsPreflight,
            ),
        ));
        draw_text_at(app, 220, 60)
    };
    let interval = BackendPreferences::TIER_INTERVAL;
    // The documented bound: twice the interval.
    let max_age = 2 * interval;

    app.backend.tier = Some((start, tier()));
    let text = draw(&mut app, start + interval - Duration::from_secs(1));
    assert_eq!(text.matches(refusal).count(), 1, "current: {text}");
    // The next read is due and runs: the tier stays drawn meanwhile.
    app.backend.refresh_tier(start + interval, false);
    assert!(app.backend.tier_load.is_some(), "the next read runs");
    let text = draw(&mut app, start + interval);
    assert_eq!(text.matches(refusal).count(), 1, "while reading: {text}");
    let text = draw(&mut app, start + max_age - Duration::from_secs(1));
    assert_eq!(text.matches(refusal).count(), 1, "within the bound: {text}");
    // At its maximum age it is not drawn, although a read still runs.
    let (_waiting, pending) = mpsc::channel();
    app.backend.tier_load = Some(pending);
    let text = draw(&mut app, start + max_age);
    assert!(!text.contains(refusal), "expired while reading: {text}");
    assert!(
        text.contains("LiteRT: selection requires CLI preflight."),
        "{text}"
    );

    // A worker that died leaves no tier, and the next read waits for
    // the interval.
    app.backend.tier = Some((start, tier()));
    let (died, dead) = mpsc::channel::<(Instant, Option<TierLine>)>();
    drop(died);
    app.backend.tier_load = Some(dead);
    let failed_at = start + Duration::from_secs(1);
    app.backend.poll(failed_at);
    assert!(app.backend.tier_load.is_none());
    let text = draw(&mut app, failed_at);
    assert!(!text.contains(refusal), "failed: {text}");
    app.backend
        .refresh_tier(failed_at + Duration::from_secs(1), false);
    assert!(
        app.backend.tier_load.is_none(),
        "no read at once after a failure"
    );
    app.backend.refresh_tier(failed_at + interval, false);
    assert!(
        app.backend.tier_load.is_some(),
        "the next read at the interval"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while app.backend.tier_load.is_some() && std::time::Instant::now() < deadline {
        app.backend.poll(failed_at + interval);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A tier read that does not return does not hold back the eligibility
/// and observation, which land and draw while it is still running.
#[test]
fn a_slow_tier_read_does_not_hold_back_the_observation() {
    use irlume_common::backend_status::BackendStatus;
    use std::sync::Mutex;
    let _guard = dead_socket();
    let mut app = test_app();
    app.backend.observe = Some(Arc::new(|| {
        backend_fixture(
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(backend_selection(Backend::Hybrid))),
            LiteRtEligibility::NeedsPreflight,
        )
    }));
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    app.backend.observe_tier = Some(Arc::new(move || {
        // Held until the test lets it go, with a bound so a failing
        // test still ends.
        let _ = released
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10));
        Some(TierLine::NotAdmitted {
            property: "Manager.Version".to_owned(),
            detail: "263.1-1-arch".to_owned(),
        })
    }));
    app.enter_screen(SC_SETTINGS);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while app.backend.snapshot.is_none() && std::time::Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    let landed = app.backend.snapshot.is_some();
    let reading = app.backend.tier_load.is_some();
    let text = draw_text_at(&app, 220, 60);
    // One release per read that may be waiting, so every worker ends
    // before the guard drops even when the test fails.
    release.send(()).unwrap();
    release.send(()).unwrap();
    wait_live_done(&mut app);
    assert!(landed, "the observation waited for the tier");
    assert!(reading, "the tier read was still running");
    assert!(text.contains("Configured: Hybrid"), "{text}");
    assert!(
        text.contains("LiteRT: selection requires CLI preflight."),
        "{text}"
    );
    let text = draw_text_at(&app, 220, 60);
    assert!(
        text.contains("LiteRT: not admitted on this system (Manager.Version: 263.1-1-arch)."),
        "{text}"
    );
}

#[test]
fn backend_page_shows_unconfirmed_when_the_manager_is_busy() {
    let text = backend_page_with_tier(Some(TierLine::Unconfirmed {
        property: "Manager.NJobs".to_owned(),
        detail: "1".to_owned(),
    }));
    assert!(
        text.contains("  LiteRT: admission unconfirmed on this system (Manager.NJobs: 1)."),
        "{text}"
    );
    assert!(!text.contains("not admitted"), "{text}");
    assert!(!text.contains("lock is not checked"), "{text}");
}

#[test]
fn backend_tui_loading_is_visible_and_never_guesses_a_target() {
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    for (w, h) in [(80, 24), (120, 40)] {
        let frame = backend_tui_frame(&app, w, h);
        assert!(frame.contains("Inference backend"), "{frame}");
        assert!(frame.contains("Configured: checking"), "{frame}");
        assert!(frame.contains("Active: unconfirmed"), "{frame}");
        eprintln!("{w}x{h} initial checking\n{frame}");
        backend_tui_key(&mut app, KeyCode::Char('s'), w, h);
        assert!(app.confirm.is_none() && app.suspend.is_none());
    }
}

#[test]
fn backend_tui_disabled_states_and_stale_confirmations_do_not_schedule_a_switch() {
    use irlume_common::backend_status::BackendStatus;
    let _guard = dead_socket();
    let hybrid = backend_selection(Backend::Hybrid);
    let litert = backend_selection(Backend::LiteRt);
    for (selected, reply, eligibility, expected) in [
        (
            None,
            None,
            LiteRtEligibility::NeedsPreflight,
            "Configured: invalid selection",
        ),
        (
            Some(Backend::Hybrid),
            None,
            LiteRtEligibility::NeedsPreflight,
            "daemon absent, older or not reporting",
        ),
        (
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(litert)),
            LiteRtEligibility::NeedsPreflight,
            "stale or mismatched report",
        ),
        (
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(hybrid)),
            LiteRtEligibility::Unsupported,
            "LiteRT: unsupported install",
        ),
        (
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(hybrid)),
            LiteRtEligibility::MissingPayload,
            "LiteRT: optional payload missing",
        ),
        (
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(hybrid)),
            LiteRtEligibility::Unconfirmed,
            "LiteRT: eligibility unconfirmed",
        ),
    ] {
        let mut app = test_app();
        app.screen = SC_SETTINGS;
        app.backend.snapshot = Some((app.now(), backend_fixture(selected, reply, eligibility)));
        let frame = backend_tui_frame(&app, 120, 40);
        assert!(frame.contains(expected), "{frame}");
        assert!(frame.contains("Change unavailable"), "{frame}");
        if eligibility == LiteRtEligibility::Unsupported {
            assert!(frame.contains("irlume auth backend status"), "{frame}");
            assert!(!frame.contains("explicit set commands"), "{frame}");
        } else {
            assert!(frame.contains("explicit set commands"), "{frame}");
        }
        assert!(!frame.contains("Select LiteRT (asks first)"), "{frame}");
        backend_tui_key(&mut app, KeyCode::Char('s'), 120, 40);
        assert!(app.confirm.is_none() && app.suspend.is_none(), "{expected}");
        eprintln!("120x40 {expected}\n{frame}");
    }

    let mut app = test_app();
    app.screen = SC_SETTINGS;
    let now = app.now();
    let mut refused = backend_fixture(
        Some(Backend::Hybrid),
        None,
        LiteRtEligibility::NeedsPreflight,
    );
    refused.observation.query_error = Some(std::io::ErrorKind::PermissionDenied);
    app.backend.snapshot = Some((now, refused));
    let frame = backend_tui_frame(&app, 80, 24);
    assert!(
        frame.contains("Active: unconfirmed (passive status refused)"),
        "{frame}"
    );
    backend_tui_key(&mut app, KeyCode::Char('s'), 80, 24);
    assert!(app.confirm.is_none() && app.suspend.is_none());
    eprintln!("80x24 passive status refused\n{frame}");

    app.clock_override = Some(now);
    app.backend.snapshot = Some((
        now,
        backend_fixture(
            Some(Backend::Hybrid),
            Some(BackendStatus::ready(hybrid)),
            LiteRtEligibility::NeedsPreflight,
        ),
    ));
    backend_tui_frame(&app, 80, 24);
    backend_tui_key(&mut app, KeyCode::Char('s'), 80, 24);
    assert!(app.confirm.is_some());
    app.clock_override = Some(now + BackendPreferences::MAX_AGE);
    backend_tui_key(&mut app, KeyCode::Char('y'), 80, 24);
    assert!(app.confirm.is_none() && app.suspend.is_none());
    let stale = backend_tui_frame(&app, 80, 24);
    assert!(stale.contains("Configured: stale observation"), "{stale}");
    assert!(stale.contains("Active: unconfirmed"), "{stale}");
    assert!(!stale.contains("engine ready"), "{stale}");
    eprintln!("80x24 expired previously confirmed Hybrid\n{stale}");
}

#[test]
fn backend_tui_restore_is_clickable_when_litert_is_down_and_refreshes_after_failure() {
    use irlume_common::backend_status::BackendStatus;
    use ratatui::crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
    use std::os::unix::process::ExitStatusExt as _;
    let _guard = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    let litert = backend_selection(Backend::LiteRt);
    app.backend.snapshot = Some((
        app.now(),
        backend_fixture(
            Some(Backend::LiteRt),
            Some(BackendStatus::ready(litert)),
            LiteRtEligibility::NeedsPreflight,
        ),
    ));
    let ready = backend_tui_frame(&app, 120, 40);
    assert!(
        ready.contains("Active: LiteRT (engine ready; not a face sign-in check)"),
        "{ready}"
    );
    eprintln!("120x40 confirmed LiteRT\n{ready}");

    app.backend.snapshot = Some((
        app.now(),
        backend_fixture(
            Some(Backend::LiteRt),
            None,
            LiteRtEligibility::MissingPayload,
        ),
    ));
    let (w, h) = (120, 40);
    let before = backend_tui_frame(&app, w, h);
    assert!(before.contains("Configured: LiteRT"), "{before}");
    assert!(before.contains("Active: unconfirmed"), "{before}");
    assert!(before.contains("Restore Hybrid"), "{before}");
    eprintln!("120x40 LiteRT down, restore available\n{before}");
    let target = target_rect(&app, |click| {
        matches!(click, Click::Key(KeyCode::Char('s')))
    })
    .expect("restore row hit target");
    let click = |app: &mut App, target: Rect| {
        app.on_window_event(
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: target.x,
                row: target.y,
                modifiers: KeyModifiers::NONE,
            }),
            Rect::new(0, 0, w, h),
        );
    };
    click(&mut app, target);
    let modal = backend_tui_frame(&app, w, h);
    assert!(modal.contains("Restore Hybrid?"), "{modal}");
    assert!(app.suspend.is_none());
    let approve = target_rect(&app, |click| {
        matches!(click, Click::DialogKey(KeyCode::Char('y')))
    })
    .expect("confirmation hit target");
    app.mock_sudo_status = Some(Box::new(|cmd| {
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            &args[args.len() - 5..],
            ["auth", "backend", "set", "hybrid", "--yes"]
        );
        Ok(std::process::ExitStatus::from_raw(1 << 8))
    }));
    app.backend.observe = Some(Arc::new(|| {
        backend_fixture(
            Some(Backend::Hybrid),
            None,
            LiteRtEligibility::MissingPayload,
        )
    }));
    click(&mut app, approve);
    let action = app.suspend.take().expect("clicked confirm");
    assert!(matches!(action, Suspend::BackendSwitch(Backend::Hybrid)));
    app.run_suspended_action(action);
    app.refresh_after_suspend(true);
    let failure = backend_tui_frame(&app, w, h);
    assert!(failure.contains("selection may have changed"), "{failure}");
    eprintln!("120x40 failed command\n{failure}");
    drain_loads(&mut app);
    backend_tui_key(&mut app, KeyCode::Esc, w, h);
    let after = backend_tui_frame(&app, w, h);
    assert!(after.contains("Configured: Hybrid"), "{after}");
    assert!(after.contains("Active: unconfirmed"), "{after}");
    assert!(!after.contains("Active: Hybrid"), "{after}");
    eprintln!("120x40 refreshed after failure\n{after}");
}

#[test]
fn settings_sensor_policy_displays_observed_experimental_policy_without_writing() {
    let _guard = dead_socket();
    let old_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
    let dir = std::env::temp_dir().join(format!("irlume-tui-sensor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("IRLUME_CONFIG_DIR", &dir);
    let original = "face_sensor_policy=ir-only-experimental\n";
    std::fs::write(dir.join("settings.conf"), original).unwrap();
    let mut app = test_app();
    app.preferences = Some(irlume_common::PreferencesState::observe());
    app.screen = SC_SETTINGS;
    let text = draw_text(&app);
    assert!(
        text.contains("daemon observed") && text.contains("EXPERIMENTAL IR-only"),
        "{text}"
    );
    assert!(text.contains("not qualified"), "{text}");
    assert!(app.confirm.is_none() && app.suspend.is_none());
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.conf")).unwrap(),
        original
    );
    match old_cfg {
        Some(value) => std::env::set_var("IRLUME_CONFIG_DIR", value),
        None => std::env::remove_var("IRLUME_CONFIG_DIR"),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn settings_consent_enable_requires_confirmation_and_cancel_keeps_policy() {
    let _guard = dead_socket();
    let old_env = std::env::var_os("IRLUME_PRIVILEGED_FACE_CONSENT");
    let old_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
    let dir = std::env::temp_dir().join(format!("irlume-tui-consent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("IRLUME_CONFIG_DIR", &dir);
    std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
    std::fs::write(dir.join("settings.conf"), "privileged_face_consent=1\n").unwrap();
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    app.preferences = Some(irlume_common::PreferencesState::observe());
    app.on_key(KeyCode::Char('p'));
    assert!(
        app.confirm.is_some() && app.suspend.is_none(),
        "enabling must first explain the change"
    );
    app.on_key(KeyCode::Esc);
    assert!(app.confirm.is_none() && app.suspend.is_none());
    assert_eq!(
        std::fs::read_to_string(dir.join("settings.conf")).unwrap(),
        "privileged_face_consent=1\n"
    );
    app.preferences = Some(irlume_common::PreferencesState::observe());
    app.on_key(KeyCode::Char('p'));
    app.on_key(KeyCode::Char('y'));
    assert!(
        matches!(app.suspend, Some(Suspend::PrivilegedConsent(false))),
        "acceptance schedules the privileged CLI operation"
    );
    app.suspend = None;
    std::fs::write(dir.join("settings.conf"), "privileged_face_consent=0\n").unwrap();
    app.preferences = Some(irlume_common::PreferencesState::observe());
    app.on_key(KeyCode::Char('p'));
    confirm_suspended_action(&mut app);
    assert!(
        app.confirm.is_none() && matches!(app.suspend, Some(Suspend::PrivilegedConsent(true))),
        "restoring confirmation uses the same explicit approval"
    );
    app.suspend = None;
    std::fs::remove_file(dir.join("settings.conf")).unwrap();
    std::fs::create_dir(dir.join("settings.conf")).unwrap();
    app.preferences = Some(irlume_common::PreferencesState::observe());
    app.on_key(KeyCode::Char('p'));
    assert!(
        app.confirm.is_none() && app.suspend.is_none(),
        "unknown state must not guess a toggle direction"
    );
    drain_loads(&mut app);
    match old_env {
        Some(v) => std::env::set_var("IRLUME_PRIVILEGED_FACE_CONSENT", v),
        None => std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT"),
    }
    match old_cfg {
        Some(v) => std::env::set_var("IRLUME_CONFIG_DIR", v),
        None => std::env::remove_var("IRLUME_CONFIG_DIR"),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn settings_consent_reflects_policy_and_cannot_hide_an_override() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old = std::env::var_os("IRLUME_PRIVILEGED_FACE_CONSENT");
    for (v, expected) in [("0", "hands-free"), ("1", "required"), ("typo", "required")] {
        std::env::set_var("IRLUME_PRIVILEGED_FACE_CONSENT", v);
        let mut app = test_app();
        app.preferences = Some(irlume_common::PreferencesState::observe());
        app.screen = SC_SETTINGS;
        let text = draw_text(&app);
        assert!(
            text.contains(expected) && text.contains("privileged"),
            "{text}"
        );
        assert!(text.contains("environment override"), "{text}");
        assert!(
            text.contains("Daemon environment override"),
            "an explicitly landed observer result identifies the daemon override: {text}"
        );
        app.on_key(KeyCode::Char('p'));
        assert!(app.suspend.is_none() && app.confirm.is_none());
    }
    match old {
        Some(v) => std::env::set_var("IRLUME_PRIVILEGED_FACE_CONSENT", v),
        None => std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT"),
    }
}

#[test]
fn interface_preferences_state_text_uses_semantic_colors() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let monochrome = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    for (observed, color) in [
        (Some(true), Color::Green),
        (Some(false), Color::Reset),
        (None, Color::Yellow),
    ] {
        let mut app = test_app();
        let mut state = preference_fixture(observed.unwrap_or(false));
        state.privileged_face_consent = observed.map(|on| !on);
        state.enforce_biopolicy = observed;
        if observed.is_none() {
            state.face_sensor_policy =
                irlume_common::config::FaceSensorPolicyObservation::Unreadable;
        }
        app.preferences = Some(state);
        let mut term = Terminal::new(TestBackend::new(120, 60)).unwrap();
        term.draw(|f| app.draw_settings(f, f.area())).unwrap();
        let text = rendered(&term);
        for (row_label, token, expected_color) in [
            (
                "› Face Sensor Policy",
                match observed {
                    Some(true) => "IR-only",
                    Some(false) => "Dual",
                    None => "pending",
                },
                match observed {
                    None => Color::Yellow,
                    Some(_) => Color::Reset,
                },
            ),
            (
                "Require Confirmation",
                match observed {
                    Some(true) => "OFF",
                    Some(false) => "ON",
                    None => "?",
                },
                match observed {
                    Some(true) => Color::Reset,
                    Some(false) => Color::Green,
                    None => Color::Yellow,
                },
            ),
            (
                "Enforce Biopolicy",
                match observed {
                    Some(true) => "ON",
                    Some(false) => "OFF",
                    None => "?",
                },
                color,
            ),
        ] {
            let (y, line) = text
                .lines()
                .enumerate()
                .find(|(_, l)| l.contains(row_label))
                .unwrap_or_else(|| panic!("missing row {row_label}:\n{text}"));
            let left_col = line.split('│').next().unwrap_or(line);
            let byte = left_col
                .rfind(token)
                .unwrap_or_else(|| panic!("missing token {token:?} in {left_col:?}"));
            let x = left_col[..byte].chars().count() as u16;
            let cell = &term.backend().buffer()[(x, y as u16)];
            let expected = if monochrome {
                Color::Reset
            } else {
                expected_color
            };
            assert_eq!(
                cell.fg, expected,
                "{row_label} {token} must color the state text"
            );
            assert!(
                cell.modifier.contains(Modifier::BOLD),
                "state text must stay legible without color"
            );
        }
    }
}

#[test]
fn interface_chrome_keeps_terminal_default_background_and_no_black_text() {
    let mut app = test_app();
    app.caps.rgb = true;
    app.profiles_loaded = true;
    let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    for cell in &term.backend().buffer().content {
        assert_ne!(
            cell.fg,
            Color::Black,
            "chrome must not assume a dark or light background"
        );
        assert_eq!(cell.bg, Color::Reset, "the terminal owns the background");
    }
}

#[test]
fn interface_keyboard_focus_reaches_last_wrapped_page_action() {
    let mut app = test_app();
    app.screen = SC_PAM;
    let mut term = Terminal::new(TestBackend::new(40, 16)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    app.on_key(KeyCode::F(6));
    for _ in 1..app.screen_actions().len() {
        app.on_key(KeyCode::Down);
    }
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("Show Full Status"),
        "focused action must scroll into view: {text}"
    );
    assert!(!app.activity_open);
    app.on_key(KeyCode::Enter);
    assert!(matches!(app.suspend, Some(Suspend::LoginStatus)));
}

#[test]
fn interface_focused_toggle_keeps_its_confirmation() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    app.preferences = Some(preference_fixture(false));
    let _ = draw_text(&app);
    app.on_key(KeyCode::F(6));
    app.on_key(KeyCode::Char(' '));
    assert!(app.suspend.is_none());
    assert!(app
        .confirm
        .as_ref()
        .is_some_and(|c| c.0.contains("not qualified")));
    app.on_key(KeyCode::Esc);
    assert!(app.confirm.is_none() && app.suspend.is_none());
}

#[test]
fn interface_section_picker_navigates_without_activating_background() {
    let _g = dead_socket();
    let mut app = test_app();
    app.screen = SC_WELCOME;
    let target = app.visible[1];
    app.on_key(KeyCode::F(3));
    assert!(draw_text(&app).contains("Choose section"));
    app.on_key(KeyCode::Char('e'));
    assert!(app.input.is_none() && app.enroll.is_none());
    app.on_key(KeyCode::Down);
    app.on_key(KeyCode::Enter);
    assert_eq!(app.screen, target);
    assert!(!draw_text(&app).contains("Choose section"));
    drain_loads(&mut app);
}

#[test]
fn interface_short_sidebar_keeps_current_section_visible_and_clickable() {
    let _g = dead_socket();
    let mut app = test_app();
    app.caps.rgb = true;
    app.caps.ir_pair = true;
    app.fp.available = true;
    app.advanced = true;
    app.recompute_visible();
    app.screen = SC_SETTINGS;
    let area = Rect::new(0, 0, 100, 20);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let [_, _, body, _, _] = app.frame_rows(area);
    let inner = Block::bordered().inner(app.body_split(body).0.unwrap());
    let buffer = term.backend().buffer();
    let row = (inner.y..inner.bottom())
        .find(|y| {
            (inner.x..inner.right())
                .map(|x| buffer[(x, *y)].symbol())
                .collect::<String>()
                .contains("Preferences")
        })
        .expect("current section must remain visible in a short sidebar");
    app.on_click(inner.x + 3, row, area);
    assert_eq!(
        app.screen, SC_SETTINGS,
        "click uses the rendered sidebar offset"
    );
}

#[test]
fn interface_compact_footer_retains_navigation_focus_actions_and_help() {
    let mut app = test_app();
    let mut term = Terminal::new(TestBackend::new(40, 16)).unwrap();
    // Simple Mode compact footer keeps F3 Sections, F2 More, and ? Help.
    term.draw(|f| app.draw(f)).unwrap();
    let [_, _, _, _, footer] = app.frame_rows(Rect::new(0, 0, 40, 16));
    let inner = Block::bordered().inner(footer);
    for key in [KeyCode::F(3), KeyCode::F(2), KeyCode::Char('?')] {
        assert!(
            app.click_targets.borrow().iter().any(|(r, c)| {
                matches!(c, Click::Key(k) if *k == key)
                    && r.width > 0
                    && r.height > 0
                    && r.intersection(inner) == *r
            }),
            "{key:?} must be visibly clickable in Simple compact footer"
        );
    }
    // Advanced Mode compact footer also retains F6 Focus.
    app.advanced = true;
    term.draw(|f| app.draw(f)).unwrap();
    let [_, _, _, _, footer] = app.frame_rows(Rect::new(0, 0, 40, 16));
    let inner = Block::bordered().inner(footer);
    for key in [
        KeyCode::F(3),
        KeyCode::F(6),
        KeyCode::F(2),
        KeyCode::Char('?'),
    ] {
        assert!(
            app.click_targets.borrow().iter().any(|(r, c)| {
                matches!(c, Click::Key(k) if *k == key)
                    && r.width > 0
                    && r.height > 0
                    && r.intersection(inner) == *r
            }),
            "{key:?} must be visibly clickable in compact footer"
        );
    }
}

#[test]
fn interface_first_run_compact_button_is_visible_and_clickable() {
    let _g = dead_socket();
    for (width, height) in [(40, 12), (80, 24)] {
        let mut app = test_app();
        app.caps.rgb = true;
        app.daemon_up = true;
        app.profiles_loaded = true;
        let area = Rect::new(0, 0, width, height);
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        assert!(
            rendered(&term).contains("Scan my face"),
            "primary action must fit at {width}x{height}"
        );
        let [_, _, body, _, _] = app.frame_rows(area);
        let button = app
            .click_targets
            .borrow()
            .iter()
            .find_map(|(rect, click)| {
                (matches!(click, Click::Key(KeyCode::Char('e')))
                    && rect.height > 0
                    && rect.width > 0
                    && rect.intersection(body) == *rect)
                    .then_some(*rect)
            })
            .expect("visible primary button needs a matching body hit region");
        app.on_click(button.x, button.y, area);
        assert!(matches!(app.input, Some((_, _, Pending::EnrollName))));
        assert!(app.op.is_none() && app.suspend.is_none());
        drain_loads(&mut app);
    }
}

#[test]
fn interface_first_run_sensor_wording_and_guidance_are_readable_by_keyboard() {
    for infrared in [false, true] {
        let mut app = test_app();
        app.caps.rgb = true;
        app.caps.ir_pair = infrared;
        app.profiles_loaded = true;
        let mut term = Terminal::new(TestBackend::new(40, 12)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        app.on_key(KeyCode::F(6));
        let mut seen = String::new();
        for _ in 0..30 {
            term.draw(|f| app.draw(f)).unwrap();
            seen.push_str(&rendered(&term));
            seen.push('\n');
            app.on_key(KeyCode::PageDown);
        }
        assert!(!app.activity_open, "focused guidance owns reading keys");
        assert!(seen.contains("RGB"), "identify the observed sensor type");
        assert_eq!(
            seen.contains("infrared camera"),
            infrared,
            "RGB-only enrollment must not claim an infrared camera"
        );
        assert!(
            seen.contains("Follow the cues") && seen.contains("Finish login setup"),
            "all setup guidance must be reachable"
        );
    }
}

#[test]
fn interface_section_picker_preserves_surviving_selection_when_hardware_changes() {
    let _g = dead_socket();
    for (selected, expected) in [
        (SC_PAM, SC_PAM),
        (SC_SETTINGS, SC_SETTINGS),
        (SC_CAMERAS, SC_SETTINGS),
    ] {
        let mut app = test_app();
        app.caps.rgb = true;
        app.caps.ir_pair = true;
        app.fp.available = true;
        app.advanced = true;
        app.recompute_visible();
        app.on_key(KeyCode::F(3));
        let index = app.visible.iter().position(|&s| s == selected).unwrap();
        for _ in 0..index {
            app.on_key(KeyCode::Down);
        }
        app.caps.rgb = false;
        app.caps.ir_pair = false;
        app.fp.available = false;
        app.recompute_visible();
        assert_eq!(
            app.sections.and_then(|i| app.visible.get(i)).copied(),
            Some(expected),
            "a surviving selected screen keeps its identity after earlier rows disappear"
        );
        app.on_key(KeyCode::Enter);
        assert_eq!(app.screen, expected);
        drain_loads(&mut app);
    }
}

#[test]
fn interface_first_run_focus_stays_on_the_visible_enrollment_action() {
    let _g = dead_socket();
    let mut app = test_app();
    app.caps.rgb = true;
    app.caps.ir_pair = true;
    app.daemon_up = true;
    app.profiles_loaded = true;
    assert!(app.is_first_run());
    let mut term = Terminal::new(TestBackend::new(40, 20)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    app.on_key(KeyCode::F(6));
    // The unrestricted Overview list ends in a typed uninstall prompt;
    // exercising that entry stays entirely in UI state even on RED.
    for _ in 0..5 {
        app.on_key(KeyCode::Down);
    }
    term.draw(|f| app.draw(f)).unwrap();
    assert!(rendered(&term).contains("Scan my face"));
    app.on_key(KeyCode::Char(' '));
    assert!(
        matches!(app.input, Some((_, _, Pending::EnrollName))),
        "first-run focus must activate its visible enrollment button"
    );
    assert!(app.op.is_none() && app.suspend.is_none());
    drain_loads(&mut app);
}

#[test]
fn interface_compact_header_keeps_page_title_separate_from_account_and_exit() {
    let mut app = test_app();
    app.screen = SC_PAM;
    app.user = "an-account-name-longer-than-the-page-title".into();
    let mut term = Terminal::new(TestBackend::new(40, 16)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    let header = text.lines().next().unwrap();
    assert!(
        header.contains("Login & Apps"),
        "page title must not be overwritten: {header}"
    );
    assert!(
        header.contains("Exit (q)"),
        "exit remains visible: {header}"
    );
}

#[test]
fn interface_mouse_selection_does_not_activate_an_unrelated_focused_action() {
    let mut app = live_test_app();
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.candidates[0].endpoint_paths =
        vec!["/dev/example-rgb".into(), "/dev/example-ir".into()];
    app.apply_live_snapshot(snapshot, app.now());
    let now = app.now();
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    app.screen = SC_CAMERAS;
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/example-rgb".into(),
        ir: "/dev/example-ir".into(),
        id: Some("example".into()),
        fixed: true,
        privacy: false,
        name: None,
        identity: None,
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    app.on_key(KeyCode::F(6));
    app.on_key(KeyCode::Down); // keyboard focus is on another control, not the selected camera row
    let area = Rect::new(0, 0, 120, 40);
    let mut term = Terminal::new(TestBackend::new(area.width, area.height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let row = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::Select(0)).then_some(*rect))
        .unwrap();
    app.on_click(row.x, row.y, area);
    // A second click on the selected row is Enter: the details panel
    // opens (ADR-0029); the focused, unrelated control never fires and
    // nothing is confirmed or suspended.
    assert!(app.cam_details, "click on the selected row opens details");
    assert!(app.confirm.is_none() && app.suspend.is_none());
    app.on_key(KeyCode::Char('u'));
    assert!(
        matches!(&app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::SetCameras(rgb, ir, _))))
        if rgb == "/dev/example-rgb" && ir == "/dev/example-ir")
    );
    assert!(
        app.suspend.is_none(),
        "u retains the camera-switch confirmation"
    );
}

#[test]
fn interface_focused_page_scroll_reaches_text_after_last_action() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    app.preferences = Some(preference_fixture(false));
    let mut term = Terminal::new(TestBackend::new(40, 16)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    app.on_key(KeyCode::F(6));
    term.draw(|f| app.draw(f)).unwrap();
    for _ in 0..100 {
        app.on_key(KeyCode::PageDown);
        term.draw(|f| app.draw(f)).unwrap();
    }
    assert!(
        rendered(&term).contains("scan count."),
        "all page text must be readable after the final action"
    );
    assert!(!app.activity_open && app.act_scroll == 0);
    app.on_key(KeyCode::F(6));
    app.on_key(KeyCode::PageUp);
    assert!(
        app.activity_open,
        "without page focus PgUp retains Activity ownership"
    );
}

#[test]
fn interface_long_token_dialog_scrolls_by_keyboard_without_confirming() {
    let mut app = test_app();
    app.confirm = Some((
        format!("{}TAIL", "界".repeat(200)),
        "Confirm",
        ConfirmAct::Daemon(Request::Ping),
    ));
    let mut term = Terminal::new(TestBackend::new(40, 12)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    for _ in 0..100 {
        app.on_key(KeyCode::PageDown);
        term.draw(|f| app.draw(f)).unwrap();
    }
    assert!(
        rendered(&term).contains("TAIL"),
        "all wrapped text must be reachable"
    );
    assert!(app.confirm.is_some() && app.op.is_none() && app.suspend.is_none());
    assert_eq!(app.act_scroll, 0);
    assert!(!app.activity_open);
}

#[test]
fn preferences_daemon_state_drives_rendering_and_keyboard_mouse_toggles() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for mouse in [false, true] {
        let mut app = test_app();
        app.screen = SC_SETTINGS;
        app.preferences = Some(preference_fixture(true));
        let text = draw_text(&app);
        assert!(text.contains("daemon observed"), "{text}");
        assert!(
            row_with(&text, "› Face Sensor Policy").contains("IR-only"),
            "{text}"
        );
        assert!(
            row_with(&text, "Require Confirmation").contains("[ ○ OFF ]"),
            "{text}"
        );
        assert!(
            row_with(&text, "Enforce Biopolicy").contains("[ ● ON ]"),
            "{text}"
        );
        assert!(text.contains("ENFORCING"), "{text}");
        if mouse {
            click_text(&mut app, "[o] Sensor Policy");
        } else {
            app.on_key(KeyCode::Char('o'));
        }
        confirm_suspended_action(&mut app);
        assert!(matches!(
            app.suspend,
            Some(Suspend::FaceSensorPolicy(false))
        ));
        assert!(app.confirm.is_none());
        app.suspend = None;
        app.preferences = Some(preference_fixture(false));
        if mouse {
            click_text(&mut app, "[o] Sensor Policy");
        } else {
            app.on_key(KeyCode::Char('o'));
        }
        assert!(app.suspend.is_none());
        assert!(app.confirm.as_ref().unwrap().0.contains("not qualified"));
        app.on_key(KeyCode::Esc);
        assert!(app.suspend.is_none() && app.confirm.is_none());
        app.on_key(KeyCode::Char('o'));
        app.on_key(KeyCode::Char('y'));
        assert!(matches!(app.suspend, Some(Suspend::FaceSensorPolicy(true))));
    }
}

#[test]
fn preferences_unknown_and_daemon_overrides_never_guess_or_write() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    let mut state = preference_fixture(true);
    state.face_sensor_policy = irlume_common::config::FaceSensorPolicyObservation::Unreadable;
    state.privileged_face_consent = None;
    state.enforce_biopolicy = None;
    app.preferences = Some(state);
    let text = draw_text(&app);
    assert!(row_with(&text, "› Face Sensor Policy").contains("pending"));
    assert!(row_with(&text, "Require Confirmation").contains("[ ◐ ? ]"));
    for key in ['i', 'p', 'b'] {
        app.on_key(KeyCode::Char(key));
        assert!(app.confirm.is_none() && app.suspend.is_none());
    }
    state = preference_fixture(true);
    state.consent_overridden = true;
    state.biopolicy_overridden = true;
    app.preferences = Some(state);
    for key in ['p', 'b'] {
        app.on_key(KeyCode::Char(key));
        assert!(app.confirm.is_none() && app.suspend.is_none());
    }
    assert!(draw_text(&app).contains("environment override"));
    app.on_key(KeyCode::Char('c'));
    assert!(
        matches!(&app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::MoreAction(invocation)))) if invocation.args("bob") == ["auth", "sensor", "preflight", "--user", "bob"])
    );
}

#[test]
fn preferences_offer_sensor_controls_without_command_instructions() {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut app = test_app();
    app.screen = SC_SETTINGS;
    let text = draw_text(&app);
    assert!(
        text.contains("[o]"),
        "IR-only needs an in-app control: {text}"
    );
    assert!(
        text.contains("[c]"),
        "readiness needs an in-app control: {text}"
    );
    assert!(!text.contains("Change as root:"), "{text}");
}

#[test]
fn settings_biopolicy_row_uses_the_shared_tri_state_reader() {
    // The Done dashboard and this row must agree: on a box whose 0600
    // settings.conf holds `enforce_biopolicy=yes`, Done said "◐ root-only"
    // (or "● yes" under the env override) while the raw read here showed
    // "○ off (default)". The env override is how the test pins the shared
    // reader: the raw read ignores it.
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let old = std::env::var_os("IRLUME_ENFORCE_BIOPOLICY");
    std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", "yes");
    let mut app = test_app();
    app.preferences = Some(irlume_common::PreferencesState::observe());
    app.screen = SC_SETTINGS;
    let text = draw_text(&app);
    match old {
        Some(v) => std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", v),
        None => std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY"),
    }
    assert!(
        text.contains("ENFORCING"),
        "the Settings biopolicy row must read the shared tri-state:\n{text}"
    );
}

#[test]
fn setup_hints_follow_observed_state_not_defaults() {
    // Each setup hint has three honest states: not done (instruct), done
    // (describe), never observed (assert neither). The fixed per-screen
    // instruction told a fully configured box to redo every step.
    let mut app = live_test_app();
    app.repair.clear();
    app.daemon_up = true;

    // Overview: unknown until ListProfiles has answered.
    assert!(draw_text(&app).contains("Checking your setup"));
    app.profiles_loaded = true;
    assert!(draw_text(&app).contains("Set up face unlock while keeping password access"));
    app.profiles = vec![profile("a", &["s1"])];
    let text = draw_text(&app);
    assert!(text.contains("Checking login integration"));
    app.probes_landed = true;
    app.probes.login_wired = true;
    assert!(draw_text(&app).contains("Face unlock is ready"));
    assert!(
        !text.contains("Keep nodding to approve"),
        "Overview must not carry the head-gesture line (default-off, \
         configured in Settings): {text}"
    );

    // Keyring: keyring_armed is already tri-state.
    app.screen = SC_KEYRING;
    let text = draw_text(&app);
    assert!(
        text.contains("Checking password-wallet integration"),
        "{text}"
    );
    app.keyring_armed = Some(false);
    assert!(draw_text(&app).contains("Connect biometric login to the password wallet"));
    app.keyring_armed = Some(true);
    assert!(draw_text(&app).contains("Face or fingerprint login can open the password wallet"));

    // Recovery: unknown until RecoveryStatus has answered.
    app.screen = SC_RECOVERY;
    let text = draw_text(&app);
    assert!(text.contains("Checking enrollment recovery"), "{text}");
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        recovery_set: false,
        tpm_present: true,
        key_present: true,
    });
    assert!(draw_text(&app).contains("Add a recovery passphrase"));
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        recovery_set: true,
        tpm_present: true,
        key_present: true,
    });
    assert!(draw_text(&app).contains("A recovery passphrase protects access"));

    // Reset the earlier Overview observation: unknown until a sweep lands.
    app.probes_landed = false;
    app.screen = SC_PAM;
    let text = draw_text(&app);
    assert!(text.contains("Checking login, lock-screen"), "{text}");
    app.probes_landed = true;
    app.probes.login_wired = false;
    assert!(draw_text(&app).contains("Connect face authentication to login"));
    app.probes.login_wired = true;
    assert!(draw_text(&app).contains("Face authentication is connected"));
}

#[test]
fn profiles_tips_fit_an_80_column_terminal_whole() {
    // ratatui Lists never wrap a ListItem, so the tips must be pre-split;
    // the old single-line tip ended mid-sentence ("…same identity, not a")
    // at every width. Rendering at 80 columns proves the whole sentence
    // survives the narrowest supported terminal.
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["s1"])];
    let mut term = Terminal::new(TestBackend::new(80, 45)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("second profile."),
        "the Tips sentence is cut off mid-sentence:\n{text}"
    );
}

#[test]
fn ir_recommendation_names_darkness_not_a_ui_theme() {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    let text = draw_text(&app);
    assert!(
        row_with(&text, "Face (IR)").contains("in the dark"),
        "{text}"
    );
    // "dark mode" reads as a UI theme, not an IR capability.
    assert!(!text.contains("dark mode"), "{text}");
}

/// Every screen must render at any terminal size, including sizes too small
/// to hold its content.
///
/// Layout arithmetic is where a TUI panics: a width or height subtraction
/// that underflows, a constraint that cannot be satisfied, a centred popup
/// wider than the frame. A user who drags a terminal narrow, or runs in a tmux
/// split, must get a cramped screen and not a crash that takes their setup
/// session with it. 1x1 is included deliberately: it is the degenerate case
/// every clamp has to survive.
#[test]
fn every_screen_renders_at_every_size() {
    let sizes = [
        (1, 1),
        (2, 2),
        (10, 3),
        (20, 5),
        (40, 10),
        (60, 20),
        (80, 24),
        (120, 50),
        (200, 60),
    ];
    for screen in 0..SCREENS.len() {
        for (w, h) in sizes {
            let mut app = test_app();
            app.screen = screen;
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();

            // The same size with the modal layers up: a popup is laid out
            // against the frame, so it is the case most likely to underflow.
            let mut app = test_app();
            app.screen = screen;
            app.show_help = true;
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();

            let mut app = test_app();
            app.screen = screen;
            app.set_error("an error long enough to need wrapping in a narrow frame");
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();

            // The confirm and input modals lay out the same way, and a
            // confirm is what stands between a user and a destructive action,
            // so it is the worst one to lose to a layout panic.
            let mut app = test_app();
            app.screen = screen;
            app.confirm = Some((
                "A confirmation question long enough to wrap more than once in a narrow frame"
                    .into(),
                "Disable",
                ConfirmAct::Daemon(Request::Ping),
            ));
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();

            let mut app = test_app();
            app.screen = screen;
            app.input = Some((
                "Rename profile 'a-fairly-long-profile-name' to:".into(),
                "typed text".into(),
                Pending::RenameProfile("a-fairly-long-profile-name".into()),
            ));
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();
        }
    }
}

/// Every screen must survive every key without panicking, and must still
/// render afterwards.
///
/// The TUI is a state machine over 12 screens with per-screen key handlers,
/// selection indices into lists that can be empty, and modal states
/// (confirm/input/help) layered on top. A handler that indexes its list, or
/// that assumes a selection is in range, panics the whole interface for the
/// user mid-setup. `on_key` only ever RECORDS a privileged step (the run loop
/// executes it), so driving every key here touches no system state.
///
/// Crossed with the modal states, because a key that is safe on a screen can
/// still be routed to a modal handler that reads different state.
#[test]
fn every_screen_survives_every_key() {
    // Some keys spawn a daemon request on a detached worker. Those workers
    // connect to whatever IRLUME_SOCKET names when they run, so without this
    // they land on another test's socket and inflate its connection count
    // (`wedged_daemon_poll_short_circuits_after_ping` counts accepts and says
    // so in its own comment). Point them at a path nothing is listening on,
    // under the env lock, so this test cannot perturb another.
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dead = std::env::temp_dir().join(format!("irlume-keyfuzz-nothing-{}", std::process::id()));
    let _ = std::fs::remove_file(&dead);
    let old_sock = std::env::var_os("IRLUME_SOCKET");
    std::env::set_var("IRLUME_SOCKET", &dead);

    let keys: Vec<KeyCode> = ('a'..='z')
        .chain('A'..='Z')
        .chain('0'..='9')
        .map(KeyCode::Char)
        .chain([
            KeyCode::Enter,
            KeyCode::Esc,
            KeyCode::Tab,
            KeyCode::BackTab,
            KeyCode::Up,
            KeyCode::Down,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::PageUp,
            KeyCode::PageDown,
            KeyCode::Backspace,
            KeyCode::Delete,
            KeyCode::Insert,
            KeyCode::Char(' '),
            KeyCode::Char('/'),
            KeyCode::Char('?'),
            KeyCode::Char('-'),
            KeyCode::F(1),
            KeyCode::F(12),
        ])
        .collect();

    for screen in 0..SCREENS.len() {
        for key in &keys {
            // Fresh app per key: this asserts each key is safe from a clean
            // state, not that some earlier key happened to guard it.
            let mut app = test_app();
            app.screen = screen;
            app.on_key(*key);
            let _ = draw_text(&app);
            wait_op_done(&mut app);

            // Same key with a selection pushed past the end of every list,
            // which is what an empty profile list plus a remembered index
            // looks like after a delete.
            let mut app = test_app();
            app.screen = screen;
            app.sel = 99;
            app.hub_sel = 99;
            app.on_key(*key);
            let _ = draw_text(&app);
            wait_op_done(&mut app);
        }
    }

    match old_sock {
        Some(v) => std::env::set_var("IRLUME_SOCKET", v),
        None => std::env::remove_var("IRLUME_SOCKET"),
    }
}

/// Every key a screen advertises must do something on that screen.
///
/// The footer is the disclosure ladder: a key listed there is a promise. The
/// Keyring tab listed [r] reseal in every state while its handler required an
/// armed seal, so on a fresh machine the key did nothing and said nothing.
/// This drives each advertised key on its own screen and asserts the app
/// changed in some observable way, which is the weakest honest definition of
/// "did something" that does not need to know what each key means.
#[test]
fn every_advertised_key_does_something_on_its_screen() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dead = std::env::temp_dir().join(format!("irlume-footer-nothing-{}", std::process::id()));
    let _ = std::fs::remove_file(&dead);
    let old_sock = std::env::var_os("IRLUME_SOCKET");
    std::env::set_var("IRLUME_SOCKET", &dead);

    for (screen, screen_name) in SCREENS.iter().enumerate() {
        let probe = {
            let mut a = test_app();
            a.screen = screen;
            a
        };
        for (key, label) in probe.screen_actions() {
            // Only single-character keys are drivable here; "enter"/"esc" and
            // the arrow hints are covered by the key-fuzz test.
            let mut chars = key.chars();
            let (Some(c), None) = (chars.next(), chars.next()) else {
                continue;
            };
            let mut app = test_app();
            app.screen = screen;
            let before = draw_text(&app);
            let before_state = (
                app.quit,
                app.screen,
                app.show_help,
                app.confirm.is_some(),
                app.input.is_some(),
                app.suspend.is_some(),
                app.op.is_some(),
                app.activity.len(),
                app.error.is_some(),
            );
            app.on_key(KeyCode::Char(c));
            let after_state = (
                app.quit,
                app.screen,
                app.show_help,
                app.confirm.is_some(),
                app.input.is_some(),
                app.suspend.is_some(),
                app.op.is_some(),
                app.activity.len(),
                app.error.is_some(),
            );
            let moved = before_state != after_state || draw_text(&app) != before;
            assert!(
                moved,
                "screen {screen_name} ({screen}) advertises [{key}] {label}, \
                 and pressing it changed nothing"
            );
            wait_op_done(&mut app);
        }
    }

    match old_sock {
        Some(v) => std::env::set_var("IRLUME_SOCKET", v),
        None => std::env::remove_var("IRLUME_SOCKET"),
    }
}

/// A hub selection must stay inside the list when the list shrinks.
///
/// The hub shows only visible screens, and [v] leaving advanced view removes
/// several. `move_sel` wraps modulo the current length, so a stale index
/// recovers on the next arrow, but until then nothing is highlighted and
/// Enter opens nothing at all.
#[test]
fn the_hub_selection_survives_the_list_shrinking() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_WELCOME;
    app.advanced = true;
    app.daemon_up = true;
    app.fp_present = true;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.recompute_visible();
    let wide = app.hub_rows().len();
    assert!(wide > 1, "premise: advanced view lists several sections");
    app.hub_sel = wide - 1;

    // Leaving advanced view removes screens, so the list gets shorter.
    app.advanced = false;
    app.recompute_visible();
    let narrow = app.hub_rows().len();
    assert!(narrow > 0, "the hub always has rows");
    assert!(
        app.hub_sel < narrow,
        "selection {} must be inside the {narrow} remaining rows",
        app.hub_sel
    );
    // And Enter opens the row it is on rather than nothing.
    let target = app.hub_rows()[app.hub_sel].2;
    app.on_key(KeyCode::Enter);
    assert_eq!(app.screen, target, "Enter opens the highlighted section");
    drain_loads(&mut app);
}

/// An encrypted enrollment whose template key is gone must not read as a
/// completed step anywhere.
///
/// Recovery may restore it, but a missing key is still a failure. The
/// Recovery tab said so loudly while the Repair check passed it as
/// "encrypted + recovery set", the Done row drew a green yes, and the hub
/// badge counted the step done.
#[test]
fn a_missing_template_key_is_not_a_completed_step() {
    let mut app = test_app();
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        recovery_set: true,
        tpm_present: true,
        key_present: false,
    });
    app.run_checks();

    // Repair: a failure with a recovery remedy, not an OK.
    let backstop = app
        .repair
        .iter()
        .find(|c| c.label == "Recovery backstop")
        .expect("the backstop check is present");
    assert!(matches!(backstop.sev, Sev::Fail), "{}", backstop.detail);
    assert!(backstop.detail.contains("MISSING"), "{}", backstop.detail);

    // Hub badge: the step is not done. (The hub lists only VISIBLE screens,
    // and the test app has no camera, so make them all visible first, as the
    // hub-navigation test does.)
    app.screen = SC_WELCOME;
    app.visible = (0..SCREENS.len()).collect();
    let rows = app.hub_rows();
    let enc = rows
        .iter()
        .find(|(label, _, _)| *label == "Recovery")
        .expect("the hub lists the recovery step");
    assert_eq!(enc.1, Some(false), "an unopenable store is not done");

    // With the key present, all three read as done again.
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        recovery_set: true,
        tpm_present: true,
        key_present: true,
    });
    app.run_checks();
    let backstop = app
        .repair
        .iter()
        .find(|c| c.label == "Recovery backstop")
        .unwrap();
    assert!(matches!(backstop.sev, Sev::Ok), "{}", backstop.detail);
    app.visible = (0..SCREENS.len()).collect();
    let rows = app.hub_rows();
    let enc = rows
        .iter()
        .find(|(label, _, _)| *label == "Recovery")
        .unwrap();
    assert_eq!(enc.1, Some(true));
}

/// Cancelling a guided enrolment must re-read the profile list.
///
/// Scan 1 creates the profile on the daemon before the later scans run, so a
/// cancel after it leaves a real profile the cached list has never seen. The
/// screen then showed nothing, and enrolling again on top of that is the
/// natural next move.
#[test]
fn cancelling_an_enrolment_re_reads_the_profiles() {
    let _sock = dead_socket();
    let mut app = test_app();
    let (_tx, rx) = mpsc::channel();
    app.enroll = Some(EnrollUi {
        generation: None,
        session_merge: None,
        rx,
        stop: Arc::new(AtomicBool::new(false)),
        profile: "BEN".into(),
        last: None,
        viewfinder: None,
        phase: EnrollmentPhase::default(),
        capture_started_at: None,
        saw_capture_framing: false,
        camera_pair_at_start: None,
        capture_framing: None,
        count: None,
        stalled: None,
        captured: 1,
        target: 5,
        base: 0,
        ambient_base: 0,
        improve: false,
    });
    assert!(app.profiles_load.is_none(), "premise: no load in flight");
    app.on_key(KeyCode::Esc);
    assert!(app.enroll.is_none(), "Esc cancels the guided enrolment");
    assert!(
        app.profiles_load.is_some(),
        "and asks the daemon what the profile list is now"
    );
    drain_loads(&mut app);
}

/// With the daemon down and nothing probed, the Repair tab must say it cannot
/// check the cameras, not that there are none.
///
/// `nodes` is filled only by a classifying scan, and this screen deliberately
/// never runs one (classifying opens every node, the contention #187 is
/// about). The empty list was being read as proof of absence, so every user
/// whose daemon was down was told face auth was unavailable on the very
/// screen they opened to fix it.
#[test]
fn a_daemon_down_repair_tab_does_not_claim_the_cameras_are_missing() {
    let mut app = test_app();
    app.daemon_up = false;
    app.nodes.clear();
    app.screen = SC_REPAIR;
    app.run_checks();
    // The Cameras check, opened to its full diagnosis.
    let cameras = |app: &mut App| {
        app.repair_sel = app
            .repair
            .iter()
            .position(|c| c.label == "Cameras")
            .expect("a Cameras check");
        app.repair_expanded = true;
        app.repair_reveal.set(true);
        joined(&diagnostics_panes(app, 80, 40).0)
    };
    let text = draw_text(&app);
    assert!(
        !text.contains("no camera: face auth unavailable")
            && app
                .repair
                .iter()
                .all(|c| !c.detail.contains("no camera: face auth unavailable")),
        "an unprobed list is not an absent camera: {text}"
    );
    let text = cameras(&mut app);
    assert!(
        text.contains("cannot check the cameras while the daemon is down"),
        "it must say what it actually knows: {text}"
    );

    // When a scan HAS classified nodes, the real verdicts still apply.
    app.nodes = vec![("/dev/video0".into(), irlume_camera::Role::Rgb)];
    app.run_checks();
    let text = cameras(&mut app);
    assert!(
        text.contains("RGB-only") || text.contains("convenience"),
        "a classified RGB-only machine keeps its verdict: {text}"
    );
}

/// The biopolicy row must agree with the daemon about what counts as ON.
///
/// The daemon accepts `1`, `true`, `yes` and `on`. The TUI had its own reader
/// that took only `1` and `true`, so `enforce_biopolicy=yes` drew "turn it on"
/// and the key offered to enable a gate the daemon was already enforcing.
#[test]
fn the_biopolicy_row_reads_every_value_the_daemon_calls_on() {
    let _g = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("irlume-tui-bio-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let old = std::env::var_os("IRLUME_CONFIG_DIR");
    std::env::set_var("IRLUME_CONFIG_DIR", &dir);
    std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

    let mut app = test_app();
    app.screen = SC_SETTINGS;
    for on in ["1", "true", "yes", "on", " ON "] {
        std::fs::write(
            dir.join("settings.conf"),
            format!("enforce_biopolicy={on}\n"),
        )
        .unwrap();
        app.preferences = Some(irlume_common::PreferencesState::observe());
        // Rendering consumes the observation, not subsequent local edits.
        std::fs::write(
            dir.join("settings.conf"),
            "enforce_biopolicy=unobserved-change\n",
        )
        .unwrap();
        let text = draw_text(&app);
        assert!(
            row_with(&text, "Enforce Biopolicy").contains("[ ● ON ]"),
            "enforce_biopolicy={on:?} is ON to the daemon, so the row must show ON: {text}"
        );
        app.on_key(KeyCode::Char('b'));
        assert!(
            matches!(app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::Biopolicy(false))))),
            "enforce_biopolicy={on:?} is ON to the daemon, so pressing [b] must offer Disable"
        );
        app.confirm = None;
    }
    for off in ["0", "false", "no", "off"] {
        std::fs::write(
            dir.join("settings.conf"),
            format!("enforce_biopolicy={off}\n"),
        )
        .unwrap();
        app.preferences = Some(irlume_common::PreferencesState::observe());
        // Rendering consumes the observation, not subsequent local edits.
        std::fs::write(
            dir.join("settings.conf"),
            "enforce_biopolicy=unobserved-change\n",
        )
        .unwrap();
        let text = draw_text(&app);
        assert!(
            row_with(&text, "Enforce Biopolicy").contains("[ ○ OFF ]"),
            "enforce_biopolicy={off:?} is OFF, so the row must show OFF: {text}"
        );
        app.on_key(KeyCode::Char('b'));
        assert!(
            matches!(app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::Biopolicy(true))))),
            "enforce_biopolicy={off:?} is OFF, so pressing [b] must offer Enable"
        );
        app.confirm = None;
    }

    match old {
        Some(v) => std::env::set_var("IRLUME_CONFIG_DIR", v),
        None => std::env::remove_var("IRLUME_CONFIG_DIR"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn help_overlay_lists_every_bound_key_of_the_screen() {
    let mut app = test_app();
    // Global: 'h' jumps to Overview from any section.
    assert!(app.help_body().contains("Overview"), "{}", app.help_body());
    // Overview: Enter opens the selected status section.
    app.screen = SC_WELCOME;
    assert!(
        app.help_body().contains("Open Selected Section"),
        "{}",
        app.help_body()
    );
    // Faces: Enter shows or hides a profile's scans, which are
    // collapsed by default and the only way to a single scan.
    app.screen = SC_PROFILES;
    assert!(
        app.help_body().contains("Show or Hide Scans"),
        "{}",
        app.help_body()
    );
    // Cameras: [t] tune capture is bound and documented in body text.
    app.screen = SC_CAMERAS;
    assert!(
        app.help_body().contains("Tune Capture"),
        "{}",
        app.help_body()
    );
    // Keyring: [p] refreshes the pcrlock policy on a Tier-2 seal, and its
    // handler is guarded on exactly that, so the disclosure follows the guard.
    // Listing it on a seal that has no such policy offered a key that did
    // nothing and said nothing.
    app.screen = SC_KEYRING;
    app.keyring_armed = Some(true);
    app.keyring_policy = Some("pcrlock NV 0x18fb7a2 (Tier 2)".into());
    assert!(
        app.help_body().contains("PCR Policy"),
        "{}",
        app.help_body()
    );
    app.keyring_policy = None;
    assert!(
        !app.help_body().contains("PCR Policy"),
        "no Tier-2 policy, so no [p]: {}",
        app.help_body()
    );
    // And [r] follows the armed state the same way.
    assert!(app.help_body().contains("Reseal"), "{}", app.help_body());
    app.keyring_armed = Some(false);
    assert!(
        !app.help_body().contains("Reseal"),
        "nothing to reseal on an unarmed keyring: {}",
        app.help_body()
    );
}

#[test]
fn disconnected_status_workers_release_loading_state_and_explain_staleness() {
    fn disconnected<T>() -> mpsc::Receiver<T> {
        let (sender, receiver) = mpsc::channel();
        drop(sender);
        receiver
    }
    let mut app = test_app();
    app.light_load = Some(disconnected());
    app.probes_load = Some(disconnected());
    app.profiles_load = Some(disconnected());
    app.camera_load = Some(disconnected());
    app.heavy_load = Some(disconnected());
    app.keyring_load = Some(disconnected());
    app.poll();
    assert!(app.light_load.is_none(), "status refresh must be retryable");
    assert!(app.probes_load.is_none(), "diagnostics must be retryable");
    assert!(
        app.profiles_load.is_none(),
        "profile refresh must be retryable"
    );
    let messages = app
        .activity
        .iter()
        .map(|(_, m)| m.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(messages.contains("status refresh ended"), "{messages}");
    assert!(messages.contains("diagnostics refresh ended"), "{messages}");
    assert!(messages.contains("profile refresh ended"), "{messages}");
    assert!(messages.contains("camera refresh ended"), "{messages}");
    assert!(messages.contains("app status refresh ended"), "{messages}");
    assert!(messages.contains("wallet check ended"), "{messages}");
    assert!(app.camera_load.is_none() && app.heavy_load.is_none() && app.keyring_load.is_none());
    assert!(
        !app.profiles_loaded,
        "worker loss is not an observed empty list"
    );
    assert!(
        app.error.is_none(),
        "background refresh failure should not steal focus"
    );
}

#[test]
fn visual_review_short_layout_keeps_footer_and_recent_activity_readable() {
    let mut app = visual_fixture(SC_SETTINGS);
    let (_sender, op) = fake_op();
    for busy in [false, true] {
        if busy {
            app.op = Some(Op {
                label: "synthetic busy".into(),
                tag: op.tag,
                rx: mpsc::channel().1,
            });
        }
        let [_, _, body, activity, footer] = app.frame_rows(Rect::new(0, 0, 40, 12));
        assert!(
            body.height >= 4,
            "the page needs space for content within its border"
        );
        assert_eq!(activity.height, 3, "recent Activity needs a readable row");
        assert_eq!(footer.height, 3, "navigation/cancel needs a readable row");
        let mut terminal = Terminal::new(TestBackend::new(40, 12)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let text = rendered(&terminal);
        assert!(text.contains(if busy { "quit" } else { "F3" }), "{text}");
    }
}

#[test]
fn visual_review_camera_paths_are_reported_without_local_presence_inference() {
    let mut app = visual_fixture(SC_CAMERAS);
    // Deliberately outside passive UVC coverage: local path visibility
    // cannot turn a reported configuration into proof of physical absence.
    let health = app.health.as_mut().unwrap();
    health.rgb_dev = Some("/synthetic/rgb".into());
    health.ir_dev = Some("/synthetic/ir".into());
    let text = draw_text(&app);
    assert!(text.contains("/synthetic/rgb + /synthetic/ir"), "{text}");
    assert!(text.contains("configured"), "{text}");
    assert!(
        !text.contains("no camera hardware"),
        "local path visibility is not hardware absence"
    );
}

#[test]
fn visual_review_long_diagnostic_label_has_an_explicit_separator() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.repair = vec![Check {
        label: "A long diagnostic label".into(),
        sev: Sev::Ok,
        detail: "fixture detail".into(),
        fix: Fix::None,
    }];
    let text = draw_text(&app);
    assert!(
        text.contains("A long diagnostic label · fixture detail"),
        "{text}"
    );
}

#[test]
fn compact_enrollment_prioritizes_current_guidance_countdown_and_stall() {
    for (count, stalled, expected) in [
        (None, None, "Move closer"),
        (Some(2), None, "Hold still · 2"),
        (
            None,
            Some("synthetic timeout"),
            "Camera guide not answering",
        ),
    ] {
        let mut app = test_app();
        app.screen = SC_PROFILES;
        let (_sender, mut enrollment) = fake_enroll(0, 4);
        enrollment.last = Some((good_report("Move closer"), app.now()));
        enrollment.count = count;
        enrollment.stalled = stalled.map(str::to_owned);
        app.enroll = Some(enrollment);
        let mut terminal = Terminal::new(TestBackend::new(40, 12)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let text = rendered(&terminal);
        assert!(
            text.contains(expected),
            "current cue must be visible: {text}"
        );
        assert!(text.contains("cancel enrollment"), "{text}");
        if stalled.is_some() {
            assert!(!text.contains("Move closer") && !text.contains("Face detected"));
        }
    }
}

#[test]
fn operation_footer_click_quits_without_claiming_cancellation() {
    let mut app = test_app();
    let (_sender, op) = fake_op();
    app.op = Some(op);
    click_text(&mut app, "quit");
    assert!(
        !app.quit && matches!(app.confirm, Some((_, _, ConfirmAct::Quit))),
        "the visible quit control opens quit confirmation while a daemon task runs"
    );
    app.on_key(KeyCode::Char('y'));
    assert!(app.quit, "confirming quit exits cleanly");
    assert!(
        app.op.is_some(),
        "quitting cannot retract the daemon request"
    );
    assert!(!app.activity.iter().any(|(_, m)| m.contains("cancelled")));
}

#[test]
fn enrollment_footer_click_requests_cancel_and_keeps_the_interface_open() {
    let _guard = dead_socket();
    let mut app = test_app();
    let (_sender, enroll) = fake_enroll(0, 4);
    let stop = enroll.stop.clone();
    app.enroll = Some(enroll);
    click_text(&mut app, "cancel enrollment");
    // If the click succeeds it starts a status refresh: finish that worker
    // before assertions so failure cannot outlive the dead-socket guard.
    drain_loads(&mut app);
    assert!(
        stop.load(Ordering::Relaxed),
        "the visible cancel control must accept clicks"
    );
    assert!(app.enroll.is_none());
    assert!(!app.quit);
    assert!(app
        .activity
        .iter()
        .any(|(_, m)| m.contains("cancellation requested")));
}

#[test]
fn disconnected_operation_exits_busy_state_without_claiming_success() {
    let mut app = test_app();
    let (sender, op) = fake_op();
    app.op = Some(op);
    drop(sender);
    app.poll();
    assert!(
        app.op.is_none(),
        "a lost worker must not leave an endless spinner"
    );
    assert!(app
        .error
        .as_deref()
        .is_some_and(|m| m.contains("outcome is unknown")));
    assert!(!app.activity.iter().any(|(icon, _)| *icon == '✓'));
    assert!(!app.quit, "the interface remains usable");
}

#[test]
fn disconnected_enrollment_reports_unknown_outcome_and_refreshes_saved_profiles() {
    let _guard = dead_socket();
    let mut app = test_app();
    let (sender, enrollment) = fake_enroll(0, 4);
    let stop = enrollment.stop.clone();
    app.enroll = Some(enrollment);
    sender.send(WMsg::Captured(1, 4)).unwrap();
    drop(sender);
    app.poll();
    assert!(
        app.enroll.is_none(),
        "worker loss must not leave a stale framing guide"
    );
    assert!(stop.load(Ordering::Relaxed));
    assert!(app
        .error
        .as_deref()
        .is_some_and(|m| m.contains("outcome is unknown")));
    assert!(!app.activity.iter().any(|(_, m)| m == "enrollment complete"));
    drain_loads(&mut app);
}

#[test]
fn enrollment_done_before_channel_close_stays_successful() {
    let _guard = dead_socket();
    let mut app = test_app();
    let (sender, enrollment) = fake_enroll(0, 4);
    app.enroll = Some(enrollment);
    sender.send(WMsg::Done { ambient_lit: 0 }).unwrap();
    drop(sender);
    app.poll();
    assert!(app.enroll.is_none());
    assert!(app.error.is_none());
    assert!(app.activity.iter().any(|(_, m)| m == "enrollment complete"));
    drain_loads(&mut app);
}

#[test]
fn unexpected_responses_do_not_copy_payloads_into_activity_messages() {
    for mapper in [map_ok, map_confirm, map_sealed] {
        let response = Response::Identified {
            user: Some("private-account-sentinel".into()),
            profile: Some("private-profile-sentinel".into()),
            score: 0.8123,
            live: true,
            reason: "private-reason-sentinel".into(),
            cause: None,
        };
        let (ok, message) = mapper(response);
        assert!(!ok);
        assert!(message.contains("unexpected"), "{message}");
        assert!(
            !message.contains("sentinel"),
            "wrong response payload must not enter Activity"
        );
    }
}

#[test]
fn confirmed_action_activity_explains_effect_without_copying_request_fields() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.start_async(
        "(confirmed)",
        OpTag::Generic,
        Request::RecoveryForget {
            user: "private-user-sentinel".into(),
        },
        map_confirm,
    );
    let message = app.activity.last().unwrap().1.clone();
    // Drain workers even when the assertion is deliberately RED. Otherwise
    // it can outlive DeadSocket and race the next test's fake endpoint.
    wait_op_done(&mut app);
    assert!(message.contains("recovery backup"), "{message}");
    assert!(message.contains("template key"), "{message}");
    assert!(!message.contains("private-user-sentinel"));
}

#[test]
fn overview_does_not_claim_ready_before_login_wiring_is_observed() {
    let mut app = live_test_app();
    app.repair.clear();
    app.daemon_up = true;
    app.caps.rgb = true;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Sample", &["scan"])];
    assert_eq!(app.login_wired_known(), None);
    let text = draw_text(&app);
    assert!(!text.contains("Face unlock is ready"), "{text}");
    assert!(text.contains("Checking login integration"), "{text}");
}

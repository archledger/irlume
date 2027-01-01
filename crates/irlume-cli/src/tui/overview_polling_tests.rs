// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Overview attempt records, status headlines, and background refresh/polling state.

// ---- rendering ---------------------------------------------------------

#[test]
fn overview_prioritizes_status_and_next_action() {
    let mut app = live_test_app();
    app.repair.clear();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.recompute_visible();
    app.daemon_up = true;
    app.profiles = vec![profile("a", &["s1", "s2"])];
    app.profiles_loaded = true;
    app.probes_landed = true;
    app.probes.login_wired = true;
    let text = draw_text(&app);
    assert!(text.contains("Face unlock is ready"));
    assert!(text.contains("● Ready"));
    assert!(text.contains("1 profile(s), 2 scan(s)"));
    assert!(
        text.contains("Face (IR)"),
        "the IR tier must be recommended on IR hardware"
    );
    assert!(
        text.contains("Live status and the next recommended action."),
        "the Overview hint line is missing:\n{text}"
    );
    // Wide render: position is shown by the sidebar (flat in Simple Mode,
    // grouped Setup / System / Advanced in Advanced Mode), not a step counter.
    assert!(
        text.contains("1 Overview") && text.contains("Health & Help"),
        "the Simple sidebar nav is missing:\n{text}"
    );
    app.set_advanced(true, false);
    let adv_text = draw_text(&app);
    assert!(
        adv_text.contains("Setup"),
        "the Advanced grouped sidebar nav is missing:\n{adv_text}"
    );
    // Unobserved hardware: keep the password fallback without asserting absence.
    let app2 = test_app();
    let text = draw_text(&app2);
    assert!(text.contains("Irlume needs attention"));
    assert!(
        text.contains("Password remains available"),
        "got no fallback tier"
    );
}

// ---- Overview: the last attempt (ADR-0030 §2, §5) -----------------------

/// 2026-09-23 12:00:00 UTC, the wall clock the attempt tests pin.
const ATTEMPT_NOW: u64 = 1_790_164_800;

fn attempt_camera() -> irlume_common::AttemptCamera {
    irlume_common::AttemptCamera {
        model: "046d:085e".into(),
        port_chain: Some("1-2".into()),
        descriptor_token: Some("0011223344556677".into()),
        unit: None,
    }
}

/// A two-hour-old attempt on [`attempt_camera`].
fn attempt(
    kind: irlume_common::AttemptKind,
    surface: irlume_common::AttemptSurface,
    result: irlume_common::AttemptResult,
    cause: Option<irlume_common::OutcomeCause>,
) -> irlume_common::AttemptEntry {
    irlume_common::AttemptEntry {
        at: ATTEMPT_NOW - 2 * 3600,
        seq: 1,
        kind,
        surface,
        result,
        cause,
        elapsed_ms: 1234,
        capture_ms: Some(400),
        camera: Some(attempt_camera()),
    }
}

/// An authentication record whose camera bucket is named and attached.
fn attempt_record(entry: irlume_common::AttemptEntry) -> irlume_common::AttemptRecord {
    irlume_common::AttemptRecord {
        latest_authenticate: Some(entry),
        latest_identify: None,
        cameras: vec![irlume_common::CameraAttempts {
            camera: attempt_camera(),
            attempts: Vec::new(),
            connected: Some(true),
            name: Some("Synthetic Desk Camera".into()),
        }],
    }
}

/// Overview on a face-camera machine with `record` installed as this
/// account's current answer.
fn attempts_app(record: irlume_common::AttemptRecord) -> App {
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.reported_caps = app.caps;
    app.daemon_up = true;
    app.screen = SC_WELCOME;
    app.wall_override = Some(ATTEMPT_NOW);
    app.attempts = Some(AttemptsReply::Loaded(Box::new(record)));
    app
}

/// The Overview's content pane only (not the Activity strip, the header
/// or the footer), one trimmed string per row inside its border, from
/// its first non-blank row.
fn overview_content(app: &App, width: u16, height: u16) -> Vec<String> {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let [_, _, body, _, _] = app.frame_rows(Rect::new(0, 0, width, height));
    let content = app.body_split(body).1;
    let buffer = term.backend().buffer();
    let rows: Vec<String> = (content.y + 1..content.bottom().saturating_sub(1))
        .map(|y| {
            (content.x + 1..content.right().saturating_sub(1))
                .map(|x| buffer[(x, y)].symbol())
                .collect::<String>()
                .trim()
                .to_owned()
        })
        .collect();
    rows.into_iter().skip_while(|row| row.is_empty()).collect()
}

/// The content frame's inner area at `width`x`height`, where a page
/// draws (`draw_content`, with its top padding of one row).
fn page_area(app: &App, width: u16, height: u16) -> Rect {
    let content = app
        .body_split(app.frame_rows(Rect::new(0, 0, width, height))[2])
        .1;
    Block::bordered()
        .padding(ratatui::widgets::Padding::new(2, 2, 1, 0))
        .inner(content)
}

/// The Diagnostics list pane and details column at `width`x`height`:
/// the page's own split of the content frame (`draw_content`).
fn diagnostics_rects(app: &App, width: u16, height: u16) -> (Rect, Option<Rect>) {
    app.details_split(
        page_area(app, width, height),
        App::DIAGNOSTICS_LIST_MIN_WIDTH,
    )
}

/// The Diagnostics page as drawn at `width`x`height`: the list pane's
/// rows and the details column's rows (empty when there is none), read
/// from the buffer through the page's own split.
fn diagnostics_panes(app: &App, width: u16, height: u16) -> (Vec<String>, Vec<String>) {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let (list, details) = diagnostics_rects(app, width, height);
    let buffer = term.backend().buffer();
    let rows = |rect: Rect| -> Vec<String> {
        (rect.y..rect.bottom())
            .map(|y| {
                (rect.x..rect.right())
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect()
    };
    // The column's text starts past its rule.
    let details = details.map_or_else(Vec::new, |column| {
        rows(Rect::new(
            column.x + 1,
            column.y,
            column.width - 1,
            column.height,
        ))
    });
    (rows(list), details)
}

/// Rows joined and whitespace collapsed, for phrases that wrap.
fn joined(rows: &[String]) -> String {
    rows.iter()
        .flat_map(|row| row.split_whitespace())
        .collect::<Vec<_>>()
        .join(" ")
}

fn assert_no_matcher_vocabulary(rows: &[String]) {
    for row in rows {
        let lower = row.to_lowercase();
        for word in attempts::FORBIDDEN_WORDS {
            assert!(!lower.contains(word), "{word:?} in {row:?}");
        }
    }
}

#[test]
fn overview_leads_with_the_surface_camera_name_and_plain_cause() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    let app = attempts_app(attempt_record(attempt(
        K::Authenticate,
        S::Lock,
        R::Refused,
        Some(irlume_common::OutcomeCause::BelowThreshold),
    )));
    let rows = overview_content(&app, 160, 40);
    assert_eq!(
        rows[0],
        "Last unlock · 2 h ago · Synthetic Desk Camera · refused: not recognized as an enrolled face · 1.2 s",
        "{rows:#?}"
    );
    // The hero readiness card and interactive subsystem tiles follow the block.
    let headline = rows
        .iter()
        .position(|row| row.contains("Irlume needs attention") || row.contains("Checking"))
        .expect("headline");
    assert!((2..=3).contains(&headline), "{rows:#?}");
    assert!(rows
        .iter()
        .any(|row| row.contains("Faces") || row.contains("Health & Help")));
    assert_no_matcher_vocabulary(&rows);
}

#[test]
fn a_sudo_attempt_reads_last_admin_prompt_never_a_login() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    let app = attempts_app(attempt_record(attempt(
        K::Authenticate,
        S::Elevation,
        R::Granted,
        None,
    )));
    let rows = overview_content(&app, 160, 40);
    assert!(
        rows[0].starts_with("Last admin prompt · 2 h ago"),
        "{rows:#?}"
    );
    assert!(!rows[0].to_lowercase().contains("login"), "{}", rows[0]);
    assert!(
        rows[0].ends_with("· granted · 1.2 s"),
        "a grant has no cause"
    );
}

#[test]
fn a_recognition_test_is_labelled_and_the_last_authentication_stays_beside_it() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    let mut unlock = attempt(K::Authenticate, S::Lock, R::Granted, None);
    unlock.at = ATTEMPT_NOW - 3 * 3600;
    unlock.seq = 8;
    let mut test = attempt(
        K::Identify,
        S::Other,
        R::Refused,
        Some(irlume_common::OutcomeCause::NoFace),
    );
    test.at = ATTEMPT_NOW - 60;
    test.seq = 9;
    let mut record = attempt_record(unlock);
    record.latest_identify = Some(test);
    let rows = overview_content(&attempts_app(record.clone()), 160, 40);
    assert_eq!(
        rows[0],
        "Last recognition test · 1 min ago · Synthetic Desk Camera · refused: no face seen (were you in frame?) · 1.2 s"
    );
    assert_eq!(rows[1], "Last unlock: granted, 3 h ago");

    // An authentication after the test leads, and the test is not shown.
    record.latest_authenticate.as_mut().unwrap().seq = 10;
    let rows = overview_content(&attempts_app(record), 160, 40);
    assert!(rows[0].starts_with("Last unlock · 3 h ago"), "{rows:#?}");
    assert!(
        !rows.iter().any(|row| row.contains("recognition test")),
        "{rows:#?}"
    );
}

#[test]
fn a_refusal_before_a_camera_was_selected_says_so() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    let mut throttled = attempt(
        K::Authenticate,
        S::Login,
        R::Refused,
        Some(irlume_common::OutcomeCause::RetryThrottled),
    );
    throttled.camera = None;
    throttled.capture_ms = None;
    let rows = overview_content(&attempts_app(attempt_record(throttled.clone())), 160, 40);
    assert_eq!(
        rows[0],
        "Last login · 2 h ago · refused: Face attempt limited; use your password. Check irlume retry status. · 1.2 s"
    );
    assert_eq!(rows[1], "before a camera was chosen");
    let wide = overview_content(&attempts_app(attempt_record(throttled)), 200, 40);
    assert_eq!(
        wide[0],
        "Last login · 2 h ago · before a camera was chosen · refused: Face attempt limited; use your password. Check irlume retry status. · 1.2 s"
    );
}

#[test]
fn a_camera_listed_at_another_port_reads_different_port_not_its_name() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    let mut record = attempt_record(attempt(K::Authenticate, S::Lock, R::Granted, None));
    record.cameras[0].connected = Some(false);
    let mut app = attempts_app(record);
    // The same model's token at another port, as a current listing
    // (landed earlier on Cameras) shows it.
    let mut moved = live_test_pair();
    moved.name = Some("Synthetic Dock Camera".into());
    moved.port_chain = Some("3-1.4".into());
    moved.descriptor_token = Some("0011223344556677".into());
    app.pairs = vec![moved.clone()];
    app.pairs_known = true;
    let rows = overview_content(&app, 160, 40);
    assert!(
        rows[0].contains("· Synthetic Desk Camera, different port ·"),
        "{rows:#?}"
    );
    assert!(
        !rows.iter().any(|row| row.contains("Synthetic Dock Camera")),
        "{rows:#?}"
    );

    // A listing that is no longer current places nothing.
    app.freshness.observation_mut(Source::Cameras).invalidate();
    app.pairs = vec![moved];
    let rows = overview_content(&app, 160, 40);
    assert!(
        rows[0].contains("· Synthetic Desk Camera, no longer connected ·"),
        "{rows:#?}"
    );
}

#[test]
fn overview_attempt_states_without_a_record_say_why() {
    let states = [
        (None, false, "Last attempt: checking…"),
        (
            None,
            true,
            "Last attempt: unavailable (daemon not answering)",
        ),
        (
            Some(AttemptsReply::Loaded(Box::default())),
            false,
            "No face attempt retained yet",
        ),
        (
            Some(AttemptsReply::OlderDaemon),
            false,
            "Last attempt: this daemon predates the attempt record",
        ),
        (
            Some(AttemptsReply::NotPermitted),
            false,
            "Last attempt: readable only by root or testuser",
        ),
    ];
    for (reply, failed, expected) in states {
        let mut app = attempts_app(irlume_common::AttemptRecord::default());
        app.attempts = reply;
        if failed {
            let now = app.now();
            app.freshness
                .observation_mut(Source::Attempts)
                .record(false, now);
        }
        let rows = overview_content(&app, 160, 40);
        assert_eq!(rows[0], expected, "{rows:#?}");
        // Never a claim that the account has not tried.
        assert!(!rows[0].contains("never"), "{}", rows[0]);
        assert_no_matcher_vocabulary(&rows);
    }

    // A machine without face authentication has no attempt block: the
    // record is a face record.
    let mut fingerprint_only = attempts_app(irlume_common::AttemptRecord::default());
    fingerprint_only.caps = irlume_camera::Caps {
        ir_pair: false,
        rgb: false,
    };
    fingerprint_only.reported_caps = fingerprint_only.caps;
    let rows = overview_content(&fingerprint_only, 160, 40);
    assert!(
        !rows
            .iter()
            .any(|row| row.contains("attempt") || row.contains("Last ")),
        "{rows:#?}"
    );
}

#[test]
fn overview_content_never_shows_matcher_vocabulary() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    let causes = attempts::ALL_CAUSES.iter().copied().map(Some).chain([None]);
    for cause in causes {
        for result in [R::Refused, R::Failed] {
            for (kind, surface) in [(K::Authenticate, S::Lock), (K::Identify, S::Other)] {
                let entry = attempt(kind, surface, result, cause);
                let mut record = attempt_record(entry.clone());
                if kind == K::Identify {
                    record.latest_identify = Some(entry);
                    record.latest_authenticate =
                        Some(attempt(K::Authenticate, S::Elevation, R::Refused, cause));
                    record.latest_identify.as_mut().unwrap().seq = 2;
                }
                let rows = overview_content(&attempts_app(record), 200, 40);
                assert!(
                    rows[0].contains(attempts::cause_phrase(cause)),
                    "{cause:?}: {rows:#?}"
                );
                assert_no_matcher_vocabulary(&rows);
            }
        }
    }
}

#[test]
fn long_overview_lines_end_in_an_ellipsis_and_rows_stay_clickable() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    let _guard = dead_socket();
    let mut record = attempt_record(attempt(
        K::Authenticate,
        S::App,
        R::Refused,
        Some(irlume_common::OutcomeCause::NotEnrolledOnThisCamera),
    ));
    record.cameras[0].name = Some("Synthetic camera with a very long product name".into());
    record.cameras[0].connected = Some(false);
    let mut app = attempts_app(record);
    app.profiles_loaded = true;
    app.profiles = vec![profile("me", &["scan-1"])];
    app.recompute_visible();
    let area = Rect::new(0, 0, 80, 30);
    let rows = overview_content(&app, area.width, area.height);
    // At 80 columns what happened and why keep the first line
    // (ADR-0030 §2); with a row to spare the camera moves to its own
    // line whole, where the unit is now included.
    assert_eq!(
        rows[0], "Last app sign-in · 2 h ago · refused: not enrolled on this camera",
        "{rows:#?}"
    );
    assert_eq!(
        rows[1], "on Synthetic camera with a very long product name, no longer connected",
        "{rows:#?}"
    );
    // Wider, the elapsed time fits beside the cause again.
    let rows = overview_content(&app, 140, 30);
    assert_eq!(
        rows[0], "Last app sign-in · 2 h ago · refused: not enrolled on this camera · 1.2 s",
        "{rows:#?}"
    );
    assert_eq!(
        rows[1], "on Synthetic camera with a very long product name, no longer connected",
        "{rows:#?}"
    );
    // Without a row to spare (80x24 with every status row) the name
    // shortens, then the camera gives way: the pure helper's test covers
    // each step.
    // A line that still does not fit says so.
    let rows = overview_content(&app, area.width, area.height);
    let detail = rows
        .iter()
        .find(|row| row.contains("Current daemon work state"))
        .expect("the headline's detail");
    assert!(detail.contains('…'), "a cut line must say so: {rows:#?}");

    // The subsystem tiles and the hero CTA moved down by the block; each
    // click target still sits on its own card/button rect.
    let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    let screen: Vec<&str> = text.lines().collect();
    let targets = app.click_targets.borrow().clone();
    let hubs: Vec<(Rect, usize)> = targets
        .iter()
        .filter_map(|(rect, click)| match click {
            Click::Hub(i) => Some((*rect, *i)),
            _ => None,
        })
        .collect();
    assert!(!hubs.is_empty());
    let rows = app.hub_rows();
    for (rect, index) in &hubs {
        let (label, _, _) = rows[*index];
        assert!(
            screen[usize::from(rect.y)].contains(label),
            "status tile {label} is not under its target: {}",
            screen[usize::from(rect.y)]
        );
    }
    let (key, action) = app.overview_primary();
    let pane = hubs[0].0;
    let expected_w = u16::try_from(key.len() + 2 + 1 + action.len()).unwrap();
    let chip = targets
        .iter()
        .find_map(|(rect, click)| {
            (matches!(click, Click::Key(_))
                && rect.width == expected_w
                && rect.y < pane.y
                && rect.y > 2)
                .then_some(*rect)
        })
        .expect(
            "the recommended action is clickable on its exact chip+label rect in the Hero Card",
        );
    assert!(screen[usize::from(chip.y)].contains(action), "{text}");
    assert!(
        chip.right() < 116,
        "blank whitespace to the right of the primary CTA must not be clickable: chip={chip:?}"
    );
    let (row, index) = hubs[0];
    app.on_click(row.x, row.y, Rect::new(0, 0, 120, 40));
    assert_eq!(app.screen, rows[index].2);
    drain_loads(&mut app);
}

/// At 80x24 the pane has 13 rows. The attempt block must not push the
/// one recommended step off the Overview (ADR-0030 §2, §1.7): spacing
/// and the "Recommended method" label give way; the recommendation, its
/// action chip and every status row stay, each under its click target.
#[test]
fn at_80x24_the_attempt_block_keeps_the_recommended_action_on_screen() {
    use irlume_common::{AttemptKind as K, AttemptResult as R, AttemptSurface as S};
    for fingerprint in [false, true] {
        let mut record = attempt_record(attempt(
            K::Authenticate,
            S::Lock,
            R::Refused,
            Some(irlume_common::OutcomeCause::BelowThreshold),
        ));
        if fingerprint {
            // The fullest Overview: six status rows under a two-line
            // block (a recognition test after an unlock).
            let mut test = attempt(K::Identify, S::Other, R::Granted, None);
            test.seq = 2;
            record.latest_identify = Some(test);
        }
        let mut app = attempts_app(record);
        app.advanced = true;
        app.profiles_loaded = true;
        app.profiles = vec![profile("me", &["scan-1"])];
        app.fp_present = fingerprint;
        app.recompute_visible();
        let hub_rows = app.hub_rows();
        assert_eq!(hub_rows.len(), if fingerprint { 6 } else { 5 });
        let (width, height) = (80, 24);
        let rows = overview_content(&app, width, height);
        assert!(rows[0].starts_with("Last "), "{rows:#?}");

        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let text = rendered(&term);
        let screen: Vec<&str> = text.lines().collect();
        let targets = app.click_targets.borrow().clone();
        let hubs: Vec<(Rect, usize)> = targets
            .iter()
            .filter_map(|(rect, click)| match click {
                Click::Hub(i) => Some((*rect, *i)),
                _ => None,
            })
            .collect();
        assert_eq!(hubs.len(), hub_rows.len(), "{text}");
        for (rect, index) in &hubs {
            assert!(
                screen[usize::from(rect.y)].contains(hub_rows[*index].0),
                "{text}"
            );
        }
        let pane = hubs[0].0;
        let recommended =
            clip_columns(&format!("  {}", app.recommended()), usize::from(pane.width));
        assert!(
            rows.iter().any(|row| row == recommended.trim()),
            "{rows:#?}"
        );
        let (key, action) = app.overview_primary();
        let expected_w = u16::try_from(key.len() + 2 + 1 + action.len())
            .unwrap()
            .min(pane.width.saturating_sub(2));
        let chip = targets
            .iter()
            .find_map(|(rect, click)| {
                (matches!(click, Click::Key(_))
                    && rect.x == pane.x.saturating_add(2)
                    && rect.width == expected_w
                    && rect.y > pane.y)
                    .then_some(*rect)
            })
            .expect("the recommended action is clickable on its exact chip+label rect");
        assert!(screen[usize::from(chip.y)].contains(action), "{text}");
        assert!(chip.right() < pane.right());
    }
}

#[test]
fn clip_line_keeps_styles_and_marks_the_cut() {
    let bold = Style::new().add_modifier(Modifier::BOLD);
    let line = Line::from(vec![Span::raw("abc"), Span::styled("defgh", bold)]);
    let fitted = clip_line(line.clone(), 8);
    assert_eq!(fitted.to_string(), "abcdefgh");
    let clipped = clip_line(line.clone(), 5);
    assert_eq!(clipped.to_string(), "abcd…");
    assert_eq!(clipped.spans[1].style, bold);
    // A span that exactly fills the width is cut when more follow.
    assert_eq!(clip_line(line.clone(), 3).to_string(), "ab…");
    assert_eq!(clip_line(Line::raw("漢字漢字"), 5).to_string(), "漢字…");
    assert_eq!(clip_line(line, 0).to_string(), "…");
}

#[test]
fn attempt_replies_for_another_account_or_generation_are_dropped() {
    let mut app = test_app();
    let record = || {
        AttemptsReply::Loaded(Box::new(attempt_record(attempt(
            irlume_common::AttemptKind::Authenticate,
            irlume_common::AttemptSurface::Lock,
            irlume_common::AttemptResult::Granted,
            None,
        ))))
    };
    let land = |app: &mut App, user: &str, generation: u64| {
        let (tx, rx) = mpsc::channel();
        app.attempts_load = Some(rx);
        tx.send((user.to_owned(), generation, record())).unwrap();
        app.poll();
    };

    // Another account's record is never shown; this account's is queued.
    let generation = app.freshness.cycle(Worker::Attempts).generation();
    land(&mut app, "someone-else", generation);
    assert!(app.attempts.is_none());
    assert!(app.freshness.cycle(Worker::Attempts).pending());

    // A reply tagged with an older generation.
    let generation = app.freshness.cycle(Worker::Attempts).generation();
    land(&mut app, "testuser", generation.wrapping_sub(1));
    assert!(app.attempts.is_none());

    // A request begun before an invalidation (a finished operation).
    assert!(app.freshness.cycle_mut(Worker::Attempts).begin());
    let asked = app.freshness.cycle(Worker::Attempts).generation();
    app.invalidate_daemon_observations();
    land(&mut app, "testuser", asked);
    assert!(app.attempts.is_none());
    assert!(app.freshness.cycle(Worker::Attempts).pending());

    // The current account's current answer is installed.
    let generation = app.freshness.cycle(Worker::Attempts).generation();
    land(&mut app, "testuser", generation);
    assert_eq!(app.attempts, Some(record()));
    assert!(app.source_usable(Source::Attempts));

    // "Unavailable" is a failed observation, not an installed answer.
    let generation = app.freshness.cycle(Worker::Attempts).generation();
    let (tx, rx) = mpsc::channel();
    app.attempts_load = Some(rx);
    tx.send(("testuser".into(), generation, AttemptsReply::Unavailable))
        .unwrap();
    app.poll();
    assert!(app.attempts.is_none());
    assert!(app
        .freshness
        .observation(Source::Attempts)
        .last_request_failed());
}

#[test]
fn a_docking_change_invalidates_the_attempt_record() {
    let mut app = live_test_app();
    app.attempts = Some(AttemptsReply::Loaded(Box::default()));
    let mut docked = live_test_snapshot();
    docked.cameras.revision = 2;
    app.apply_live_snapshot(docked, app.now());
    assert!(app.attempts.is_none());
    assert!(!app.source_usable(Source::Attempts));
    assert!(app.freshness.cycle(Worker::Attempts).pending());
}

/// The first snapshot observes the camera inventory; it is not a dock
/// change, so the record asked for beside it at startup stands.
#[test]
fn the_first_live_snapshot_keeps_the_attempt_record_asked_for_beside_it() {
    let record = || {
        AttemptsReply::Loaded(Box::new(attempt_record(attempt(
            irlume_common::AttemptKind::Authenticate,
            irlume_common::AttemptSurface::Lock,
            irlume_common::AttemptResult::Granted,
            None,
        ))))
    };
    let land = |app: &mut App, generation: u64| {
        let (tx, rx) = mpsc::channel();
        app.attempts_load = Some(rx);
        tx.send(("testuser".to_owned(), generation, record()))
            .unwrap();
        app.poll();
    };
    let started = || {
        let mut app = test_app();
        app.clock_override = Some(Instant::now());
        assert!(app.freshness.cycle_mut(Worker::Attempts).begin());
        app
    };

    // The startup read lands after the first snapshot: installed.
    let mut app = started();
    let asked = app.freshness.cycle(Worker::Attempts).generation();
    app.apply_live_snapshot(live_test_snapshot(), app.now());
    land(&mut app, asked);
    assert_eq!(app.attempts, Some(record()));
    assert!(!app.freshness.cycle(Worker::Attempts).pending());

    // It landed before the first snapshot: still shown after it.
    let mut app = started();
    let asked = app.freshness.cycle(Worker::Attempts).generation();
    land(&mut app, asked);
    app.apply_live_snapshot(live_test_snapshot(), app.now());
    assert_eq!(app.attempts, Some(record()));
    assert!(app.source_usable(Source::Attempts));
    assert!(!app.freshness.cycle(Worker::Attempts).pending());

    // A read that got no answer is asked again once the daemon answers.
    let mut app = test_app();
    let now = Instant::now();
    app.clock_override = Some(now);
    app.freshness
        .observation_mut(Source::Attempts)
        .record(false, now);
    app.apply_live_snapshot(live_test_snapshot(), now);
    assert!(app.freshness.cycle(Worker::Attempts).pending());
}

#[test]
fn overview_rereads_the_attempt_record_on_entry_and_every_15_s_while_idle() {
    let mut app = live_test_app();
    let now = app.now();
    app.screen = SC_WELCOME;
    app.freshness.cycle_mut(Worker::Attempts).begin();
    app.freshness.cycle_mut(Worker::Attempts).finish(now);
    assert!(!app.attempts_refresh_due(now + Duration::from_secs(14)));
    assert!(app.attempts_refresh_due(now + Duration::from_secs(15)));
    let later = now + Duration::from_secs(60);
    app.screen = SC_PROFILES;
    assert!(
        !app.attempts_refresh_due(later),
        "only while Overview is shown"
    );
    app.screen = SC_WELCOME;
    let (_sender, op) = fake_op();
    app.op = Some(op);
    assert!(!app.attempts_refresh_due(later), "only while idle");
    app.op = None;
    let (_sender, rx) = mpsc::channel();
    app.attempts_load = Some(rx);
    assert!(!app.attempts_refresh_due(later), "one request at a time");
    app.attempts_load = None;
    // An invalidation is due at once.
    app.freshness.cycle_mut(Worker::Attempts).finish(now);
    app.freshness.cycle_mut(Worker::Attempts).invalidate();
    assert!(app.attempts_refresh_due(now));

    // Entering Overview asks at once; a daemon that does not answer
    // reads as unavailable, not as an empty record.
    let _guard = dead_socket();
    let mut app = test_app();
    // The daemon's configuration names a face camera.
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.screen = SC_SETTINGS;
    app.enter_screen(SC_WELCOME);
    assert!(app.attempts_load.is_some());
    drain_loads(&mut app);
    assert!(app.attempts.is_none());
    let text = draw_text(&app);
    assert!(
        text.contains("Last attempt: unavailable (daemon not answering)"),
        "{text}"
    );

    // Esc and `h` go home without enter_screen; they ask at once too,
    // not when the 15 s cadence next comes round.
    for key in [KeyCode::Esc, KeyCode::Char('h')] {
        app.screen = SC_KEYRING;
        app.on_key(key);
        assert_eq!(app.screen, SC_WELCOME, "{key:?}");
        assert!(app.attempts_load.is_some(), "{key:?}");
        drain_loads(&mut app);
    }

    // The refresh tick itself asks again 15 s after the last read, with
    // the other workers fresh so only this one runs.
    let read_at = Instant::now();
    app.freshness.cycle_mut(Worker::Attempts).begin();
    app.freshness.cycle_mut(Worker::Attempts).finish(read_at);
    for (seconds, due) in [(14, false), (15, true)] {
        app.clock_override = Some(read_at + Duration::from_secs(seconds));
        let now = app.now();
        for worker in [Worker::Live, Worker::Light, Worker::Machine, Worker::Apps] {
            app.freshness.cycle_mut(worker).begin();
            app.freshness.cycle_mut(worker).finish(now);
        }
        app.refresh_due(now);
        assert_eq!(app.attempts_load.is_some(), due, "{seconds} s");
    }
    assert!(app.live_load.is_none() && app.light_load.is_none());
    drain_loads(&mut app);
}

/// The worker asks for the TUI's account, not the peer's, and waits
/// longer than the status poll's 1.5 s: the daemon may hold the read
/// behind its record writer for up to 2 s.
#[test]
fn the_attempts_worker_asks_for_the_tui_account_within_its_own_budget() {
    let _guard = dead_socket();
    let record = attempt_record(attempt(
        irlume_common::AttemptKind::Authenticate,
        irlume_common::AttemptSurface::Lock,
        irlume_common::AttemptResult::Granted,
        None,
    ));
    for (index, (reply, delay, expected)) in [
        (
            // Past the daemon's 2 s writer wait, so a budget of 2 s or
            // less (or daemon_poll's 1.5 s) cannot pass.
            Response::LastAttempts(record.clone()),
            Duration::from_millis(2300),
            AttemptsReply::Loaded(Box::new(record)),
        ),
        (
            Response::Error("bad request".into()),
            Duration::ZERO,
            AttemptsReply::OlderDaemon,
        ),
        (
            Response::Error("not authorized to query 'alice'".into()),
            Duration::ZERO,
            AttemptsReply::NotPermitted,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-attempts-{}-{index}.sock",
            std::process::id()
        ));
        let server = serve_one(
            &path,
            |request| matches!(request, Request::LastAttempts { user } if user == "alice"),
            reply,
            delay,
        );
        let mut app = test_app();
        app.user = "alice".into();
        app.refresh_attempts();
        drain_loads(&mut app);
        let request = server.join().unwrap();
        assert!(
            matches!(&request, Request::LastAttempts { user } if user == "alice"),
            "{request:?}"
        );
        assert_eq!(app.attempts, Some(expected));
        assert!(app.source_usable(Source::Attempts));
    }
}

#[test]
fn profiles_screen_renders_empty_state_and_scan_tree() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    // The empty state requires an OBSERVED empty list; unobserved renders
    // unknown (see the unanswered-question tests).
    app.profiles_loaded = true;
    let text = draw_text(&app);
    assert!(text.contains("No face profiles yet"));
    assert!(text.contains("[e] Enroll Face"), "{text}");
    app.profiles = vec![profile("Alice", &["scan-a", "scan-b"])];
    let text = draw_text(&app);
    assert!(
        text.contains("● Alice · 2 of 10 scans (capture target)"),
        "{text}"
    );
    assert!(text.contains("▸ primary camera · 2 scans"), "{text}");
    assert!(!text.contains("↳ scan-a"), "collapsed by default: {text}");
    assert!(
        text.contains("Improve Recognition"),
        "the add-scan guidance is missing"
    );
    app.sel = 1;
    app.on_key(KeyCode::Enter);
    let text = draw_text(&app);
    assert!(text.contains("▾ primary camera · 2 scans"), "{text}");
    assert!(text.contains("↳ scan-a"), "scans render under their camera");
}

#[test]
fn profiles_screen_separates_live_scans_from_another_recognizers() {
    // Only the loaded recognizer's scans can match, so a flat count let a
    // profile read as healthy when none of it was usable (#288). The
    // breakdown appears exactly when the flat count would mislead.
    let live_space = "embed:model-b";
    let mut app = test_app();
    app.screen = SC_PROFILES;
    // All scans live: the flat count stands, no warning.
    let mut p = profile("Alice", &["scan-a", "scan-b"]);
    p.scans_by_recognizer = [(live_space.to_string(), 2)].into();
    p.live_recognizer = Some(live_space.into());
    app.profiles = vec![p];
    let text = draw_text(&app);
    assert!(
        text.contains("● Alice · 2 of 10 scans (capture target)"),
        "{text}"
    );
    assert!(!text.contains("for the loaded recognizer"), "{text}");
    // No scan lives in the loaded space: the count says so, and the row
    // grows the warning naming the fix.
    let mut p = profile("Alice", &["scan-a", "scan-b"]);
    p.scans_by_recognizer = [("embed:model-a".to_string(), 2)].into();
    p.live_recognizer = Some(live_space.into());
    app.profiles = vec![p];
    let text = draw_text(&app);
    assert!(
        text.contains("● Alice · 0 of 10 scans for the loaded recognizer (capture target)"),
        "{text}"
    );
    // The camera group still holds both stored scans.
    assert!(text.contains("▸ primary camera · 2 scans"), "{text}");
    assert!(
        text.contains("none of these match the loaded recognizer"),
        "{text}"
    );
    // An old daemon reports neither field: nothing can be said, so the
    // flat count stands rather than a false all-clear or a false warning.
    app.profiles = vec![profile("Alice", &["scan-a", "scan-b"])];
    let text = draw_text(&app);
    assert!(
        text.contains("● Alice · 2 of 10 scans (capture target)"),
        "{text}"
    );
    assert!(!text.contains("for the loaded recognizer"), "{text}");
}

#[test]
fn welcome_badge_warns_when_no_scan_matches_the_loaded_recognizer() {
    // The Welcome hub's enrollment badge fed off the same flat total; a
    // green "1 profile(s), 2 scan(s)" over zero usable scans is the same
    // lie one screen earlier.
    let mut app = test_app();
    app.screen = SC_WELCOME;
    // The enrollment hub row only exists when SC_PROFILES is visible,
    // which needs an RGB camera.
    app.caps.rgb = true;
    app.visible = App::compute_visible(&app.caps, VisibilityInputs::default(), &[]);
    let mut p = profile("Alice", &["scan-a", "scan-b"]);
    p.scans_by_recognizer = [("embed:model-a".to_string(), 2)].into();
    p.live_recognizer = Some("embed:model-b".into());
    app.profiles = vec![p];
    let text = draw_text(&app);
    assert!(text.contains("none for the loaded recognizer"), "{text}");
    // With live scans (or an old daemon), the badge is the plain count.
    let mut p = profile("Alice", &["scan-a", "scan-b"]);
    p.scans_by_recognizer = [("embed:model-b".to_string(), 2)].into();
    p.live_recognizer = Some("embed:model-b".into());
    app.profiles = vec![p];
    let text = draw_text(&app);
    assert!(text.contains("1 profile(s), 2 scan(s)"), "{text}");
    assert!(!text.contains("none for the loaded recognizer"), "{text}");
}

#[test]
fn a_loading_profile_list_never_reads_as_no_profiles() {
    // The list loads in the background (a TPM unseal, 10.8s measured on
    // one machine). Until it lands, an empty list is "not loaded yet";
    // claiming "no profiles" told an enrolled user their face was gone.
    let mut app = test_app();
    app.screen = SC_PROFILES;
    let (_tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    let text = draw_text(&app);
    assert!(text.contains("Loading profiles"), "{text}");
    assert!(
        !text.contains("No face profiles yet"),
        "an unloaded list must not claim absence"
    );
}

#[test]
fn poll_lands_the_background_profile_list() {
    let _guard = dead_socket();
    let mut app = test_app();
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: vec![profile("Alice", &["s1"])],
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    assert!(app.profiles_load.is_none(), "the landed load must clear");
    assert_eq!(app.profiles.len(), 1);

    let last_success = app.freshness.observation(Source::Profiles).last_success;
    // A daemon-side error is STATE (corrupt enrollment): it lands on
    // enroll_error so Repair can flag it, exactly as the sync path did.
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::DaemonError("corrupt".into()))
        .unwrap();
    app.poll();
    assert_eq!(app.enroll_error.as_deref(), Some("corrupt"));

    assert_eq!(
        app.freshness.observation(Source::Profiles).last_success,
        last_success
    );
    live_test_land_profiles(&mut app, vec![profile("Alice", &["s1"])]);
    assert_eq!(app.profiles.len(), 1);
    let last_success = app.freshness.observation(Source::Profiles).last_success;
    // A transport failure is unavailable, never a successful empty list.
    // Retain observation age and require a successful replacement.
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Transport("timeout".into()))
        .unwrap();
    app.poll();
    assert_eq!(
        app.freshness.observation(Source::Profiles).last_success,
        last_success
    );
    assert!(app.profiles.is_empty());
    assert!(!app.profiles_loaded && !app.source_usable(Source::Profiles));
    assert!(app
        .source_status(Source::Profiles)
        .contains("last successful check"));
    live_test_land_profiles(&mut app, vec![profile("Alice", &["s1"])]);
    assert_eq!(app.profiles.len(), 1);
    assert!(app.source_usable(Source::Profiles));
}

#[test]
fn an_observed_empty_profile_list_is_not_reloaded_by_every_light_poll() {
    // An empty list is valid observed state (a new machine). Deriving
    // "never loaded" from emptiness made every light poll start another
    // TPM-backed listing, each occupying the daemon worker a login then
    // waits behind.
    let _guard = dead_socket();
    let mut app = test_app();
    let (tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    tx.send(ProfilesOutcome::Loaded {
        backend_generation: None,
        profiles: Vec::new(),
        camera_groups: Vec::new(),
        camera_store_error: None,
        primary_camera: None,
        ir_ratio_calibrated: false,
        require_eyes_open: false,
    })
    .unwrap();
    app.poll();
    assert!(app.profiles_loaded);
    assert!(app.profiles_load.is_none());
    app.apply_light(LightState {
        capture_blocked: None,
        observed_at: [Some(Instant::now()); 4],
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    assert!(
        app.profiles_load.is_none(),
        "a valid observed empty enrollment must not trigger another listing"
    );
}

#[test]
fn light_polls_request_metadata_and_only_cheap_compatibility_fallback() {
    use std::io::{BufRead, Write};
    let _guard = dead_socket();
    for legacy in [false, true] {
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-metadata-{}-{legacy}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let server = std::thread::spawn(move || {
            let mut requested = Vec::new();
            loop {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut line = String::new();
                std::io::BufReader::new(&socket)
                    .read_line(&mut line)
                    .unwrap();
                let request: Request = serde_json::from_str(&line).unwrap();
                // A worker another test left running asks for its own
                // account: refuse it and keep it out of the record.
                let stray = match &request {
                    Request::KeyringMetadata { user }
                    | Request::KeyringInfo { user }
                    | Request::HasSealedPassword { user }
                    | Request::RecoveryStatus { user } => user != "light-poll-user",
                    _ => false,
                };
                if stray {
                    let refusal = Response::Error("not the request under test".into());
                    let _ = writeln!(socket, "{}", serde_json::to_string(&refusal).unwrap());
                    continue;
                }
                let last = matches!(request, Request::RecoveryStatus { .. });
                let response = match &request {
                    Request::Ping => Response::Pong,
                    Request::KeyringMetadata { .. } if !legacy => Response::KeyringInfo {
                        armed: true,
                        policy: Some("test policy".into()),
                        pcrs: vec![7],
                        drifted: None,
                        kind: Some(irlume_common::KeyringSecretKind::LoginPassword),
                    },
                    Request::KeyringMetadata { .. } => Response::Error("bad request".into()),
                    Request::HasSealedPassword { .. } => Response::HasPassword(true),
                    _ => Response::Error("unsupported".into()),
                };
                requested.push(request);
                writeln!(socket, "{}", serde_json::to_string(&response).unwrap()).unwrap();
                if last {
                    break;
                }
            }
            requested
        });
        let state = LightState::gather("light-poll-user");
        let requests = server.join().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(state.keyring_armed, Some(true));
        assert!(requests
            .iter()
            .any(|r| matches!(r, Request::KeyringMetadata { user } if user == "light-poll-user")));
        assert!(
            !requests
                .iter()
                .any(|r| matches!(r, Request::KeyringInfo { .. })),
            "idle polling must never diagnose PCRs"
        );
        assert_eq!(
            requests
                .iter()
                .any(|r| matches!(r, Request::HasSealedPassword { .. })),
            legacy
        );
    }
}

#[test]
fn delayed_heavy_observation_is_singleflight_and_does_not_block_quit() {
    let mut app = test_app();
    app.heavy_known = false;
    app.heavy_at = std::time::Instant::now() - App::HEAVY_TTL;
    let (release, blocked) = mpsc::channel();
    let started = std::time::Instant::now();
    app.refresh_heavy_with(move || {
        blocked.recv_timeout(Duration::from_secs(5)).unwrap();
        Ok(Some(crate::bitwarden::TuiState::Ready))
    });
    app.refresh_heavy_with(|| panic!("one observer at a time"));
    app.poll();
    app.on_key(KeyCode::Char('q'));
    assert!(app.quit);
    assert!(!app.heavy_known);
    assert!(started.elapsed() < Duration::from_millis(200));
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while app.heavy_load.is_some() && std::time::Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.heavy_load.is_none());
    assert!(app.heavy_known);
    assert!(matches!(app.heavy, Some(crate::bitwarden::TuiState::Ready)));
    let last_success = app.freshness.observation(Source::Apps).last_success;
    app.refresh_heavy_with(|| Err(std::io::ErrorKind::TimedOut.into()));
    while app.heavy_load.is_some() && std::time::Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.heavy_load.is_none());
    assert!(app.heavy.is_none() && !app.heavy_known);
    assert!(!app.source_usable(Source::Apps));
    assert_eq!(
        app.freshness.observation(Source::Apps).last_success,
        last_success
    );
    assert!(app
        .source_status(Source::Apps)
        .contains("last successful check"));
    app.refresh_heavy_with(|| Ok(Some(crate::bitwarden::TuiState::Ready)));
    let deadline = Instant::now() + Duration::from_secs(2);
    while app.heavy_load.is_some() && Instant::now() < deadline {
        app.poll();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(app.heavy_load.is_none());
    assert!(app.source_usable(Source::Apps));
    assert!(matches!(app.heavy, Some(crate::bitwarden::TuiState::Ready)));
}

#[test]
fn light_metadata_preserves_explicit_drift_until_invalidated() {
    let mut app = test_app();
    app.profiles_loaded = true;
    app.daemon_up = true;
    app.keyring_armed = Some(true);
    app.keyring_drift = Some(true);
    app.keyring_checked_at = Some(std::time::Instant::now());
    app.apply_light(LightState {
        capture_blocked: None,
        observed_at: [Some(Instant::now()); 4],
        daemon_up: true,
        reach: crate::commands::DaemonReach::Running,
        ping_proves_absent: false,
        health: None,
        preferences: None,
        keyring_armed: Some(true),
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    });
    assert_eq!(app.keyring_drift, Some(true));
    app.screen = SC_KEYRING;
    assert!(draw_text(&app).contains("at last explicit check"));
    app.invalidate_keyring_diagnostic();
    assert_eq!(app.keyring_drift, None);
    assert!(draw_text(&app).contains("unknown (not checked yet)"));
    let (tx, rx) = mpsc::channel();
    app.keyring_load = Some(rx);
    tx.send((
        app.keyring_generation.wrapping_sub(1),
        Ok(Response::KeyringInfo {
            armed: true,
            policy: None,
            pcrs: vec![7],
            drifted: Some(true),
            kind: None,
        }),
    ))
    .unwrap();
    app.poll();
    assert_eq!(
        app.keyring_drift, None,
        "a reply begun before invalidation must be discarded"
    );
}

#[test]
fn constructor_draws_unknown_state_without_waiting_for_daemon() {
    let _guard = dead_socket();
    let path = std::env::temp_dir().join(format!(
        "irlume-tui-constructor-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::env::set_var("IRLUME_SOCKET", &path);
    let old_tui_cfg = std::env::var_os("IRLUME_TUI_CONFIG");
    std::env::set_var("IRLUME_TUI_CONFIG", "");
    let started = std::time::Instant::now();
    let mut app = App::new("constructor-user".into());
    match old_tui_cfg {
        Some(v) => std::env::set_var("IRLUME_TUI_CONFIG", v),
        None => std::env::remove_var("IRLUME_TUI_CONFIG"),
    }
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "construction must not wait for observations"
    );
    // Nothing was asked for this account. A worker another test left
    // running may still connect (IRLUME_SOCKET is process-wide), so a
    // connection alone proves nothing: its request names its own
    // account, or none (a Ping), and a request construction waited on
    // would have broken the time bound above.
    while let Ok((stream, _)) = listener.accept() {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut line = String::new();
        let _ = std::io::BufRead::read_line(&mut std::io::BufReader::new(&stream), &mut line);
        assert!(
            !line.contains("constructor-user"),
            "construction sent {line}"
        );
    }
    app.screen = SC_FINGERPRINT;
    assert!(draw_text(&app).contains("unknown"));
    std::fs::remove_file(path).unwrap();
}

/// A keyring check already running for the current generation is the
/// answer to a screen-entry request: no second identical measurement is
/// queued. Only a stale generation (explicit invalidation) queues one.
#[test]
fn keyring_recheck_is_queued_only_when_the_running_check_is_stale() {
    let mut app = test_app();
    let (_tx, rx) = mpsc::channel::<(u64, Result<Response, String>)>();
    app.keyring_running_generation = app.keyring_generation;
    app.keyring_load = Some(rx);
    app.refresh_keyring_diagnostic();
    assert!(
        !app.keyring_refresh_queued,
        "a current in-flight check answers this request"
    );
    app.invalidate_keyring_diagnostic();
    app.refresh_keyring_diagnostic();
    assert!(
        app.keyring_refresh_queued,
        "a check begun before invalidation is stale: queue a replacement"
    );
    app.keyring_load = None;
}

/// j/k, like g/G, move the selection only on pages that show a list.
#[test]
fn j_and_k_leave_rowless_pages_alone() {
    let mut app = test_app();
    app.profiles = vec![profile("A", &["a"]), profile("B", &["b"])];
    app.screen = SC_PROFILES;
    app.sel = 1;
    for screen in [SC_KEYRING, SC_RECOVERY, SC_FINGERPRINT, SC_PAM, SC_SETTINGS] {
        app.screen = screen;
        app.on_key(KeyCode::Char('j'));
        app.on_key(KeyCode::Down);
        assert_eq!(app.sel, 1, "screen {screen}: j must not touch Faces");
        app.on_key(KeyCode::Char('k'));
        assert_eq!(app.sel, 1, "screen {screen}: k must not touch Faces");
    }
    app.screen = SC_PROFILES;
    app.on_key(KeyCode::Char('j'));
    assert_eq!(app.sel, 2, "Faces: j moves");
}

/// r on Cameras and on Login & Apps re-polls the light sources those
/// pages draw from (Health; Preferences on Cameras), not only their
/// own workers.
#[test]
fn cameras_and_pam_refresh_invalidate_the_light_sources_they_show() {
    let _guard = dead_socket();
    let mut app = test_app();
    let now = app.now();
    for source in [Source::Health, Source::Preferences] {
        app.freshness.observation_mut(source).record(true, now);
    }
    app.screen = SC_CAMERAS;
    app.on_key(KeyCode::Char('r'));
    assert!(!app.source_usable(Source::Health));
    assert!(!app.source_usable(Source::Preferences));
    assert!(app.light_load.is_some(), "the light poll is relaunched");
    drain_loads(&mut app);
    let now = app.now();
    app.freshness
        .observation_mut(Source::Health)
        .record(true, now);
    app.screen = SC_PAM;
    app.on_key(KeyCode::Char('r'));
    assert!(!app.source_usable(Source::Health));
    assert!(app.light_load.is_some(), "the light poll is relaunched");
    drain_loads(&mut app);
}

/// ADR-0030 §1.3: r on Password Wallet refreshes the machine (TPM) row
/// it shows, not only the light wallet facts.
#[test]
fn wallet_refresh_requests_the_machine_snapshot() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_KEYRING;
    assert!(app.probes_load.is_none());
    app.on_key(KeyCode::Char('r'));
    assert!(
        app.probes_load.is_some(),
        "the wallet page's refresh must relaunch the machine probe"
    );
    drain_loads(&mut app);
}

/// r on Faces while a profile load is already running queues a
/// replacement instead of letting the older reply stand as the refresh.
#[test]
fn faces_refresh_during_a_running_load_queues_a_replacement() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.refresh_profiles();
    assert!(app.profiles_load.is_some(), "premise: a load is in flight");
    assert!(!app.freshness.cycle(Worker::Profiles).pending());
    app.on_key(KeyCode::Char('r'));
    drain_loads(&mut app);
    assert!(
        app.freshness.cycle(Worker::Profiles).pending(),
        "the pre-keypress reply is discarded and a replacement is queued"
    );
    assert!(
        !app.freshness
            .observation(Source::Profiles)
            .last_request_failed(),
        "the stale reply must not be published as this refresh's result"
    );
}

#[test]
fn full_refresh_requests_the_machine_snapshot() {
    let _guard = dead_socket();
    let mut app = test_app();
    assert!(app.probes_load.is_none());
    app.refresh();
    assert!(
        app.probes_load.is_some(),
        "startup/manual full refresh must launch the heavy snapshot"
    );
    drain_loads(&mut app);
}

#[test]
fn full_refresh_does_not_replace_known_caps_with_unobserved_defaults() {
    // Health observed real hardware; a refresh before the first sweep
    // lands must not overwrite that with Probes::default() and hide the
    // camera screens.
    let _guard = dead_socket();
    let mut app = test_app();
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.refresh();
    app.recompute_checks();
    assert!(app.caps.ir_pair);
    assert!(app.caps.rgb);
    drain_loads(&mut app);
}

#[test]
fn the_repair_enrollment_row_says_loading_while_the_list_is_in_flight() {
    let _guard = dead_socket();
    let mut app = test_app();
    let (_tx, rx) = mpsc::channel();
    app.profiles_load = Some(rx);
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "Enrollment")
        .expect("an Enrollment row");
    assert!(row.detail.contains("loading"), "{}", row.detail);
    assert!(
        !row.detail.contains("no face enrolled"),
        "an in-flight load must not read as absence: {}",
        row.detail
    );
}

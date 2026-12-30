// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Tier 1 TUI UX and visual polish checks.

#[test]
fn sidebar_and_sections_display_fixed_section_digits() {
    let mut app = visual_fixture(SC_WELCOME);
    app.recompute_visible();
    let mut term = Terminal::new(TestBackend::new(104, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    for expected in [
        "1 Overview",
        "2 Faces",
        "3 Password Wallet",
        "4 Recovery",
        "5 Login & Apps",
        "6 Diagnostics",
        "7 Cameras",
        "8 Preferences",
        "9 Fingerprint",
    ] {
        assert!(
            text.contains(expected),
            "sidebar missing section digit '{expected}':\n{text}"
        );
    }
    app.on_key(KeyCode::F(3));
    term.draw(|f| app.draw(f)).unwrap();
    let picker = rendered(&term);
    for expected in [
        "1  Overview",
        "2  Faces",
        "6  Diagnostics",
        "8  Preferences",
    ] {
        assert!(
            picker.contains(expected),
            "F3 section picker missing digit '{expected}':\n{picker}"
        );
    }
}

#[test]
fn content_border_pads_observation_caption_and_owns_single_f4_target() {
    let mut app = visual_fixture(SC_WELCOME);
    app.recompute_visible();
    let area = Rect::new(0, 0, 104, 30);
    let mut term = Terminal::new(TestBackend::new(104, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("╭ daemon ready · observations ≤0s old · F4 details "),
        "top border observation caption lacks padding:\n{text}"
    );
    assert!(
        !text.contains("[F4] details"),
        "Activity strip must not duplicate F4 details:\n{text}"
    );
    let f4_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::Key(KeyCode::F(4))).then_some(*rect))
        .expect("content top border must own clickable F4 details target");
    assert!(
        f4_rect.y <= 3,
        "F4 click target should sit on the content top border, got y={}",
        f4_rect.y
    );
    app.on_click(f4_rect.x, f4_rect.y, area);
    assert!(app.show_live, "clicking F4 details must open observations");
}

#[test]
fn focused_action_title_never_collides_with_observation_caption() {
    for (screen, daemon_up, width, height, steps_down) in [
        (SC_SETTINGS, true, 100u16, 30u16, 0usize),
        (SC_REPAIR, true, 100u16, 30u16, 3usize), // "Full Diagnostics as Administrator…"
        (SC_REPAIR, true, 80u16, 24u16, 3usize),
        (SC_PAM, false, 100u16, 30u16, 2usize), // "some observations unavailable" + long action
        (SC_PAM, false, 80u16, 24u16, 2usize),
    ] {
        let mut app = visual_fixture(screen);
        app.recompute_visible();
        if !daemon_up {
            app.daemon_up = false;
            app.invalidate_source(Source::Machine);
        }
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        app.on_key(KeyCode::F(6));
        for _ in 0..steps_down {
            app.on_key(KeyCode::Down);
        }
        term.draw(|f| app.draw(f)).unwrap();
        let text = rendered(&term);
        assert!(
            !text.contains("─daemon"),
            "Action title collided with observation caption on screen {screen} at {width}x{height}:\n{text}"
        );
        assert!(
            text.contains(" F4 details "),
            "Action title overwrote F4 details on screen {screen} at {width}x{height}:\n{text}"
        );
        let f4_rect = app
            .click_targets
            .borrow()
            .iter()
            .find_map(|(rect, click)| matches!(click, Click::Key(KeyCode::F(4))).then_some(*rect))
            .expect("F4 click target must remain registered");
        let buf = term.backend().buffer();
        let hit_text: String = (f4_rect.x..f4_rect.right())
            .map(|x| buf[(x, f4_rect.y)].symbol())
            .collect();
        assert_eq!(
            hit_text, "F4 details",
            "F4 hit target must match visible F4 details text on screen {screen} at {width}x{height}"
        );
    }
}

#[test]
fn overflowing_page_shows_scroll_direction_indicator() {
    let mut app = visual_fixture(SC_SETTINGS);
    app.recompute_visible();
    let mut term = Terminal::new(TestBackend::new(100, 26)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let top = rendered(&term);
    assert!(
        top.contains("▼ more below"),
        "overflowing page must indicate content below the fold:\n{top}"
    );
    app.on_key(KeyCode::F(6));
    for _ in 0..20 {
        app.on_key(KeyCode::PageDown);
    }
    term.draw(|f| app.draw(f)).unwrap();
    let bottom = rendered(&term);
    assert!(
        bottom.contains("▲ more above"),
        "scrolled-to-end page must indicate content above:\n{bottom}"
    );
}

#[test]
fn overview_status_rows_state_facts_instead_of_yes_no() {
    let mut app = visual_fixture(SC_WELCOME);
    app.recompute_visible();
    app.probes.login_wired = true;
    app.probes.face_login_wired = Some(true);
    app.pam_cache.rows = vec![
        ("sddm".into(), true, true),
        ("kde".into(), true, true),
        ("sudo".into(), true, true),
        ("polkit (apps)".into(), true, true),
    ];
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        recovery_set: true,
        tpm_present: true,
        key_present: true,
    });
    let mut term = Terminal::new(TestBackend::new(104, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        !text.contains("● yes"),
        "Overview must state facts, not 'yes':\n{text}"
    );
    assert!(
        !text.contains("○ no"),
        "Overview must state facts, not 'no':\n{text}"
    );
    assert!(text.contains("wired: sddm, kde, sudo, polkit"), "{text}");
    assert!(text.contains("armed · Tier 2 · pcrlock"), "{text}");
    assert!(text.contains("passphrase set"), "{text}");
    assert!(text.contains("1 ok, 1 advisory"), "{text}");
}

#[test]
fn first_run_front_door_has_padding_and_aligned_footer_action() {
    let mut app = visual_fixture(SC_WELCOME);
    app.profiles.clear();
    app.recompute_visible();
    assert!(app.is_first_run());
    let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        !text.contains("│Private, local enrollment"),
        "first-run text must not hug left border:\n{text}"
    );
    assert!(
        text.contains("  Private, local enrollment"),
        "first-run text should have clean inset:\n{text}"
    );
    // When daemon is healthy with no failures, footer leads with Enroll/Scan rather than Diagnostics.
    let footer_line = text.lines().nth(28).unwrap_or("");
    assert!(
        footer_line.contains("Enroll Face") || footer_line.contains("Scan my face"),
        "first-run footer should align with enrollment hero action: {footer_line}"
    );
}

#[test]
fn faces_has_uniform_selection_clickable_actions_and_no_prose_keys() {
    let _g = dead_socket();
    let mut app = visual_fixture(SC_PROFILES);
    app.recompute_visible();
    let area = Rect::new(0, 0, 104, 30);
    let mut term = Terminal::new(TestBackend::new(104, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        !text.contains("[e] Add a person"),
        "Faces must not embed keys in prose:\n{text}"
    );
    assert!(
        !text.contains("([a])"),
        "Faces tips must not embed keys in prose:\n{text}"
    );
    assert!(
        text.contains("[e] Enroll Face")
            && text.contains("[a] Improve")
            && text.contains("[n] Rename"),
        "Faces should provide explicit clickable action row:\n{text}"
    );
    // Verify the selected profile row uses a cohesive highlight (uniform elevated
    // surface background on TrueColor/256-color, or uniform reversed foreground on
    // ANSI 16 / NO_COLOR).
    let buf = term.backend().buffer();
    let selected_y = (0..30u16)
        .find(|&y| {
            (0..104u16)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
                .contains("Synthetic daily profile")
        })
        .expect("selected profile row");
    if th().uses_surface_elevation() {
        let row_bgs: std::collections::HashSet<_> = (0..104u16)
            .filter(|&x| buf[(x, selected_y)].bg == th().bg_selected)
            .map(|x| buf[(x, selected_y)].bg)
            .collect();
        assert_eq!(
            row_bgs.len(),
            1,
            "selected Faces row should have uniform bg_selected surface, got {row_bgs:?}"
        );
    } else {
        let reversed_fgs: std::collections::HashSet<_> = (0..104u16)
            .filter(|&x| buf[(x, selected_y)].modifier.contains(Modifier::REVERSED))
            .map(|x| buf[(x, selected_y)].fg)
            .collect();
        assert_eq!(
            reversed_fgs.len(),
            1,
            "selected Faces row should have uniform highlight color, got {reversed_fgs:?}"
        );
    }
    // Clicking [e] enroll in the Faces action row opens the enrollment name prompt.
    let enroll_hit = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| {
            (matches!(click, Click::Key(KeyCode::Char('e'))) && rect.y < 25).then_some(*rect)
        })
        .expect("clickable [e] enroll target in Faces body");
    app.on_click(enroll_hit.x, enroll_hit.y, area);
    assert!(matches!(app.input, Some((_, _, Pending::EnrollName))));
    drain_loads(&mut app);
}

#[test]
fn login_and_apps_folds_absent_greeters_into_one_summary_line() {
    let mut app = visual_fixture(SC_PAM);
    app.recompute_visible();
    app.pam_cache.rows = vec![
        ("gdm-password".into(), false, false),
        ("sddm".into(), true, true),
        ("lightdm".into(), false, false),
        ("greetd".into(), false, false),
        ("kde".into(), true, true),
        ("sudo".into(), true, true),
        ("polkit (apps)".into(), true, true),
    ];
    let mut term = Terminal::new(TestBackend::new(104, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        !text.contains("(not present)"),
        "absent display managers must not occupy separate rows:\n{text}"
    );
    assert!(
        text.contains("▸ 3 uninstalled hidden"),
        "absent display managers should fold into one interactive disclosure row:\n{text}"
    );
    // Expanding the disclosure row reveals all 3 uninstalled display managers.
    let toggle_rect = target_rect(&app, |c| matches!(c, Click::TogglePamUninstalled))
        .expect("clickable uninstalled disclosure row");
    app.on_click(toggle_rect.x, toggle_rect.y, Rect::new(0, 0, 104, 30));
    term.draw(|f| app.draw(f)).unwrap();
    let expanded = rendered(&term);
    assert!(
        expanded.contains("▾ 3 uninstalled shown")
            && expanded.contains("gdm-password")
            && expanded.contains("lightdm")
            && expanded.contains("greetd"),
        "expanding disclosure row must reveal uninstalled display managers:\n{expanded}"
    );
}

#[test]
fn cameras_header_fits_without_silent_clipping() {
    for width in [80u16, 100u16] {
        // Without classified pairs, the empty Cameras header stays key-free.
        let mut empty_app = visual_fixture(SC_CAMERAS);
        empty_app.recompute_visible();
        let mut empty_term = Terminal::new(TestBackend::new(width, 30)).unwrap();
        empty_term.draw(|f| empty_app.draw(f)).unwrap();
        let empty_text = rendered(&empty_term);
        assert!(
            empty_text.lines().any(|line| line.contains("  Cameras  ")),
            "missing key-free Cameras header at {width}:\n{empty_text}"
        );
        assert!(
            !empty_text.contains("r refresh · d diagnostics · o controls"),
            "empty Cameras header must not duplicate inline shortcuts at {width}:\n{empty_text}"
        );

        // With classified pairs, the parenthesized legend fits or clips with ellipsis.
        let mut app = visual_fixture(SC_CAMERAS);
        app.pairs = vec![live_test_pair()];
        app.pairs_known = true;
        app.classified_epoch = app.camera_epoch.clone();
        app.roles_epoch = app.camera_epoch.clone();
        app.recompute_visible();
        let mut term = Terminal::new(TestBackend::new(width, 30)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let text = rendered(&term);
        let hdr = text
            .lines()
            .find(|line| line.contains("Cameras  ("))
            .unwrap_or_else(|| panic!("missing Cameras header at {width}:\n{text}"));
        assert!(
            hdr.contains(')') || hdr.contains('…'),
            "Cameras header silently clipped at {width}: {hdr}"
        );
    }
}

#[test]
fn diagnostics_platform_puts_status_glyph_before_tpm_label() {
    let mut app = visual_fixture(SC_REPAIR);
    app.recompute_visible();
    app.probes.tpm_present = true;
    let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(text.contains("● TPM"), "expected glyph before TPM:\n{text}");
    assert!(
        !text.contains("TPM ●"),
        "old trailing glyph still present:\n{text}"
    );
}

#[test]
fn preferences_modals_and_more_actions_polish() {
    let mut app = visual_fixture(SC_SETTINGS);
    app.recompute_visible();
    let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        !text.contains('\u{2014}'),
        "Preferences must not emit Unicode em dashes:\n{text}"
    );

    // More actions uses rounded borders, lowercase sentence continuation, and dimmed backdrop.
    app.on_key(KeyCode::F(2));
    term.draw(|f| app.draw(f)).unwrap();
    let modal_text = rendered(&term);
    assert!(
        modal_text.contains("╭ More actions "),
        "More actions modal should use rounded borders:\n{modal_text}"
    );
    assert!(
        !modal_text.contains("; Shows whether"),
        "More actions capitalization typo should be fixed:\n{modal_text}"
    );
    // Cells outside the modal box are dimmed for visual separation.
    let buf = term.backend().buffer();
    assert!(
        buf[(1, 0)].modifier.contains(Modifier::DIM),
        "backdrop behind open modal should be dimmed"
    );
}

#[test]
fn narrow_90x24_border_keeps_complete_f4_details_target_when_changing_state() {
    let mut app = visual_fixture(SC_WELCOME);
    app.recompute_visible();
    if let Some(live) = app.live.as_mut() {
        live.stage = irlume_common::live::LiveStage::Starting;
    }
    app.invalidate_source(Source::Machine);
    assert_eq!(app.daemon_state_label(), "changing state");

    let mut term = Terminal::new(TestBackend::new(90, 24)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains(" F4 details "),
        "top border must keep complete F4 details label at 90x24:\n{text}"
    );
    let f4_rect = app
        .click_targets
        .borrow()
        .iter()
        .find_map(|(rect, click)| matches!(click, Click::Key(KeyCode::F(4))).then_some(*rect))
        .expect("F4 click target must be registered at 90x24");
    let buf = term.backend().buffer();
    let hit_text: String = (f4_rect.x..f4_rect.right())
        .map(|x| buf[(x, f4_rect.y)].symbol())
        .collect();
    assert_eq!(
        hit_text, "F4 details",
        "F4 click target must span all 10 cells of F4 details at 90x24"
    );
}

#[test]
fn scroll_cue_requires_active_viewport_after_leaving_first_run() {
    let mut app = visual_fixture(SC_WELCOME);
    app.profiles.clear();
    app.activity_open = true;
    app.recompute_visible();
    assert!(app.is_first_run());

    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let (_, _, _, max_before) = app.page_view.get();
    assert!(
        max_before > 0,
        "first-run guidance with expanded activity should record overflow at 80x24"
    );

    // Simulating refresh clears profiles_loaded so normal Overview draws instead of first-run.
    app.profiles_loaded = false;
    assert!(!app.is_first_run());
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        !text.contains("▼ more below") && !text.contains("▲ more above"),
        "Overview without an active paragraph viewport must not show stale scroll cues:\n{text}"
    );
}

#[test]
fn overview_recovery_badge_reports_passphrase_independently_of_encryption_state() {
    let mut app = visual_fixture(SC_WELCOME);
    app.recompute_visible();
    let mut term = Terminal::new(TestBackend::new(104, 30)).unwrap();

    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        recovery_set: true,
        tpm_present: true,
        key_present: true,
    });
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("passphrase set · not encrypted"),
        "malformed/unencrypted store with existing wrap must not say not set:\n{text}"
    );
    assert!(
        !text.contains("Recovery            ○ not set"),
        "Overview must not misreport an existing passphrase as unset:\n{text}"
    );

    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        recovery_set: true,
        tpm_present: true,
        key_present: false,
    });
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("passphrase set · unencrypted, no key"),
        "missing key and unencrypted store should both surface alongside passphrase set:\n{text}"
    );

    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        recovery_set: true,
        tpm_present: true,
        key_present: false,
    });
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("key missing · passphrase set"),
        "missing key with set passphrase must preserve both facts:\n{text}"
    );
}

#[test]
fn overview_diagnostics_badge_distinguishes_starting_from_stopped() {
    let mut app = visual_fixture(SC_WELCOME);
    app.recompute_visible();
    let mut snapshot = app.live.clone().expect("fixture live snapshot");
    snapshot.stage = irlume_common::live::LiveStage::Starting;
    app.apply_live_snapshot(snapshot.clone(), app.now());
    assert!(!app.daemon_up);
    assert_eq!(app.daemon_reach, crate::commands::DaemonReach::Starting);

    let mut term = Terminal::new(TestBackend::new(104, 30)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("daemon starting"),
        "LiveStage::Starting must show daemon starting, not stopped:\n{text}"
    );
    assert!(
        !text.contains("daemon stopped"),
        "LiveStage::Starting must not claim daemon stopped:\n{text}"
    );

    snapshot.stage = irlume_common::live::LiveStage::Unknown;
    app.apply_live_snapshot(snapshot, app.now());
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("daemon state unknown"),
        "LiveStage::Unknown must show daemon state unknown:\n{text}"
    );

    app.live = None;
    app.invalidate_source(Source::Live);
    app.daemon_up = false;
    app.daemon_reach = crate::commands::DaemonReach::Down;
    term.draw(|f| app.draw(f)).unwrap();
    let text = rendered(&term);
    assert!(
        text.contains("daemon stopped"),
        "DaemonReach::Down without live snapshot should show daemon stopped:\n{text}"
    );
}

#[test]
fn p0_header_budgets_managed_account_and_uses_middle_ellipsis_when_truncated() {
    // Pure helper checks: exact fit, middle-ellipsis keeping both ends, wide CJK.
    assert_eq!(render::middle_ellipsis_columns("alice", 10), "alice");
    assert_eq!(render::middle_ellipsis_columns("abc123456", 7), "abc…456");
    let cjk = render::middle_ellipsis_columns("日本語ユーザー名太郎", 9);
    assert!(cjk.contains('…') && Line::raw(cjk.as_str()).width() <= 9, "{cjk}");

    // Two 32-char accounts sharing the same 26-char prefix must stay
    // distinguishable in the 80x24 Camera Controls header and never silently
    // chop the tail without an ellipsis.
    let acct_a = "abcdefghijklmnopqrstuvwxyz123456";
    let acct_b = "abcdefghijklmnopqrstuvwxyz654321";

    for (w, h) in [(80u16, 24u16), (90u16, 24u16)] {
        let mut app_a = test_app();
        app_a.advanced = true;
        app_a.caps = irlume_camera::Caps {
            ir_pair: true,
            rgb: true,
        };
        app_a.recompute_visible();
        app_a.screen = SC_CAMERA_CONTROLS;
        app_a.user = acct_a.into();

        let mut app_b = test_app();
        app_b.advanced = true;
        app_b.caps = irlume_camera::Caps {
            ir_pair: true,
            rgb: true,
        };
        app_b.recompute_visible();
        app_b.screen = SC_CAMERA_CONTROLS;
        app_b.user = acct_b.into();

        let mut term_a = Terminal::new(TestBackend::new(w, h)).unwrap();
        term_a.draw(|f| app_a.draw(f)).unwrap();
        let hdr_a = rendered(&term_a).lines().next().unwrap().to_string();

        let mut term_b = Terminal::new(TestBackend::new(w, h)).unwrap();
        term_b.draw(|f| app_b.draw(f)).unwrap();
        let hdr_b = rendered(&term_b).lines().next().unwrap().to_string();

        assert!(
            hdr_a.contains("123456") && hdr_b.contains("654321"),
            "{w}x{h}: trailing distinguishing characters must stay visible:\nA: {hdr_a}\nB: {hdr_b}"
        );
        assert_ne!(hdr_a, hdr_b, "{w}x{h}: shared-prefix accounts must differ");
        if !hdr_a.contains(acct_a) {
            assert!(
                hdr_a.contains('…'),
                "{w}x{h}: truncated header account must carry middle ellipsis:\n{hdr_a}"
            );
        }
        assert!(hdr_a.contains("Camera Controls") && hdr_a.contains("Exit (q)"));

        // Mode toggle and Exit hit rects stay non-overlapping inside row 0.
        let header_hits: Vec<Rect> = app_a
            .click_targets
            .borrow()
            .iter()
            .filter_map(|(r, c)| {
                (r.y == 0
                    && matches!(
                        c,
                        Click::SetMode(_) | Click::Key(KeyCode::Char('q'))
                    ))
                .then_some(*r)
            })
            .collect();
        assert_eq!(header_hits.len(), 3, "{w}x{h}: expected Simple, Advanced, Exit hits");
        for i in 0..header_hits.len() {
            assert!(header_hits[i].right() <= w);
            for j in (i + 1)..header_hits.len() {
                assert!(
                    header_hits[i].intersection(header_hits[j]).is_empty(),
                    "{w}x{h}: header hit rects overlapped: {:?} vs {:?}",
                    header_hits[i],
                    header_hits[j]
                );
            }
        }

        // F4 Current observations exposes the full untruncated account name.
        assert!(app_a.live_details().contains(&format!("Managed account: {acct_a}")));
    }
}

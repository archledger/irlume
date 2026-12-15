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
        text.contains("[e] enroll") && text.contains("[a] improve") && text.contains("[n] rename"),
        "Faces should provide explicit clickable action row:\n{text}"
    );
    // Verify the selected profile row uses a uniform foreground color across non-empty cells.
    let buf = term.backend().buffer();
    let selected_y = (0..30u16)
        .find(|&y| {
            (0..104u16)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
                .contains("Synthetic daily profile")
        })
        .expect("selected profile row");
    let reversed_fgs: std::collections::HashSet<_> = (0..104u16)
        .filter(|&x| buf[(x, selected_y)].modifier.contains(Modifier::REVERSED))
        .map(|x| buf[(x, selected_y)].fg)
        .collect();
    assert_eq!(
        reversed_fgs.len(),
        1,
        "selected Faces row should have uniform highlight color, got {reversed_fgs:?}"
    );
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
        text.contains("Not installed: gdm-password, lightdm, greetd"),
        "absent display managers should fold into one summary line:\n{text}"
    );
}

#[test]
fn cameras_header_fits_without_silent_clipping() {
    for width in [80u16, 100u16] {
        let mut app = visual_fixture(SC_CAMERAS);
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

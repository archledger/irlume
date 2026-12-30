// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Diagnostics checklist, wide details column, row scrolling, and check probes.

#[test]
fn repair_screen_renders_checks_counts_and_fix_hints() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("Daemon (irlumed)", Sev::Ok, Fix::None),
        check_row(
            "Models",
            Sev::Warn,
            Fix::Manual("install the package".into()),
        ),
        check_row("SELinux policy", Sev::Fail, Fix::Root(RootFix::SelinuxLoad)),
    ];
    app.repair_sel = 0;
    let text = draw_text(&app);
    assert!(text.contains("1 ok"));
    assert!(text.contains("1 advisory"));
    assert!(text.contains("1 fail"));
    assert!(text.contains("Daemon (irlumed)"));
    assert!(text.contains("[ Fix (sudo) ]"), "root fixes are tagged");
    assert!(
        !text.contains("[f] fix (sudo)"),
        "a row tag names no key (ADR-0030 §1.4)"
    );
    assert!(text.contains("· manual"), "manual fixes are tagged");
    assert!(!text.contains("press ["), "hints name no keys: {text}");
    // What each row opens to (ADR-0030 §1.7).
    app.repair_expanded = true;
    let opened = |app: &App| joined(&diagnostics_panes(app, 80, 40).0);
    let text = opened(&app);
    assert!(
        text.contains("No action needed for this check; the failed checks are marked ✕"),
        "an Ok row selected while another row fails must redirect: {text}"
    );
    // The IR self-test runs in the terminal via sudo; its action row
    // says so.
    assert!(
        text.contains("runs the IR PAD self-test with sudo; look at the camera"),
        "{text}"
    );
    app.repair_sel = 1;
    let text = opened(&app);
    assert!(text.contains("manual: install the package"), "{text}");
    app.repair_sel = 2;
    let text = opened(&app);
    assert!(text.contains("[f] load the SELinux policy"), "{text}");
    assert!(text.contains("asks first"), "{text}");
}

/// Diagnostics with a failing check selected whose root fix has an
/// action row and whose diagnosis ends in a word no row can show.
fn diagnostics_fixture() -> App {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("Daemon (irlumed)", Sev::Ok, Fix::None),
        Check {
            label: "SELinux policy".into(),
            sev: Sev::Fail,
            detail: "policy module missing; the greeter cannot reach the daemon DETAIL_TAIL_WORD"
                .into(),
            fix: Fix::Root(RootFix::SelinuxLoad),
        },
        check_row(
            "Models",
            Sev::Warn,
            Fix::Manual("install the package".into()),
        ),
    ];
    app.repair_sel = 1;
    app
}

/// ADR-0030 acceptance "Layout": at 120 columns the selected check's
/// diagnosis and fix sit in a right-hand column without Enter; below
/// that, Enter opens them in place.
#[test]
fn diagnostics_details_sit_in_the_right_column_at_120_and_open_on_enter_at_80() {
    let mut app = diagnostics_fixture();
    let (list, details) = diagnostics_panes(&app, 120, 40);
    let column = joined(&details);
    assert!(column.contains("DETAIL_TAIL_WORD"), "{column}");
    assert!(column.contains("[f] load the SELinux policy"), "{column}");
    assert!(!joined(&list).contains("DETAIL_TAIL_WORD"), "{list:?}");
    let column_rect = diagnostics_rects(&app, 120, 40)
        .1
        .expect("a details column at 120 columns");
    assert!(
        app.click_targets.borrow().iter().any(|(rect, click)| {
            column_rect.contains((rect.x, rect.y).into())
                && matches!(click, Click::Key(KeyCode::Char('f')))
        }),
        "the column's fix row is clickable"
    );
    assert!(!app.repair_expanded);

    let (list, details) = diagnostics_panes(&app, 119, 40);
    assert!(details.is_empty(), "no column under 120 columns");
    assert!(!joined(&list).contains("DETAIL_TAIL_WORD"));
    let text = draw_text_at(&app, 119, 40);
    assert!(!text.contains("DETAIL_TAIL_WORD"), "{text}");

    let text = draw_text_at(&app, 80, 30);
    assert!(!text.contains("DETAIL_TAIL_WORD"), "{text}");
    app.on_key(KeyCode::Enter);
    assert!(app.repair_expanded);
    assert!(app.confirm.is_none() && app.input.is_none() && app.suspend.is_none());
    let (list, _) = diagnostics_panes(&app, 80, 30);
    let text = joined(&list);
    assert!(
        text.contains(
            "policy module missing; the greeter cannot reach the daemon DETAIL_TAIL_WORD"
        ),
        "{text}"
    );
    assert!(text.contains("[f] load the SELinux policy"), "{text}");
    let list_rect = diagnostics_rects(&app, 80, 30).0;
    let y = list
        .iter()
        .position(|row| row.contains("[f] load the SELinux policy"))
        .unwrap() as u16;
    assert!(
        app.click_targets.borrow().iter().any(|(rect, click)| {
            rect.contains((list_rect.x + 2, list_rect.y + y).into())
                && matches!(click, Click::Key(KeyCode::Char('f')))
        }),
        "the open check's fix row is clickable"
    );
}

/// ADR-0030 §1.7: a row cut to its width ends in an ellipsis, and
/// Enter shows the whole diagnosis.
#[test]
fn diagnostics_truncated_row_ends_in_an_ellipsis_and_expands_on_enter() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    let detail = "Long diagnostic explanation. ".repeat(4) + "ELLIPSIS_TAIL";
    app.repair = vec![Check {
        label: "Camera prerequisite".into(),
        sev: Sev::Fail,
        detail: detail.clone(),
        fix: Fix::None,
    }];
    let row = |app: &App| {
        diagnostics_panes(app, 80, 30)
            .0
            .into_iter()
            .find(|row| row.contains("Camera prerequisite"))
            .expect("the check's row")
    };
    let closed = row(&app);
    assert!(closed.contains('…'), "{closed}");
    assert!(!closed.contains("ELLIPSIS_TAIL"), "{closed}");
    app.on_key(KeyCode::Enter);
    let open = row(&app);
    assert!(!open.contains('…'), "{open}");
    let text = joined(&diagnostics_panes(&app, 80, 30).0);
    assert!(text.contains(&detail), "{text}");
    assert!(
        text.contains("No automatic repair for this check"),
        "{text}"
    );
    app.on_key(KeyCode::Enter);
    assert!(row(&app).contains('…'));
}

/// A check with nothing to run says so without claiming a pass: only a
/// passed check needs no action. An unavailable automatic fix does not
/// imply a pass (docs/reference/TUI.md).
#[test]
fn diagnostics_check_without_a_fix_claims_no_pass_it_has_not_earned() {
    let no_repair = "No automatic repair for this check; use its explanation and Full Diagnostics.";
    for (sev, note) in [
        (
            Sev::Unknown,
            "This check has not completed; wait or re-check.",
        ),
        (Sev::Warn, no_repair),
        (Sev::Fail, no_repair),
        (Sev::Ok, "No action needed."),
    ] {
        let mut app = test_app();
        app.screen = SC_REPAIR;
        app.repair = vec![check_row("x", sev, Fix::None)];
        app.repair_expanded = true;
        let text = joined(&diagnostics_panes(&app, 80, 30).0);
        assert!(text.contains(note), "{note}: {text}");
        if sev != Sev::Ok {
            assert!(
                !text.to_lowercase().contains("no action needed"),
                "{note}: {text}"
            );
        }
    }
}

/// ADR-0030 §1.1: a second click on the selected check is Enter. It
/// opens or closes the check, never its fix, and the explanation under
/// an open check never acts.
#[test]
fn diagnostics_second_click_on_the_selected_row_is_enter() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.repair = vec![
        check_row("a", Sev::Ok, Fix::None),
        check_row("b", Sev::Fail, Fix::Root(RootFix::RestartDaemon)),
    ];
    app.repair_sel = 0;
    let area = Rect::new(0, 0, 80, 30);
    let click_row = |app: &mut App| {
        draw_text_at(app, 80, 30);
        let rect = target_rect(app, |click| matches!(click, Click::Select(1)))
            .expect("the second check's row");
        app.on_click(rect.x, rect.y, area);
    };
    let click_on = |app: &mut App, text: &str| {
        let screen = draw_text_at(app, 80, 30);
        let (y, x) = screen
            .lines()
            .enumerate()
            .find_map(|(y, line)| {
                line.find(text)
                    .map(|byte| (y, line[..byte].chars().count()))
            })
            .unwrap_or_else(|| panic!("missing {text:?}:\n{screen}"));
        app.on_click(x as u16, y as u16, area);
    };
    click_row(&mut app);
    assert_eq!(app.repair_sel, 1);
    assert!(!app.repair_expanded, "a first click only selects");
    click_row(&mut app);
    assert!(app.repair_expanded, "a second click opens the check");
    assert!(
        app.confirm.is_none() && app.input.is_none() && app.suspend.is_none() && app.op.is_none()
    );
    click_on(&mut app, "b detail");
    assert!(app.repair_expanded, "explanatory text never acts");
    assert_eq!(app.repair_sel, 1);
    click_on(&mut app, "[f] start or restart the daemon");
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Sus(Suspend::RestartDaemon)))
    ));
    assert!(app.suspend.is_none(), "the root fix asks first");
    app.on_key(KeyCode::Esc);
    assert!(app.confirm.is_none());
    click_row(&mut app);
    assert!(!app.repair_expanded, "a second click closes it again");
}

/// ADR-0030 §1.1: selecting a check below an open one closes that one
/// and moves the rows, so the fix's action row slides under the
/// pointer. The second click of a double click stays on the check the
/// first selected; a later, deliberate click on the fix row still acts.
#[test]
fn diagnostics_double_click_below_an_open_check_never_runs_its_fix() {
    let area = Rect::new(0, 0, 80, 30);
    let t0 = Instant::now();
    for (fix, late) in [
        (Fix::Root(RootFix::RestartDaemon), false),
        (Fix::Goto(GotoFix::Enroll), false),
        (Fix::Root(RootFix::RestartDaemon), true),
    ] {
        let mut app = test_app();
        inert_workers(&mut app);
        app.screen = SC_REPAIR;
        app.daemon_up = false;
        app.repair = vec![
            check_row("a", Sev::Ok, Fix::None),
            check_row("b", Sev::Fail, fix),
        ];
        app.repair_sel = 0;
        app.repair_expanded = true;
        app.clock_override = Some(t0);
        draw_text_at(&app, 80, 30);
        let rect = target_rect(&app, |click| matches!(click, Click::Select(1)))
            .expect("the second check's row");
        app.on_click(rect.x, rect.y, area);
        assert_eq!(app.repair_sel, 1);
        draw_text_at(&app, 80, 30);
        let under = app
            .click_targets
            .borrow()
            .iter()
            .find(|(target, _)| target.contains((rect.x, rect.y).into()))
            .map(|(_, click)| *click);
        assert!(
            matches!(under, Some(Click::Key(KeyCode::Char('f')))),
            "the fix row moved under the pointer"
        );
        if late {
            app.clock_override = Some(t0 + Duration::from_millis(DOUBLE_CLICK_MS + 1));
        }
        app.on_click(rect.x, rect.y, area);
        if late {
            assert!(
                matches!(
                    app.confirm,
                    Some((_, _, ConfirmAct::Sus(Suspend::RestartDaemon)))
                ),
                "a deliberate click on the fix row asks first"
            );
        } else {
            assert!(
                app.confirm.is_none() && app.input.is_none() && app.suspend.is_none(),
                "a double click never reaches a fix"
            );
            assert_eq!((app.screen, app.repair_sel), (SC_REPAIR, 1));
        }
    }
}

/// The periodic machine refresh never moves the Diagnostics rows: its
/// note stands in a line that is always there, one row high beside
/// the details column too.
#[test]
fn diagnostics_refresh_note_never_moves_the_rows() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.probes_landed = true;
    app.repair = vec![
        check_row("a", Sev::Ok, Fix::None),
        check_row("b", Sev::Ok, Fix::None),
    ];
    for (width, height) in [(80, 30), (120, 40)] {
        let first_row = |app: &App| {
            draw_text_at(app, width, height);
            target_rect(app, |click| matches!(click, Click::Select(0)))
                .expect("the first check's row")
                .y
        };
        app.probes_load = None;
        let idle = first_row(&app);
        let (_tx, rx) = mpsc::channel();
        app.probes_load = Some(rx);
        assert_eq!(first_row(&app), idle, "{width}x{height}");
        let text = joined(&diagnostics_panes(&app, width, height).0);
        assert!(text.contains("Refreshing"), "{text}");
    }
}

/// ADR-0030 §1.2: Esc closes the open check before it goes home.
#[test]
fn diagnostics_esc_closes_the_open_check_before_going_home() {
    let mut app = test_app();
    inert_workers(&mut app);
    app.screen = SC_REPAIR;
    app.repair = vec![check_row("a", Sev::Warn, Fix::None)];
    app.on_key(KeyCode::Enter);
    assert!(app.repair_expanded);
    app.on_key(KeyCode::Esc);
    assert!(!app.repair_expanded);
    assert_eq!(app.screen, SC_REPAIR);
    app.on_key(KeyCode::Esc);
    assert_eq!(app.screen, SC_WELCOME);
}

/// While a check is open, moving the selection, by key or by click,
/// opens the newly selected check instead.
#[test]
fn diagnostics_open_check_follows_the_selection() {
    let mut app = diagnostics_fixture();
    app.repair_sel = 0;
    app.on_key(KeyCode::Enter);
    app.on_key(KeyCode::Down);
    assert_eq!(app.repair_sel, 1);
    assert!(app.repair_expanded);
    let text = joined(&diagnostics_panes(&app, 80, 30).0);
    assert!(text.contains("DETAIL_TAIL_WORD"), "{text}");
    let rect = target_rect(&app, |click| matches!(click, Click::Select(2)))
        .expect("the third check's row");
    app.on_click(rect.x, rect.y, Rect::new(0, 0, 80, 30));
    assert_eq!(app.repair_sel, 2);
    assert!(app.repair_expanded);
    let text = joined(&diagnostics_panes(&app, 80, 30).0);
    assert!(text.contains("manual: install the package"), "{text}");
}

/// The selected row is highlighted across the list, which below 120
/// columns is the one sign of the check Enter and `f` act on; the
/// F6-focused fix row in the details column is highlighted as on the
/// page.
#[test]
fn diagnostics_highlights_the_selected_row_and_the_focused_column_fix() {
    let draw = |app: &App, width: u16, height: u16| {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        term.backend().buffer().clone()
    };
    let reversed = |buffer: &ratatui::buffer::Buffer, x: u16, y: u16| {
        buffer[(x, y)].modifier.contains(Modifier::REVERSED)
    };
    // The short Daemon row: the highlight is padded to the list's width.
    let mut app = diagnostics_fixture();
    app.repair_sel = 0;
    let buffer = draw(&app, 80, 30);
    let list = diagnostics_rects(&app, 80, 30).0;
    let row =
        target_rect(&app, |click| matches!(click, Click::Select(0))).expect("the selected row");
    let other = target_rect(&app, |click| matches!(click, Click::Select(1))).expect("another row");
    assert!((list.x..list.right()).all(|x| reversed(&buffer, x, row.y)));
    assert!(!reversed(&buffer, list.x + 3, other.y));

    let mut app = diagnostics_fixture();
    app.on_key(KeyCode::F(6));
    assert_eq!(app.focused_action().map(|action| action.0), Some("f"));
    let buffer = draw(&app, 120, 40);
    let column = diagnostics_rects(&app, 120, 40)
        .1
        .expect("a details column at 120 columns");
    let fix = app
        .click_targets
        .borrow()
        .iter()
        .find(|(rect, click)| {
            matches!(click, Click::Key(KeyCode::Char('f')))
                && column.contains((rect.x, rect.y).into())
        })
        .map(|(rect, _)| *rect)
        .expect("the column's fix row");
    assert!(reversed(&buffer, fix.x + 2, fix.y));
}

/// The advertised Enter chip, focused with F6, opens the check; it
/// never arms the fix's confirmation. `f` stays first, where F6 starts.
#[test]
fn diagnostics_focused_enter_chip_opens_the_check() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    app.repair = vec![check_row(
        "daemon",
        Sev::Fail,
        Fix::Root(RootFix::RestartDaemon),
    )];
    app.repair_sel = 0;
    assert_eq!(app.screen_actions()[0].0, "f");
    // Enter comes last, so the 120-column bottom bar keeps `r`.
    assert_eq!(
        app.screen_actions().last().map(|action| action.0),
        Some("enter")
    );
    let frame = draw_text_at(&app, 120, 40);
    let bar = row_with(&frame, "Fix Selected Issue");
    assert!(bar.contains("r  Recheck"), "{bar}");
    app.on_key(KeyCode::F(6));
    let chip = app
        .screen_actions()
        .iter()
        .position(|(key, _)| *key == "enter")
        .expect("Diagnostics advertises Enter");
    for _ in 0..chip {
        app.on_key(KeyCode::Down);
    }
    assert_eq!(
        app.focused_action(),
        Some(("enter", "Show or Hide Details"))
    );
    app.on_key(KeyCode::Enter);
    assert!(app.repair_expanded);
    assert!(app.confirm.is_none() && app.input.is_none() && app.suspend.is_none());
}

/// The selected check's fix row is drawn once, wherever it stands: the
/// page's `[f] fix selected` when nothing else shows it, else under
/// the open check or in the details column, and back on the page when
/// a short window cuts it from the column.
#[test]
fn diagnostics_fix_action_row_is_drawn_once() {
    // The `f` targets inside the content (not the bottom bar's chip),
    // each with the text of its first row.
    let fix_rows = |app: &App, width: u16, height: u16| {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let (list, details) = diagnostics_rects(app, width, height);
        let content = details.map_or(list, |column| list.union(column));
        let buffer = term.backend().buffer();
        app.click_targets
            .borrow()
            .iter()
            .filter(|(rect, click)| {
                matches!(click, Click::Key(KeyCode::Char('f')))
                    && content.contains((rect.x, rect.y).into())
            })
            .map(|(rect, _)| {
                let text = (rect.x..rect.right())
                    .map(|x| buffer[(x, rect.y)].symbol())
                    .collect::<String>();
                (*rect, text)
            })
            .collect::<Vec<_>>()
    };
    let mut app = diagnostics_fixture();
    for (width, height, open, label) in [
        (80, 30, false, "[f] Fix Selected"),
        (80, 30, true, "[f] load the SELinux policy"),
        (120, 40, false, "[f] load the SELinux policy"),
        (120, 40, true, "[f] load the SELinux policy"),
    ] {
        app.repair_expanded = open;
        app.repair_reveal.set(true);
        let rows = fix_rows(&app, width, height);
        assert_eq!(rows.len(), 1, "{width}x{height} open={open}: {rows:?}");
        assert!(
            rows[0].1.contains(label),
            "{width}x{height} open={open}: {rows:?}"
        );
    }
    // A check with nothing to run has no fix row while its details show.
    app.repair_sel = 0;
    for (width, height, open) in [(80, 30, true), (120, 40, false)] {
        app.repair_expanded = open;
        app.repair_reveal.set(true);
        let rows = fix_rows(&app, width, height);
        assert!(rows.is_empty(), "{width}x{height} open={open}: {rows:?}");
    }
    // A short wide window cuts the fix from the column; the page keeps
    // its own.
    app.repair_sel = 1;
    app.repair_expanded = false;
    app.repair[1].detail = "policy module missing; ".repeat(24);
    let (_, details) = diagnostics_panes(&app, 120, 24);
    assert_eq!(
        details.last().map(|row| row.trim()),
        Some("…"),
        "{details:?}"
    );
    let column = diagnostics_rects(&app, 120, 24)
        .1
        .expect("a details column at 120 columns");
    assert!(
        fix_rows(&app, 120, 24)
            .iter()
            .all(|(rect, _)| !column.contains((rect.x, rect.y).into())),
        "a cut fix row in the column never acts"
    );
    let area = Rect::new(0, 0, 120, 24);
    let scroll_to_end = |app: &mut App| {
        for _ in 0..200 {
            let (_, bounds, scroll, max) = app.page_view.get();
            if scroll == max {
                break;
            }
            app.on_scroll(bounds.x, bounds.y, area, 1);
        }
    };
    scroll_to_end(&mut app);
    let rows = fix_rows(&app, 120, 24);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].1.contains("[f] Fix Selected"), "{rows:?}");
    assert!(joined(&diagnostics_panes(&app, 120, 24).0).contains("[f] Fix Selected"));
    // A manual fix's instruction is its remedy: a column that shows it
    // whole needs no `f` row, and one that cuts it leaves the page's,
    // which echoes the instruction.
    app.repair_sel = 2;
    app.repair_reveal.set(true);
    let rows = fix_rows(&app, 120, 40);
    assert!(rows.is_empty(), "{rows:?}");
    app.repair[2].detail = "models missing; ".repeat(40);
    app.repair[2].fix = Fix::Manual("install the irlume package MANUAL_TAIL".into());
    app.repair_reveal.set(true);
    let (list, details) = diagnostics_panes(&app, 120, 24);
    assert!(
        !joined(&list).contains("MANUAL_TAIL") && !joined(&details).contains("MANUAL_TAIL"),
        "{details:?}"
    );
    scroll_to_end(&mut app);
    let rows = fix_rows(&app, 120, 24);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].1.contains("[f] View instructions"), "{rows:?}");
}

/// ADR-0030 §1.4: keys are on action rows and in the bottom bar, never
/// in a row tag, a hint or a check's text.
#[test]
fn diagnostics_prose_names_no_keys() {
    // Byte offsets of every `[x]` key, x an ASCII letter.
    let keys = |text: &str| -> Vec<usize> {
        let bytes = text.as_bytes();
        (0..bytes.len().saturating_sub(2))
            .filter(|&at| {
                bytes[at] == b'[' && bytes[at + 1].is_ascii_alphabetic() && bytes[at + 2] == b']'
            })
            .collect()
    };
    let checks = vec![
        check_row("Fine", Sev::Ok, Fix::None),
        check_row("Pending", Sev::Unknown, Fix::None),
        check_row("Advisory", Sev::Warn, Fix::None),
        check_row("By hand", Sev::Warn, Fix::Manual("run the command".into())),
        check_row("As root", Sev::Fail, Fix::Root(RootFix::RestartDaemon)),
        check_row("Wallet", Sev::Warn, Fix::Goto(GotoFix::KeyringReseal)),
        check_row("SELinux", Sev::Warn, Fix::Action(&actions::SELINUX_STATUS)),
    ];
    for selected in 0..checks.len() {
        let mut app = test_app();
        app.screen = SC_REPAIR;
        app.repair = checks.clone();
        app.repair_sel = selected;
        for (width, height, open) in [(80, 30, true), (120, 40, false)] {
            app.repair_expanded = open;
            app.repair_reveal.set(true);
            let (list, details) = diagnostics_panes(&app, width, height);
            let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
            term.draw(|f| app.draw(f)).unwrap();
            let targets = app.click_targets.borrow().clone();
            let (list_rect, details_rect) = diagnostics_rects(&app, width, height);
            let check_rows = |rows: &[String], origin_x: u16, origin_y: u16| {
                for (row_idx, row) in rows.iter().enumerate() {
                    for byte_off in keys(row) {
                        let col = row[..byte_off].chars().count() as u16;
                        let pt = (origin_x + col, origin_y + row_idx as u16).into();
                        let key_ch = row.as_bytes()[byte_off + 1] as char;
                        let is_clickable_key = targets.iter().any(|(r, c)| {
                            r.contains(pt)
                                && matches!(c, Click::Key(KeyCode::Char(k)) if *k == key_ch)
                        });
                        assert!(
                            is_clickable_key,
                            "a key outside a clickable action control: {row:?}"
                        );
                    }
                    assert!(
                        !row.contains("press ") && !row.contains("↑↓"),
                        "a key in prose: {row:?}"
                    );
                }
            };
            check_rows(&list, list_rect.x, list_rect.y);
            if let Some(d_rect) = details_rect {
                check_rows(&details, d_rect.x + 1, d_rect.y);
            }
        }
    }
    // The checks' own texts, which the rows open to.
    let source = include_str!("diagnostics.rs");
    let start = source
        .find("fn run_checks(&mut self)")
        .expect("run_checks");
    let body = &source[start..];
    let end = [
        body[1..].find("\n    pub(super) fn "),
        body[1..].find("\n    fn "),
    ]
    .into_iter()
    .flatten()
    .min()
    .map_or(body.len(), |at| at + 1);
    for line in body[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
    {
        assert!(keys(line).is_empty(), "a check text names a key: {line}");
    }
}

/// ADR-0030 §1.7, §1.8: a details column taller than its room ends in
/// an ellipsis row, and an action row it cuts or leaves out never acts.
#[test]
fn details_column_ends_in_an_ellipsis_when_it_overflows() {
    let area = Rect::new(0, 0, 43, 6);
    let draw = |lines: Vec<Line<'static>>, actions: &[(usize, KeyCode)]| {
        let app = test_app();
        let mut term = Terminal::new(TestBackend::new(43, 6)).unwrap();
        let mut whole = None;
        term.draw(|f| whole = Some(app.draw_details_column(f, area, lines, actions, &[])))
            .unwrap();
        let buffer = term.backend().buffer();
        // Past the column's rule.
        let rows: Vec<String> = (0..6)
            .map(|y| {
                (1..43)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect();
        let targets: Vec<Rect> = app
            .click_targets
            .borrow()
            .iter()
            .filter(|(_, click)| matches!(click, Click::Key(KeyCode::Char('f'))))
            .map(|(rect, _)| *rect)
            .collect();
        (whole.expect("drawn"), rows, targets)
    };
    let words = |action_at: usize, action: &str| -> Vec<Line<'static>> {
        (0..10)
            .map(|i| {
                if i == action_at {
                    Line::raw(action.to_owned())
                } else {
                    Line::raw(format!("  word{i}"))
                }
            })
            .collect()
    };
    // An action row past the room is not drawn and has no target.
    let (whole, rows, targets) = draw(words(7, "  [f] fix"), &[(7, KeyCode::Char('f'))]);
    assert!(!whole);
    for (i, row) in rows.iter().take(5).enumerate() {
        assert_eq!(row, &format!("  word{i}"));
    }
    assert_eq!(rows[5], "  …");
    assert!(targets.is_empty());
    // An action row two rows tall with one row left is cut: its first
    // row shows, it has no target.
    let long = "  [f] load the SELinux policy  asks first; may ask for your password";
    let (whole, rows, targets) = draw(words(4, long), &[(4, KeyCode::Char('f'))]);
    assert!(!whole);
    for (i, row) in rows.iter().take(4).enumerate() {
        assert_eq!(row, &format!("  word{i}"));
    }
    assert!(
        rows[4].starts_with("  [f] load the SELinux policy"),
        "{rows:?}"
    );
    assert_eq!(rows[5], "  …");
    assert!(targets.is_empty());
    // Content that fits has no ellipsis and a whole, clickable action.
    let lines = vec![
        Line::raw("  word0"),
        Line::raw("  word1"),
        Line::raw("  [f] fix"),
        Line::raw("  word3"),
    ];
    let (whole, rows, targets) = draw(lines, &[(2, KeyCode::Char('f'))]);
    assert!(whole);
    assert!(rows.iter().all(|row| !row.contains('…')), "{rows:?}");
    assert_eq!(targets, vec![Rect::new(1, 2, 42, 1)]);
}

// ---- run_checks with the daemon's self-report ---------------------------

#[test]
fn run_checks_trusts_daemon_health_over_local_probes() {
    let _sock = dead_socket();
    let mut app = test_app();
    // The "no face enrolled yet" verdict needs an observed empty list.
    app.profiles_loaded = true;
    app.probes.active_backend = Some(Backend::Hybrid);
    app.health = Some(HealthInfo {
        tier: "secure".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: Some("/dev/video2".into()),
        mesh: true,
        adapter: true,
        rgb_pad: Some(irlume_common::PadModelStatus::Loaded),
        ir_pad: Some(irlume_common::PadModelStatus::Loaded),
        version: env!("CARGO_PKG_VERSION").into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });
    app.run_checks();
    let find = |label: &str| {
        app.repair
            .iter()
            .find(|c| c.label == label)
            .unwrap_or_else(|| panic!("missing check row '{label}'"))
    };
    // The socket is dead, so the Daemon row fails with the root fix…
    let daemon = find("Daemon (irlumed)");
    assert!(daemon.sev == Sev::Fail);
    assert!(matches!(daemon.fix, Fix::Root(RootFix::RestartDaemon)));
    // …but the daemon-reported model/camera state is still ground truth.
    let ort = find("ONNX Runtime");
    assert!(ort.sev == Sev::Ok);
    assert!(ort.detail.contains("reported by the daemon"));
    let models = find("Models");
    assert!(models.detail.contains("+ IR adapter"));
    assert!(models.detail.contains("+ FaceMesh"));
    let pad = find("PAD");
    assert!(pad.sev == Sev::Ok);
    assert!(pad.detail.contains("RGB loaded + IR loaded"));
    let cams = find("Cameras");
    assert!(cams.sev == Sev::Unknown);
    assert!(cams.detail.contains("current camera presence unconfirmed"));
    // Repair no longer carries an emitter row. It never measured the
    // emitter: it was unconditionally a warning whenever an IR node
    // existed, so it cried wolf on every working machine and pointed its
    // fix button at a write to the camera. Setup lives on the Cameras
    // screen, offered as an action rather than dressed as a diagnosis, and
    // the daemon says when the feed is genuinely dark.
    assert!(
        !app.repair.iter().any(|c| c.label == "IR emitter"),
        "Repair must not state a verdict it has not measured"
    );
    assert!(
        !app.repair.iter().any(|c| c.label == "Daemon build"),
        "matching daemon/CLI versions must not warn"
    );
    let enroll = find("Enrollment");
    assert!(enroll.sev == Sev::Warn, "no profiles yet is a warning");
    assert!(enroll.detail.contains("no face enrolled yet"));
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    app.apply_live_snapshot(snapshot, app.now());
    let cameras = app
        .repair
        .iter()
        .find(|check| check.label == "Cameras")
        .unwrap();
    assert!(cameras.sev == Sev::Ok);
    assert!(cameras.detail.contains("engine configured secure"));
}

#[test]
fn run_checks_flags_version_skew_and_corrupt_enrollment() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.health = Some(HealthInfo {
        tier: "convenience".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: None,
        mesh: false,
        adapter: false,
        rgb_pad: Some(irlume_common::PadModelStatus::Disabled),
        ir_pad: None,
        version: "0.0.1-old".into(),
        apparmor: None,
        split_trust: None,
        model_cache: None,
        debug_logging_active: None,
    });
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    app.apply_live_snapshot(snapshot, app.now());
    app.enroll_error = Some("bad ciphertext".into());
    app.run_checks();
    let find = |label: &str| {
        app.repair
            .iter()
            .find(|c| c.label == label)
            .unwrap_or_else(|| panic!("missing check row '{label}'"))
    };
    let build = find("Daemon build");
    assert!(build.sev == Sev::Warn);
    assert!(
        build.detail.contains("0.0.1-old"),
        "names the stale version"
    );
    let pad = find("PAD");
    assert!(pad.sev == Sev::Warn);
    assert!(pad.detail.contains("RGB disabled"));
    assert!(pad
        .detail
        .contains("RGB authentication paths are password-only"));
    let enroll = find("Enrollment");
    assert!(enroll.sev == Sev::Fail, "unreadable ≠ not enrolled");
    assert!(enroll.detail.contains("bad ciphertext"));
    let cams = find("Cameras");
    assert!(cams.sev == Sev::Warn);
    assert!(cams.detail.contains("convenience tier"));
    assert!(
        !app.repair.iter().any(|c| c.label == "IR emitter"),
        "no IR node, no emitter row"
    );
    assert!(
        app.repair.iter().any(|c| c.label == "RGB anti-spoof"),
        "the convenience tier documents its moiré detector"
    );
    // The selection clamps when the list shrinks between runs.
    app.repair_sel = 999;
    app.run_checks();
    assert!(app.repair_sel < app.repair.len());
}

#[test]
fn run_checks_reports_only_the_pad_paths_a_missing_model_disables() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.health = Some(HealthInfo {
        tier: "secure".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: Some("/dev/video2".into()),
        mesh: true,
        adapter: true,
        rgb_pad: Some(irlume_common::PadModelStatus::LoadFailed),
        ir_pad: Some(irlume_common::PadModelStatus::Loaded),
        version: env!("CARGO_PKG_VERSION").into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });

    app.run_checks();
    let pad = app
        .repair
        .iter()
        .find(|check| check.label == "PAD")
        .expect("PAD check row");
    assert!(pad.sev == Sev::Warn);
    assert!(pad.detail.contains("RGB load failed + IR loaded"));
    assert!(pad
        .detail
        .contains("RGB and RGB+IR authentication paths are password-only"));
    assert!(
        !pad.detail.contains("face authentication is password-only"),
        "dark IR-only authentication remains available"
    );
}

#[test]
fn run_checks_treats_legacy_pad_health_as_unknown() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.health = Some(HealthInfo {
        tier: "secure".into(),
        rgb_dev: Some("/dev/video0".into()),
        ir_dev: Some("/dev/video2".into()),
        mesh: true,
        adapter: true,
        rgb_pad: None,
        ir_pad: None,
        version: "0.11.3-legacy".into(),
        apparmor: None,
        split_trust: None,
        model_cache: None,
        debug_logging_active: None,
    });

    app.run_checks();
    let pad = app
        .repair
        .iter()
        .find(|check| check.label == "PAD")
        .expect("PAD check row");
    assert!(pad.sev == Sev::Warn);
    assert!(pad.detail.contains("RGB unknown + IR unknown"));
    assert!(pad.detail.contains("PAD availability is unknown"));
    assert!(
        !pad.detail.contains("password-only"),
        "a legacy daemon did not report enough evidence for this claim"
    );
    assert!(matches!(
        &pad.fix,
        Fix::Manual(action) if action.contains("upgrade or restart")
    ));
}

/// Diagnostics with forty passed checks, more than an 80x30 page shows.
fn forty_checks() -> App {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.repair = (0..40)
        .map(|i| check_row(&format!("check-{i:02}"), Sev::Ok, Fix::None))
        .collect();
    app
}

/// Moving the selection brings the selected check into view, and the
/// wheel reads the page without moving the selection; an open check
/// taller than the page shows its start.
#[test]
fn diagnostics_selection_scrolls_into_view_and_the_wheel_reads_the_page() {
    let mut app = forty_checks();
    let area = Rect::new(0, 0, 80, 30);
    // Past the fold, the page moves the least: the selected check
    // stands on the last row.
    let _ = diagnostics_panes(&app, 80, 30);
    for _ in 0..25 {
        app.on_key(KeyCode::Down);
    }
    assert_eq!(app.repair_sel, 25);
    let (list, _) = diagnostics_panes(&app, 80, 30);
    assert!(
        list.last().is_some_and(|row| row.contains("check-25")),
        "{list:?}"
    );
    app.on_key(KeyCode::Char('G'));
    let (list, _) = diagnostics_panes(&app, 80, 30);
    let list_rect = diagnostics_rects(&app, 80, 30).0;
    let y = list
        .iter()
        .position(|row| row.contains("check-39"))
        .unwrap_or_else(|| panic!("the last check is in view: {list:?}")) as u16;
    let row = target_rect(&app, |click| matches!(click, Click::Select(39)))
        .expect("the last check's row");
    assert_eq!(row.y, list_rect.y + y, "its target sits on its row");
    let (_, bounds, scroll, _) = app.page_view.get();
    assert!(scroll > 0, "the page scrolled to the selection");
    app.on_scroll(bounds.x, bounds.y, area, -1);
    assert_eq!(
        app.page_view.get().2,
        scroll - 1,
        "the wheel reads the page"
    );
    assert_eq!(app.repair_sel, 39, "the wheel leaves the selection");
    app.on_key(KeyCode::Char('g'));
    let text = joined(&diagnostics_panes(&app, 80, 30).0);
    assert!(
        text.contains("check-00") && text.contains("40 ok"),
        "{text}"
    );
    app.repair[39].detail = "Long diagnosis. ".repeat(120);
    app.on_key(KeyCode::Char('G'));
    app.on_key(KeyCode::Enter);
    let (list, _) = diagnostics_panes(&app, 80, 30);
    assert!(list[0].contains("check-39"), "{list:?}");
    assert!(app.page_view.get().3 > 0);
}

/// Opening a check on the page's last row brings what it opens to into
/// view.
#[test]
fn diagnostics_enter_brings_the_open_check_into_view() {
    let mut app = forty_checks();
    app.advanced = true;
    app.repair_sel = 18;
    app.repair_reveal.set(true);
    let (list, _) = diagnostics_panes(&app, 80, 30);
    assert!(
        list.last().is_some_and(|row| row.contains("check-18")),
        "{list:?}"
    );
    app.on_key(KeyCode::Enter);
    let text = joined(&diagnostics_panes(&app, 80, 30).0);
    assert!(text.contains("No action needed."), "{text}");
}

/// Arriving on Diagnostics brings the selected check into view: the
/// page view belonged to the other page.
#[test]
fn diagnostics_arrival_brings_the_selected_check_into_view() {
    let mut app = forty_checks();
    inert_workers(&mut app);
    app.repair_sel = 30;
    app.enter_screen(SC_WELCOME);
    let _ = draw_text_at(&app, 80, 30);
    app.enter_screen(SC_REPAIR);
    let (list, _) = diagnostics_panes(&app, 80, 30);
    assert!(list.iter().any(|row| row.contains("check-30")), "{list:?}");
}

/// Closing a long open check read to its end brings the check back
/// into view.
#[test]
fn diagnostics_esc_brings_the_closed_check_into_view() {
    let mut app = forty_checks();
    inert_workers(&mut app);
    app.repair[5].detail = "Long diagnosis. ".repeat(120);
    app.repair_sel = 5;
    app.on_key(KeyCode::Enter);
    let _ = diagnostics_panes(&app, 80, 30);
    let area = Rect::new(0, 0, 80, 30);
    for _ in 0..200 {
        let (_, bounds, scroll, max) = app.page_view.get();
        if scroll == max {
            break;
        }
        app.on_scroll(bounds.x, bounds.y, area, 1);
    }
    app.on_key(KeyCode::Esc);
    assert!(!app.repair_expanded);
    let (list, _) = diagnostics_panes(&app, 80, 30);
    assert!(list.iter().any(|row| row.contains("check-05")), "{list:?}");
}

/// A click that selects the check on the page's last row, while a
/// check is open, brings what the selected check opens to into view.
#[test]
fn diagnostics_first_click_brings_the_selected_check_into_view() {
    let mut app = forty_checks();
    app.repair_sel = 0;
    app.repair_expanded = true;
    app.repair_reveal.set(true);
    let (list, _) = diagnostics_panes(&app, 80, 30);
    let last = list
        .iter()
        .rev()
        .find_map(|row| {
            let at = row.find("check-")?;
            row.get(at + 6..at + 8)?.parse::<usize>().ok()
        })
        .expect("a check's row on the page");
    app.repair[last].detail = "Long diagnosis. ".repeat(30) + "CLICK_TAIL";
    let rect = target_rect(&app, |click| matches!(click, Click::Select(i) if i == last))
        .expect("the last check's row");
    app.on_click(rect.x, rect.y, Rect::new(0, 0, 80, 30));
    assert_eq!(app.repair_sel, last);
    let text = joined(&diagnostics_panes(&app, 80, 30).0);
    assert!(text.contains("CLICK_TAIL"), "{text}");
}

/// ADR-0030 §1.8: the wheel over the details column neither moves the
/// selection nor scrolls the page.
#[test]
fn diagnostics_wheel_over_the_details_column_does_nothing() {
    let mut app = diagnostics_fixture();
    let _ = diagnostics_panes(&app, 120, 40);
    let column = diagnostics_rects(&app, 120, 40)
        .1
        .expect("a details column at 120 columns");
    let before = (app.repair_sel, app.page_view.get().2);
    app.on_scroll(column.x + 2, column.y + 1, Rect::new(0, 0, 120, 40), 1);
    assert_eq!((app.repair_sel, app.page_view.get().2), before);
}

#[test]
fn diagnostics_pending_checks_never_make_the_overview_healthy() {
    let mut app = test_app();
    app.daemon_up = true;
    app.visible = (0..SCREENS.len()).collect();
    app.repair = vec![check_row("Pending", Sev::Unknown, Fix::None)];
    let health = |app: &App| {
        app.hub_rows()
            .into_iter()
            .find(|(_, _, screen)| *screen == SC_REPAIR)
            .unwrap()
            .1
    };
    assert_eq!(health(&app), None);
    app.repair.push(check_row("Failure", Sev::Fail, Fix::None));
    assert_eq!(health(&app), Some(false));
    app.repair = vec![check_row("Passed", Sev::Ok, Fix::None)];
    assert_eq!(health(&app), Some(true));
}

#[test]
fn diagnostics_camera_row_never_restarts_a_starting_or_access_denied_daemon() {
    let _guard = dead_socket();
    for reach in [
        crate::commands::DaemonReach::Starting,
        crate::commands::DaemonReach::AccessDenied,
    ] {
        let mut app = test_app();
        app.daemon_reach = reach;
        app.daemon_up = false;
        app.health = None;
        app.run_checks();
        let row = app.repair.iter().find(|c| c.label == "Cameras").unwrap();
        assert!(
            !matches!(row.fix, Fix::Root(RootFix::RestartDaemon)),
            "{}",
            row.detail
        );
    }
}

#[test]
fn diagnostics_missing_template_key_offers_existing_recovery_before_reenrollment() {
    let _guard = dead_socket();
    let mut app = test_app();
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: false,
        recovery_set: true,
        tpm_present: true,
    });
    app.run_checks();
    let index = app
        .repair
        .iter()
        .position(|c| c.label == "Recovery backstop")
        .unwrap();
    assert!(app.repair[index].sev == Sev::Fail);
    app.apply_fix(index);
    assert_eq!(app.screen, SC_RECOVERY);
    assert!(matches!(
        app.input,
        Some((_, _, Pending::RecoveryRestorePw))
    ));
    drain_loads(&mut app);
}

#[test]
fn diagnostics_selected_failure_explains_full_reason_without_claiming_it_is_fine() {
    let mut app = test_app();
    app.screen = SC_REPAIR;
    app.repair = vec![Check {
        label: "Camera prerequisite".into(),
        sev: Sev::Fail,
        detail: format!(
            "{} DIAGNOSTIC_TAIL_READABLE",
            "Long diagnostic explanation. ".repeat(8)
        ),
        fix: Fix::None,
    }];
    let text = draw_text(&app);
    assert!(text.contains("DIAGNOSTIC_TAIL_READABLE"), "{text}");
    // Joined, so a phrase the column wraps is still read whole.
    let column = joined(&diagnostics_panes(&app, 120, 50).1);
    assert!(
        column.contains("No automatic repair for this check"),
        "{column}"
    );
    assert!(
        !column.to_lowercase().contains("no action needed"),
        "{column}"
    );
}

#[test]
fn failed_fingerprint_observation_preserves_unknown_and_known_reader_state() {
    let mut app = test_app();
    app.screen = SC_FINGERPRINT;
    app.fp_known = false;
    app.fp_present = true;
    app.probes_landed = true;
    app.recompute_checks();
    assert!(
        app.fp_present,
        "an unavailable observation cannot hide the reader screen"
    );
    assert!(!app.fp_known);
    assert!(draw_text(&app).contains("unknown"));
    app.probes.fp_present = Some(true);
    app.probes.fp.available = true;
    app.recompute_checks();
    assert!(app.fp_known && app.fp.available);
    app.probes = Probes::default();
    app.recompute_checks();
    assert!(
        app.fp_known && app.fp.available,
        "failure cannot erase a known reader"
    );
    app.probes.fp_present = Some(false);
    app.recompute_checks();
    assert!(app.fp_known && !app.fp.available && !app.fp_present);
}

#[test]
fn historical_pcr_drift_never_claims_current_wallet_failure() {
    let mut app = test_app();
    app.keyring_armed = Some(true);
    app.keyring_drift = Some(true);
    app.keyring_checked_at = Some(std::time::Instant::now() - Duration::from_secs(3600));
    app.run_checks();
    let index = app
        .repair
        .iter()
        .position(|c| c.label == "Keyring seal")
        .unwrap();
    let row = app.repair.remove(index);
    app.repair = vec![row];
    for screen in [SC_REPAIR, SC_KEYRING] {
        app.screen = screen;
        let text = if screen == SC_REPAIR {
            // The check's full diagnosis is what its row opens to.
            app.repair_expanded = true;
            joined(&diagnostics_panes(&app, 80, 40).0)
        } else {
            draw_text(&app)
        };
        assert!(text.contains("last explicit check"), "{text}");
        assert!(text.contains("3600s ago"), "{text}");
        assert!(!text.contains("won't auto-unlock"), "{text}");
        assert!(!text.contains("re-arm to rebind"), "{text}");
    }
}

#[test]
fn repair_surfaces_keyring_drift_with_the_reseal_fix() {
    // A TUI-only user never runs `doctor`; PCR drift must show on Repair
    // and point at the reseal action (the newly-added parity fix).
    let _guard = dead_socket();
    let mut app = test_app();
    app.keyring_drift = None;
    app.run_checks();
    assert!(
        !app.repair.iter().any(|c| c.label == "Keyring seal"),
        "no drift, no row"
    );
    app.keyring_drift = Some(true);
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "Keyring seal")
        .expect("drift must surface on Repair");
    assert!(row.sev == Sev::Warn);
    assert!(matches!(row.fix, Fix::Goto(GotoFix::KeyringReseal)));
    app.keyring_armed = Some(true);
    let index = app
        .repair
        .iter()
        .position(|c| c.label == "Keyring seal")
        .unwrap();
    app.apply_fix(index);
    assert!(
        matches!(&app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::MoreAction(invocation)))) if invocation.args("bob") == ["reseal", "--user", "bob"])
    );
    // The fix opens the wallet page, which starts a keyring check.
    drain_loads(&mut app);
}

// ---- an unanswered question renders as unknown, never as a negative ----
// The machine-API contract (docs/reference/MACHINE-API.md): a failed read
// "established nothing", and a consumer must not render it as disabled.
// These pin the TUI surfaces that used to claim "none"/"no"/"plaintext"
// while the daemon had never answered.

#[test]
fn an_unanswered_profile_list_renders_unknown_not_none() {
    // Daemon down before the first ListProfiles landed: every surface
    // that said "none" here invited a re-enroll over an enrollment that
    // exists (reproduced on three machines).
    let mut app = test_app();
    assert!(!app.profiles_loaded && app.profiles_load.is_none());

    // Profiles tab: no absence claim, no [e] invitation.
    app.screen = SC_PROFILES;
    let text = draw_text(&app);
    assert!(!text.contains("No face profiles yet"), "{text}");
    assert!(!text.contains("Press [e] to enroll"), "{text}");
    assert!(text.contains("Profile list not read yet"), "{text}");

    // Repair: the Enrollment verdict is unknown, not "no face enrolled".
    app.run_checks();
    let enroll = app
        .repair
        .iter()
        .find(|c| c.label == "Enrollment")
        .expect("an Enrollment row");
    assert!(enroll.detail.contains("unknown"), "{}", enroll.detail);
    assert!(
        !enroll.detail.contains("no face enrolled"),
        "{}",
        enroll.detail
    );

    // Overview: the three unanswered tiles carry the unknown badge.
    app.screen = SC_WELCOME;
    app.visible = (0..SCREENS.len()).collect();
    let mut term = Terminal::new(TestBackend::new(120, 50)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    let buf = term.backend().buffer();
    let hub_rows = app.hub_rows();
    let targets = app.click_targets.borrow().clone();
    for title in ["Faces", "Password Wallet", "Recovery"] {
        let idx = hub_rows
            .iter()
            .position(|(lbl, _, _)| *lbl == title)
            .unwrap_or_else(|| panic!("missing hub row {title}"));
        let tile_rect = targets
            .iter()
            .find_map(|(r, c)| matches!(c, Click::Hub(i) if *i == idx).then_some(*r))
            .unwrap_or_else(|| panic!("missing tile rect for {title}"));
        let tile_text: String = (tile_rect.y..tile_rect.bottom())
            .map(|y| {
                (tile_rect.x..tile_rect.right())
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            tile_text.contains(title) && tile_text.contains("◐ unknown"),
            "{title} tile must carry ◐ unknown:\n{tile_text}"
        );
    }
}

/// The store is encrypted and its key is gone, which is what a lost
/// template key looks like from the panel. Rendering that as "encrypted"
/// hides that the enrollment can no longer be opened by anything.
#[test]
fn recovery_screen_names_an_encrypted_store_whose_key_is_gone() {
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: false,
        recovery_set: false,
        tpm_present: true,
    });
    let text = draw_text(&app);
    assert!(
        text.contains("TEMPLATE KEY MISSING"),
        "an orphaned store must be named, not shown as healthy: {text}"
    );
    assert!(
        !text.contains("● encrypted"),
        "it must not read as a clean encrypted state: {text}"
    );
}

#[test]
fn recovery_screen_renders_unknown_when_never_answered() {
    // recovery = None used to default-render "plaintext at rest" and
    // "No TPM on this host", both false on the machines that hit it, and
    // one Tab away from the Keyring tab saying "TPM ● present".
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    assert!(app.recovery.is_none());
    let text = draw_text(&app);
    assert!(!text.contains("plaintext at rest"), "{text}");
    assert!(!text.contains("No TPM on this host"), "{text}");
    assert!(!text.contains("○ not set"), "{text}");
    assert!(text.contains("◐ unknown (daemon not answering)"), "{text}");
    assert!(
        text.contains("[r] refresh") && text.contains("[6] open Diagnostics"),
        "{text}"
    );
}

#[test]
fn the_ort_fallback_probe_covers_packaged_installs_and_never_hard_fails() {
    // The packages bundle onnxruntime outside the system lib dirs and set
    // ORT_DYLIB_PATH only inside the daemon's unit drop-in, so the probe
    // must scan the PACKAGED_ORTS locations (irlume-vision/src/lib.rs)
    // itself or it false-fails on every packaged install.
    for packaged in [
        "/usr/share/irlume/onnxruntime/lib/libonnxruntime.so",
        "/opt/irlume/onnxruntime/lib/libonnxruntime.so",
    ] {
        assert!(
            ort_fallback_paths().any(|candidate| candidate == packaged),
            "fallback probe misses the packaged path {packaged}"
        );
    }
    // With the daemon down the probe is a guess about an env it cannot
    // see; a Fail sent users to install packages they already have.
    let miss = ort_fallback_check(false);
    assert!(miss.sev == Sev::Warn, "a guess must not be a hard failure");
    assert!(miss.detail.contains("local probe"), "{}", miss.detail);
    let hit = ort_fallback_check(true);
    assert!(hit.sev == Sev::Ok);
}

/// The four TFLite states, driven through the injected `exists` so no
/// test depends on what this machine has installed. The one that differs
/// from ONNX: a broken override is an operator error THIS environment can
/// see, so it is a Fail, not the not-seen Warn.
#[test]
fn tflite_fallback_check_distinguishes_override_packaged_and_absent() {
    let ok_override = tflite_fallback_check(Some("/opt/x/libtensorflowlite_c.so"), |_| true);
    assert!(ok_override.sev == Sev::Ok, "{}", ok_override.detail);
    assert!(
        ok_override.detail.contains("/opt/x/"),
        "{}",
        ok_override.detail
    );

    let bad_override = tflite_fallback_check(Some("/opt/x/libtensorflowlite_c.so"), |_| false);
    assert!(
        bad_override.sev == Sev::Fail,
        "a set-but-missing override is not a guess: {}",
        bad_override.detail
    );
    assert!(
        bad_override.detail.contains("does not exist"),
        "{}",
        bad_override.detail
    );

    let packaged = tflite_fallback_check(None, |p| {
        p == std::path::Path::new("/usr/share/irlume/tflite/libtensorflowlite_c.so")
    });
    assert!(packaged.sev == Sev::Ok, "{}", packaged.detail);
    assert!(
        packaged.detail.contains("/usr/share/irlume/tflite"),
        "{}",
        packaged.detail
    );

    let absent = tflite_fallback_check(None, |_| false);
    assert!(
        absent.sev == Sev::Warn,
        "nothing seen is a guess about the daemon's env, same as ONNX: {}",
        absent.detail
    );
    assert!(absent.detail.contains("local probe"), "{}", absent.detail);
    assert!(
        matches!(&absent.fix, Fix::Manual(m) if m.contains("IRLUME_TFLITE_LIB")),
        "the fix must name both remedies"
    );
}

#[test]
fn repair_reports_the_daemons_seal_tier_not_the_weakest_rung() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_REPAIR;
    // Down: the tier is unknown; "literal PCR-7" told a Tier-2 pcrlock
    // user their seal sat on the weakest rung, contradicting the Keyring
    // tab one Tab away.
    let text = draw_text(&app);
    assert!(!text.contains("literal PCR-7"), "{text}");
    assert!(
        row_with(&text, "PCR policy").contains("unknown (observation unavailable)"),
        "{text}"
    );
    // The daemon's KeyringInfo names the rung: Diagnostics shows it
    // verbatim (the Wallet page names only the tier).
    app.daemon_up = true;
    app.keyring_armed = Some(true);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    let text = draw_text(&app);
    assert!(
        row_with(&text, "PCR policy").contains("pcrlock NV 0x1a2b (Tier 2)"),
        "{text}"
    );
    // Up, but the wallet state went unobserved: unknown, not "not armed",
    // which would invite an arm nothing showed was missing.
    app.keyring_armed = None;
    app.keyring_policy = None;
    let text = draw_text(&app);
    let row = row_with(&text, "PCR policy");
    assert!(
        row.contains("unknown (wallet state not observed)"),
        "{text}"
    );
    assert!(!row.contains("not armed"), "{text}");
    app.keyring_armed = Some(false);
    let text = draw_text(&app);
    assert!(
        row_with(&text, "PCR policy").contains("not armed; tier decided at arm time"),
        "{text}"
    );
}

#[test]
fn the_daemon_row_names_the_socket_actually_probed() {
    // IRLUME_SOCKET redirects every request the TUI makes; the row
    // hardcoded /run/irlume.sock, a path nobody probed.
    let _guard = dead_socket();
    let mut app = test_app();
    app.run_checks();
    let d = app
        .repair
        .iter()
        .find(|c| c.label == "Daemon (irlumed)")
        .expect("a Daemon row");
    assert!(
        d.detail.contains("/nonexistent/irlume-test.sock"),
        "{}",
        d.detail
    );
}

#[test]
fn camera_profiles_row_stays_ok_on_future_schema_info_and_warns_on_malformed() {
    use irlume_camera::profiles::{CameraProfilesSummary, IgnoredProfileSummary};

    let mut app = test_app();
    let future_only = CameraProfilesSummary {
        v1_count: 0,
        v2_count: 0,
        v3_count: 1,
        ignored: vec![IgnoredProfileSummary {
            file_name: "1234-5678.toml".into(),
            reason: "unsupported schema_version 4 (loader supports 1, 2, or 3)".into(),
            future_schema: true,
        }],
        load_error: None,
        profile_rgb_format_enabled: true,
        selected_schema_version: None,
        selected_rgb: None,
        profile_rgb_blc_enabled: true,
        selected_rgb_blc: None,
    };
    app.probes.camera_profiles = Some(crate::doctor::format_camera_profiles_summary(&future_only));
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "Camera profiles")
        .expect("Camera profiles row for future-schema Info");
    assert_eq!(row.sev, Sev::Ok, "future schema_version must stay Sev::Ok");
    assert!(matches!(row.fix, Fix::None), "Info row must offer Fix::None");
    assert!(
        row.detail.contains("1234-5678.toml") && row.detail.contains("1 v3"),
        "{}",
        row.detail
    );

    let malformed = CameraProfilesSummary {
        ignored: vec![IgnoredProfileSummary {
            file_name: "bad.toml".into(),
            reason: "unknown field `bogus`".into(),
            future_schema: false,
        }],
        ..future_only
    };
    app.probes.camera_profiles = Some(crate::doctor::format_camera_profiles_summary(&malformed));
    app.run_checks();
    let row = app
        .repair
        .iter()
        .find(|c| c.label == "Camera profiles")
        .expect("Camera profiles row for malformed Warn");
    assert_eq!(row.sev, Sev::Warn, "malformed profile must switch to Sev::Warn");
    assert!(
        matches!(&row.fix, Fix::Manual(msg) if msg.contains("/usr/share/irlume/cameras.d") && msg.contains("irlume doctor")),
        "malformed profile must carry manual remediation"
    );
    assert!(row.detail.contains("bad.toml"), "{}", row.detail);
}

#[test]
fn pr4_login_and_apps_preserves_full_badge_or_drops_clipped_target() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.probes_landed = true;
    app.pam_cache.rows = vec![
        ("sddm-autologin-greeter-very-long-service-name".into(), true, false),
        ("sudo".into(), true, true),
    ];
    app.recompute_visible();
    app.enter_screen(SC_PAM);

    // 122x40 across 35%, default, and 70% splits: full "[ ○ not wired ]" badge survives cleanly.
    for split in [Some(35), None, Some(70)] {
        app.split_ratio_pct = split;
        let text = draw_text_at(&app, 122, 40);
        assert!(
            text.contains("[ ○ not wired ]"),
            "Login & Apps at 122x40 split={split:?} must reserve full '[ ○ not wired ]' badge:\n{text}"
        );
        assert!(
            !text.contains("[ ○ not wi…"),
            "Login & Apps must never render truncated '[ ○ not wi…':\n{text}"
        );
    }

    // Ultra-narrow viewport (28 cols) where the badge itself cannot fit drops the inline toggle target.
    app.split_ratio_pct = None;
    let tiny = draw_text_at(&app, 28, 24);
    assert!(
        !tiny.contains("[ ○ not wi…"),
        "ultra-narrow Login & Apps must not render a truncated badge:\n{tiny}"
    );
    let badge_targets = app
        .click_targets
        .borrow()
        .iter()
        .filter(|(r, c)| {
            matches!(c, Click::Key(KeyCode::Char('w'))) && r.y >= 4 && r.width < 15
        })
        .count();
    assert_eq!(
        badge_targets, 0,
        "clipped inline badge must not register an active click target"
    );
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_diagnostics_refresh_notice_never_shifts_rows_under_pointer() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.probes_landed = true;
    app.split_ratio_pct = Some(35);
    app.recompute_visible();
    app.enter_screen(SC_REPAIR);
    drain_loads(&mut app);
    wait_live_done(&mut app);
    app.probes_landed = true;
    app.repair = vec![
        check_row("Daemon (irlumed)", Sev::Fail, Fix::Root(RootFix::RestartDaemon)),
        check_row("Login wiring", Sev::Ok, Fix::None),
    ];

    let first_row_rect = |a: &App| -> Rect {
        let _ = draw_text_at(a, 120, 35);
        target_rect(a, |c| matches!(c, Click::Select(0)))
            .expect("first Diagnostics check row rect")
    };

    let before = first_row_rect(&app);
    let (_tx, rx) = mpsc::channel();
    app.probes_load = Some(rx);
    let during = first_row_rect(&app);
    app.probes_load = None;
    let after = first_row_rect(&app);

    assert_eq!(
        before, during,
        "refresh notice at 120x35 35% split must not shift first check row down"
    );
    assert_eq!(before, after);
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_diagnostics_fix_button_and_f6_match_selected_check_remedy() {
    let _guard = dead_socket();
    let mut app = live_test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.probes_landed = true;
    app.recompute_visible();
    app.enter_screen(SC_REPAIR);

    // 1. Empty check list: no Fix Selected button, no 'f' in screen_actions/Help,
    //    but pressing 'f' still gives explanatory fallback.
    app.repair.clear();
    let empty_frame = draw_text_at(&app, 90, 24);
    assert!(!empty_frame.contains("[f] Fix Selected"), "{empty_frame}");
    assert!(!app.screen_actions().iter().any(|(k, _)| *k == "f"));
    let before_log = app.activity.len();
    app.on_key(KeyCode::Char('f'));
    assert!(app.activity.len() > before_log);

    // 2. Passing Fix::None check: no Fix Selected button, no 'f' stop.
    app.repair = vec![
        check_row("Daemon", Sev::Ok, Fix::None),
        check_row("Manual item", Sev::Warn, Fix::Manual("run `irlume doctor`".into())),
        check_row("Broken item", Sev::Fail, Fix::Root(RootFix::RestartDaemon)),
    ];
    app.repair_sel = 0;
    let pass_frame = draw_text_at(&app, 90, 24);
    assert!(!pass_frame.contains("[f] Fix Selected"), "{pass_frame}");
    assert!(!app.screen_actions().iter().any(|(k, _)| *k == "f"));

    // 3. Fix::Manual check: button, screen_actions, and Help say "View instructions".
    app.repair_sel = 1;
    let manual_frame = draw_text_at(&app, 90, 36);
    assert!(
        manual_frame.contains("[f] View instructions"),
        "Manual fix must render [f] View instructions:\n{manual_frame}"
    );
    assert_eq!(app.screen_actions()[0], ("f", "View instructions"));
    assert!(app.help_body().contains("View instructions"));

    // 4. Actionable Fix::Root check: button, screen_actions, and Help say "Fix Selected".
    app.repair_sel = 2;
    let fix_frame = draw_text_at(&app, 90, 36);
    assert!(
        fix_frame.contains("[f] Fix Selected"),
        "Actionable fix must render [f] Fix Selected:\n{fix_frame}"
    );
    assert_eq!(app.screen_actions()[0], ("f", "Fix Selected Issue…"));
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

#[test]
fn pr4_overview_last_attempt_cause_untruncated_at_90_cols() {
    use irlume_common::{AttemptEntry, AttemptKind, AttemptRecord, AttemptResult, AttemptSurface};

    let _guard = dead_socket();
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
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alex", &["front"])];
    app.recompute_visible();
    app.enter_screen(SC_WELCOME);

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    for cause in attempts::ALL_CAUSES {
        let phrase = attempts::cause_phrase(Some(cause));
        app.attempts = Some(AttemptsReply::Loaded(Box::new(AttemptRecord {
            latest_authenticate: Some(AttemptEntry {
                at: now_unix.saturating_sub(120),
                seq: 1,
                kind: AttemptKind::Authenticate,
                surface: AttemptSurface::Elevation,
                result: AttemptResult::Refused,
                cause: Some(cause),
                elapsed_ms: 420,
                capture_ms: None,
                camera: None,
            }),
            ..AttemptRecord::default()
        })));
        for w in [89u16, 90u16, 91u16] {
            let frame = draw_text_at(&app, w, 24);
            let content_flat = frame
                .lines()
                .map(|line| {
                    line.split_once("││")
                        .map_or(line, |(_, right)| right)
                })
                .collect::<Vec<_>>()
                .join(" ")
                .replace(['│', '╭', '╮', '╰', '╯', '─'], " ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                content_flat.contains(phrase),
                "Overview at {w}x24 truncated cause {cause:?} ('{phrase}'):\n{frame}"
            );
            assert!(
                frame.contains("Test Recognition") || frame.contains("Connect Login"),
                "Overview at {w}x24 must keep primary CTA visible:\n{frame}"
            );
        }
    }
    drain_loads(&mut app);
    wait_live_done(&mut app);
}

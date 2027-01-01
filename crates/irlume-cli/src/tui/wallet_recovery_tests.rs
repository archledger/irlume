// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
// Included inside tui::tests. Password Wallet, Recovery passphrase flows, seal tiers, PAM, Fingerprint, and Setup Status.

#[test]
fn stale_password_forget_confirmation_still_runs_the_safe_cli() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.on_key(KeyCode::Char('f'));
    // The armed kind changes while the confirmation is open.
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::GnomeKeyringToken);
    app.on_key(KeyCode::Char('y'));
    assert!(app.confirm.is_none());
    assert!(app.op.is_none(), "must not send the cached raw delete");
    assert!(matches!(&app.suspend,
        Some(Suspend::MoreAction(invocation))
            if invocation.args("bob") == ["keyring", "forget", "--user", "bob"]));
}

/// The arm prompt names the one-way token arm before a password is typed,
/// and the modal shows it above the masked field.
#[test]
fn the_arm_prompt_names_the_one_way_token_arm_before_the_password() {
    let prompt = keyring_arm_prompt(false);
    assert!(
        prompt.starts_with("A GNOME keyring token arm cannot be undone in this release"),
        "{prompt}"
    );
    assert!(prompt.ends_with("Login password to seal (••):"), "{prompt}");
    assert_eq!(keyring_arm_prompt(true), "Login password to seal (••):");

    let mut app = test_app();
    app.input = Some((prompt, "hunter2".into(), Pending::KeyringPw(None)));
    let text = draw_text(&app);
    for word in ["GNOME", "undone", "disarm", "Login password to seal"] {
        assert!(
            text.contains(word),
            "the prompt modal lacks '{word}':\n{text}"
        );
    }
    assert!(text.contains("•••••••") && !text.contains("hunter2"));
}

#[test]
fn keyring_and_recovery_keys_open_masked_prompts_and_confirms() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    app.on_key(KeyCode::Char('a'));
    match &app.input {
        Some((_, _, p @ Pending::KeyringPw(None))) => {
            assert!(p.masked(), "a password prompt must render masked")
        }
        _ => panic!("expected the keyring password prompt"),
    }
    app.input = None;
    // Reseal delegates credential handling to the shared CLI only when armed.
    app.keyring_armed = Some(false);
    app.on_key(KeyCode::Char('b'));
    assert!(app.input.is_none() && app.confirm.is_none());
    app.keyring_armed = Some(true);
    app.on_key(KeyCode::Char('b'));
    assert!(
        matches!(&app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::MoreAction(invocation)))) if invocation.args("bob") == ["reseal", "--user", "bob"])
    );
    assert!(app.input.is_none(), "must not re-arm a token seal");
    app.on_key(KeyCode::Esc);
    for kind in [
        None,
        Some(irlume_common::KeyringSecretKind::GnomeKeyringToken),
        Some(irlume_common::KeyringSecretKind::LoginPassword),
        Some(irlume_common::KeyringSecretKind::KdeWalletKey),
    ] {
        app.keyring_kind = kind;
        app.on_key(KeyCode::Char('f'));
        assert!(
            matches!(&app.confirm, Some((_, _, ConfirmAct::Sus(Suspend::MoreAction(invocation)))) if invocation.args("bob") == ["keyring", "forget", "--user", "bob"])
        );
        assert!(
            app.op.is_none(),
            "no bare ForgetPassword or implicit force deletion"
        );
        app.on_key(KeyCode::Esc);
    }

    // The kind shown can differ from the envelope by the time of the
    // confirmation, so every kind goes through the CLI, where irlumed
    // decides on the envelope it holds.
    app.confirm = None;
    app.screen = SC_RECOVERY;
    app.on_key(KeyCode::Char('s'));
    assert!(matches!(app.input, Some((_, _, Pending::RecoveryPw(None)))));
    app.input = None;
    app.on_key(KeyCode::Char('t'));
    match &app.input {
        Some((_, _, p @ Pending::RecoveryRestorePw)) => assert!(p.masked()),
        _ => panic!("expected the recovery-restore prompt"),
    }
    app.input = None;
    app.on_key(KeyCode::Char('f'));
    assert!(matches!(
        app.confirm,
        Some((_, _, ConfirmAct::Daemon(Request::RecoveryForget { .. })))
    ));
}

#[test]
fn fingerprint_add_requires_a_reader() {
    let mut app = test_app();
    app.screen = SC_FINGERPRINT;
    app.on_key(KeyCode::Char('a'));
    assert!(app.suspend.is_none());
    let (_, msg) = app.activity.last().expect("the refusal is logged");
    assert!(msg.contains("no fingerprint reader"), "got: {msg}");
    app.fp.available = true;
    app.on_key(KeyCode::Char('a'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::FingerprintAdd)));
}

#[test]
fn login_wiring_keys_suspend_to_the_right_flows() {
    let mut app = test_app();
    app.screen = SC_PAM;
    app.on_key(KeyCode::Char('w'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::LoginEnable)));
    assert!(
        app.activity
            .iter()
            .any(|(_, m)| m.contains("login enable --apply")),
        "the exact sudo command must be announced"
    );
    app.suspend = None;
    app.on_key(KeyCode::Char('s'));
    assert!(matches!(app.suspend, Some(Suspend::LoginStatus)));
    // Overview offers the same last-mile wire.
    let mut app = test_app();
    app.screen = SC_WELCOME;
    app.on_key(KeyCode::Char('w'));
    confirm_suspended_action(&mut app);
    assert!(matches!(app.suspend, Some(Suspend::LoginEnable)));
}

#[test]
fn keyring_password_double_entry_gates_the_seal() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    // Empty first entry aborts.
    app.on_key(KeyCode::Char('a'));
    app.on_key(KeyCode::Enter);
    assert!(app.input.is_none());
    let err = app.error.take().expect("empty password must abort loudly");
    assert!(err.contains("empty password"), "got: {err}");
    // Mismatched confirmation aborts without sealing.
    app.on_key(KeyCode::Char('a'));
    for c in "pw1".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    match &app.input {
        Some((prompt, buf, Pending::KeyringPw(Some(first)))) => {
            assert!(prompt.contains("Confirm"), "got: {prompt}");
            assert!(buf.is_empty(), "the confirm entry starts blank");
            assert_eq!(&***first, "pw1");
        }
        _ => panic!("expected the confirm prompt with the stashed first entry"),
    }
    for c in "pw2".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    assert!(app.op.is_none(), "a mismatch must never reach SealPassword");
    let err = app.error.take().expect("the mismatch must abort loudly");
    assert!(err.contains("don't match"), "got: {err}");
    // Matching entries seal (async).
    app.on_key(KeyCode::Char('a'));
    for c in "pw".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    for c in "pw".chars() {
        app.on_key(KeyCode::Char(c));
    }
    app.on_key(KeyCode::Enter);
    assert_eq!(
        app.op.as_ref().map(|o| o.label.as_str()),
        Some(
            "Connect Password Wallet: seal its secret with the TPM and update the wallet if needed"
        )
    );
    wait_op_done(&mut app);
    assert!(app.error.is_some(), "a failed seal must surface");
}

/// On NixOS the Password Wallet refuses an account that would get a KDE
/// wallet key, as `keyring arm` does, and says why instead of sealing.
/// The fake irlumed reports nothing armed and would seal anything.
#[test]
fn keyring_arm_on_nixos_refuses_a_kde_wallet_key() {
    struct Restore(Vec<(&'static str, Option<std::ffi::OsString>)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            for (key, old) in self.0.drain(..) {
                match old {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
    let _sock = dead_socket();
    let dir = std::env::temp_dir().join(format!("irlume-tui-nixos-arm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let os_release = dir.join("os-release");
    std::fs::write(&os_release, "NAME=NixOS\nID=nixos\n").unwrap();
    let helper = dir.join("wallet-salt-helper");
    std::fs::write(&helper, "#!/bin/sh\nprintf '%056d' 0\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    // A fake irlumed: one line-JSON request per connection until `stop`
    // is set. It keeps this account's metadata and seal requests and,
    // like `accept_wanted`, refuses anything else unrecorded: a worker
    // another test left running can connect too.
    const USER: &str = "irlume-no-such-account";
    let sock = dir.join("irlumed.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<Request>::new()));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = {
        use std::io::{BufRead as _, Write as _};
        let (seen, stop) = (seen.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let Ok((mut socket, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut line = String::new();
                if std::io::BufReader::new(&socket)
                    .read_line(&mut line)
                    .is_err()
                {
                    continue;
                }
                let Ok(request) = serde_json::from_str::<Request>(&line) else {
                    continue;
                };
                let reply = match &request {
                    Request::KeyringMetadata { user } if user == USER => Response::KeyringInfo {
                        armed: false,
                        policy: None,
                        pcrs: Vec::new(),
                        drifted: None,
                        kind: None,
                    },
                    Request::SealPassword { user, .. } if user == USER => Response::PasswordSealed,
                    _ => {
                        let refusal = Response::Error("fake daemon: not this test's".into());
                        let _ = writeln!(socket, "{}", serde_json::to_string(&refusal).unwrap());
                        continue;
                    }
                };
                seen.lock().unwrap().push(request);
                let _ = writeln!(socket, "{}", serde_json::to_string(&reply).unwrap());
            }
        })
    };
    let _restore = Restore(
        ["IRLUME_OS_RELEASE", "IRLUME_KWALLET_INIT"]
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect(),
    );
    std::env::set_var("IRLUME_OS_RELEASE", &os_release);
    std::env::set_var("IRLUME_KWALLET_INIT", &helper);
    std::env::set_var("IRLUME_SOCKET", &sock);
    let mut app = test_app();
    app.user = USER.into();
    app.screen = SC_KEYRING;
    app.on_key(KeyCode::Char('a'));
    for _ in 0..2 {
        for c in "pw".chars() {
            app.on_key(KeyCode::Char(c));
        }
        app.on_key(KeyCode::Enter);
    }
    wait_op_done(&mut app);
    wait_live_done(&mut app);
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|r| matches!(r, Request::KeyringMetadata { .. })),
        "{seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|r| matches!(r, Request::SealPassword { .. })),
        "sealed anyway: {seen:?}"
    );
    let err = app.error.take().expect("the refusal must surface");
    assert!(
        err.contains("would get a KDE wallet key") && err.contains("docs/user/NIXOS.md"),
        "got: {err}"
    );
}

#[test]
fn recovery_passphrase_flows_mirror_the_keyring_gates() {
    let _sock = dead_socket();
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    // Twelve characters: the recovery passphrase floor.
    let phrase = "twelve chars";
    let type_phrase = |app: &mut App| {
        for c in phrase.chars() {
            app.on_key(KeyCode::Char(c));
        }
    };
    // Set: double entry, mismatch aborts.
    app.on_key(KeyCode::Char('s'));
    type_phrase(&mut app);
    app.on_key(KeyCode::Enter);
    assert!(matches!(
        app.input,
        Some((_, _, Pending::RecoveryPw(Some(_))))
    ));
    app.on_key(KeyCode::Char('b'));
    app.on_key(KeyCode::Enter);
    assert!(app.op.is_none());
    let err = app.error.take().expect("mismatch aborts");
    assert!(err.contains("don't match"), "got: {err}");
    // Set: matching entries fire RecoverySetup.
    app.on_key(KeyCode::Char('s'));
    type_phrase(&mut app);
    app.on_key(KeyCode::Enter);
    type_phrase(&mut app);
    app.on_key(KeyCode::Enter);
    assert_eq!(
        app.op.as_ref().map(|o| o.label.as_str()),
        Some("RecoverySetup")
    );
    wait_op_done(&mut app);
    app.error = None;
    // wait_op_done pumps poll(), which re-derives hardware capabilities
    // from the real /dev nodes; on a camera-less host (CI) the visible
    // screen set shrinks and the current screen gets clamped away from
    // Recovery. Pin it back so the restore keys land where a user on a
    // stable machine would be.
    app.screen = SC_RECOVERY;
    // Restore: empty aborts, non-empty fires RecoveryRestore.
    app.on_key(KeyCode::Char('t'));
    app.on_key(KeyCode::Enter);
    assert!(app.op.is_none());
    let err = app.error.take().expect("empty restore passphrase aborts");
    assert!(err.contains("empty passphrase"), "got: {err}");
    app.on_key(KeyCode::Char('t'));
    app.on_key(KeyCode::Char('x'));
    app.on_key(KeyCode::Enter);
    assert_eq!(
        app.op.as_ref().map(|o| o.label.as_str()),
        Some("RecoveryRestore")
    );
    wait_op_done(&mut app);
}

/// The recovery entry applies the CLI's floor, in the CLI's words, before
/// the confirmation: fewer than 12 characters (counted as characters, not
/// bytes) never reach the daemon, and 12 go through unchanged.
#[test]
fn recovery_setup_refuses_a_short_passphrase_before_sending() {
    use std::io::BufRead;
    let _guard = dead_socket();
    let path = std::env::temp_dir().join(format!(
        "irlume-tui-recovery-floor-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::env::set_var("IRLUME_SOCKET", &path);
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    let type_text = |app: &mut App, text: &str| {
        for c in text.chars() {
            app.on_key(KeyCode::Char(c));
        }
    };
    // Eleven characters each; the second is 22 bytes.
    for short in ["elevenchars", "ééééééééééé"] {
        app.on_key(KeyCode::Char('s'));
        type_text(&mut app, short);
        app.on_key(KeyCode::Enter);
        assert!(
            app.input.is_none(),
            "{short:?} must not ask for confirmation"
        );
        assert!(app.op.is_none(), "{short:?} must not start a request");
        let err = app.error.take().expect("a short passphrase is refused");
        assert_eq!(
            err,
            "passphrase too short (minimum 12 characters); aborted (nothing set)"
        );
    }
    // Nothing reached the fake daemon. A worker another test left running
    // may still connect, so only a RecoverySetup counts.
    let deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut line = String::new();
                let _ = std::io::BufReader::new(stream).read_line(&mut line);
                assert!(
                    !matches!(
                        serde_json::from_str::<Request>(&line),
                        Ok(Request::RecoverySetup { .. })
                    ),
                    "a short recovery passphrase reached the daemon"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("fake daemon accept failed: {error}"),
        }
    }
    drop(listener);
    // Twelve characters are sent as typed.
    let server = serve_one(
        &path,
        |request| matches!(request, Request::RecoverySetup { .. }),
        Response::Ok("recovery passphrase set".into()),
        Duration::ZERO,
    );
    let twelve = "twelve chars";
    app.on_key(KeyCode::Char('s'));
    type_text(&mut app, twelve);
    app.on_key(KeyCode::Enter);
    type_text(&mut app, twelve);
    app.on_key(KeyCode::Enter);
    assert_eq!(
        app.op.as_ref().map(|o| o.label.as_str()),
        Some("RecoverySetup")
    );
    wait_op_done(&mut app);
    wait_live_done(&mut app);
    match server.join().unwrap() {
        Request::RecoverySetup { passphrase, .. } => {
            assert_eq!(passphrase.expose(), twelve.as_bytes());
        }
        other => panic!("expected RecoverySetup, got {other:?}"),
    }
}

#[test]
fn the_pam_screen_renders_cached_state_and_the_handoff_warning() {
    let mut app = test_app();
    app.screen = SC_PAM;
    app.pam_cache = PamCache {
        rows: vec![("plasmalogin".into(), true, true)],
        row_modes: Vec::new(),
        row_read_states: Vec::new(),
        selinux_present: false,
        selinux: None,
        apparmor_enabled: false,
        apparmor_profiled: false,
        apparmor_profile: observations::AppArmorProfilePresence::Absent,
        handoffs: vec![crate::pamwire::HandoffWarning {
            service: "/etc/pam.d/plasmalogin",
            auth_only: None,
        }],
    };
    let text = draw_text(&app);
    assert!(text.contains("● wired"), "{text}");
    // The #200 advisory: wired ✓ rows alone would hide the one failure
    // the user actually sees (the wallet prompting after a face login).
    assert!(
        text.contains("nothing reads the released password"),
        "{text}"
    );
}

#[test]
fn the_fingerprint_screen_shows_coverage_only_when_something_reaches() {
    let mut app = test_app();
    app.screen = SC_FINGERPRINT;
    app.fp.available = true;
    app.fp_coverage = vec![
        (
            "gdm-fingerprint",
            "login screen (GNOME, fingerprint service)",
            true,
        ),
        ("sudo", "sudo", false),
    ];
    let text = draw_text(&app);
    assert!(text.contains("Where a finger can answer"), "{text}");
    assert!(text.contains("login screen (GNOME"), "{text}");
    // All-✗ coverage is noise, not information: the block stays hidden,
    // matching `fingerprint status` gating the table on a wired line.
    app.fp_coverage = vec![("sudo", "sudo", false)];
    let text = draw_text(&app);
    assert!(!text.contains("Where a finger can answer"), "{text}");
}

#[test]
fn keyring_screen_states_render_distinctly() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    // Daemon unreachable: unknown, never a fake "not armed".
    let text = draw_text(&app);
    assert!(text.contains("◐ unknown (daemon not answering)"));
    // Not armed on a fingerprint box: names the fingerprint trigger.
    app.keyring_armed = Some(false);
    app.fp_present = true;
    let text = draw_text(&app);
    assert!(text.contains("○ not armed"));
    assert!(text.contains("fingerprint login won't open your wallet yet"));
    assert!(text.contains("At a fingerprint login"));
    // Armed on IR hardware with PCR drift and a Tier-2 policy.
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.fp_present = false;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_drift = Some(true);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.keyring_checked_at = Some(std::time::Instant::now());
    let text = draw_text(&app);
    assert!(text.contains("● armed"));
    assert!(text.contains("drifted since sealing"));
    assert!(row_with(&text, "binding").contains("Tier 2 · pcrlock"));
    assert!(!text.contains("0x1a2b"));
    assert!(
        text.contains("[p] Refresh pcrlock")
            && text.contains("refreshing the pcrlock")
            && !text.contains("press ["),
        "Tier 2 offers the [p] pcrlock-refresh action, not the re-arm warning"
    );
    assert!(text.contains("At a face login"));
    // Missing policy is unavailable, never an invented PCR-7 binding.
    app.keyring_policy = None;
    assert!(draw_text(&app).contains("policy unavailable (older irlumed or unreadable envelope)"));
    // An unrecognized policy keeps its reseal advice; its text is in F4.
    app.keyring_policy = Some("PCR-7 (Secure Boot state)".into());
    app.keyring_drift = None;
    let text = draw_text(&app);
    assert!(row_with(&text, "binding").contains("tier not recognized"));
    assert!(text.contains("firmware/dbx update"));
}

/// ADR-0030 §2: the Wallet's action labels are short, so its prose
/// keeps what they used to say: what resealing does on every tier,
/// and that re-arming seals a changed login password. It names no key.
#[test]
fn wallet_prose_keeps_what_the_short_action_labels_dropped() {
    use irlume_common::KeyringSecretKind as K;
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.keyring_armed = Some(true);
    for policy in ["pcrlock NV 0x1a2b (Tier 2)", "literal PolicyPCR (Tier 3)"] {
        app.keyring_policy = Some(policy.into());
        for kind in [K::LoginPassword, K::KdeWalletKey, K::GnomeKeyringToken] {
            app.keyring_kind = Some(kind);
            for (width, height) in [(80, 60), (120, 60)] {
                let text = draw_text_at(&app, width, height);
                assert!(text.contains("esealing re-binds"), "{text}");
                assert_eq!(
                    text.contains("Re-arm after a login password change"),
                    kind == K::LoginPassword,
                    "{text}"
                );
                assert!(!text.contains("press "), "{text}");
            }
        }
    }
    // Nothing sealed: nothing to reseal or re-arm.
    app.keyring_armed = Some(false);
    app.keyring_policy = None;
    app.keyring_kind = None;
    let text = draw_text(&app);
    assert!(!text.contains("esealing re-binds"), "{text}");
    assert!(!text.contains("Re-arm after"), "{text}");
}

/// A vendor update waiting to reach irlume's copy of a PAM file is not a
/// lost wiring: it gets its own warning row with the reconcile fix, and
/// the lost-wiring failure, when both hold, is the one shown.
#[test]
fn a_pending_vendor_refresh_is_a_warning_not_a_lost_wiring() {
    let mut app = test_app();
    let row = |app: &App, label: &str| {
        app.repair
            .iter()
            .find(|c| c.label == label)
            .map(|c| (c.sev == Sev::Warn, c.sev == Sev::Fail))
    };
    app.probes = Probes {
        override_refresh_due: true,
        ..Probes::default()
    };
    app.probes_landed = true;
    app.recompute_checks();
    assert_eq!(row(&app, "Vendor PAM update"), Some((true, false)));
    assert_eq!(row(&app, "Login connection"), None);
    app.probes.reconcile_needed = true;
    app.recompute_checks();
    assert_eq!(row(&app, "Login connection"), Some((false, true)));
    assert_eq!(row(&app, "Vendor PAM update"), None);
}

/// A token armed before this build knew the Fedora 45 notice still
/// gets it, on the wallet page and in Diagnostics, and only a token does.
#[test]
fn an_existing_token_arm_shows_the_upgrade_notice() {
    use irlume_common::KeyringSecretKind as K;
    let fedora_44 = crate::upgrade_notice::TOKEN_UPGRADE_NOTICES
        .iter()
        .find(|notice| notice.release == "Fedora 44")
        .expect("Fedora 44 is listed");
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.keyring_armed = Some(true);
    // The wallet page shows on a box with a TPM and a way to log in.
    app.probes = Probes {
        tpm_present: true,
        fp_present: Some(true),
        token_upgrade_notice: Some(fedora_44),
        ..Probes::default()
    };
    app.probes_landed = true;
    let upgrade_row = |app: &App| app.repair.iter().any(|c| c.label == "Keyring upgrade");
    for kind in [None, Some(K::LoginPassword), Some(K::KdeWalletKey)] {
        app.keyring_kind = kind;
        app.recompute_checks();
        assert!(!upgrade_row(&app), "{kind:?}");
        assert!(!draw_text_at(&app, 120, 60).contains("⚠ On Fedora 45"));
    }
    app.keyring_kind = Some(K::GnomeKeyringToken);
    app.recompute_checks();
    assert!(upgrade_row(&app));
    // The line's start, which wrapping cannot split.
    let text = draw_text_at(&app, 120, 60);
    assert!(text.contains("⚠ On Fedora 45"), "{text}");
    // Nothing listed for this release, or nothing armed: no notice.
    app.probes.token_upgrade_notice = None;
    app.recompute_checks();
    assert!(!upgrade_row(&app));
    app.probes.token_upgrade_notice = Some(fedora_44);
    app.keyring_armed = Some(false);
    app.recompute_checks();
    assert!(!upgrade_row(&app));
    assert!(!draw_text_at(&app, 120, 60).contains("⚠ On Fedora 45"));
}

#[test]
fn recovery_screen_states_render_distinctly() {
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    // No TPM: plaintext + the recovery-N/A line.
    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: false,
    });
    let text = draw_text(&app);
    assert!(text.contains("○ plaintext at rest"));
    assert!(text.contains("No TPM on this host"));
    // Encrypted without a backstop: the warning line.
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: false,
        tpm_present: true,
    });
    let text = draw_text(&app);
    assert!(text.contains("● encrypted"));
    assert!(text.contains("No backstop"));
    assert!(text.contains("[s] Set Passphrase"));
    // Fully set: both badges green, no warning.
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    let text = draw_text(&app);
    assert!(text.contains("● set"));
    assert!(!text.contains("No backstop"));
}

#[test]
fn fingerprint_screen_renders_reader_and_enrolled_fingers() {
    let mut app = test_app();
    app.screen = SC_FINGERPRINT;
    app.fp = FpInfo {
        available: false,
        device: None,
        enrolled: Vec::new(),
        method: "face".into(),
    };
    let text = draw_text(&app);
    assert!(text.contains("✕ none detected"));
    assert!(text.contains("No usable reader"));
    app.fp = FpInfo {
        available: true,
        device: Some("Goodix Reader".into()),
        enrolled: vec!["right-index-finger".into()],
        method: "typed-method-x".into(),
    };
    let text = draw_text(&app);
    assert!(text.contains("● Goodix Reader"));
    assert!(text.contains("1 (right-index-finger)"));
    assert!(text.contains("[a] enroll a finger"));
    assert!(
        text.contains("typed-method-x"),
        "the active method value is shown"
    );
}

/// The recognition test's result lives on Faces as a line under the
/// list (ADR-0030 §2): its words and when, never a selectable row.
#[test]
fn faces_shows_the_last_recognition_test_under_the_list() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = vec![profile("Alice", &["scan-a"])];
    app.clock_override = Some(Instant::now());
    app.wall_override = Some(1_790_164_800);
    let rows = app.rows().len();
    assert!(!draw_text(&app).contains("Last recognition test"));
    app.identify_result = Some(map_identify(Response::Identified {
        user: Some("testuser".into()),
        profile: Some("Alice".into()),
        score: 0.912,
        live: true,
        reason: String::new(),
        cause: None,
    }));
    app.identify_checked_at = Some(app.now());
    let text = draw_text(&app);
    assert!(
        row_with(&text, "Last recognition test").contains("recognized: Alice · just now"),
        "{text}"
    );
    assert_eq!(app.rows().len(), rows, "the result line is not a row");
    app.identify_result = Some(map_identify(Response::Identified {
        user: None,
        profile: None,
        score: 0.2,
        live: true,
        reason: "score 0.200 below threshold 0.500".into(),
        cause: Some(irlume_common::OutcomeCause::BelowThreshold),
    }));
    app.identify_checked_at = Some(app.now() - Duration::from_secs(150));
    let text = draw_text(&app);
    let line = row_with(&text, "Last recognition test");
    assert!(
        line.contains("refused: not recognized as an enrolled face · 3 min ago"),
        "{line}"
    );
    for word in attempts::FORBIDDEN_WORDS {
        assert!(!text.to_lowercase().contains(word), "{word}: {text}");
    }
}

/// At 80 columns, with more rows than the pane holds, the recognition
/// result stays on screen under the list and wraps rather than losing
/// its end: the fix for an older daemon and the time both show, and
/// the label is not repeated by the text.
#[test]
fn the_recognition_result_is_whole_under_a_full_faces_list_at_80_columns() {
    let mut app = test_app();
    app.screen = SC_PROFILES;
    app.profiles_loaded = true;
    app.profiles = ["A", "B", "C"]
        .into_iter()
        .map(|name| profile(name, &["s1", "s2", "s3", "s4", "s5"]))
        .collect();
    app.faces_expanded = ["A", "B", "C"].into_iter().map(String::from).collect();
    app.clock_override = Some(Instant::now());
    app.wall_override = Some(1_790_164_800);
    app.identify_result = Some(map_identify(Response::Error("bad request".into())));
    app.identify_checked_at = Some(app.now());
    for sel in [0, app.rows().len() - 1] {
        app.sel = sel;
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let text = rendered(&term);
        assert!(
            !text.contains("One profile per person"),
            "the list is full: {text}"
        );
        let start = text
            .lines()
            .position(|line| line.contains("Last recognition test: needs a newer irlumed;"))
            .unwrap_or_else(|| panic!("the result is on screen:\n{text}"));
        let result = text
            .lines()
            .skip(start)
            .take(3)
            .flat_map(str::split_whitespace)
            .filter(|word| *word != "│")
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            result.contains(
                "Last recognition test: needs a newer irlumed; restart it after the upgrade · just now"
            ),
            "{text}"
        );
        let body_lines: String = text
            .lines()
            .take(text.lines().count().saturating_sub(3))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !body_lines.contains("…"),
            "nothing in the pane is cut: {text}"
        );
    }
}

#[test]
fn cameras_screen_renders_pairs_and_the_no_pair_fallbacks() {
    let mut app = test_app();
    app.screen = SC_CAMERAS;
    // Not asked yet: the screen must NOT claim there are no cameras,
    // because an unanswered listing is not an observation (#187).
    let text = draw_text(&app);
    assert!(!text.contains("no camera found"), "{text}");
    assert!(
        text.contains("Current camera inventory unavailable"),
        "{text}"
    );
    // The ACTIVE line has the same rule: with health unanswered it used
    // to default the paths to "" and assert "no camera hardware" from
    // Path::new("").exists(), contradicting the list line above it.
    assert!(!text.contains("no camera hardware"), "{text}");
    assert!(text.contains("unknown (observation unavailable"), "{text}");
    // The daemon answered but named no devices; scope absence to its report.
    app.health = Some(HealthInfo {
        tier: "none".into(),
        rgb_dev: None,
        ir_dev: None,
        adapter: false,
        mesh: false,
        rgb_pad: None,
        ir_pad: None,
        version: env!("CARGO_PKG_VERSION").into(),
        apparmor: None,
        split_trust: Some(false),
        model_cache: None,
        debug_logging_active: Some(false),
    });
    let text = draw_text(&app);
    assert!(text.contains("no camera reported by daemon"), "{text}");
    app.health = None;
    // An observed empty UVC snapshot scopes absence to this backend.
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.candidates.clear();
    app.apply_live_snapshot(snapshot, app.now());
    assert_eq!(app.screen, SC_CAMERAS, "inventory changes stay on Cameras");
    let text = draw_text(&app);
    assert!(text.contains("No UVC candidates"), "{text}");
    // Newly attached endpoints are visible before roles are inspected.
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.revision = 2;
    snapshot.cameras.candidates[0].endpoint_paths = vec!["/dev/video9".into()];
    app.apply_live_snapshot(snapshot, app.now());
    assert_eq!(app.screen, SC_CAMERAS, "inventory changes stay on Cameras");
    let text = draw_text(&app);
    assert!(text.contains("video9"));
    assert!(text.contains("Attached; inspect roles"));
    assert!(!text.contains("no IR node"));
    let mut snapshot = live_test_snapshot();
    snapshot.cameras.revision = 3;
    snapshot.cameras.candidates[0].endpoint_paths =
        vec!["/dev/video0".into(), "/dev/video2".into()];
    app.apply_live_snapshot(snapshot, app.now());
    assert_eq!(app.screen, SC_CAMERAS, "inventory changes stay on Cameras");
    let now = app.now();
    app.freshness
        .observation_mut(Source::Cameras)
        .record(true, now);
    // A real Hello pair renders its nodes, kind, and USB id.
    app.pairs = vec![irlume_common::CameraPairInfo {
        rgb: "/dev/video0".into(),
        ir: "/dev/video2".into(),
        id: Some("abcd:1234".into()),
        fixed: true,
        privacy: false,
        name: None,
        identity: None,
        serial_present: false,
        port_chain: None,
        descriptor_token: None,
        handle: None,
    }];
    let text = draw_text(&app);
    // No name from the daemon: the node pair is the row's name; the USB
    // id belongs to the details panel (ADR-0029).
    assert!(text.contains("video0+video2"));
    assert!(text.contains("built-in"));
    assert!(!text.contains("[abcd:1234]"), "{text}");
    assert!(text.contains("IR emitter (850nm)"));
    assert!(text.contains("[s]"), "the emitter setup key is advertised");
    app.on_key(KeyCode::Enter);
    let text = draw_text(&app);
    assert!(text.contains("abcd:1234"), "details carry the id: {text}");
    assert!(
        text.contains("role unknown"),
        "no enrollment described: {text}"
    );
}

#[test]
fn pam_screen_describes_what_each_tier_actually_does() {
    let mut app = test_app();
    app.screen = SC_PAM;
    let text = draw_text(&app);
    assert!(text.contains("PAM integration matrix"));
    assert!(
        text.contains("tier unknown (observation unavailable)"),
        "no tier claim without the daemon"
    );
    // The tactile ActionBar retains its current head-gated actions.
    assert!(text.contains("[w]") && text.contains("Connect Login"));
    assert!(text.contains("[u]") && text.contains("Wire Sudo"));
    assert!(text.contains("[p]") && text.contains("Wire Apps"));
    assert!(text.contains("[s]") && text.contains("Show Full Status"));
    assert!(text.contains("[x]") && text.contains("Unwire All"));
    assert!(!text.contains("type yes for one face attempt"), "{text}");
    for retired in [
        "Calibrate gesture",
        "Calibrate Gesture",
        "eye-closure",
        "eyes-open",
    ] {
        assert!(
            !text.contains(retired),
            "retired PAM text remains: {retired}"
        );
    }
    let help = app.help_body();
    assert!(help.contains("Connect Login") && help.contains("Configure Sudo"));
    for retired in [
        "Calibrate gesture",
        "Calibrate Gesture",
        "eye-closure",
        "eyes-open",
    ] {
        assert!(
            !help.contains(retired),
            "retired PAM help remains: {retired}"
        );
    }
    let mut app = webcam_setup_app();
    app.screen = SC_PAM;
    let text = draw_text(&app);
    assert!(
        text.contains("face is not accepted for login"),
        "RGB-only must not promise greeter login"
    );
    assert!(text.contains("supported lock screens after you sign in"));
    assert!(!text.contains("type yes for one face attempt"), "{text}");
    let mut app = live_test_app();
    app.screen = SC_PAM;
    app.preferences = Some(preference_fixture(false));
    let text = draw_text(&app);
    assert!(text.contains("TPM-unseal password"));
    assert!(text.contains("always fail-safe to the password"));
    assert!(text.contains("type yes for one face attempt"), "{text}");
    app.freshness.observation_mut(Source::Health).invalidate();
    let text = draw_text(&app);
    assert!(!text.contains("type yes for one face attempt"), "{text}");
}

#[test]
fn enroll_screen_renders_progress_countdown_and_guidance() {
    let mut app = test_app();
    let (_tx, mut enroll) = fake_enroll(1, 4);
    enroll.captured = 1;
    enroll.count = Some(2);
    enroll.last = Some((good_report("Hold still"), app.now()));
    app.enroll = Some(enroll);
    let text = draw_text(&app);
    assert!(
        text.contains("Profile 'p'") && text.contains("2 of 5 captured"),
        "progress must include the merged base offset:\n{text}"
    );
    assert!(
        !text.contains("85%"),
        "raw quality scores are implementation detail: {text}"
    );
    assert!(!text.contains("Face detected"));
    assert!(!text.contains("Well lit"));
    assert!(
        text.contains("Hold still · 2"),
        "the countdown overrides the guidance line"
    );
    assert!(text.contains("cancel enrollment"));
    assert!(
        text.contains("Progress counts accepted scans"),
        "the hint line switches to capture mode"
    );
    // Between countdowns the daemon's guidance cue shows instead.
    app.enroll.as_mut().unwrap().count = None;
    let text = draw_text(&app);
    assert!(text.contains("Hold still"));
    assert!(!text.contains("Hold still ·"));
    // Before the first cue arrives the camera-start placeholder shows.
    app.enroll.as_mut().unwrap().last = None;
    let text = draw_text(&app);
    assert!(text.contains("Starting camera…"));
}

#[test]
fn keyring_binding_and_advice_wait_for_the_daemon() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    let text = draw_text(&app);
    // The pre-KeyringInfo default described a binding nobody read.
    assert!(!text.contains("PCR-7 (Secure Boot state)"), "{text}");
    assert!(
        row_with(&text, "binding").contains("◐ unknown (daemon not answering)"),
        "{text}"
    );
    // And no armed-state consequence line off an unanswered question.
    assert!(!text.contains("Not armed;"), "{text}");
}

/// ADR-0030 §1.10: the Wallet names the seal's tier from the daemon's
/// own policy text (irlume-core's `describe`), never the NV index it
/// carries for a pcrlock seal.
#[test]
fn seal_tier_label_names_each_tier_without_the_nv_index() {
    use irlume_core::envelope::PolicyKind;
    for (policy, label) in [
        (
            PolicyKind::PcrlockNv {
                nv_index: 0x1c00002,
            },
            "Tier 2 · pcrlock",
        ),
        (
            PolicyKind::Authorized {
                pubkey_pem: "PEM".into(),
                policy_ref: Vec::new(),
            },
            "Tier 1 · signed policy",
        ),
        (PolicyKind::PcrLiteral, "Tier 3 · literal PCRs"),
    ] {
        let text = policy.describe();
        let named = seal_tier_label(&text);
        assert_eq!(named.as_deref(), Some(label), "{text}");
        assert!(!named.unwrap_or_default().contains("0x"), "{text}");
    }
    assert_eq!(seal_tier_label("Tier 2").as_deref(), Some("Tier 2"));
    assert_eq!(seal_tier_label("PCR-7 (Secure Boot state)"), None);
}

/// ADR-0030 §2 and §1.10: the Wallet's binding row names the seal's
/// tier and never the pcrlock NV index; F4 lists the full policy under
/// the wallet's observation age (§4), with daemon text sanitized.
#[test]
fn wallet_binding_names_the_tier_and_f4_holds_the_nv_index() {
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    for text in [draw_text(&app), draw_text_at(&app, 80, 60)] {
        assert!(
            row_with(&text, "  binding  ").contains("Tier 2 · pcrlock"),
            "{text}"
        );
        assert!(
            !text.contains("0x1a2b") && !text.contains("pcrlock NV"),
            "{text}"
        );
    }
    let details = app.live_details();
    let lines: Vec<&str> = details.lines().collect();
    let age = lines
        .iter()
        .position(|line| line.starts_with("Wallet metadata:"))
        .expect("the wallet's observation age");
    assert_eq!(
        lines.get(age + 1).copied(),
        Some("Wallet seal policy: pcrlock NV 0x1a2b (Tier 2)"),
        "{details}"
    );
    app.show_live = true;
    let text = draw_text(&app);
    assert!(
        text.contains("Wallet seal policy: pcrlock NV 0x1a2b (Tier 2)"),
        "{text}"
    );
    app.show_live = false;
    // Text that names no tier: the row says so and F4 holds the text.
    app.keyring_policy = Some("PCR-7 (Secure Boot state)".into());
    let text = draw_text(&app);
    assert!(
        row_with(&text, "  binding  ")
            .contains("tier not recognized; full text under current observations"),
        "{text}"
    );
    assert!(!text.contains("PCR-7 (Secure Boot state)"), "{text}");
    assert!(app
        .live_details()
        .contains("Wallet seal policy: PCR-7 (Secure Boot state)"));
    // An unarmed wallet has no policy to leave unreported.
    app.keyring_armed = Some(false);
    app.keyring_policy = None;
    let text = draw_text(&app);
    let binding = row_with(&text, "  binding  ");
    assert!(
        binding.contains("not armed; tier decided at arm time"),
        "{text}"
    );
    assert!(!binding.contains("policy unreported"), "{text}");
    assert!(!app.live_details().contains("Wallet seal policy"));
    // A line break in daemon text cannot forge a line in F4's list.
    app.keyring_armed = Some(true);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)\nFaces: forged".into());
    let details = app.live_details();
    assert!(
        details
            .lines()
            .any(|line| line == "Wallet seal policy: pcrlock NV 0x1a2b (Tier 2) Faces: forged"),
        "{details}"
    );
    assert!(
        !details
            .lines()
            .any(|line| line.starts_with("Faces: forged")),
        "{details}"
    );
    let text = draw_text(&app);
    assert!(
        row_with(&text, "  binding  ").contains("Tier 2 · pcrlock"),
        "{text}"
    );
}

/// The row helper (ADR-0030 §1.4): actions share a row two spaces
/// apart; one the row cannot hold starts the next row whole, and one
/// wider than the page takes a row alone and acts as a whole. Each
/// shared action is a click target on its own cells only.
#[test]
fn push_action_row_keeps_actions_whole_and_targets_each_by_column() {
    let items = [
        ("a", "alpha"),
        ("b", "bravo"),
        ("c", "a label far too long for the row"),
    ];
    // Each target as (line, columns, key).
    let summary = |targets: &[PageTarget]| {
        targets
            .iter()
            .map(|target| match target.click {
                Click::Key(KeyCode::Char(key)) => (target.line, target.columns, key),
                _ => panic!("an action row's target is its key"),
            })
            .collect::<Vec<_>>()
    };
    let text = |line: &Line<'_>| -> String {
        line.spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect()
    };
    let (mut lines, mut targets) = (Vec::new(), Vec::new());
    push_action_row(&mut lines, &mut targets, &items, 22);
    assert_eq!(lines.len(), 2);
    assert_eq!(text(&lines[0]), "  [a] alpha  [b] bravo");
    assert_eq!(
        summary(&targets),
        [
            (0, Some((2, 11)), 'a'),
            (0, Some((13, 22)), 'b'),
            (1, None, 'c')
        ]
    );
    // One cell narrower: `b` moves to the next row whole.
    let (mut narrow, mut narrow_targets) = (Vec::new(), Vec::new());
    push_action_row(&mut narrow, &mut narrow_targets, &items, 21);
    assert_eq!(narrow.len(), 3);
    assert_eq!(text(&narrow[1]), "  [b] bravo");
    assert_eq!(
        summary(&narrow_targets),
        [
            (0, Some((2, 11)), 'a'),
            (1, Some((2, 11)), 'b'),
            (2, None, 'c')
        ]
    );
    // Drawn: each shared action acts on its own cells, the gap does
    // not, and the wide action acts on every row it wraps to.
    let app = test_app();
    let mut term = Terminal::new(TestBackend::new(22, 6)).unwrap();
    term.draw(|f| app.draw_page_paragraph(f, f.area(), lines, &targets, None))
        .unwrap();
    let key = |wanted: char| move |click: Click| matches!(click, Click::Key(KeyCode::Char(key)) if key == wanted);
    assert_eq!(target_rect(&app, key('a')), Some(Rect::new(2, 0, 9, 1)));
    assert_eq!(target_rect(&app, key('b')), Some(Rect::new(13, 0, 9, 1)));
    let wide = target_rect(&app, key('c')).expect("the wide action");
    assert_eq!((wide.x, wide.y, wide.width), (0, 1, 22));
    assert!(wide.height >= 2, "{wide:?}");
    assert_eq!(key_at(&app, 11, 0), None);
    assert_eq!(key_at(&app, 12, 0), None);
    // Drawn one cell narrower, the shared row wraps: each action stays
    // clickable on its exact wrapped cells and the gap between them stays empty.
    let (mut wrapped, mut wrapped_targets) = (Vec::new(), Vec::new());
    push_action_row(&mut wrapped, &mut wrapped_targets, &items, 22);
    let app = test_app();
    let mut term = Terminal::new(TestBackend::new(21, 6)).unwrap();
    term.draw(|f| app.draw_page_paragraph(f, f.area(), wrapped, &wrapped_targets, None))
        .unwrap();
    assert_eq!(target_rect(&app, key('a')), Some(Rect::new(2, 0, 9, 1)));
    assert_eq!(key_at(&app, 11, 0), None);
    assert_eq!(key_at(&app, 12, 0), None);
    assert_eq!(key_at(&app, 13, 0), Some(KeyCode::Char('b')));
    assert_eq!(key_at(&app, 0, 1), Some(KeyCode::Char('b')));
    assert!(target_rect(&app, key('c')).is_some());
}

/// ADR-0030 §1.4 and §2: Password Wallet's and Recovery's actions
/// share one row in `screen_actions`' order, each a click target on
/// its own cells; a window too narrow for all of them continues the
/// row below without splitting an action.
#[test]
fn wallet_and_recovery_actions_share_one_row_with_a_target_per_action() {
    // The page's keys among `wanted`, left to right, each acting at its
    // `[` and its `]` and not in the cell before it (a gap or the
    // indent).
    let row_keys = |app: &App, width: u16, height: u16, wanted: &str| {
        let found: Vec<(char, u16, u16)> = page_keys(app, width, height)
            .into_iter()
            .filter(|(key, _, _)| wanted.contains(*key))
            .collect();
        for &(key, x, y) in &found {
            let at = format!("[{key}] at {width}x{height}");
            assert_eq!(key_at(app, x, y), Some(KeyCode::Char(key)), "{at}");
            assert_eq!(key_at(app, x + 2, y), Some(KeyCode::Char(key)), "{at}");
            assert_eq!(key_at(app, x - 1, y), None, "{at}");
        }
        found
    };
    let keys =
        |found: &[(char, u16, u16)]| -> String { found.iter().map(|(key, _, _)| key).collect() };
    let one_row = |found: &[(char, u16, u16)]| found.iter().all(|(_, _, y)| *y == found[0].2);
    let order = |app: &App| -> String {
        app.screen_actions()
            .iter()
            .filter(|(key, _)| key.chars().count() == 1)
            .filter_map(|(key, _)| key.chars().next())
            .collect()
    };
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    assert_eq!(order(&app), "abfpd");
    for (width, height) in [(80, 60), (120, 60)] {
        let found = row_keys(&app, width, height, "abfpd");
        assert_eq!(keys(&found), "abfpd", "{width}x{height}");
        assert!(one_row(&found), "{width}x{height}: {found:?}");
    }
    // 72 cells at 100 columns: `d` continues whole on the next row.
    let found = row_keys(&app, 100, 60, "abfpd");
    assert_eq!(keys(&found), "abfpd");
    assert!(one_row(&found[..4]), "{found:?}");
    assert_eq!(
        (found[4].1, found[4].2),
        (found[0].1, found[0].2 + 1),
        "{found:?}"
    );
    // A click in the gap before `b` does nothing.
    let found = row_keys(&app, 120, 60, "abfpd");
    let (_, x, y) = found[1];
    app.on_click(x - 1, y, Rect::new(0, 0, 120, 60));
    assert!(app.confirm.is_none() && app.input.is_none());
    assert!(app.suspend.is_none() && app.op.is_none());
    assert_eq!(app.screen, SC_KEYRING);
    // Not armed: arm and forget.
    app.keyring_armed = Some(false);
    app.keyring_policy = None;
    assert_eq!(order(&app), "af");
    for (width, height) in [(80, 60), (120, 60)] {
        let found = row_keys(&app, width, height, "abfpd");
        assert_eq!(keys(&found), "af", "{width}x{height}");
        assert!(one_row(&found), "{width}x{height}: {found:?}");
    }
    app.screen = SC_RECOVERY;
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    assert_eq!(order(&app), "stf");
    for (width, height) in [(80, 60), (120, 60)] {
        let found = row_keys(&app, width, height, "stf");
        assert_eq!(keys(&found), "stf", "{width}x{height}");
        assert!(one_row(&found), "{width}x{height}: {found:?}");
    }
}

/// ADR-0030 §1.4 with F6: on a shared row only the focused action's
/// words are highlighted, and Enter replays its key.
#[test]
fn a_focused_action_on_a_shared_row_highlights_only_its_words() {
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    app.on_key(KeyCode::F(6));
    app.on_key(KeyCode::Down);
    assert_eq!(app.focused_action().map(|action| action.0), Some("t"));
    let keys = page_keys(&app, 120, 40);
    let cell = |wanted: char| {
        keys.iter()
            .find(|(key, _, _)| *key == wanted)
            .map(|&(_, x, y)| (x, y))
            .unwrap_or_else(|| panic!("[{wanted}] is drawn"))
    };
    let (s, t, f) = (cell('s'), cell('t'), cell('f'));
    let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
    term.draw(|frame| app.draw(frame)).unwrap();
    let buffer = term.backend().buffer();
    let reversed = |(x, y): (u16, u16)| buffer[(x, y)].modifier.contains(Modifier::REVERSED);
    let words = u16::try_from("[t] restore".len()).unwrap();
    assert!((t.0..t.0 + words).all(|x| reversed((x, t.1))));
    assert!(!reversed(s));
    assert!(!reversed((t.0 - 1, t.1)));
    assert!(!reversed(f));
    app.on_key(KeyCode::Enter);
    match &app.input {
        Some((_, _, pending @ Pending::RecoveryRestorePw)) => assert!(pending.masked()),
        _ => panic!("the focused action replays `t`"),
    }
}

/// ADR-0030 §1.4: Password Wallet's and Recovery's texts name no key;
/// every key drawn on those pages is its own action.
#[test]
fn wallet_and_recovery_prose_names_no_keys() {
    use crate::commands::DaemonReach as R;
    use irlume_common::KeyringSecretKind as K;
    let page = |screen: usize, reach: R| {
        let mut app = test_app();
        app.screen = screen;
        app.daemon_reach = reach;
        app.daemon_up = reach == R::Running;
        app
    };
    let armed = |policy: &str, kind: K, checked: bool| {
        let mut app = page(SC_KEYRING, R::Running);
        app.keyring_armed = Some(true);
        app.keyring_kind = Some(kind);
        app.keyring_policy = Some(policy.into());
        if checked {
            app.keyring_drift = Some(true);
            app.keyring_checked_at = Some(Instant::now());
        }
        app
    };
    let mut fixtures = vec![page(SC_KEYRING, R::Down)];
    let mut unarmed = page(SC_KEYRING, R::Running);
    unarmed.keyring_armed = Some(false);
    unarmed.fp_present = true;
    fixtures.push(unarmed);
    fixtures.push(armed("pcrlock NV 0x1a2b (Tier 2)", K::LoginPassword, true));
    fixtures.push(armed("literal PolicyPCR (Tier 3)", K::LoginPassword, false));
    fixtures.push(armed(
        "literal PolicyPCR (Tier 3)",
        K::GnomeKeyringToken,
        false,
    ));
    fixtures.push(page(SC_RECOVERY, R::Down));
    for (encrypted, key_present, recovery_set, tpm_present) in [
        (false, false, false, false),
        (true, false, true, true),
        (true, true, false, true),
        (true, true, true, true),
    ] {
        let mut app = page(SC_RECOVERY, R::Running);
        app.recovery = Some(RecoveryInfo {
            encrypted,
            key_present,
            recovery_set,
            tpm_present,
        });
        fixtures.push(app);
    }
    for app in &fixtures {
        for (width, height) in [(80, 60), (120, 60)] {
            for (key, x, y) in page_keys(app, width, height) {
                assert_eq!(
                    key_at(app, x, y),
                    Some(KeyCode::Char(key)),
                    "[{key}] at {width}x{height} is not an action:\n{}",
                    draw_text_at(app, width, height)
                );
            }
            let text = draw_text_at(app, width, height);
            assert!(!text.contains("press "), "{text}");
        }
    }
}

/// ADR-0030 §1.6 and §3: an unknown Wallet or Recovery fact says why,
/// and an action row under the facts offers the remedy: refresh, and
/// Diagnostics while the daemon is down or refuses this account.
#[test]
fn wallet_and_recovery_unknown_rows_give_a_reason_and_an_action() {
    use crate::commands::DaemonReach as R;
    let _guard = dead_socket();
    let view = |app: &App| (draw_text_at(app, 120, 50), page_keys(app, 120, 50));
    // The keys drawn on the frame row directly under the first row
    // holding `needle`.
    let keys_under = |text: &str, keys: &[(char, u16, u16)], needle: &str| -> String {
        let row = text
            .lines()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("no line contains '{needle}':\n{text}"));
        keys.iter()
            .filter(|(_, _, y)| usize::from(*y) == row + 1)
            .map(|(key, _, _)| key)
            .collect()
    };
    let remedy_drawn =
        |keys: &[(char, u16, u16)]| keys.iter().any(|(key, _, _)| "r6".contains(*key));
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    let (text, keys) = view(&app);
    for needle in ["  state  ", "  binding  "] {
        assert!(
            row_with(&text, needle).contains("◐ unknown (daemon not answering)"),
            "{text}"
        );
    }
    assert_eq!(keys_under(&text, &keys, "  binding  "), "r6", "{text}");
    for &(key, x, y) in keys.iter().filter(|(key, _, _)| "r6".contains(*key)) {
        assert_eq!(key_at(&app, x, y), Some(KeyCode::Char(key)));
    }
    for (reach, reason, remedy) in [
        (R::Starting, "daemon still starting", "r"),
        (
            R::AccessDenied,
            "this account may not connect to the daemon",
            "r6",
        ),
        (R::Running, "no answer yet", "r"),
    ] {
        app.daemon_reach = reach;
        let (text, keys) = view(&app);
        for needle in ["  state  ", "  binding  "] {
            assert!(
                row_with(&text, needle).contains(&format!("◐ unknown ({reason})")),
                "{text}"
            );
        }
        assert_eq!(keys_under(&text, &keys, "  binding  "), remedy, "{text}");
    }
    // The daemon answered without the wallet's facts.
    app.light_reach = R::Running;
    app.freshness
        .observation_mut(Source::Wallet)
        .record(false, Instant::now());
    let (text, keys) = view(&app);
    for needle in ["  state  ", "  binding  "] {
        assert!(
            row_with(&text, needle).contains("◐ unknown (daemon did not report it)"),
            "{text}"
        );
    }
    assert_eq!(keys_under(&text, &keys, "  binding  "), "r", "{text}");

    // The TPM row says why the system checks give no answer.
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    app.daemon_up = true;
    app.daemon_reach = R::Running;
    app.probes.tpm_present = true;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.freshness.observation_mut(Source::Machine).invalidate();
    for (landed, reason) in [
        (false, "system checks pending"),
        (true, "system checks out of date"),
    ] {
        app.probes_landed = landed;
        let (text, keys) = view(&app);
        assert!(
            row_with(&text, "  TPM   ").contains(&format!("◐ unknown ({reason})")),
            "{text}"
        );
        assert_eq!(keys_under(&text, &keys, "  binding  "), "r", "{text}");
    }
    app.freshness
        .observation_mut(Source::Machine)
        .record(false, Instant::now());
    for landed in [false, true] {
        app.probes_landed = landed;
        let (text, keys) = view(&app);
        assert!(
            row_with(&text, "  TPM   ").contains("◐ unknown (system checks did not finish)"),
            "{text}"
        );
        assert_eq!(keys_under(&text, &keys, "  binding  "), "r", "{text}");
    }
    app.freshness
        .observation_mut(Source::Machine)
        .record(true, Instant::now());
    let (text, keys) = view(&app);
    assert!(!remedy_drawn(&keys), "{text}");
    // A known state needs no remedy, with or without a reported policy.
    for (armed, policy) in [(Some(false), None), (Some(true), None)] {
        app.keyring_armed = armed;
        app.keyring_policy = policy;
        let (text, keys) = view(&app);
        assert!(!remedy_drawn(&keys), "{text}");
    }
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());

    // The PCR check says why it has no verdict until a check runs;
    // `d` runs one.
    app.keyring_checked_at = None;
    let (text, keys) = view(&app);
    assert!(
        row_with(&text, "PCR check").contains("unknown (not checked yet)"),
        "{text}"
    );
    assert!(keys.iter().any(|(key, _, _)| *key == 'd'), "{text}");
    app.keyring_checked_at = Some(Instant::now());
    app.keyring_drift = None;
    let text = draw_text(&app);
    assert!(
        row_with(&text, "PCR check").contains("gave no verdict"),
        "{text}"
    );

    // Recovery.
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    let (text, keys) = view(&app);
    for needle in ["  templates  ", "  passphrase  "] {
        assert!(
            row_with(&text, needle).contains("◐ unknown (daemon not answering)"),
            "{text}"
        );
    }
    assert_eq!(keys_under(&text, &keys, "  passphrase  "), "r6", "{text}");
    assert!(!text.contains("Nothing here has been read"), "{text}");
    app.daemon_reach = R::Running;
    app.light_reach = R::Running;
    app.freshness
        .observation_mut(Source::Recovery)
        .record(false, Instant::now());
    let (text, keys) = view(&app);
    for needle in ["  templates  ", "  passphrase  "] {
        assert!(
            row_with(&text, needle).contains("◐ unknown (daemon did not report it)"),
            "{text}"
        );
    }
    assert_eq!(keys_under(&text, &keys, "  passphrase  "), "r", "{text}");
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    let (text, keys) = view(&app);
    assert!(!remedy_drawn(&keys), "{text}");

    // Clicks: `r` refreshes the Wallet, machine checks included; `6`
    // opens Diagnostics. Targets are rebuilt every frame, so each click
    // follows a draw. The reported IR pair keeps the Wallet a visible
    // section when this machine's own checks land.
    let cell = |keys: &[(char, u16, u16)], wanted: char| {
        keys.iter()
            .find(|(key, _, _)| *key == wanted)
            .map(|&(_, x, y)| (x, y))
            .unwrap_or_else(|| panic!("[{wanted}] is drawn"))
    };
    let mut app = test_app();
    app.advanced = true;
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.screen = SC_KEYRING;
    let (x, y) = cell(&page_keys(&app, 120, 50), 'r');
    app.on_click(x, y, Rect::new(0, 0, 120, 50));
    assert!(
        app.probes_load.is_some(),
        "the wallet's refresh re-reads the machine snapshot"
    );
    drain_loads(&mut app);
    let (x, y) = cell(&page_keys(&app, 120, 50), '6');
    app.on_click(x, y, Rect::new(0, 0, 120, 50));
    assert_eq!(app.screen, SC_REPAIR);
    drain_loads(&mut app);
}

/// A Wallet or Recovery read that failed while the daemon was down is
/// no answer from the daemon that has since come up: until a light poll
/// sees it running, the facts wait for one instead of blaming it.
#[test]
fn a_read_made_while_the_daemon_was_down_is_not_its_answer() {
    use crate::commands::DaemonReach as R;
    let _guard = dead_socket();
    let light = |reach: R| LightState {
        capture_blocked: None,
        observed_at: [None; 4],
        daemon_up: reach == R::Running,
        reach,
        ping_proves_absent: reach == R::Down,
        health: None,
        preferences: None,
        keyring_armed: None,
        keyring_policy: None,
        keyring_kind: None,
        recovery: None,
    };
    let assert_reason = |app: &mut App, reason: &str| {
        for (screen, needles) in [
            (SC_KEYRING, ["  state  ", "  binding  "]),
            (SC_RECOVERY, ["  templates  ", "  passphrase  "]),
        ] {
            app.screen = screen;
            let text = draw_text(app);
            for needle in needles {
                assert!(
                    row_with(&text, needle).contains(&format!("◐ unknown ({reason})")),
                    "{text}"
                );
            }
        }
    };
    let mut app = test_app();
    app.apply_light(light(R::Down));
    assert_reason(&mut app, "daemon not answering");
    // irlumed starts outside the TUI; its first live snapshot lands
    // before the next light poll.
    app.apply_live_snapshot(live_test_snapshot(), Instant::now());
    assert_eq!(app.daemon_reach, R::Running);
    assert_reason(&mut app, "no answer yet");
    // A poll that sees it running and still gets no facts: its answer.
    app.apply_light(light(R::Running));
    assert_reason(&mut app, "daemon did not report it");
}

/// ADR-0030 §1.4 and §1.6 with F6: the remedy row under an unknown
/// Wallet or Recovery fact is in the F6 walk exactly while the page
/// draws it, ahead of the page's actions as it stands above them. The
/// focused remedy's words are highlighted, the bottom bar names it and
/// Enter does what its key does.
#[test]
fn f6_reaches_the_unanswered_remedy_exactly_while_it_is_drawn() {
    use crate::commands::DaemonReach as R;
    let _guard = dead_socket();
    // The remedy keys the page draws, top to bottom, left to right.
    let drawn = |app: &App| -> String {
        page_keys(app, 120, 50)
            .into_iter()
            .map(|(key, _, _)| key)
            .filter(|key| "r6".contains(*key))
            .collect()
    };
    // Every key the F6 walk reaches, in order: F6, then Down until the
    // focus stops moving; F6 again leaves the walk.
    let walk = |app: &mut App| -> Vec<&'static str> {
        app.on_key(KeyCode::F(6));
        let mut keys: Vec<&'static str> = app
            .focused_action()
            .map(|(key, _)| key)
            .into_iter()
            .collect();
        loop {
            let before = app.action_focus;
            app.on_key(KeyCode::Down);
            if app.action_focus == before {
                break;
            }
            keys.extend(app.focused_action().map(|(key, _)| key));
        }
        app.on_key(KeyCode::F(6));
        assert!(app.focused_action().is_none());
        keys
    };
    // The page draws `remedy`, and the walk is that remedy, then the
    // page's own actions.
    let check = |app: &mut App, remedy: &str| {
        assert_eq!(drawn(app), remedy, "{}", draw_text(app));
        let expected: Vec<String> = remedy
            .chars()
            .map(String::from)
            .chain(app.screen_actions().iter().map(|(key, _)| key.to_string()))
            .collect();
        assert_eq!(walk(app), expected, "{}", draw_text(app));
    };
    let unanswered = [
        (R::Down, "r6"),
        (R::AccessDenied, "r6"),
        (R::Starting, "r"),
        (R::Running, "r"),
    ];
    let mut app = test_app();
    app.advanced = true;
    app.screen = SC_KEYRING;
    // The [?] overlay's global list names both remedy keys.
    let help = app.help_body();
    assert!(help.contains("r  refresh this page"), "{help}");
    assert!(help.contains("6 Diagnostics"), "{help}");
    for (reach, remedy) in unanswered {
        app.daemon_reach = reach;
        check(&mut app, remedy);
    }
    // The wallet answered but the TPM row is unknown: still drawn.
    app.daemon_up = true;
    app.daemon_reach = R::Running;
    app.probes.tpm_present = true;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.freshness.observation_mut(Source::Machine).invalidate();
    check(&mut app, "r");
    // Every fact known: no remedy is drawn and F6 never lands on one,
    // whatever the daemon's reachability says now.
    app.freshness
        .observation_mut(Source::Machine)
        .record(true, Instant::now());
    for reach in [R::Running, R::Down, R::AccessDenied] {
        app.daemon_reach = reach;
        check(&mut app, "");
    }
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    for (reach, remedy) in unanswered {
        app.daemon_reach = reach;
        check(&mut app, remedy);
    }
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    for reach in [R::Running, R::Down, R::AccessDenied] {
        app.daemon_reach = reach;
        check(&mut app, "");
    }

    // Focused, a remedy's words are highlighted and nothing else on the
    // page's action rows; the bottom bar names it. The reported IR pair
    // keeps the Wallet a visible section when this machine's own checks
    // land.
    let mut app = test_app();
    app.advanced = true;
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.screen = SC_KEYRING;
    for (downs, key, words, name) in [
        (0, 'r', "[r] refresh", "Refresh Status"),
        (1, '6', "[6] open Diagnostics", "Open Diagnostics"),
    ] {
        app.on_key(KeyCode::F(6));
        for _ in 0..downs {
            app.on_key(KeyCode::Down);
        }
        assert_eq!(app.focused_action().map(|action| action.1), Some(name));
        let keys = page_keys(&app, 120, 50);
        let cell = |wanted: char| {
            keys.iter()
                .find(|(key, _, _)| *key == wanted)
                .map(|&(_, x, y)| (x, y))
                .unwrap_or_else(|| panic!("[{wanted}] is drawn"))
        };
        let mut term = Terminal::new(TestBackend::new(120, 50)).unwrap();
        term.draw(|frame| app.draw(frame)).unwrap();
        let buffer = term.backend().buffer();
        let reversed = |(x, y): (u16, u16)| buffer[(x, y)].modifier.contains(Modifier::REVERSED);
        let (x, y) = cell(key);
        let width = u16::try_from(words.len()).unwrap();
        assert!((x..x + width).all(|x| reversed((x, y))), "{words}");
        assert!(!reversed((x - 1, y)), "{words}");
        for other in ['r', '6', 'a', 'f'] {
            if other != key {
                assert!(!reversed(cell(other)), "[{other}] with {words} focused");
            }
        }
        let text = rendered(&term);
        assert!(row_with(&text, "controls").contains(name), "{text}");
        app.on_key(KeyCode::F(6));
    }
    // Enter on `r` re-reads the wallet and the machine checks; on `6`
    // it opens Diagnostics, where the Wallet's focus does not follow.
    app.on_key(KeyCode::F(6));
    assert_eq!(app.focused_action(), Some(("r", "Refresh Status")));
    app.on_key(KeyCode::Enter);
    assert!(app.light_load.is_some(), "the wallet's refresh re-reads it");
    assert!(
        app.probes_load.is_some(),
        "the wallet's refresh re-reads the machine snapshot"
    );
    assert_eq!(app.screen, SC_KEYRING);
    drain_loads(&mut app);
    assert_eq!(drawn(&app), "r6");
    app.on_key(KeyCode::Down);
    assert_eq!(app.focused_action(), Some(("6", "Open Diagnostics")));
    app.on_key(KeyCode::Enter);
    assert_eq!(app.screen, SC_REPAIR);
    assert!(app.focused_action().is_none());
    drain_loads(&mut app);
    // The focus follows its action, not its place in the walk. The
    // daemon fixed from Diagnostics and the wallet known, the row has
    // gone on the way back, and `6` takes the focus with it rather than
    // leaving it on the action that moved up into its place (Forget).
    app.daemon_up = true;
    app.daemon_reach = R::Running;
    app.keyring_armed = Some(false);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.probes.tpm_present = true;
    app.freshness
        .observation_mut(Source::Machine)
        .record(true, Instant::now());
    app.on_key(KeyCode::Char('3'));
    assert_eq!(app.screen, SC_KEYRING);
    assert_eq!(drawn(&app), "");
    assert!(app.focused_action().is_none());
    app.on_key(KeyCode::Enter);
    assert!(app.confirm.is_none() && app.input.is_none() && app.suspend.is_none());
    drain_loads(&mut app);
    // A known wallet with `a` focused: `r` clears the wallet and marks
    // the machine checks stale, so the row reappears above the focus
    // until the reload lands, and the focus stays on Connect Wallet.
    app.daemon_up = true;
    app.daemon_reach = R::Running;
    app.keyring_armed = Some(true);
    app.keyring_kind = Some(irlume_common::KeyringSecretKind::LoginPassword);
    app.keyring_policy = Some("pcrlock NV 0x1a2b (Tier 2)".into());
    app.probes.tpm_present = true;
    app.freshness
        .observation_mut(Source::Machine)
        .record(true, Instant::now());
    assert_eq!(drawn(&app), "");
    app.on_key(KeyCode::F(6));
    assert_eq!(app.focused_action(), Some(("a", "Connect Wallet…")));
    app.on_key(KeyCode::Char('r'));
    assert_eq!(drawn(&app), "r");
    assert_eq!(app.focused_action(), Some(("a", "Connect Wallet…")));
    drain_loads(&mut app);
    // Recovery's remedy runs the same way.
    let mut app = test_app();
    app.advanced = true;
    app.reported_caps = irlume_camera::Caps {
        ir_pair: true,
        rgb: true,
    };
    app.screen = SC_RECOVERY;
    app.on_key(KeyCode::F(6));
    assert_eq!(app.focused_action(), Some(("r", "Refresh Status")));
    app.on_key(KeyCode::Enter);
    assert!(app.light_load.is_some(), "Recovery's refresh re-reads it");
    drain_loads(&mut app);
    app.on_key(KeyCode::Down);
    assert_eq!(app.focused_action(), Some(("6", "Open Diagnostics")));
    app.on_key(KeyCode::Enter);
    assert_eq!(app.screen, SC_REPAIR);
    drain_loads(&mut app);
}

#[test]
fn diagnostics_recovery_backstop_gates_unencrypted_tpm_hosts_on_enrollment() {
    let find_backstop = |app: &App| {
        app.repair
            .iter()
            .find(|c| c.label == "Recovery backstop")
            .cloned()
            .expect("Recovery backstop check must be emitted")
    };

    // 1. Enrolled plaintext templates on a TPM host warn and route to RecoveryPass,
    //    even if a stale recovery_set flag is already true.
    for recovery_set in [false, true] {
        let mut app = test_app();
        app.profiles_loaded = true;
        app.profiles = vec![profile("alice", &["front"])];
        app.recovery = Some(RecoveryInfo {
            encrypted: false,
            key_present: false,
            recovery_set,
            tpm_present: true,
        });
        app.run_checks();
        let check = find_backstop(&app);
        assert!(
            check.sev == Sev::Warn,
            "recovery_set={recovery_set}: expected Sev::Warn, got {:?} ({})",
            check.sev,
            check.detail
        );
        assert!(
            matches!(check.fix, Fix::Goto(GotoFix::RecoveryPass)),
            "recovery_set={recovery_set}: expected Fix::Goto(RecoveryPass) ({})",
            check.detail
        );
        assert!(
            check.detail.contains("plaintext"),
            "recovery_set={recovery_set}: {}",
            check.detail
        );
    }

    // 2. Confirmed empty store on a TPM host stays Ok with "no enrollment yet".
    let mut app = test_app();
    app.profiles_loaded = true;
    app.profiles.clear();
    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: true,
    });
    app.run_checks();
    let check = find_backstop(&app);
    assert!(check.sev == Sev::Ok, "{:?}: {}", check.sev, check.detail);
    assert!(
        matches!(check.fix, Fix::None),
        "expected Fix::None ({})",
        check.detail
    );
    assert!(
        check.detail.contains("no enrollment yet"),
        "{}",
        check.detail
    );

    // 3. Profiles not loaded yet (enrolled_known == None) on an unencrypted TPM host
    //    stays conservative (Sev::Unknown) instead of claiming green Ok.
    let mut app = test_app();
    app.profiles_loaded = false;
    app.profiles.clear();
    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: true,
    });
    app.run_checks();
    let check = find_backstop(&app);
    assert!(
        check.sev == Sev::Unknown,
        "{:?}: {}",
        check.sev,
        check.detail
    );
    assert!(
        matches!(check.fix, Fix::None),
        "expected Fix::None ({})",
        check.detail
    );
    assert!(
        check.detail.contains("enrollment status unknown"),
        "{}",
        check.detail
    );

    // 4. Encrypted + key present + recovery set stays green Ok.
    let mut app = test_app();
    app.profiles_loaded = true;
    app.profiles = vec![profile("alice", &["front"])];
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    app.run_checks();
    let check = find_backstop(&app);
    assert!(check.sev == Sev::Ok, "{:?}: {}", check.sev, check.detail);
    assert!(
        matches!(check.fix, Fix::None),
        "expected Fix::None ({})",
        check.detail
    );
    assert!(
        check.detail.contains("encrypted + recovery set"),
        "{}",
        check.detail
    );
}

#[test]
fn recovery_screen_distinguishes_empty_store_enrolled_plaintext_unknown_and_encrypted() {
    // 1. Confirmed empty store renders "no enrollment yet" (never "○ Plaintext" /
    //    "○ plaintext at rest"), whether or not a TPM is present.
    for tpm_present in [true, false] {
        let mut app = test_app();
        app.screen = SC_RECOVERY;
        app.profiles_loaded = true;
        app.profiles.clear();
        app.recovery = Some(RecoveryInfo {
            encrypted: false,
            key_present: false,
            recovery_set: false,
            tpm_present,
        });
        let text = draw_text_at(&app, 120, 40);
        assert!(
            text.contains("○ no enrollment yet"),
            "tpm_present={tpm_present}: missing empty-store row:\n{text}"
        );
        assert!(
            text.contains("○ No enrollment yet"),
            "tpm_present={tpm_present}: missing empty-store card slot:\n{text}"
        );
        assert!(
            !text.contains("○ Plaintext") && !text.contains("○ plaintext at rest"),
            "tpm_present={tpm_present}: empty store must not claim plaintext:\n{text}"
        );
    }

    // 2. Enrolled plaintext on a TPM host warns clearly and invites encryption.
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    app.profiles_loaded = true;
    app.profiles = vec![profile("alice", &["front"])];
    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: true,
    });
    let text = draw_text_at(&app, 120, 40);
    assert!(text.contains("⚠ Plaintext"), "{text}");
    assert!(
        text.contains("⚠ plaintext at rest (set recovery passphrase to encrypt)"),
        "{text}"
    );
    assert!(!text.contains("no enrollment yet"), "{text}");

    // 3. Profiles not loaded yet on an unencrypted TPM host stays conservative.
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    app.profiles_loaded = false;
    app.profiles.clear();
    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: true,
    });
    let text = draw_text_at(&app, 120, 40);
    assert!(text.contains("◐ Unknown"), "{text}");
    assert!(
        text.contains("◐ unencrypted metadata (enrollment status unknown)"),
        "{text}"
    );
    assert!(
        !text.contains("○ Plaintext")
            && !text.contains("○ plaintext at rest")
            && !text.contains("no enrollment yet"),
        "{text}"
    );

    // 4. Enrolled + encrypted + key present + recovery set stays green/active.
    let mut app = test_app();
    app.screen = SC_RECOVERY;
    app.profiles_loaded = true;
    app.profiles = vec![profile("alice", &["front"])];
    app.recovery = Some(RecoveryInfo {
        encrypted: true,
        key_present: true,
        recovery_set: true,
        tpm_present: true,
    });
    let text = draw_text_at(&app, 120, 40);
    assert!(text.contains("● Active"), "{text}");
    assert!(text.contains("● encrypted"), "{text}");
    assert!(text.contains("● set"), "{text}");
}

#[test]
fn light_state_gather_only_falls_back_on_exact_legacy_metadata_errors() {
    use std::io::{BufRead, Write};
    let _guard = dead_socket();

    // 1. Both exact legacy unknown-request replies fall back once to HasSealedPassword
    //    (and never to KeyringInfo).
    for legacy_err in ["bad request", "no such request"] {
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-legacy-{}-{}.sock",
            std::process::id(),
            legacy_err.replace(' ', "-")
        ));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::env::set_var("IRLUME_SOCKET", &path);
        let err_msg = legacy_err.to_string();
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
                let stray = match &request {
                    Request::KeyringMetadata { user }
                    | Request::KeyringInfo { user }
                    | Request::HasSealedPassword { user }
                    | Request::RecoveryStatus { user } => user != "legacy-user",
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
                    Request::KeyringMetadata { .. } => Response::Error(err_msg.clone()),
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
        let state = LightState::gather("legacy-user");
        let requests = server.join().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(state.keyring_armed, Some(true), "{legacy_err}");
        assert_eq!(state.keyring_kind, None, "{legacy_err}");
        assert!(
            requests
                .iter()
                .any(|r| matches!(r, Request::HasSealedPassword { .. })),
            "{legacy_err}: expected legacy HasSealedPassword fallback: {requests:?}"
        );
        assert!(
            !requests
                .iter()
                .any(|r| matches!(r, Request::KeyringInfo { .. })),
            "{legacy_err}: must never invoke KeyringInfo during idle poll"
        );
    }

    // 2. Non-legacy errors (busy, authorization, NSS, transport EOF) must NOT
    //    fall back to HasSealedPassword and must leave keyring_armed = None.
    for (tag, reply) in [
        ("busy", Some("daemon busy")),
        ("auth", Some("not authorized to inspect alice")),
        ("unsupported", Some("unsupported")),
        ("eof", None),
    ] {
        let path = std::env::temp_dir().join(format!(
            "irlume-tui-nonlegacy-{}-{tag}.sock",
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
                let stray = match &request {
                    Request::KeyringMetadata { user }
                    | Request::KeyringInfo { user }
                    | Request::HasSealedPassword { user }
                    | Request::RecoveryStatus { user } => user != "nonlegacy-user",
                    _ => false,
                };
                if stray {
                    let refusal = Response::Error("not the request under test".into());
                    let _ = writeln!(socket, "{}", serde_json::to_string(&refusal).unwrap());
                    continue;
                }
                let last = matches!(request, Request::RecoveryStatus { .. });
                requested.push(request.clone());
                if matches!(request, Request::KeyringMetadata { .. }) && reply.is_none() {
                    // Drop connection without replying to simulate transport EOF.
                    continue;
                }
                let response = match &request {
                    Request::Ping => Response::Pong,
                    Request::KeyringMetadata { .. } => Response::Error(reply.unwrap().to_string()),
                    Request::HasSealedPassword { .. } => Response::HasPassword(true),
                    _ => Response::Error("unsupported".into()),
                };
                writeln!(socket, "{}", serde_json::to_string(&response).unwrap()).unwrap();
                if last {
                    break;
                }
            }
            requested
        });
        let state = LightState::gather("nonlegacy-user");
        let requests = server.join().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(state.keyring_armed, None, "{tag}: must remain unknown");
        assert!(
            !requests
                .iter()
                .any(|r| matches!(r, Request::HasSealedPassword { .. })),
            "{tag}: non-legacy metadata error must not fall back to HasSealedPassword: {requests:?}"
        );
        assert!(
            !requests
                .iter()
                .any(|r| matches!(r, Request::KeyringInfo { .. })),
            "{tag}: must never invoke KeyringInfo during idle poll"
        );
    }
}

#[test]
fn wallet_and_diagnostics_render_unidentified_armed_envelope_as_warning() {
    let mut app = test_app();
    app.advanced = true;
    app.daemon_up = true;
    app.daemon_reach = crate::commands::DaemonReach::Running;
    app.probes_landed = true;
    app.probes.tpm_present = true;
    app.keyring_armed = Some(true);
    app.keyring_kind = None;
    app.keyring_policy = None;

    // Wallet screen (both wide split and narrow): never green "● armed" / "● Wallet Armed"
    // and never blames daemon age alone.
    app.screen = SC_KEYRING;
    for (w, h) in [(120, 40), (80, 40)] {
        let text = draw_text_at(&app, w, h);
        assert!(
            text.contains("⚠ Kind Unknown"),
            "({w}x{h}) missing warning pipeline node:
{text}"
        );
        assert!(
            text.contains("⚠ armed (kind unknown)"),
            "({w}x{h}) missing warning state row:
{text}"
        );
        assert!(
            text.contains("kind unknown (older irlumed or unreadable envelope)"),
            "({w}x{h}) missing shared unknown-kind explanation:
{text}"
        );
        assert!(
            text.contains("policy unavailable (older irlumed or unreadable envelope)"),
            "({w}x{h}) missing accurate unavailable-policy text:
{text}"
        );
        assert!(
            text.contains("irlume diag"),
            "({w}x{h}) missing `irlume diag` inspection guidance:
{text}"
        );
        assert!(
            !text.contains("● armed")
                && !text.contains("● Wallet Armed")
                && !text.contains("irlume reseal")
                && !text.contains("unreported by this daemon")
                && !text.contains("policy unreported by daemon"),
            "({w}x{h}) unidentified envelope must not render as healthy green, advise reseal, or blame daemon age alone:
{text}"
        );
    }

    // Overview screen (SC_WELCOME) also renders unidentified armed wallet as warning, not green.
    let mut overview_app = visual_fixture(SC_WELCOME);
    overview_app.keyring_armed = Some(true);
    overview_app.keyring_kind = None;
    overview_app.keyring_policy = None;
    assert_eq!(
        overview_app.overview_tile_tone(SC_KEYRING, overview_app.keyring_armed),
        widgets::CardTone::Warn
    );
    let overview = draw_text_at(&overview_app, 120, 40);
    assert!(
        overview.contains("⚠ armed (kind unknown)"),
        "Overview must render warning badge for unidentified armed wallet:\n{overview}"
    );
    assert!(
        !overview.contains("● armed"),
        "Overview must not render green armed badge for unidentified wallet:\n{overview}"
    );

    // Diagnostics advanced PCR policy line does not blame daemon age alone.
    app.screen = SC_REPAIR;
    let diag = draw_text_at(&app, 160, 40);
    assert!(
        diag.contains("unavailable (older irlumed or unreadable envelope)"),
        "{diag}"
    );
    assert!(!diag.contains("unreported by this daemon"), "{diag}");

    // Simple mode Password Wallet row (on Login & Apps) also surfaces warning state for unknown kind.
    app.advanced = false;
    app.caps.ir_pair = true;
    app.screen = SC_PAM;
    let simple = draw_text_at(&app, 120, 40);
    assert!(simple.contains("⚠ armed (kind unknown)"), "{simple}");
    assert!(!simple.contains("● armed"), "{simple}");
}

#[test]
fn tpm_presence_stays_unknown_without_local_node_when_daemon_recovery_unavailable() {
    use crate::commands::DaemonReach as R;

    let mut app = test_app();
    app.advanced = true;
    app.probes_landed = true;
    app.probes.tpm_present = false;
    app.recovery = None;
    app.daemon_up = false;
    app.daemon_reach = R::Down;
    app.freshness
        .observation_mut(Source::Machine)
        .record(true, Instant::now());
    app.freshness.observation_mut(Source::Recovery).invalidate();

    // Without a daemon RecoveryStatus confirmation, absence of /dev/tpm* stays Unknown.
    assert_eq!(app.tpm_presence(), TpmPresence::Unknown);

    // Wallet renders unknown (daemon not answering), never red "✕ none" / "✕ No TPM 2.0".
    app.screen = SC_KEYRING;
    app.keyring_armed = Some(false);
    let wallet = draw_text_at(&app, 120, 40);
    assert!(wallet.contains("◐ TPM Checking"), "{wallet}");
    assert!(
        row_with(&wallet, "  TPM   ").contains("◐ unknown (daemon not answering)"),
        "{wallet}"
    );
    assert!(
        !wallet.contains("✕ none") && !wallet.contains("✕ No TPM 2.0"),
        "{wallet}"
    );

    // Diagnostics shows TPM as Unknown, never red "✕ no TPM" / "no TPM:".
    app.screen = SC_REPAIR;
    app.run_checks();
    let tpm_check = app
        .repair
        .iter()
        .find(|c| c.label == "TPM")
        .expect("TPM check present");
    assert_eq!(tpm_check.sev, Sev::Unknown, "{}", tpm_check.detail);
    let diag = draw_text_at(&app, 120, 40);
    assert!(diag.contains("◐ TPM unknown"), "{diag}");
    assert!(!diag.contains("✕ no TPM"), "{diag}");

    // Overview shows checking, never "✕ No TPM detected".
    app.screen = SC_WELCOME;
    let overview = draw_text_at(&app, 120, 40);
    assert!(!overview.contains("✕ No TPM detected"), "{overview}");

    // Recovery does not block setup with a false "no TPM detected" message.
    assert_ne!(
        app.recovery_setup_blocker(),
        Some("Recovery passphrase is unavailable: no TPM detected (templates stay plaintext).")
    );

    // Even if a stale cached RecoveryStatus said false, once expired it is Unknown again.
    app.recovery = Some(RecoveryInfo {
        encrypted: false,
        key_present: false,
        recovery_set: false,
        tpm_present: false,
    });
    assert_eq!(app.tpm_presence(), TpmPresence::Unknown);

    // Only a usable daemon RecoveryStatus with tpm_present == false confirms Absent.
    app.freshness
        .observation_mut(Source::Recovery)
        .record(true, Instant::now());
    assert_eq!(app.tpm_presence(), TpmPresence::Absent);
    app.screen = SC_KEYRING;
    let wallet_absent = draw_text_at(&app, 120, 40);
    assert!(wallet_absent.contains("✕ No TPM 2.0"), "{wallet_absent}");
    assert!(
        row_with(&wallet_absent, "  TPM   ").contains("✕ none"),
        "{wallet_absent}"
    );
}

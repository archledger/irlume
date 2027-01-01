// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Reconcile, Omarchy lock-lane yield, wire_service strategy, and distro layout matrix tests.

use super::*;

/// The lines irlume does not read as libpam does, each named with its
/// line number and why; everything else is read as libpam reads it.
#[test]
fn a_line_irlume_does_not_read_as_pam_does_is_named() {
    let stack = |line: &str| {
        format!("#%PAM-1.0\nauth [success=1 default=ignore] pam_x.so\n{line}\nauth substack password-auth\n")
    };
    for (line, why) in [
        (
            "auht optional pam_foo.so",
            Unread::UnknownType { names_stack: false },
        ),
        (
            "auht include password-auth",
            Unread::UnknownType { names_stack: true },
        ),
        (
            "auht substack password-auth",
            Unread::UnknownType { names_stack: true },
        ),
        ("\u{a0}auth optional pam_foo.so", Unread::Blank('\u{a0}')),
        ("\u{b}session optional pam_foo.so", Unread::Blank('\u{b}')),
        ("\u{c}auth optional pam_foo.so", Unread::Blank('\u{c}')),
        ("auth\u{b}optional pam_foo.so", Unread::Blank('\u{b}')),
        ("auth optional\rpam_foo.so", Unread::Blank('\r')),
        (
            "auth [success=1\u{2003}default=2] pam_foo.so",
            Unread::Blank('\u{2003}'),
        ),
        (
            "\u{feff}auth optional pam_foo.so",
            Unread::UnknownType { names_stack: false },
        ),
        (
            "-[auth] optional pam_foo.so",
            Unread::UnknownType { names_stack: false },
        ),
        (
            "sufficient pam_irlume.so",
            Unread::UnknownType { names_stack: false },
        ),
        ("auth optional pam_foo.so\0 # x", Unread::Nul),
        ("# a comment \0", Unread::Nul),
        ("@include", Unread::IncludeWithoutFile),
        ("auth substack", Unread::SubstackWithoutStack),
        ("auth optional .so", Unread::NoModuleName),
        ("auth optional /usr/lib64/security/", Unread::NoModuleName),
        ("auth optional ?.so", Unread::NoModuleName),
        ("auth substack .d", Unread::NoModuleName),
    ] {
        let text = stack(line);
        let found = unreadable_line(&text).unwrap_or_else(|| panic!("{line:?}"));
        assert_eq!(
            (found.number, found.text, found.why),
            (3, line, why),
            "{line:?}"
        );
    }
    for line in [
        "auth optional pam_foo.so",
        "AUTH [SUFFICIENT] [pam_foo.so]",
        "[-auth] optional pam_foo.so",
        "auth",
        "auth optional",
        "auth [success = 1 default=ignore] pam_foo.so",
        "auth include",
        "auth include no-such-stack",
        "@include common-auth",
        "auth optional pam_foo.so # a comment with \u{a0} in it",
        "auth optional pam_foo.so arg\u{1b}",
        "  \t  ",
        "",
    ] {
        assert_eq!(unreadable_line(&stack(line)), None, "{line:?}");
    }
    // libpam reads the carriage return of a CRLF ending as part of the
    // line's last field, and a blank CRLF line as a line whose type is
    // a carriage return: the first line PAM reads is named. One in a
    // comment is not read.
    for ending in ["\r\n", "\r\r\n"] {
        let crlf = stack("auth optional pam_foo.so").replace('\n', ending);
        let found = unreadable_line(&crlf).unwrap();
        assert_eq!((found.number, found.why), (2, Unread::CrlfEnding));
        assert!(found.text.ends_with('\r'), "{:?}", found.text);
    }
    let blank = "#%PAM-1.0\n\r\nauth required pam_unix.so\n";
    assert_eq!(
        unreadable_line(blank).map(|l| (l.number, l.why)),
        Some((2, Unread::CrlfEnding))
    );
    let in_comments = "#%PAM-1.0\r\n# note\r\nauth required pam_unix.so # x\r\n";
    assert_eq!(unreadable_line(in_comments), None);
    assert!(!has_read_carriage_return(in_comments));
    assert!(has_read_carriage_return(blank));
    // A continued file is `has_line_continuation`'s to report.
    let continued = stack("auth optional pam_foo.so \\\n  \u{b}arg");
    assert!(has_line_continuation(&continued));
    assert_eq!(unreadable_line(&continued), None);
}

/// Inside a bracketed control libpam keeps every byte up to the `]`
/// (`_pam_tokenize`), and `_pam_parse_control` skips a vertical tab, form
/// feed or carriage return (`isspace`) before a pair, around its `=` and
/// between pairs, as a space: such a line is read as libpam reads it, the
/// same as with spaces. Anywhere else libpam splits fields at spaces,
/// tabs and newlines only, so the line is still named: between fields, in
/// the type, the module path or its arguments, in a control written
/// without brackets, never closed or rejected by libpam, and for a blank
/// libpam does not skip (#931).
#[test]
fn a_blank_libpam_skips_inside_a_bracketed_control_is_read() {
    let stack = |line: &str| {
        format!("#%PAM-1.0\nauth [success=1 default=ignore] pam_x.so\n{line}\nauth substack password-auth\n")
    };
    for blank in ['\u{b}', '\u{c}', '\r'] {
        let b = blank.to_string();
        for (written, plain) in [
            (
                format!("auth [success=1{b}default=ignore] pam_unix.so nullok"),
                "auth [success=1 default=ignore] pam_unix.so nullok",
            ),
            (
                format!("auth [success{b}={b}2{b}{b}default{b}={b}ignore] pam_unix.so"),
                "auth [success = 2  default = ignore] pam_unix.so",
            ),
            (
                format!("auth [{b}success=1 default=ignore{b}] pam_unix.so"),
                "auth [ success=1 default=ignore ] pam_unix.so",
            ),
            (
                format!("-auth [default=ignore{b}success=3] pam_fprintd.so"),
                "-auth [default=ignore success=3] pam_fprintd.so",
            ),
            (
                format!("auth [success=ok{b}new_authtok_reqd=ok{b}default=die] pam_unix.so"),
                "auth [success=ok new_authtok_reqd=ok default=die] pam_unix.so",
            ),
            (format!("auth [{b}] pam_unix.so"), "auth [ ] pam_unix.so"),
        ] {
            assert_eq!(unreadable_line(&stack(&written)), None, "{written:?}");
            assert!(!has_read_carriage_return(&stack(&written)), "{written:?}");
            let (h, p) = (head(&written).unwrap(), head(plain).unwrap());
            assert_eq!(h.phase, p.phase, "{written:?}");
            assert_eq!(numeric_actions(&h), numeric_actions(&p), "{written:?}");
            let (r, q) = (rule(&written).unwrap(), rule(plain).unwrap());
            assert_eq!((r.module, &r.args), (q.module, &q.args), "{written:?}");
        }
        // A CRLF ending, a NUL byte and a blank libpam does not skip are
        // named as before, blanks inside the control or not.
        let crlf = format!("auth [success=1{b}default=ignore] pam_unix.so\r");
        assert_eq!(
            unreadable_line(&stack(&crlf)).map(|l| l.why),
            Some(Unread::CrlfEnding),
            "{crlf:?}"
        );
        let nul = format!("auth [success=1{b}default=ignore] pam_unix.so\0");
        assert_eq!(
            unreadable_line(&stack(&nul)).map(|l| l.why),
            Some(Unread::Nul),
            "{nul:?}"
        );
        for other in ['\u{a0}', '\u{2003}'] {
            let line = format!("auth [success=1{other}default=ignore{b}] pam_unix.so");
            assert_eq!(
                unreadable_line(&stack(&line)).map(|l| l.why),
                Some(Unread::Blank(other)),
                "{line:?}"
            );
        }
        for line in [
            // Between fields.
            format!("auth{b}[success=1 default=ignore] pam_unix.so"),
            format!("auth [success=1 default=ignore]{b}pam_unix.so"),
            format!("auth [success=1 default=ignore] pam_unix.so{b}nullok"),
            format!("auth [success=1{b}default=ignore]{b} pam_unix.so"),
            // In the type, the module path and an argument.
            format!("{b}auth [success=1 default=ignore] pam_unix.so"),
            format!("au{b}th [success=1 default=ignore] pam_unix.so"),
            format!("[auth{b}] [success=1{b}default=ignore] pam_unix.so"),
            format!("auth [success=1{b}default=ignore] [pam_unix.so{b}]"),
            format!("auth [success=1 default=ignore] pam_unix.so [a{b}b]"),
            format!("auth [success=1{b}default=ignore] pam_unix.so null{b}ok"),
            // A stack an include names, and Debian's `@include`.
            format!("auth [include] [password{b}auth]"),
            format!("@include [common{b}auth]"),
            // A control without brackets, one never closed, and one
            // libpam rejects (a keyword is not one with a blank in it).
            format!("auth success=1{b}default=ignore pam_unix.so"),
            format!("auth [success=1{b}default=ignore pam_unix.so"),
            format!("auth [success=1{b}default=ignore"),
            format!("auth [required{b}] pam_unix.so"),
            format!("auth [success=1{b}bogus=2] pam_unix.so"),
            format!("auth [success=1{b}default=ignore\\]] pam_unix.so"),
        ] {
            assert_eq!(
                unreadable_line(&stack(&line)).map(|l| (l.number, l.why)),
                Some((3, Unread::Blank(blank))),
                "{line:?}"
            );
            assert_eq!(
                has_read_carriage_return(&stack(&line)),
                blank == '\r',
                "{line:?}"
            );
        }
    }
    // In a continued file a line may be the rest of the one before it,
    // with no control of its own: a carriage return anywhere in what
    // PAM reads is named.
    let continued = "#%PAM-1.0\nauth optional pam_foo.so \\\n  x\nauth [success=1\rdefault=ignore] pam_unix.so\n";
    assert!(has_line_continuation(continued));
    assert_eq!(unreadable_line(continued), None);
    assert_eq!(
        carriage_return_line(continued).map(|l| (l.number, l.why)),
        Some((4, Unread::Blank('\r')))
    );
    // A stack wired through such a control is wired as with spaces.
    let body = |control: &str| {
        format!(
            "#%PAM-1.0\nauth [{control}] pam_env.so\nauth include system-auth\n\
             account include system-auth\n"
        )
    };
    let plain = wire_verify_service(&body("success=ok default=ignore"));
    assert!(plain.1, "{}", plain.0);
    for blank in ['\u{b}', '\u{c}', '\r'] {
        let control = format!("success=ok{blank}default=ignore");
        let wired = wire_verify_service(&body(&control));
        assert_eq!(
            wired,
            (plain.0.replace("success=ok default=ignore", &control), true),
            "{blank:?}"
        );
    }
}

/// Only spaces and tabs lead a line away from its type, as in libpam's
/// `_pam_str_trim`; any other blank stays, and libpam reads it as part
/// of the type.
#[test]
fn directive_skips_only_spaces_and_tabs() {
    assert_eq!(directive(" \t auth required x # c"), "auth required x ");
    assert_eq!(directive("\u{b}auth required x"), "\u{b}auth required x");
    assert_eq!(directive("\u{a0}# c"), "\u{a0}");
}

/// A keyring module is the rule's module path, never an argument: a
/// `pam_exec.so` line that names one loads only pam_exec, so it neither
/// counts as a consumer nor hides the pair irlume supplies, and a
/// fingerprint keyring line goes below the real pam_fprintd line, not a
/// line that only names it.
#[test]
fn a_module_named_in_an_argument_is_not_that_module() {
    for line in [
        "auth optional pam_exec.so /usr/local/libexec/pam_gnome_keyring.so",
        "[auth] optional pam_exec.so /usr/local/libexec/pam_gnome_keyring.so",
        "[session] optional pam_exec.so /usr/local/libexec/pam_gnome_keyring.so",
    ] {
        assert_eq!(consumer_active_for(line, "gdm-fingerprint"), None, "{line}");
    }
    let stack = "#%PAM-1.0\n\
                 [auth] optional pam_exec.so /usr/local/libexec/check-pam_fprintd.so\n\
                 auth sufficient pam_fprintd.so\n\
                 [auth] optional pam_exec.so /usr/local/libexec/pam_gnome_keyring.so\n\
                 [session] optional pam_exec.so /usr/local/libexec/pam_gnome_keyring.so\n";
    let (wired, changed) = wire_fp_keyring(stack, "gdm-fingerprint");
    assert!(changed, "{wired}");
    let lines: Vec<&str> = wired.lines().collect();
    let fprintd = lines
        .iter()
        .position(|l| *l == "auth sufficient pam_fprintd.so")
        .unwrap();
    let keyring = lines
        .iter()
        .position(|l| irlume_rule_has_arg(l, "keyring"))
        .unwrap();
    assert!(keyring > fprintd, "{wired}");
    assert!(wired.contains(FP_GKR_SESSION), "{wired}");
    // A session line that loads kwallet and names gnome-keyring in its
    // arguments is no gnome-keyring session line.
    let handoff = format!(
        "{KEYRING_UNSEAL}\nauth optional pam_gnome_keyring.so\n\
         session optional pam_kwallet5.so note=pam_gnome_keyring.so\n"
    );
    let found = keyring_handoff(&handoff, "plasmalogin").unwrap();
    assert_eq!(found.complete, None);
    assert_eq!(found.auth_only, vec!["pam_gnome_keyring.so"]);
}

#[test]
fn only_if_gating_is_matched_the_way_gkr_pam_matches_it() {
    // gkr-pam's `evaluate_inlist` matches whole comma-separated items, so a
    // prefix must NOT satisfy it: `only_if=gdm` leaves gdm-fingerprint out.
    let line = "-auth optional pam_gnome_keyring.so only_if=gdm,gdm-password";
    assert_eq!(
        consumer_active_for(line, "gdm-password"),
        Some("pam_gnome_keyring.so")
    );
    assert_eq!(consumer_active_for(line, "gdm-fingerprint"), None);
    assert_eq!(
        consumer_active_for(
            "-auth optional pam_gnome_keyring.so only_if=gdm",
            "gdm-fingerprint"
        ),
        None,
        "a prefix must not satisfy a whole-item list"
    );
    // No only_if= at all → active everywhere. kwallet has no such option.
    assert_eq!(
        consumer_active_for("-auth optional pam_gnome_keyring.so", "anything"),
        Some("pam_gnome_keyring.so")
    );
    assert_eq!(
        consumer_active_for("-auth optional pam_kwallet5.so", "plasmalogin"),
        Some("pam_kwallet5.so")
    );
    // A commented line is never a consumer.
    assert_eq!(
        consumer_active_for("# -auth optional pam_gnome_keyring.so", "plasmalogin"),
        None
    );
}

#[test]
fn a_keyring_line_gated_off_for_this_service_is_not_a_hand_off() {
    // The stack names pam_gnome_keyring on both halves, but `only_if=` means
    // every entry point returns PAM_SUCCESS without reading the token. A
    // module-name grep would call this complete and reassure the user that a
    // wallet will open when nothing will.
    let gated = "#%PAM-1.0\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth       substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
-auth      optional      pam_gnome_keyring.so only_if=gdm-password\n\
session    include       password-auth\n\
-session   optional      pam_gnome_keyring.so auto_start only_if=gdm-password\n";
    assert_eq!(
        keyring_handoff(gated, "gdm-password").unwrap().complete,
        Some("pam_gnome_keyring.so"),
        "on the listed service it really is a hand-off"
    );
    let h = keyring_handoff(gated, "gdm-fingerprint").expect("releases a credential");
    assert_eq!(
        h.complete, None,
        "gated off here, so nothing opens the wallet"
    );
    assert!(h.auth_only.is_empty());
}

#[test]
fn wire_fp_keyring_supplies_a_consumer_when_the_existing_one_is_gated_off() {
    // Same trap on the fingerprint path: a gated line must not suppress the
    // consumer we would otherwise add, or the unlock silently does nothing.
    let gated = "#%PAM-1.0\nauth       required      pam_fprintd.so\n\
-auth      optional      pam_gnome_keyring.so only_if=gdm-password\n\
-session   optional      pam_gnome_keyring.so auto_start only_if=gdm-password\n";
    let (w, changed) = wire_fp_keyring(gated, "gdm-fingerprint");
    assert!(changed);
    assert!(
        w.contains(KEYRING_TAG),
        "must add our own consumer, the existing one stands down here"
    );
    // And on the service the existing line DOES cover, we add nothing.
    let (w2, _) = wire_fp_keyring(gated, "gdm-password");
    assert!(!w2.contains(KEYRING_TAG));
}

#[test]
fn a_split_handoff_across_two_modules_is_not_complete() {
    // The reason the halves are paired per module: kwallet5 reads the token
    // but has no session line, while gnome-keyring has only a session line.
    // Counting the halves separately would call this complete; nothing opens.
    let split = "#%PAM-1.0\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth       substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
-auth      optional      pam_kwallet5.so\n\
session    include       password-auth\n\
-session   optional      pam_gnome_keyring.so auto_start\n";
    let h = keyring_handoff(split, "plasmalogin").expect("releases a credential");
    assert_eq!(h.complete, None);
    assert_eq!(h.auth_only, vec!["pam_kwallet5.so"]);
}

#[test]
fn plasmalogin_with_kwallet_has_a_complete_handoff() {
    let h = keyring_handoff(PLASMA_WIRED, "plasmalogin").expect("stack releases a credential");
    // The jump skips exactly the substack and lands on the permit, so the
    // vendor kwallet auth line below it does observe our PAM_AUTHTOK.
    assert_eq!(h.complete, Some("pam_kwallet5.so"));
    assert!(h.auth_only.is_empty());
}

#[test]
fn what_we_wire_is_what_the_handoff_check_approves() {
    // Closes the loop between the two halves: the wiring must insert the
    // unseal line ABOVE the vendor's kwallet auth line, which is exactly the
    // order the check demands. If either side moves, this fails rather than
    // shipping a stack we wire and then warn about.
    let (wired, changed) = wire_greeter_impl(PLASMA_VENDOR, true, false, true);
    assert!(changed);
    let h = keyring_handoff(&wired, "plasmalogin").expect("a wired greeter releases a credential");
    assert_eq!(h.complete, Some("pam_kwallet5.so"));
    assert!(h.auth_only.is_empty());
    let face = wired.find("pam_irlume.so unseal").unwrap();
    let kwallet = wired.find("pam_kwallet5.so").unwrap();
    assert!(face < kwallet, "our line must precede the wallet's");
}

#[test]
fn arch_include_greeter_we_wire_also_passes_the_handoff_check() {
    const ARCH_VENDOR: &str = "#%PAM-1.0\n\
auth        include     system-login\n\
-auth       optional    pam_kwallet5.so\n\
account     include     system-login\n\
session     include     system-login\n\
-session    optional    pam_kwallet5.so auto_start\n";
    let (wired, changed) = wire_greeter_impl(ARCH_VENDOR, true, false, true);
    assert!(changed);
    let h = keyring_handoff(&wired, "plasmalogin").expect("a wired greeter releases a credential");
    assert_eq!(h.complete, Some("pam_kwallet5.so"));
    assert!(h.auth_only.is_empty());
}

#[test]
fn plasmalogin_without_any_keyring_module_is_flagged() {
    let stripped: String = PLASMA_WIRED
        .lines()
        .filter(|l| !l.contains("pam_kwallet5.so"))
        .collect::<Vec<_>>()
        .join("\n");
    let h = keyring_handoff(&stripped, "plasmalogin").expect("stack releases a credential");
    // Nothing reads the released password: this is the silent case that used
    // to report as "wired ✓" while the wallet kept prompting.
    assert_eq!(h.complete, None);
    assert!(h.auth_only.is_empty());
}

#[test]
fn kwallet_above_the_irlume_line_does_not_count_as_a_consumer() {
    // Ordering, not mere presence, is what matters: an auth line ABOVE ours
    // runs before the token exists, so the wallet stays locked.
    let above = "#%PAM-1.0\n\
-auth      optional      pam_kwallet5.so\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth       substack      password-auth\n\
-session   optional      pam_kwallet5.so auto_start\n";
    let h = keyring_handoff(above, "plasmalogin").expect("stack releases a credential");
    assert_eq!(
        h.complete, None,
        "a consumer above our line cannot see the token"
    );
    assert!(h.auth_only.is_empty());
}

#[test]
fn arch_include_layout_handoff_is_detected() {
    let arch = "#%PAM-1.0\n\
auth       sufficient   pam_irlume.so unseal ondemand kr\n\
auth       include     system-login\n\
auth       optional                     pam_irlume.so reseal\n\
-auth      optional    pam_kwallet5.so\n\
-session   optional    pam_kwallet5.so auto_start\n";
    let h = keyring_handoff(arch, "plasmalogin").expect("stack releases a credential");
    assert_eq!(h.complete, Some("pam_kwallet5.so"));
    assert!(h.auth_only.is_empty());
}

#[test]
fn auth_line_without_a_session_line_is_reported_separately() {
    // pam_kwallet5 derives the key at auth time but it is the SESSION line
    // that starts the daemon and hands it over; auth alone opens nothing.
    let no_session: String = PLASMA_WIRED
        .lines()
        .filter(|l| !(l.contains("pam_kwallet5.so") && l.contains("session")))
        .collect::<Vec<_>>()
        .join("\n");
    let h = keyring_handoff(&no_session, "plasmalogin").expect("stack releases a credential");
    assert_eq!(h.complete, None);
    assert_eq!(h.auth_only, vec!["pam_kwallet5.so"]);
}

#[test]
fn gnome_keyring_counts_as_a_consumer_too() {
    let gnome = PLASMA_WIRED.replace("pam_kwallet5.so", "pam_gnome_keyring.so");
    let h = keyring_handoff(&gnome, "plasmalogin").expect("stack releases a credential");
    assert_eq!(h.complete, Some("pam_gnome_keyring.so"));
    assert!(h.auth_only.is_empty());
}

#[test]
fn a_verify_only_stack_is_not_judged_for_a_wallet() {
    // sudo / polkit carry the plain verify stanza: no `unseal`, so no
    // credential is released and there is nothing for a wallet to consume.
    let sudo = "#%PAM-1.0\nauth       sufficient                   pam_irlume.so\n\
@include common-auth\n";
    assert!(keyring_handoff(sudo, "plasmalogin").is_none());
}

#[test]
fn a_commented_out_keyring_line_is_not_a_consumer() {
    let commented = PLASMA_WIRED.replace(
        "-auth      optional      pam_kwallet5.so",
        "#-auth      optional      pam_kwallet5.so",
    );
    let h = keyring_handoff(&commented, "plasmalogin").expect("stack releases a credential");
    assert_eq!(h.complete, None);
    assert!(h.auth_only.is_empty());
}

#[test]
fn passwd_substack_matcher() {
    assert!(is_passwd_substack(
        "auth     substack      password-auth",
        "auth"
    ));
    assert!(is_passwd_substack("auth  include system-auth", "auth"));
    assert!(is_passwd_substack(
        "session include password-auth",
        "session"
    ));
    assert!(!is_passwd_substack("auth required pam_unix.so", "auth"));
    assert!(!is_passwd_substack("# auth substack password-auth", "auth"));
}

#[test]
fn dm_pam_services_maps_each_login_manager_to_its_services() {
    // GDM (and the Debian gdm3 alias) drive a separate fingerprint service.
    assert_eq!(
        dm_pam_services("gdm"),
        ("gdm-password", Some("gdm-fingerprint"))
    );
    assert_eq!(
        dm_pam_services("gdm3"),
        ("gdm-password", Some("gdm-fingerprint"))
    );
    // Single-greeter DMs: KDE/others put fingerprint on the lock screen, so
    // no separate fingerprint service here.
    assert_eq!(dm_pam_services("sddm"), ("sddm", None));
    assert_eq!(dm_pam_services("plasmalogin"), ("plasmalogin", None));
    assert_eq!(dm_pam_services("lightdm"), ("lightdm", None));
    assert_eq!(dm_pam_services("greetd"), ("greetd", None));
    assert_eq!(dm_pam_services("ly"), ("ly", None));
    assert_eq!(dm_pam_services("cosmic-greeter"), ("cosmic-greeter", None));
    // Anything unrecognised is named "(unknown)" with no fingerprint service.
    assert_eq!(dm_pam_services("mystery-dm"), ("(unknown)", None));
}

/// A templated unit carries its instance in the unit name, and the tables
/// here are keyed on the bare name. `ly@tty2` must reduce to `ly`, or a DM
/// irlume fully supports reads as unknown and gets no wiring.
#[test]
fn a_template_instance_reduces_to_the_base_display_manager_name() {
    for (unit, want) in [
        ("ly@tty2.service", "ly"),
        ("ly@tty1.service", "ly"),
        ("ly.service", "ly"),
        ("sddm.service", "sddm"),
    ] {
        let stem = std::path::Path::new(unit)
            .file_stem()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let base = stem.split('@').next().unwrap_or(&stem);
        assert_eq!(base, want, "{unit}");
        assert!(
            dm_pam_services(base).0 != "(unknown)",
            "{unit} must resolve to a known PAM service"
        );
    }
}

/// The `.wants` fallback exists for display managers that set no
/// `display-manager.service`, and must not start reporting arbitrary enabled
/// units as the login manager.
#[test]
fn the_wants_fallback_only_matches_known_display_managers() {
    for dm in WANTS_ONLY_DMS {
        assert!(
            DM_PAM_SERVICES.iter().any(|(name, _, _)| name == dm),
            "{dm} is matched in .wants but is not a login manager irlume knows"
        );
        assert!(dm_wirable(dm), "{dm} is detected but cannot be wired");
    }
    // Plenty of unrelated services live in these directories.
    for other in ["NetworkManager", "sshd", "docker", "bluetooth"] {
        assert!(
            !WANTS_ONLY_DMS.contains(&other),
            "{other} must never be read as a display manager"
        );
    }
}

#[test]
fn a_login_manager_is_recognized_only_when_something_can_wire_it() {
    // Walk the whole table, so a login manager added later cannot claim
    // support without a recipe. `ly` is the case that motivated this: it
    // mapped to a `ly` PAM service that no `Svc` covered, so `login enable`
    // never touched it while doctor called the machine supported. Every row
    // now has a recipe, and this fails if one is added without.
    for (dm, greeter, fp) in DM_PAM_SERVICES {
        assert!(dm_wirable(dm), "{dm} is claimed as supported");
        assert!(service_wirable(greeter), "{dm} greeter {greeter}");
        if let Some(fp) = fp {
            assert!(service_wirable(fp), "{dm} fingerprint service {fp}");
        }
    }
    // Never heard of it at all: the pre-existing case, still false.
    assert!(!dm_wirable("some-new-greeter"));
}

#[test]
fn surface_facts_cover_every_wirable_service_in_report_order() {
    // The order is the order the human report prints, and the ids are
    // published by `login status --json`. Both are API: the first would
    // reshuffle a report people paste into bug threads, the second would
    // break a consumer keying off an id.
    let facts = surface_facts();
    let seen: Vec<(&str, &str)> = facts.iter().map(|f| (f.id, f.role)).collect();
    assert_eq!(
        seen,
        vec![
            ("gdm-password", ROLE_LOGIN),
            ("sddm", ROLE_LOGIN),
            ("lightdm", ROLE_LOGIN),
            ("plasmalogin", ROLE_LOGIN),
            ("cosmic-greeter", ROLE_LOGIN),
            ("greetd", ROLE_LOGIN),
            ("ly", ROLE_LOGIN),
            ("gdm-fingerprint", ROLE_LOGIN_FP),
            ("kde", ROLE_LOCK),
            ("sudo", ROLE_SUDO),
            ("polkit-1", ROLE_POLKIT),
        ]
    );
    for f in &facts {
        // A mode describes how face fires here; without wiring nothing fires.
        assert_eq!(f.mode.is_some(), f.wired, "{} mode vs wired", f.id);
        // An absent service is still reported, and reports nothing wired.
        assert!(f.present || !f.wired, "{} wired while absent", f.id);
    }
}

#[test]
fn label_of_takes_the_basename() {
    assert_eq!(label_of("/etc/pam.d/gdm-password"), "gdm-password");
    assert_eq!(label_of("/etc/pam.d/kde"), "kde");
    assert_eq!(label_of("sudo"), "sudo"); // no slash → whole string
}

#[test]
fn is_include_auth_layout_matches_only_the_inline_includes() {
    // Debian @include forms.
    assert!(is_include_auth_layout("@include common-auth"));
    assert!(is_include_auth_layout("@include login"));
    // Arch inline includes a success=N jump cannot skip.
    assert!(is_include_auth_layout(
        "auth       include     system-login"
    ));
    assert!(is_include_auth_layout("auth include system-local-login"));
    assert!(is_include_auth_layout("auth include system-auth"));
    // NOT an include-auth layout: a Fedora substack (atomic for jumps), a
    // different @include, or an include of a non-login file.
    assert!(!is_include_auth_layout(
        "auth     substack     password-auth"
    ));
    assert!(!is_include_auth_layout("@include common-account"));
    assert!(!is_include_auth_layout("auth include password-auth"));
    assert!(!is_include_auth_layout("account include system-login"));
}

#[test]
fn is_auth_directive_recognises_auth_lines_only() {
    assert!(is_auth_directive("auth required pam_unix.so"));
    assert!(is_auth_directive("-auth optional pam_gnome_keyring.so")); // leading '-'
    assert!(is_auth_directive("   auth   substack password-auth")); // leading ws
    assert!(!is_auth_directive("# auth required pam_unix.so")); // comment
    assert!(!is_auth_directive("account required pam_unix.so"));
    assert!(!is_auth_directive("session optional pam_unix.so"));
}

#[test]
fn wire_fp_keyring_inserts_between_fprintd_and_the_keyring_auth_line() {
    let (w, changed) = wire_fp_keyring(GDM_FP, "gdm-fingerprint");
    assert!(changed);
    let lines: Vec<&str> = w.lines().collect();
    let fp = lines
        .iter()
        .position(|l| l.contains("pam_fprintd.so"))
        .unwrap();
    let kr = lines
        .iter()
        .position(|l| l.contains("pam_irlume.so keyring"))
        .unwrap();
    let gk = lines
        .iter()
        .position(|l| l.trim_start().starts_with("auth") && l.contains("pam_gnome_keyring.so"))
        .unwrap();
    assert!(
        fp < kr && kr < gk,
        "keyring unseal must sit fprintd→keyring"
    );
    // Idempotent: a second pass is a no-op.
    let (w2, c2) = wire_fp_keyring(&w, "gdm-fingerprint");
    assert!(!c2 && w2 == w);
}

#[test]
fn fp_session_only_does_not_suppress_the_auth_consumer() {
    // Session half alone: nothing reads the token irlume releases.
    let stack = "auth required pam_fprintd.so\n\
-session optional pam_gnome_keyring.so auto_start\n";
    let (wired, changed) = wire_fp_keyring(stack, "gdm-fingerprint");
    assert!(changed);
    assert!(wired.contains(FP_GKR_AUTH), "{wired}");
    assert!(
        keyring_handoff(&wired, "gdm-fingerprint")
            .expect("wired stack releases a credential")
            .complete
            .is_some(),
        "the wired stack must form a complete hand-off:\n{wired}"
    );
}

#[test]
fn fp_auth_only_does_not_suppress_the_session_consumer() {
    // Auth half alone: the key is stashed and dropped, no daemon starts.
    let stack = "auth required pam_fprintd.so\n\
-auth optional pam_gnome_keyring.so\n";
    let (wired, changed) = wire_fp_keyring(stack, "gdm-fingerprint");
    assert!(changed);
    assert!(wired.contains(FP_GKR_SESSION), "{wired}");
    assert!(
        keyring_handoff(&wired, "gdm-fingerprint")
            .expect("wired stack releases a credential")
            .complete
            .is_some(),
        "the wired stack must form a complete hand-off:\n{wired}"
    );
}

#[test]
fn fp_consumer_above_the_anchor_does_not_count() {
    // Both halves present, but the auth half sits ABOVE pam_fprintd.so:
    // it runs before PAM_AUTHTOK exists, so it consumes nothing, and it
    // must not suppress a pair that would actually work.
    let stack = "-auth optional pam_gnome_keyring.so\n\
auth required pam_fprintd.so\n\
-session optional pam_gnome_keyring.so auto_start\n";
    let (wired, changed) = wire_fp_keyring(stack, "gdm-fingerprint");
    assert!(changed);
    let release = wired
        .find("pam_irlume.so keyring")
        .expect("unseal line present");
    let tagged_auth = wired.find(FP_GKR_AUTH).expect("tagged auth supplied");
    assert!(
        release < tagged_auth,
        "the supplied consumer must sit below the release:\n{wired}"
    );
}

// Regression for the vendor-override path: the transform refusing (a
// continued vendor file has no judgeable lines) must refuse the
// materialization too. This branch used to discard `changed`, write an
// override with NO irlume line over the vendor file, and report ✓.
#[test]
fn wire_service_override_does_not_materialize_a_refused_vendor_stack() {
    let dir = TestDir::new("override-refused");
    let vendor = dir.0.join("plasmalogin.vendor");
    std::fs::write(
        &vendor,
        "auth substack \\\n    password-auth\nsession include password-auth\n",
    )
    .unwrap();
    let etc = dir.0.join("plasmalogin");
    let svc = Svc {
        etc: leak(&etc),
        vendor: Some(leak(&vendor)),
    };
    let wire = |c: &str| wire_greeter_impl(c, true, false, true);
    let outcome = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(outcome.change, PlannedChange::NoAnchor);
    assert!(
        !etc.exists(),
        "a refused transform must not create an override"
    );
    assert!(
        !outcome.message.starts_with('✓'),
        "refusal must not read as successful wiring: {}",
        outcome.message
    );
}

#[test]
fn wire_fp_keyring_needs_an_fprintd_anchor() {
    // No pam_fprintd line → nothing to anchor to → unchanged.
    let (w, changed) = wire_fp_keyring("#%PAM-1.0\nauth required pam_unix.so\n", "gdm-fingerprint");
    assert!(!changed);
    assert_eq!(w, "#%PAM-1.0\nauth required pam_unix.so\n");
    // A commented fprintd line is not an anchor either.
    let (_, c) = wire_fp_keyring(
        "#%PAM-1.0\n# auth required pam_fprintd.so\n",
        "gdm-fingerprint",
    );
    assert!(!c);
}

#[test]
fn wire_greeter_keyring_only_in_include_layout_adds_no_face_line() {
    // face=false, keyring=true on a @include greeter: keyring + reseal ride
    // in, but no face `unseal` line and no permit landing.
    let (w, changed) = wire_greeter_impl(COSMIC, false, true, true);
    assert!(changed);
    assert!(w.contains("pam_irlume.so keyring"));
    assert!(w.contains("pam_irlume.so reseal"));
    assert!(!w.contains("unseal")); // no face line at all
}

#[test]
fn wire_greeter_without_any_auth_anchor_is_a_noop() {
    // No include layout, no password substack, no auth directive → unchanged.
    let src = "#%PAM-1.0\naccount required pam_unix.so\nsession required pam_unix.so\n";
    let (w, changed) = wire_greeter_impl(src, true, false, false);
    assert!(!changed);
    assert_eq!(w, src);
}

// Regression: face-sudo was dead code on Debian/Ubuntu. The old anchor only
// matched lines whose first token is `auth`, and Ubuntu 26.04's
// /etc/pam.d/sudo has none (session lines plus `@include common-auth`), so
// the stanza was appended at EOF — after the password stack, where it can
// never grant: a wrong password dies in common-auth's pam_deny first, a
// right one already succeeded via pam_unix.
#[test]
fn face_sudo_wires_above_the_ubuntu_include_layout() {
    // Verbatim from `podman run ubuntu:26.04` with the sudo package installed.
    const UBUNTU_SUDO: &str = "#%PAM-1.0\n\n# Set up user limits from /etc/security/limits.conf.\nsession    required   pam_limits.so\n\nsession    required   pam_env.so readenv=1 user_readenv=0\nsession    required   pam_env.so readenv=1 envfile=/etc/default/locale user_readenv=0\n\n@include common-auth\n@include common-account\n@include common-session-noninteractive\n";
    let (wired, changed) = wire_verify_service(UBUNTU_SUDO);
    assert!(changed);
    let lines: Vec<&str> = wired.lines().collect();
    let stanza = lines.iter().position(|l| l.contains(MODULE)).unwrap();
    let common_auth = lines
        .iter()
        .position(|l| l.trim_start().starts_with("@include common-auth"))
        .unwrap();
    assert!(
        stanza < common_auth,
        "stanza must precede the password stack:\n{wired}"
    );
    assert!(
        !wired.trim_end().ends_with(VERIFY_STANZA),
        "must not append at EOF"
    );
    // The `session pam_env` line above it is not an auth anchor.
    assert!(stanza > 1, "{wired}");
}

// Regression found on hardware during the 0.7.0 soak: stripping
// /etc/pam.d/gdm-fingerprint on a wired box survived BOTH a manual
// `login reconcile` and the path unit's automatic run, because the
// "is anything broken?" check only looked at the login greeter and the
// lock screen. sudo and polkit had the same blind spot.
#[test]
fn every_wired_surface_counts_as_a_regression_not_just_the_greeter() {
    let dir = TestDir::new("surfaces");
    let wired = dir.0.join("wired");
    let polkit_ok = dir.0.join("polkit_ok");
    let stripped = dir.0.join("stripped");
    let vendor = dir.0.join("vendor");
    std::fs::write(&wired, "auth sufficient pam_irlume.so\n").unwrap();
    // polkit's INTACT shape is the abort=die stanza; a plain `sufficient`
    // there is the pre-#424 wiring whose shake-decline does nothing.
    std::fs::write(
        &polkit_ok,
        format!(
            "{}\nauth include system-auth\n",
            stanzas::POLKIT_VERIFY_STANZA
        ),
    )
    .unwrap();
    std::fs::write(&stripped, "auth include system-auth\n").unwrap();
    std::fs::write(&vendor, "auth include system-auth\n").unwrap();
    let gone = dir.0.join("gone");

    // Nothing recorded as wired: nothing to maintain.
    assert!(!surfaces_regressed(None, None, &[]));
    // Intact surfaces are not regressions.
    assert!(!surfaces_regressed(
        Some((&wired, None)),
        Some((&polkit_ok, None)),
        &[(&wired, None)]
    ));
    // Each surface on its own must trigger a repair.
    assert!(surfaces_regressed(Some((&stripped, None)), None, &[]));
    // sudo is materialized from a vendor copy where the distribution
    // ships one only there (openSUSE Tumbleweed), so it follows polkit:
    // deleted with the vendor copy still present is a regression, deleted
    // with none is not ours to restore.
    assert!(surfaces_regressed(Some((&gone, Some(&vendor))), None, &[]));
    assert!(!surfaces_regressed(Some((&gone, None)), None, &[]));
    assert!(surfaces_regressed(None, Some((&stripped, None)), &[]));
    // The 0.9.0 polkit shape: module present on a plain `sufficient`.
    // Presence alone said "not regressed", every packaging lane's
    // post-upgrade reconcile no-opped, and the head-shake decline
    // silently did nothing while doctor claimed it worked.
    assert!(
        surfaces_regressed(None, Some((&wired, None)), &[]),
        "a pre-abort=die polkit stanza must count as regressed so the \
         upgrade migrates it"
    );
    assert!(surfaces_regressed(None, None, &[(&stripped, None)]));
    // polkit deleted while a vendor copy remains is re-materializable, so it
    // IS a regression; deleted with no vendor is not ours to restore.
    assert!(surfaces_regressed(None, Some((&gone, Some(&vendor))), &[]));
    assert!(!surfaces_regressed(None, Some((&gone, None)), &[]));
    // A fingerprint service deleted while a vendor copy remains is
    // re-materializable, so it IS a regression; absent with no vendor is not.
    assert!(surfaces_regressed(None, None, &[(&gone, Some(&vendor))]));
    assert!(!surfaces_regressed(None, None, &[(&gone, None)]));
    // A surface we never wired is ignored even when stripped.
    assert!(!surfaces_regressed(None, None, &[]));
}

#[test]
fn wire_lock_without_an_auth_anchor_is_a_noop() {
    let (w, c) = wire_lock("#%PAM-1.0\naccount required pam_unix.so\n");
    assert!(!c);
    assert_eq!(w, "#%PAM-1.0\naccount required pam_unix.so\n");
}

#[test]
fn status_report_labels_and_login_wired_agree() {
    // The report's rows are the greeters, the fingerprint service, the lock
    // screen, then sudo and polkit, in that order. Pinned through the
    // testable seam (KDE fallback): the live status_report() reads the
    // host filesystem and would pick a different lock surface on
    // Omarchy or Cinnamon, breaking the exact-label assertion.
    let rows = report::status_report_for(false, false);
    let labels: Vec<&str> = rows.iter().map(|(l, _, _)| l.as_str()).collect();
    assert_eq!(
        labels,
        vec![
            "gdm-password",
            "sddm",
            "lightdm",
            "plasmalogin",
            "cosmic-greeter",
            "greetd",
            "ly",
            "gdm-fingerprint",
            "kde",
            "sudo",
            "polkit (apps)",
        ]
    );
    // The TUI's login state is exactly "any row but sudo and polkit is
    // wired", read from the same facts as the rows.
    let any_login = rows[..rows.len() - 2].iter().any(|(_, _, w)| *w);
    assert_eq!(login_wired_by_mode(), any_login);
}

#[test]
fn effective_uid_matches_the_real_euid() {
    // SAFETY: takes no arguments, reads only this process's own
    // credentials, and is specified as always succeeding.
    assert_eq!(effective_uid(), unsafe { libc::geteuid() });
}

#[test]
fn wired_marker_round_trips_flags_and_clears_on_disable() {
    let _guard = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TestDir::new("wired-marker");
    let old = std::env::var_os("IRLUME_STATE_DIR");
    std::env::set_var("IRLUME_STATE_DIR", &dir.0);
    // No marker → reconcile has nothing to maintain.
    assert_eq!(read_wired_marker(), None);
    // Enable with only --with-polkit is recorded (login=true, sudo=false,
    // polkit=true, lock=false).
    write_wired_marker(
        true,
        &WiredMarker {
            login: true,
            sudo: false,
            polkit: true,
            lock: false,
            face_lock_intent: false,
        },
    );
    assert_eq!(
        read_wired_marker(),
        Some(WiredMarker {
            login: true,
            sudo: false,
            polkit: true,
            lock: false,
            face_lock_intent: false,
        })
    );
    // Re-enable with both flags + the lock screen overwrites cleanly.
    write_wired_marker(
        true,
        &WiredMarker {
            login: true,
            sudo: true,
            polkit: true,
            lock: true,
            face_lock_intent: false,
        },
    );
    assert_eq!(
        read_wired_marker(),
        Some(WiredMarker {
            login: true,
            sudo: true,
            polkit: true,
            lock: true,
            face_lock_intent: false,
        })
    );
    // Decoupled opt-in marker (login=false, sudo=true) round-trips cleanly.
    write_wired_marker(
        true,
        &WiredMarker {
            login: false,
            sudo: true,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        },
    );
    assert_eq!(
        read_wired_marker(),
        Some(WiredMarker {
            login: false,
            sudo: true,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        })
    );
    // A marker written before with_login / with_lock existed reads back with
    // login=true and lock=false.
    irlume_common::write_0600(&wired_marker_path(), b"with_sudo=true\nwith_polkit=false\n")
        .unwrap();
    assert_eq!(
        read_wired_marker(),
        Some(WiredMarker {
            login: true,
            sudo: true,
            polkit: false,
            lock: false,
            face_lock_intent: false,
        })
    );
    // Disable clears the marker so the self-heal service stays quiet.
    write_wired_marker(false, &WiredMarker::default());
    assert_eq!(read_wired_marker(), None);
    match old {
        Some(v) => std::env::set_var("IRLUME_STATE_DIR", v),
        None => std::env::remove_var("IRLUME_STATE_DIR"),
    }
}

/// `login reconcile` changes nothing on NixOS, so a self-heal marker there
/// (an older reconcile adopted the module's lines into one) never offers
/// that repair, whatever the marker claims.
#[test]
fn reconcile_is_never_needed_on_nixos() {
    let _guard = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TestDir::new("reconcile-nixos");
    let old: Vec<_> = ["IRLUME_STATE_DIR", crate::os_release::OS_RELEASE_ENV]
        .into_iter()
        .map(|key| (key, std::env::var_os(key)))
        .collect();
    std::env::set_var("IRLUME_STATE_DIR", &dir.0);
    let os_release = dir.0.join("os-release");
    std::fs::write(&os_release, "NAME=NixOS\nID=nixos\n").unwrap();
    std::env::set_var(crate::os_release::OS_RELEASE_ENV, &os_release);
    write_wired_marker(
        true,
        &WiredMarker {
            login: true,
            sudo: true,
            polkit: true,
            lock: true,
            face_lock_intent: true,
        },
    );
    let needed = reconcile_needed();
    for (key, value) in old {
        match value {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }
    assert!(!needed);
}

#[test]
fn omarchy_dedicated_lane_yields_only_when_both_facts_hold() {
    assert!(!stock_lane_yielded_for(false, false));
    assert!(
        !stock_lane_yielded_for(false, true),
        "a non-Omarchy host never yields"
    );
    assert!(
        !stock_lane_yielded_for(true, false),
        "no dedicated lane, nothing to yield to"
    );
    assert!(stock_lane_yielded_for(true, true));
}

/// The effective lock want and the recorded yield intent are complements:
/// exactly one of them is true whenever face-on-lock was wanted, and the
/// intent can never survive into a state where the wiring also happened.
#[test]
fn the_effective_lock_want_and_the_yield_intent_partition_face_lock() {
    for face_lock in [false, true] {
        for omarchy in [false, true] {
            for lane in [false, true] {
                let yielded = stock_lane_yielded_for(omarchy, lane);
                let effective = face_lock && !yielded;
                let intent = marker_face_lock_intent_for(face_lock, yielded);
                assert!(
                    !(effective && intent),
                    "wired and yielded at once: face_lock={face_lock} omarchy={omarchy} lane={lane}"
                );
                assert_eq!(
                    effective || intent,
                    face_lock,
                    "face_lock={face_lock} omarchy={omarchy} lane={lane}"
                );
            }
        }
    }
}

#[test]
fn wired_marker_round_trips_face_lock_intent_and_defaults_false() {
    let _guard = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TestDir::new("wired-marker-intent");
    let old = std::env::var_os("IRLUME_STATE_DIR");
    std::env::set_var("IRLUME_STATE_DIR", &dir.0);
    // An enable that wanted face-on-lock but yielded to the dedicated lane
    // records the intent, with the observed lock still false.
    write_wired_marker(
        true,
        &WiredMarker {
            login: true,
            sudo: false,
            polkit: false,
            lock: false,
            face_lock_intent: true,
        },
    );
    assert_eq!(
        read_wired_marker(),
        Some(WiredMarker {
            login: true,
            sudo: false,
            polkit: false,
            lock: false,
            face_lock_intent: true,
        })
    );
    // A marker written before #607 (no intent line) reads intent=false, so
    // an old marker can never trigger a reclaim on its own.
    irlume_common::write_0600(
        &wired_marker_path(),
        b"with_sudo=true\nwith_polkit=false\nwith_lock=true\n",
    )
    .unwrap();
    assert_eq!(
        read_wired_marker(),
        Some(WiredMarker {
            login: true,
            sudo: true,
            polkit: false,
            lock: true,
            face_lock_intent: false,
        })
    );
    match old {
        Some(v) => std::env::set_var("IRLUME_STATE_DIR", v),
        None => std::env::remove_var("IRLUME_STATE_DIR"),
    }
}

/// The reclaim is the exact posted read: marker present (the caller's
/// context), intent recorded, omarchy, dedicated lane gone, stock lane not
/// wired. Every missing fact must veto it.
#[test]
fn reclaim_needs_every_condition_of_the_posted_read() {
    assert!(lane_reclaim_for(true, true, false, false));
    assert!(
        !lane_reclaim_for(false, true, false, false),
        "no recorded intent, no reclaim"
    );
    assert!(!lane_reclaim_for(true, false, false, false), "not omarchy");
    assert!(
        !lane_reclaim_for(true, true, true, false),
        "the dedicated lane still exists"
    );
    assert!(
        !lane_reclaim_for(true, true, false, true),
        "the stock lane is already wired"
    );
}

/// The reverse direction: the dedicated lane APPEARED while our face line
/// sits in the stock lane. Only a lane we maintain, for a face want that
/// still holds, on omarchy, with something to remove.
#[test]
fn yield_on_lane_appear_needs_our_wire_and_a_live_face_want() {
    assert!(lane_yield_for(true, true, true, true, || true));
    assert!(
        !lane_yield_for(false, true, true, true, || true),
        "not omarchy"
    );
    assert!(
        !lane_yield_for(true, false, true, true, || true),
        "no dedicated lane"
    );
    assert!(
        !lane_yield_for(true, true, false, true, || true),
        "stock lane not wired: nothing to yield"
    );
    assert!(
        !lane_yield_for(true, true, true, false, || true),
        "the marker never said the lock was ours"
    );
    assert!(
        !lane_yield_for(true, true, true, true, || false),
        "face-on-lock is no longer wanted"
    );
    // Laziness is part of the contract: the want probe must never run when
    // the cheap facts already decided (production points it at the daemon).
    let mut probed = false;
    assert!(!lane_yield_for(true, true, true, false, || {
        probed = true;
        true
    }));
    assert!(!probed, "the want probe ran although with_lock=false");
}

/// The path unit must watch both Omarchy lanes so setup and removal reach
/// reconcile without waiting for the timer backstop. Pinned from the repo
/// because nothing else keeps the unit's list honest against the surfaces.
#[test]
fn reconcile_path_unit_watches_both_omarchy_lanes() {
    let unit = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/systemd/irlume-reconcile.path"
    ))
    .expect("the unit file ships in the repo");
    assert!(
        unit.contains("PathModified=/etc/pam.d/omarchy-lock-face"),
        "setup of the dedicated lane must wake reconcile"
    );
    assert!(
        unit.contains("PathModified=/etc/pam.d/omarchy-lock-password"),
        "removal of the dedicated lane must wake reconcile"
    );
}

#[test]
fn selinux_pp_honours_the_env_override_only_when_it_exists() {
    let _guard = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = TestDir::new("selinux-pp");
    let pp = dir.0.join("irlume.pp");
    std::fs::write(&pp, b"module").unwrap();
    let old = std::env::var_os("IRLUME_SELINUX_PP");
    // An existing override path is returned verbatim.
    std::env::set_var("IRLUME_SELINUX_PP", &pp);
    assert_eq!(selinux_pp(), Some(pp.to_string_lossy().into_owned()));
    // A nonexistent override is ignored (never returned) and the search
    // falls through to the packaged/in-repo locations instead.
    let missing = dir.0.join("missing.pp");
    std::env::set_var("IRLUME_SELINUX_PP", &missing);
    assert_ne!(selinux_pp().as_deref(), missing.to_str());
    match old {
        Some(v) => std::env::set_var("IRLUME_SELINUX_PP", v),
        None => std::env::remove_var("IRLUME_SELINUX_PP"),
    }
}

/// #1509: release binaries must never embed the build tree's absolute path
/// (`CARGO_MANIFEST_DIR`), while never falling back to a CWD-relative path.
#[test]
fn selinux_pp_candidates_keep_installed_order_and_omit_build_path_in_release() {
    let candidates = selinux_pp_candidates();
    let installed = [
        "/usr/share/selinux/packages/irlume.pp",
        "/usr/share/irlume/selinux/irlume.pp",
        "/usr/lib/irlume/selinux/irlume.pp",
    ];
    assert!(
        candidates.starts_with(&installed),
        "installed system policy paths must come first in priority order: {candidates:?}"
    );
    for path in candidates {
        assert!(
            Path::new(path).is_absolute(),
            "every SELinux policy candidate must be absolute, never cwd-relative: {path}"
        );
    }

    #[cfg(debug_assertions)]
    {
        assert_eq!(candidates.len(), 4, "{candidates:?}");
        assert_eq!(
            candidates[3],
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../packaging/selinux/irlume.pp"
            )
        );
    }

    #[cfg(not(debug_assertions))]
    {
        assert_eq!(candidates, &installed);
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        for path in candidates {
            assert!(
                !path.contains(manifest_dir),
                "release candidates must not embed CARGO_MANIFEST_DIR: {path}"
            );
        }
    }
}

#[test]
fn restoring_writes_the_recorded_content_back() {
    let dir = std::env::temp_dir().join(format!("irlume-restore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("sudo");
    std::fs::write(&file, "changed by apply\n").expect("write");

    restore_surface(&file, Some("the original\n"), None, None).expect("restore");
    assert_eq!(
        std::fs::read_to_string(&file).expect("read"),
        "the original\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_paths_irlume_manages_are_restorable() {
    // Found by attacking, not by review: a record naming /etc/shadow with a
    // CORRECT digest rewrote it. Only root can plant a record and root can
    // already write that file, so it was not an escalation, but it made
    // rollback a write-anywhere-as-root primitive gated on a directory mode.
    for managed in [
        "/etc/pam.d/sudo",
        "/etc/pam.d/kde",
        "/etc/pam.d/plasmalogin",
        "/etc/pam.d/polkit-1",
        "/etc/pam.d/gdm-password",
        // A sidecar is restorable because its surface is.
        "/etc/pam.d/sudo.pre-irlume",
    ] {
        assert!(
            files::is_managed_path(managed),
            "{managed} must be restorable"
        );
    }
    for stray in [
        "/etc/shadow",
        "/etc/passwd",
        "/etc/sudoers",
        "/root/.ssh/authorized_keys",
        "/etc/pam.d/../shadow",
        "/etc/pam.d/sshd",
        "/etc/pam.d/system-auth",
        "",
    ] {
        assert!(
            !files::is_managed_path(stray),
            "{stray} must NOT be restorable"
        );
    }
}

#[test]
fn restoring_puts_back_the_mode_not_just_the_bytes() {
    use std::os::unix::fs::PermissionsExt;
    // Codex found this on #178: write_atomic copies permissions from the
    // file it replaces, which is the wrong source and does not exist at all
    // when apply removed the file. A PAM stack that was 0640 coming back
    // 0644 is a real access change, not a cosmetic one.
    let dir = std::env::temp_dir().join(format!("irlume-restore-mode-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("greeter");
    std::fs::write(&file, "rewritten by apply\n").expect("write");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");

    // The recorded pre-change state: same bytes, but a tighter mode.
    let meta = crate::logintx::file_metadata(&file).expect("metadata");
    restore_surface(
        &file,
        Some("the original\n"),
        Some((0o640, meta.1, meta.2)),
        None,
    )
    .expect("restore");

    assert_eq!(
        std::fs::read_to_string(&file).expect("read"),
        "the original\n"
    );
    let mode = std::fs::metadata(&file).expect("stat").permissions().mode() & 0o7777;
    assert_eq!(
        mode, 0o640,
        "the recorded mode must come back, not the current one"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restoring_a_file_that_did_not_exist_removes_it() {
    // `disable` can remove a file outright. Writing an empty one instead
    // would leave a stub shadowing the vendor copy, which is not the same
    // as the file being absent.
    let dir = std::env::temp_dir().join(format!("irlume-restore-absent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("materialized-override");
    std::fs::write(&file, "irlume made this\n").expect("write");

    restore_surface(&file, None, None, None).expect("restore");
    assert!(!file.exists(), "the file must be gone, not empty");

    // Restoring an already-absent file is not an error: a rollback that
    // partly ran and is run again must be able to finish.
    restore_surface(&file, None, None, None).expect("restoring an absent file is fine");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wire_service_override_materialize_idempotent_then_remove() {
    let dir = TestDir::new("wsvc-override");
    ship_fedora_stacks(&dir.0);
    let vendor = dir.0.join("plasmalogin.vendor");
    std::fs::write(&vendor, VENDOR_GREETER).unwrap();
    let etc = dir.0.join("plasmalogin"); // no admin /etc copy yet
    let svc = Svc {
        etc: leak(&etc),
        vendor: Some(leak(&vendor)),
    };
    let wire = |c: &str| wire_greeter_impl(c, true, false, true);

    // First enable → materialize the override from the vendor copy.
    let msg = wire_service(&svc, true, true, &wire).unwrap();
    assert!(msg.message.contains("materialized override from"), "{msg}");
    assert!(etc.exists());
    let body = std::fs::read_to_string(&etc).unwrap();
    assert!(body.starts_with(CREATED_PREFIX));
    assert!(file_is_created_override(&etc));
    assert!(body.contains("pam_irlume.so unseal ondemand"));

    // Re-enable with the same inputs → recognised as already correct.
    let msg2 = wire_service(&svc, true, true, &wire).unwrap();
    assert!(msg2.message.contains("already correctly wired"), "{msg2}");

    // Disable → the created override is removed and the vendor copy restored.
    let msg3 = wire_service(&svc, false, true, &wire).unwrap();
    assert!(msg3.message.contains("removed override"), "{msg3}");
    assert!(!etc.exists());
}

#[test]
fn wire_service_override_skips_when_vendor_absent() {
    let dir = TestDir::new("wsvc-novendor");
    let etc = dir.0.join("plasmalogin");
    let vendor = dir.0.join("plasmalogin.vendor"); // never created
    let svc = Svc {
        etc: leak(&etc),
        vendor: Some(leak(&vendor)),
    };
    let wire = |c: &str| wire_greeter_impl(c, true, false, true);
    let msg = wire_service(&svc, true, true, &wire).unwrap();
    assert!(msg.message.contains("not installed (skipped)"), "{msg}");
    assert!(!etc.exists());
}

#[test]
fn wire_service_edit_skips_absent_and_anchorless_files() {
    let wire = |c: &str| wire_greeter_impl(c, true, false, false);

    // No /etc file at all → skipped.
    let dir = TestDir::new("wsvc-absent");
    let etc = dir.0.join("gdm-password");
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let msg = wire_service(&svc, true, true, &wire).unwrap();
    assert!(msg.message.contains("not installed (skipped)"), "{msg}");

    // Present but nothing to anchor to → skipped, no backup left behind.
    let dir2 = TestDir::new("wsvc-noanchor");
    let etc2 = dir2.0.join("greeter");
    std::fs::write(&etc2, "#%PAM-1.0\naccount required pam_unix.so\n").unwrap();
    let svc2 = Svc {
        etc: leak(&etc2),
        vendor: None,
    };
    let msg2 = wire_service(&svc2, true, true, &wire).unwrap();
    assert!(msg2.message.contains("no anchor to wire"), "{msg2}");
    assert!(!dir2.0.join(format!("greeter{BACKUP}")).exists());
}

#[test]
fn wire_service_edit_enable_backs_up_then_recognises_already_wired() {
    let dir = TestDir::new("wsvc-enable");
    // This test exercises backup/idempotence, not jumps inside Fedora's
    // shared session stack; supply a readable carrier without those jumps.
    std::fs::write(
        dir.0.join("password-auth"),
        "auth required pam_unix.so\nsession required pam_unix.so\n",
    )
    .unwrap();
    let etc = dir.0.join("gdm-password");
    std::fs::write(&etc, GDM).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, false);

    let msg = wire_service(&svc, true, true, &wire).unwrap();
    assert!(msg.message.contains("wired (backup"), "{msg}");
    assert!(dir.0.join(format!("gdm-password{BACKUP}")).exists());
    let after = std::fs::read_to_string(&etc).unwrap();
    assert!(content_has_module(&after));

    // Second identical enable is a recognised no-op (rebuilt from backup).
    let msg2 = wire_service(&svc, true, true, &wire).unwrap();
    assert!(msg2.message.contains("already correctly wired"), "{msg2}");
}

/// A surface irlume REFUSED to touch must be recorded as it is on disk, not
/// as absent.
///
/// The rollback precheck compares each recorded after-digest with the file,
/// so "absent before, absent after" about a file that exists reads as drift
/// and refuses the WHOLE transaction: a partly applied enable could not be
/// undone at all. `before: None` also means "remove it" to a restore, which
/// is the opposite of leaving it alone.
#[test]
fn a_refused_surface_is_recorded_as_it_stands() {
    let dir = TestDir::new("wsvc-refused-record");
    // A symlinked PAM path: every write refuses it, so an apply records it
    // with an error and touches nothing.
    let real = dir.0.join("real-sudo");
    std::fs::write(
        &real,
        "auth include system-auth
",
    )
    .unwrap();
    let etc = dir.0.join("sudo");
    std::os::unix::fs::symlink(&real, &etc).unwrap();

    inspect_target(&etc).expect_err("a symlink is refused");
    let rec = apply_surface(
        &Svc {
            etc: leak(&etc),
            vendor: None,
        },
        ROLE_SUDO,
        &wire_verify_service,
        true,
        false,
        &[],
    );
    assert!(rec.error.is_some(), "with the reason it was refused");
    assert!(
        std::fs::symlink_metadata(&etc).unwrap().is_symlink(),
        "and touched nothing"
    );
    assert_ne!(
        rec.after_sha256,
        crate::logintx::ABSENT,
        "the file exists, so recording it as absent makes the rollback see drift"
    );
    assert_eq!(
        rec.after_sha256,
        crate::logintx::sha256_hex(&std::fs::read(&etc).unwrap()),
        "the recorded digest is the file's own"
    );
    assert!(
        rec.before.is_some(),
        "before: None tells a restore to REMOVE a file irlume never touched"
    );
}

/// A disable that restores its backup must refuse a PAM path that is a
/// symlink, like every other write in this module.
///
/// The restore was a bare `rename`, and renaming over a symlink REPLACES the
/// link with a regular file: a distro that symlinks a PAM service would have
/// had the link silently converted, with the target left behind holding
/// whatever it held.
#[test]
fn wire_service_disable_refuses_to_restore_over_a_symlink() {
    let dir = TestDir::new("wsvc-symlink");
    let (wired, _) = wire_greeter_impl(GDM, true, true, false);

    // The real file lives elsewhere; the PAM path is a link to it.
    let real = dir.0.join("real-gdm-password");
    std::fs::write(&real, &wired).unwrap();
    let etc = dir.0.join("gdm-password");
    std::os::unix::fs::symlink(&real, &etc).unwrap();

    // A backup that matches the stripped file, so the restore branch is the
    // one taken.
    let (stripped, _) = unwire_lines(&wired);
    std::fs::write(dir.0.join(format!("gdm-password{BACKUP}")), &stripped).unwrap();

    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, false);
    let err = match wire_service(&svc, false, true, &wire) {
        Err(e) => e,
        Ok(msg) => panic!("restoring over a symlink must be refused, got: {msg}"),
    };
    assert!(
        err.to_lowercase().contains("symlink"),
        "the refusal must name why: {err}"
    );
    // The link is intact and still points at the real file.
    assert!(
        std::fs::symlink_metadata(&etc)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the PAM path must still be a symlink"
    );
}

#[test]
fn wire_service_edit_disable_strips_when_no_backup_exists() {
    // Wired file, no .pre-irlume backup → strip in place (not restore).
    let dir = TestDir::new("wsvc-strip");
    let (wired, _) = wire_greeter_impl(GDM, true, true, false);
    let etc = dir.0.join("gdm-password");
    std::fs::write(&etc, &wired).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, false);
    let msg = wire_service(&svc, false, true, &wire).unwrap();
    assert!(msg.message.contains("stripped irlume lines"), "{msg}");
    assert!(!msg.message.contains("backup kept")); // the no-backup phrasing
    let after = std::fs::read_to_string(&etc).unwrap();
    assert!(!content_has_module(&after));
}

#[test]
fn wire_service_edit_disable_reports_a_clean_file_as_not_wired() {
    let dir = TestDir::new("wsvc-clean");
    let etc = dir.0.join("gdm-password");
    std::fs::write(&etc, GDM).unwrap(); // never wired
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, false);
    let msg = wire_service(&svc, false, true, &wire).unwrap();
    assert!(msg.message.contains("not wired"), "{msg}");
}

/// A jump past an include's end that would newly run a line it used to skip
/// has moved, in the session phase too: this one skipped `pam_a.so`, and with
/// irlume's line after the include it would skip that line instead.
#[test]
fn a_first_enable_refuses_a_session_jump_that_would_run_another_line() {
    let dir = TestDir::new("first-enable-session-jump");
    std::fs::write(
        dir.0.join("password-auth"),
        "session [success=2 default=ignore] pam_succeed_if.so service in crond quiet\n\
         session required pam_unix.so\n",
    )
    .unwrap();
    let etc = dir.0.join("sddm");
    let before = "auth substack password-auth\n\
                  session include password-auth\n\
                  session optional pam_a.so\n\
                  session optional pam_b.so\n";
    std::fs::write(&etc, before).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, false, true);
    let planned = wire_service(&svc, true, false, &wire).unwrap();
    assert_eq!(
        planned.change,
        PlannedChange::KeepEditedOverride,
        "{planned}"
    );
    assert!(
        planned.message.contains("the include on line 2"),
        "{planned}"
    );
}

/// The walk past irlume's session lines may only treat a line as
/// transparent when the landing rule itself says so: a `pam_irlume.so`
/// session rule with a terminal or required control, sitting in a later
/// include's expansion, gets the same `irlume session ` landing key as
/// the generated `optional` reseal line, but a jump newly landing on it
/// can fail the session dispatch. Here the stock jump used to skip it.
#[test]
fn a_first_enable_refuses_a_jump_now_landing_on_a_terminal_irlume_session_rule() {
    for control in ["[default=die]", "required"] {
        let dir = TestDir::new("first-enable-terminal-irlume-session");
        std::fs::write(
            dir.0.join("password-auth"),
            "session [success=2 default=ignore] pam_succeed_if.so service in crond quiet\n\
             session required pam_unix.so\n",
        )
        .unwrap();
        std::fs::write(
            dir.0.join("later"),
            format!(
                "session {control} pam_irlume.so reseal\n\
                 session optional pam_env.so\n"
            ),
        )
        .unwrap();
        let etc = dir.0.join("sddm");
        std::fs::write(
            &etc,
            "auth substack password-auth\n\
             session include password-auth\n\
             session include later\n",
        )
        .unwrap();
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        let wire = |c: &str| wire_greeter_impl(c, true, false, true);
        let planned = wire_service(&svc, true, false, &wire).unwrap();
        assert_eq!(
            planned.change,
            PlannedChange::KeepEditedOverride,
            "{control}: {planned}"
        );
        assert!(
            planned.message.contains("wiring would move a jump"),
            "{control}: {planned}"
        );
    }
}

/// The same later include, with an `optional` `pam_irlume.so` rule first:
/// a jump displaced onto it runs it and goes on, exactly as on the
/// generated line, so the write is still accepted and taken out again.
#[test]
fn a_first_enable_walks_past_an_optional_irlume_session_rule_in_a_later_include() {
    let dir = TestDir::new("first-enable-optional-irlume-session");
    std::fs::write(
        dir.0.join("password-auth"),
        "session [success=2 default=ignore] pam_succeed_if.so service in crond quiet\n\
         session required pam_unix.so\n",
    )
    .unwrap();
    std::fs::write(
        dir.0.join("later"),
        "session optional pam_irlume.so reseal\n\
         session optional pam_env.so\n",
    )
    .unwrap();
    let etc = dir.0.join("sddm");
    let stock = "auth substack password-auth\n\
                 session include password-auth\n\
                 session include later\n";
    std::fs::write(&etc, stock).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, false, true);
    let planned = wire_service(&svc, true, false, &wire).unwrap();
    assert_eq!(planned.change, PlannedChange::Wire, "{planned}");
    let applied = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(applied.change, PlannedChange::Wire, "{applied}");
    let wired = std::fs::read_to_string(&etc).unwrap();
    assert!(wired.contains("pam_irlume.so"), "{wired}");
    let again = wire_service(&svc, true, false, &wire).unwrap();
    assert_eq!(again.change, PlannedChange::AlreadyCorrect, "{again}");
    let out = wire_service(&svc, false, true, &wire).unwrap();
    assert!(!out.unmet, "{out}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), stock);
}

/// What `irlume login enable` does on a machine nobody has touched: the path
/// through `wire_service`, with its checks, on each real greeter file beside
/// the stacks its distribution ships, for both ways a greeter is wired. The
/// recipes alone cannot show this, since a stack they wire can still be
/// refused before it is written.
#[test]
fn a_first_enable_wires_every_real_greeter_stack() {
    let distros: [(&str, &[&str], &[&str]); 5] = [
        (
            "debian",
            &["gdm-password", "sddm", "lightdm"],
            &[
                "common-auth",
                "common-account",
                "common-password",
                "common-session",
                "common-session-noninteractive",
            ],
        ),
        (
            "arch",
            &["gdm-password", "sddm", "lightdm"],
            &["system-login", "system-local-login", "system-auth"],
        ),
        (
            "opensuse",
            &["gdm-password", "sddm", "lightdm"],
            &[
                "common-auth",
                "common-account",
                "common-password",
                "common-session",
                "postlogin-auth",
                "postlogin-account",
                "postlogin-password",
                "postlogin-session",
            ],
        ),
        (
            "fedora",
            &["gdm-password", "sddm", "lightdm", "cosmic-greeter"],
            &[],
        ),
        ("fedora-45", &["gdm-password"], &[]),
    ];
    for (distro, services, shared) in distros {
        for &service in services {
            for ondemand in [false, true] {
                let dir = TestDir::new(&format!("first-enable-{distro}-{service}-{ondemand}"));
                if distro.starts_with("fedora") {
                    ship_fedora_stacks(&dir.0);
                }
                for name in shared {
                    std::fs::write(dir.0.join(name), fixture(distro, name)).unwrap();
                }
                if distro == "opensuse" {
                    std::fs::write(dir.0.join("xdm"), OPENSUSE_XDM).unwrap();
                }
                let etc = dir.0.join(service);
                let stock = fixture(distro, service);
                std::fs::write(&etc, &stock).unwrap();
                let svc = Svc {
                    etc: leak(&etc),
                    vendor: None,
                };
                let wire = |c: &str| wire_greeter_impl(c, true, false, ondemand);
                let at = format!("{distro}/{service}, ondemand {ondemand}");
                let planned = wire_service(&svc, true, false, &wire).unwrap();
                assert_eq!(planned.change, PlannedChange::Wire, "{at}: {planned}");
                assert!(!planned.unmet, "{at}: {planned}");
                let applied = wire_service(&svc, true, true, &wire).unwrap();
                assert_eq!(applied.change, PlannedChange::Wire, "{at}: {applied}");
                let wired = std::fs::read_to_string(&etc).unwrap();
                assert!(wired.contains("pam_irlume.so"), "{at}: {wired}");
                let again = wire_service(&svc, true, false, &wire).unwrap();
                assert_eq!(again.change, PlannedChange::AlreadyCorrect, "{at}: {again}");
                // A disable takes the same lines out again.
                let out = wire_service(&svc, false, true, &wire).unwrap();
                assert!(!out.unmet, "{at}: {out}");
                assert_eq!(std::fs::read_to_string(&etc).unwrap(), stock, "{at}");
            }
        }
    }
}

/// The include dialects (Debian @include, Arch include system-*) take the
/// `sufficient` line; the substack dialects (Fedora password-auth,
/// openSUSE common-auth) are atomic for jump counting and take the
/// [success=1] jump stanza. Both must WIRE, not no-op, on every family's
/// real file.
#[test]
fn the_wiring_recipe_wires_every_real_distro_dialect() {
    let expect_sufficient = ["arch", "debian"];
    let expect_jump = ["fedora", "fedora-45", "opensuse"];
    // Fedora 45 adds GDM 51's gdm-password, whose password substack is
    // renamed to gdm-password-auth-substack.
    let dialects = ["arch", "debian", "fedora", "opensuse"]
        .map(|distro| (distro, &["sddm", "gdm-password", "lightdm"][..]))
        .into_iter()
        .chain([("fedora-45", &["gdm-password"][..])]);
    for (distro, services) in dialects {
        for &service in services {
            let stock = fixture(distro, service);
            // The reader sees the shared files the distro ships beside
            // this service; a missing one is a different, failing stack.
            let stacks = match distro {
                "arch" => {
                    let login = fixture("arch", "system-login");
                    let local = fixture("arch", "system-local-login");
                    let auth = fixture("arch", "system-auth");
                    stacks_of(&[
                        ("system-login", &login),
                        ("system-local-login", &local),
                        ("system-auth", &auth),
                    ])
                }
                "debian" => {
                    let auth = fixture("debian", "common-auth");
                    stacks_of(&[
                        ("common-auth", &auth),
                        ("common-account", "account required pam_unix.so\n"),
                    ])
                }
                "fedora" | "fedora-45" => stacks_of(&[
                    ("password-auth", FEDORA_PASSWORD_AUTH),
                    ("system-auth", FEDORA_PASSWORD_AUTH),
                    ("gdm-password-auth-substack", FEDORA_PASSWORD_AUTH),
                    ("postlogin", FEDORA_POSTLOGIN),
                ]),
                "opensuse" => {
                    let auth = fixture("opensuse", "common-auth");
                    stacks_of(&[
                        ("common-auth", &auth),
                        ("xdm", OPENSUSE_XDM),
                        ("postlogin-auth", OPENSUSE_POSTLOGIN_AUTH),
                    ])
                }
                _ => unreachable!(),
            };
            let (wired, changed) =
                with_stack_reader(stacks, || wire_greeter_impl(&stock, true, true, false));
            assert!(
                changed,
                "{distro}/{service}: the recipe refused to wire the real shipped file"
            );
            assert!(
                wired.contains("pam_irlume.so"),
                "{distro}/{service}: the module must land in the stack"
            );
            // The original auth carrier line survives below our line.
            let carrier = ["include", "substack", "@include"]
                .iter()
                .find(|k| stock.contains(&format!(" {k} ")))
                .or_else(|| {
                    ["@include", "include", "substack"]
                        .iter()
                        .find(|k| stock.contains(*k))
                });
            if let Some(kind) = carrier {
                assert!(
                    wired.contains(kind),
                    "{distro}/{service}: the original {kind} line must survive"
                );
            }
            let got_sufficient = wired.contains("sufficient   pam_irlume.so unseal")
                || wired.contains("sufficient pam_irlume.so unseal");
            let got_jump = wired.contains("success=1 default=ignore");
            // openSUSE's lightdm includes xdm as its first auth line:
            // libpam inlines xdm's lines there, and the jump skips the
            // first of them, xdm's password substack.
            if expect_sufficient.contains(&distro) {
                assert!(
                    got_sufficient && !got_jump,
                    "{distro}/{service}: the include dialect takes the sufficient line"
                );
            } else if expect_jump.contains(&distro) {
                assert!(
                    got_jump && !got_sufficient,
                    "{distro}/{service}: the substack dialect takes the jump stanza"
                );
            }
            // Idempotence on the real files too: a second pass changes
            // nothing.
            let (_, again) = wire_greeter_impl(&wired, true, true, false);
            assert!(!again, "{distro}/{service}: rewiring must be a no-op");
        }
    }
}

/// R2-BACK-BUG-001: both reconcile marker-adoption paths (missing marker and
/// incomplete marker) must use checked publication, report failure honestly
/// instead of printing adoption success when publishing fails, and preserve
/// existing marker bytes on failure.
#[test]
fn reconcile_marker_adoption_propagates_checked_write_failure_on_both_paths() {
    use super::{adopt_wired_marker_with, WiredMarker};
    let marker = WiredMarker {
        login: true,
        sudo: false,
        polkit: false,
        lock: true,
        face_lock_intent: true,
    };
    let path = Path::new("/var/lib/irlume/pam-wired");

    // 1. Missing-marker adoption path: failed write must return false, emit
    //    a warning naming the path, and never claim adoption succeeded.
    let (ok, msg) = adopt_wired_marker_with(
        &marker,
        path,
        "[login] reconcile: adopted existing wiring into self-heal marker",
        |_| Err("read-only filesystem".into()),
    );
    assert!(!ok, "failed marker write must return false");
    assert!(
        !msg.contains("adopted existing wiring"),
        "must not print adoption confirmation on write failure: {msg}"
    );
    assert!(
        msg.contains("warning: could not write the self-heal marker")
            && msg.contains("read-only filesystem"),
        "{msg}"
    );

    // 2. Incomplete-marker adoption path: failed write must return false and
    //    never claim upgrade confirmation.
    let (ok, msg) = adopt_wired_marker_with(
        &marker,
        path,
        "[login] reconcile: upgraded incomplete self-heal marker",
        |_| Err("permission denied".into()),
    );
    assert!(!ok, "failed incomplete-marker write must return false");
    assert!(
        !msg.contains("upgraded incomplete"),
        "must not print upgrade confirmation on write failure: {msg}"
    );
    assert!(
        msg.contains("warning: could not write the self-heal marker")
            && msg.contains("permission denied"),
        "{msg}"
    );

    // 3. Confirmed write on either path returns true and prints confirmation.
    let (ok, msg) = adopt_wired_marker_with(
        &marker,
        path,
        "[login] reconcile: adopted existing wiring into self-heal marker",
        |_| Ok(()),
    );
    assert!(ok);
    assert_eq!(
        msg,
        "[login] reconcile: adopted existing wiring into self-heal marker"
    );
}

#[test]
fn gdm_login_enable_without_fp_reader_satisfies_token_delivery_for_etc_and_vendor_only() {
    assert_eq!(
        FP_GREETERS[0].vendor,
        Some("/usr/lib/pam.d/gdm-fingerprint"),
        "gdm-fingerprint must carry a vendor path matching gdm-password"
    );

    let wants_no_fp = Wants {
        face_login: true,
        face_lock: true,
        fp_keyring: false,
    };
    assert!(
        fp_greeter_want(wants_no_fp),
        "GDM login wiring must keep gdm-fingerprint wired even when fp_keyring is false"
    );
    assert!(
        fp_greeter_want(Wants {
            face_login: false,
            face_lock: true,
            fp_keyring: false,
        }),
        "RGB-only GDM login/lock wiring must also keep gdm-fingerprint wired"
    );
    assert!(!fp_greeter_want(Wants {
        face_login: false,
        face_lock: false,
        fp_keyring: false,
    }));

    let gdm_pw_base = "#%PAM-1.0\n\
auth     substack      password-auth\n\
auth     optional      pam_gnome_keyring.so\n\
account  include       password-auth\n\
session  include       password-auth\n\
session  optional      pam_gnome_keyring.so auto_start\n";
    let pw_auth = "auth required pam_unix.so\nsession required pam_unix.so\n";
    let fp_auth = "auth required pam_fprintd.so\nsession required pam_unix.so\n";
    let postlogin = "session optional pam_lastlog.so\n";

    for (tag, src_rel) in [
        ("etc", "etc/pam.d"),
        ("vendor-usr-lib", "usr/lib/pam.d"),
        ("vendor-usr-etc", "usr/etc/pam.d"),
    ] {
        let dir = TestDir::new(&format!("gdm-no-fp-{tag}"));
        let etc_dir = dir.0.join("etc/pam.d");
        let usr_lib_dir = dir.0.join("usr/lib/pam.d");
        let usr_etc_dir = dir.0.join("usr/etc/pam.d");
        let src_dir = dir.0.join(src_rel);
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::create_dir_all(&usr_lib_dir).unwrap();
        std::fs::create_dir_all(&src_dir).unwrap();

        std::fs::write(src_dir.join("gdm-password"), gdm_pw_base).unwrap();
        std::fs::write(src_dir.join("gdm-fingerprint"), UPSTREAM_GDM_FINGERPRINT).unwrap();
        std::fs::write(src_dir.join("password-auth"), pw_auth).unwrap();
        std::fs::write(src_dir.join("fingerprint-auth"), fp_auth).unwrap();
        std::fs::write(src_dir.join("postlogin"), postlogin).unwrap();

        let pw_etc = etc_dir.join("gdm-password");
        let pw_vendor = usr_lib_dir.join("gdm-password");
        let fp_etc = etc_dir.join("gdm-fingerprint");
        let fp_vendor = usr_lib_dir.join("gdm-fingerprint");
        if src_rel == "usr/etc/pam.d" {
            assert_eq!(
                resolve_vendor_path(fp_vendor.to_str().unwrap()),
                usr_etc_dir.join("gdm-fingerprint").to_str().unwrap(),
                "{tag}: gdm-fingerprint must resolve /usr/etc/pam.d fallback when /usr/lib/pam.d is absent"
            );
        }

        let pw_wire = |c: &str| wire_greeter_impl(c, true, wants_no_fp.fp_keyring, true);
        let fp_wire = |c: &str| wire_fp_greeter(c, "gdm-fingerprint", wants_no_fp.fp_keyring);

        let pw_out = wire_service_paths(
            pw_etc.to_str().unwrap(),
            Some(pw_vendor.to_str().unwrap()),
            true,
            true,
            &pw_wire,
        )
        .unwrap();
        let fp_out = wire_service_paths(
            fp_etc.to_str().unwrap(),
            Some(fp_vendor.to_str().unwrap()),
            true,
            true,
            &fp_wire,
        )
        .unwrap();
        assert!(recipe_lands(&pw_out), "{tag}: {pw_out}");
        assert!(recipe_lands(&fp_out), "{tag}: {fp_out}");

        // Verify gdm-fingerprint got reseal + begin marker without a false keyring line.
        let fp_text = std::fs::read_to_string(&fp_etc).unwrap();
        assert!(
            token::delivers_tokens(&fp_text),
            "{tag}: gdm-fingerprint missing reseal session line:\n{fp_text}"
        );
        assert!(
            fp_text.contains("service=gdm-fingerprint"),
            "{tag}: gdm-fingerprint missing scoped begin marker:\n{fp_text}"
        );
        assert!(
            !fp_text.lines().any(|l| irlume_rule_has_arg(l, "keyring")),
            "{tag}: fp_keyring=false should not add keyring auth line:\n{fp_text}"
        );

        let read_stack = |name: &str| -> Result<Option<String>, String> {
            for base in [&etc_dir, &usr_lib_dir, &usr_etc_dir] {
                let path = base.join(name);
                match token::read_stack_file(&path) {
                    Ok(text) => return Ok(Some(text)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("{}: {e}", path.display())),
                }
            }
            Ok(None)
        };
        let refusal =
            token::delivery_refusal_with(Some("gdm"), "alice", read_stack, |_, _| Ok(None));
        assert_eq!(
            refusal, None,
            "{tag}: GDM token delivery must succeed without a fingerprint reader"
        );

        // Switching from fp_keyring=true to fp_keyring=false (unplugging a USB
        // reader) keeps gdm-fingerprint wanted and landing, so enable_drops is false.
        let fp_with_reader = |c: &str| wire_fp_greeter(c, "gdm-fingerprint", true);
        let with_reader = wire_service_paths(
            fp_etc.to_str().unwrap(),
            Some(fp_vendor.to_str().unwrap()),
            true,
            true,
            &fp_with_reader,
        )
        .unwrap();
        assert!(recipe_lands(&with_reader), "{tag}: {with_reader}");
        let probed_unplugged = wire_service_paths(
            fp_etc.to_str().unwrap(),
            Some(fp_vendor.to_str().unwrap()),
            true,
            false,
            &fp_wire,
        )
        .unwrap();
        assert!(
            !enable_drops(fp_greeter_want(wants_no_fp), false, Some(&probed_unplugged)),
            "{tag}: unplugging a USB fingerprint reader must not drop gdm-fingerprint delivery"
        );
    }
}

#[test]
fn fp_keyring_wired_resolves_vendor_paths_and_fails_closed_on_unreadable_or_non_utf8() {
    let dir = TestDir::new("fp-keyring-wired");
    let etc_dir = dir.0.join("etc/pam.d");
    let vendor_dir = dir.0.join("usr/lib/pam.d");
    std::fs::create_dir_all(&etc_dir).unwrap();
    std::fs::create_dir_all(&vendor_dir).unwrap();

    let pw_etc = etc_dir.join("gdm-password");
    let pw_vendor = vendor_dir.join("gdm-password");
    let fp_etc = etc_dir.join("gdm-fingerprint");
    let fp_vendor = vendor_dir.join("gdm-fingerprint");

    let wired = "auth optional pam_irlume.so keyring\n";
    let unwired = "auth required pam_unix.so\n";

    // Wired /etc gdm-password + unwired vendor-only gdm-fingerprint -> false.
    std::fs::write(&pw_etc, wired).unwrap();
    std::fs::write(&fp_vendor, unwired).unwrap();
    assert!(!fp_keyring_wired_in(&[
        (pw_etc.clone(), pw_vendor.clone()),
        (fp_etc.clone(), fp_vendor.clone()),
    ]));

    // Wired vendor-only gdm-fingerprint -> true.
    std::fs::write(&fp_vendor, wired).unwrap();
    assert!(fp_keyring_wired_in(&[
        (pw_etc.clone(), pw_vendor.clone()),
        (fp_etc.clone(), fp_vendor.clone()),
    ]));

    // Present-but-non-UTF-8 /etc gdm-fingerprint must report false, not be dropped.
    std::fs::write(&fp_etc, b"auth optional pam_irlume.so keyring\n\xff\xfe\n").unwrap();
    assert!(!fp_keyring_wired_in(&[
        (pw_etc.clone(), pw_vendor.clone()),
        (fp_etc.clone(), fp_vendor.clone()),
    ]));

    // Present-but-unreadable (dangling symlink) /etc gdm-fingerprint must report false.
    std::fs::remove_file(&fp_etc).unwrap();
    std::os::unix::fs::symlink(dir.0.join("missing-target"), &fp_etc).unwrap();
    assert!(!fp_keyring_wired_in(&[
        (pw_etc.clone(), pw_vendor.clone()),
        (fp_etc.clone(), fp_vendor.clone()),
    ]));
}

#[test]
fn active_display_manager_handles_nixos_masked_dangling_and_preset_units() {
    // (a) NixOS display-manager.service -> /nix/store/<hash>-unit-display-manager.service/display-manager.service
    //     resolves the real DM from ExecStart (direct binary or wrapper script).
    for (bin, want) in [
        ("/nix/store/aaa-sddm-0.21/bin/sddm", "sddm"),
        ("/nix/store/bbb-gdm-49/bin/gdm", "gdm"),
        ("/nix/store/ccc-lightdm-1.32/sbin/lightdm", "lightdm"),
        (
            "/nix/store/ddd-cosmic-greeter-1.0/bin/cosmic-greeter --config /etc/cosmic",
            "cosmic-greeter",
        ),
        ("-/nix/store/eee-plasmalogin/bin/plasmalogin", "plasmalogin"),
    ] {
        let dir = TestDir::new(&format!("dm-nixos-{want}"));
        let store_unit_dir = dir.0.join("nix/store/abc123-unit-display-manager.service");
        let etc_systemd = dir.0.join("etc/systemd/system");
        std::fs::create_dir_all(&store_unit_dir).unwrap();
        std::fs::create_dir_all(&etc_systemd).unwrap();
        std::fs::write(
            store_unit_dir.join("display-manager.service"),
            format!("[Unit]\nDescription=Display Manager\n[Service]\nExecStart={bin}\n"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/abc123-unit-display-manager.service/display-manager.service",
            etc_systemd.join("display-manager.service"),
        )
        .unwrap();
        assert_eq!(
            active_display_manager_in(&dir.0).as_deref(),
            Some(want),
            "NixOS ExecStart={bin}"
        );
    }

    // NixOS wrapper script (`display-manager-start` exec'ing lightdm) and
    // openSUSE `display-manager-legacy.service` with `ExecStart = ...`.
    {
        let dir = TestDir::new("dm-nixos-wrapper");
        let store_unit_dir = dir.0.join("nix/store/wrap-unit-display-manager.service");
        let etc_systemd = dir.0.join("etc/systemd/system");
        std::fs::create_dir_all(&store_unit_dir).unwrap();
        std::fs::create_dir_all(&etc_systemd).unwrap();
        std::fs::write(
            dir.0.join("nix/store/wrap-display-manager-start"),
            "#!/bin/sh\nexec /nix/store/pkg-lightdm/sbin/lightdm\n",
        )
        .unwrap();
        std::fs::write(
            store_unit_dir.join("display-manager.service"),
            "[Service]\nExecStart = /nix/store/wrap-display-manager-start\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/wrap-unit-display-manager.service/display-manager.service",
            etc_systemd.join("display-manager.service"),
        )
        .unwrap();
        assert_eq!(
            active_display_manager_in(&dir.0).as_deref(),
            Some("lightdm")
        );
    }
    {
        let dir = TestDir::new("dm-opensuse-legacy");
        let usr_systemd = dir.0.join("usr/lib/systemd/system");
        let etc_systemd = dir.0.join("etc/systemd/system");
        std::fs::create_dir_all(&usr_systemd).unwrap();
        std::fs::create_dir_all(&etc_systemd).unwrap();
        std::fs::write(
            usr_systemd.join("display-manager-legacy.service"),
            "[Service]\nExecStart=/usr/bin/sddm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/display-manager-legacy.service",
            etc_systemd.join("display-manager.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&dir.0).as_deref(), Some("sddm"));
    }

    // (b) Masked `/dev/null` in `/etc/systemd/system/display-manager.service`
    //     blocks lower-priority preset `/usr/lib` and falls back to `.wants`.
    {
        let dir = TestDir::new("dm-masked-wants");
        let etc_systemd = dir.0.join("etc/systemd/system");
        let wants = etc_systemd.join("multi-user.target.wants");
        let usr_systemd = dir.0.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&wants).unwrap();
        std::fs::create_dir_all(&usr_systemd).unwrap();
        std::fs::write(
            usr_systemd.join("gdm.service"),
            "[Service]\nExecStart=/usr/bin/gdm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("gdm.service", usr_systemd.join("display-manager.service"))
            .unwrap();
        std::os::unix::fs::symlink("/dev/null", etc_systemd.join("display-manager.service"))
            .unwrap();
        std::fs::write(
            usr_systemd.join("ly@.service"),
            "[Service]\nExecStart=/usr/bin/ly-dm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/ly@.service",
            wants.join("ly@tty2.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&dir.0).as_deref(), Some("ly"));

        // Masking the template unit skips the `.wants` entry cleanly.
        std::os::unix::fs::symlink("/dev/null", etc_systemd.join("ly@.service")).unwrap();
        assert_eq!(active_display_manager_in(&dir.0), None);
    }

    // (c) Dangling `/etc/systemd/system/display-manager.service` does not block
    //     `.wants` fallback (or lower-priority valid display-manager.service).
    {
        let dir = TestDir::new("dm-dangling-fallback");
        let etc_systemd = dir.0.join("etc/systemd/system");
        let wants = etc_systemd.join("multi-user.target.wants");
        let usr_systemd = dir.0.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&wants).unwrap();
        std::fs::create_dir_all(&usr_systemd).unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/removed-dm.service",
            etc_systemd.join("display-manager.service"),
        )
        .unwrap();
        std::fs::write(
            usr_systemd.join("ly@.service"),
            "[Service]\nExecStart=/usr/bin/ly-dm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/ly@.service",
            wants.join("ly@tty2.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&dir.0).as_deref(), Some("ly"));
    }

    // (d) Preset-only `/usr/lib/systemd/system/display-manager.service`, and
    //     `/run` taking priority over `/usr/lib`.
    {
        let dir = TestDir::new("dm-preset-priority");
        let usr_systemd = dir.0.join("usr/lib/systemd/system");
        let run_systemd = dir.0.join("run/systemd/system");
        std::fs::create_dir_all(&usr_systemd).unwrap();
        std::fs::create_dir_all(&run_systemd).unwrap();
        std::fs::write(
            usr_systemd.join("sddm.service"),
            "[Service]\nExecStart=/usr/bin/sddm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("sddm.service", usr_systemd.join("display-manager.service"))
            .unwrap();
        assert_eq!(active_display_manager_in(&dir.0).as_deref(), Some("sddm"));

        std::fs::write(
            usr_systemd.join("gdm.service"),
            "[Service]\nExecStart=/usr/bin/gdm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/gdm.service",
            run_systemd.join("display-manager.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&dir.0).as_deref(), Some("gdm"));
    }

    // (e) Relative/non-canonical `/dev/null` masks (`../../../dev/null`,
    //     `/etc/../dev/null`) still mask lower-priority presets, runtime masks
    //     in `/run/systemd/system/` mask `.wants` entries unless overridden by
    //     `/etc`, and `<root>/../../...` symlink/wrapper traversals stay
    //     clamped inside `root`. Also `ExecStart=` before `[Service]` is ignored.
    {
        let dir = TestDir::new("dm-relative-mask-and-clamp");
        let root = dir.0.join("subroot");
        let etc_systemd = root.join("etc/systemd/system");
        let run_systemd = root.join("run/systemd/system");
        let wants = etc_systemd.join("multi-user.target.wants");
        let usr_systemd = root.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&wants).unwrap();
        std::fs::create_dir_all(&run_systemd).unwrap();
        std::fs::create_dir_all(&usr_systemd).unwrap();

        // Preset in /usr/lib points to gdm.service.
        std::fs::write(
            usr_systemd.join("gdm.service"),
            "[Service]\nExecStart=/usr/bin/gdm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("gdm.service", usr_systemd.join("display-manager.service"))
            .unwrap();

        // Relative `../../../dev/null` mask in /etc must block /usr/lib preset
        // and fall back to `.wants` (ly).
        std::os::unix::fs::symlink(
            "../../../dev/null",
            etc_systemd.join("display-manager.service"),
        )
        .unwrap();
        std::fs::write(
            usr_systemd.join("ly@.service"),
            "[Service]\nExecStart=/usr/bin/ly-dm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/ly@.service",
            wants.join("ly@tty2.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&root).as_deref(), Some("ly"));

        // Non-canonical `/etc/../dev/null` mask behaves identically.
        std::fs::remove_file(etc_systemd.join("display-manager.service")).unwrap();
        std::os::unix::fs::symlink(
            "/etc/../dev/null",
            etc_systemd.join("display-manager.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&root).as_deref(), Some("ly"));

        // Runtime mask (`systemctl mask --runtime ly@.service` in `/run`) skips
        // the `.wants` entry unless `/etc` has a live override file.
        std::os::unix::fs::symlink("/dev/null", run_systemd.join("ly@.service")).unwrap();
        assert_eq!(active_display_manager_in(&root), None);
        std::fs::write(
            etc_systemd.join("ly@.service"),
            "[Service]\nExecStart=/usr/bin/ly-dm\n",
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&root).as_deref(), Some("ly"));

        // `<root>/../../...` traversal in a unit symlink or wrapper ExecStart
        // must stay clamped inside `root` rather than reading sibling files
        // outside `root`.
        let outside = dir.0.join("escaped.service");
        std::fs::write(&outside, "[Service]\nExecStart=/usr/bin/sddm\n").unwrap();
        let outside_script = dir.0.join("escaped-wrapper");
        std::fs::write(&outside_script, "#!/bin/sh\nexec /usr/bin/sddm\n").unwrap();
        std::fs::remove_file(etc_systemd.join("display-manager.service")).unwrap();
        std::os::unix::fs::symlink(
            root.join("../escaped.service"),
            etc_systemd.join("display-manager.service"),
        )
        .unwrap();
        // Traversal clamps to `<root>/escaped.service` (absent), so it falls
        // through to the valid `/usr/lib` preset (`gdm`), never reading `outside`.
        assert_eq!(active_display_manager_in(&root).as_deref(), Some("gdm"));

        // Same clamp for wrapper script `ExecStart=`, plus ignore `ExecStart=`
        // appearing before any `[Service]` header.
        std::fs::remove_file(etc_systemd.join("display-manager.service")).unwrap();
        std::fs::write(
            etc_systemd.join("display-manager.service"),
            format!(
                "ExecStart=/usr/bin/sddm\n[Service]\nExecStart={}\n",
                root.join("../escaped-wrapper").display()
            ),
        )
        .unwrap();
        assert_eq!(
            active_display_manager_in(&root).as_deref(),
            Some("display-manager")
        );
    }

    // (f) A live literal instance (`ly@tty2.service` in `/etc` or `/usr/lib`)
    //     takes precedence over a masked template (`ly@.service -> /dev/null`),
    //     while a `.wants` link backed only by the masked template is skipped.
    {
        let dir = TestDir::new("dm-literal-instance-beats-template-mask");
        let etc_systemd = dir.0.join("etc/systemd/system");
        let wants = etc_systemd.join("multi-user.target.wants");
        let usr_systemd = dir.0.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&wants).unwrap();
        std::fs::create_dir_all(&usr_systemd).unwrap();

        // Template is masked in /etc, while /usr/lib ships a literal instance
        // `ly@tty2.service` that `.wants/ly@tty2.service` links to.
        std::fs::write(
            usr_systemd.join("ly@.service"),
            "[Service]\nExecStart=/usr/bin/ly-dm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/dev/null", etc_systemd.join("ly@.service")).unwrap();
        std::fs::write(
            usr_systemd.join("ly@tty2.service"),
            "[Service]\nExecStart=/usr/bin/ly-dm\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/ly@tty2.service",
            wants.join("ly@tty2.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&dir.0).as_deref(), Some("ly"));

        // Masking the literal instance itself in /etc still masks it.
        std::os::unix::fs::symlink("/dev/null", etc_systemd.join("ly@tty2.service")).unwrap();
        assert_eq!(active_display_manager_in(&dir.0), None);
        std::fs::remove_file(etc_systemd.join("ly@tty2.service")).unwrap();

        // Removing the literal instance so `.wants/ly@tty2.service` falls back
        // to the masked template `ly@.service` skips `ly`.
        std::fs::remove_file(usr_systemd.join("ly@tty2.service")).unwrap();
        std::fs::remove_file(wants.join("ly@tty2.service")).unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/ly@.service",
            wants.join("ly@tty2.service"),
        )
        .unwrap();
        assert_eq!(active_display_manager_in(&dir.0), None);
    }
}

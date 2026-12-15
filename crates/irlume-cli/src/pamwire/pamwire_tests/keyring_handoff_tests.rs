// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Keyring/KWallet hand-off and distro PAM stack integration tests.

use super::*;

#[test]
fn upstream_plasmalogin_stacks_wire_into_a_complete_handoff() {
    // Fedora, Arch and Debian each ship a keyring module with both halves,
    // so wiring them must produce a stack this check passes silently. If
    // irlume's insertion point ever lands below the vendor's keyring auth
    // line, `complete` goes None here and the wallet would stop opening.
    for (os, vendor) in [
        ("fedora", UPSTREAM_FEDORA),
        ("arch", UPSTREAM_ARCH),
        ("debian", UPSTREAM_DEBIAN),
    ] {
        let (wired, changed) = wire_greeter_impl(vendor, true, false, true);
        assert!(changed, "{os}: upstream stack must be wirable");
        let h = keyring_handoff(&wired, "plasmalogin")
            .unwrap_or_else(|| panic!("{os}: releases a credential"));
        assert!(
            h.complete.is_some(),
            "{os}: expected a complete hand-off, got auth_only={:?}",
            h.auth_only
        );
        // And our line really does precede the vendor's keyring auth line.
        let face = wired.find("pam_irlume.so unseal").expect("face line");
        let consumer = wired
            .find("pam_gnome_keyring.so")
            .or_else(|| wired.find("pam_kwallet5.so"))
            .expect("a keyring module");
        assert!(face < consumer, "{os}: our line must precede the wallet's");
    }
}

#[test]
fn gdm_fingerprint_wires_the_unseal_and_supplies_the_missing_consumer() {
    // Two defects in one stack: no literal pam_fprintd.so to anchor on (so
    // this used to be a silent no-op), and no keyring module at all (so the
    // unseal line alone would release a token nothing reads).
    assert!(!UPSTREAM_GDM_FINGERPRINT.contains("pam_fprintd.so"));
    assert!(!UPSTREAM_GDM_FINGERPRINT.contains("pam_gnome_keyring.so"));

    let (w, changed) = wire_fp_keyring(UPSTREAM_GDM_FINGERPRINT, "gdm-fingerprint");
    assert!(changed, "the substack must serve as the anchor");
    let lines: Vec<&str> = w.lines().collect();
    let pos = |n: &str| lines.iter().position(|l| l.contains(n));

    let fp = pos("substack      fingerprint-auth").expect("fingerprint substack");
    let unseal = pos("pam_irlume.so keyring").expect("keyring unseal");
    let gkr_auth = lines
        .iter()
        .position(|l| l.contains("pam_gnome_keyring.so") && is_auth_directive(l))
        .expect("gnome-keyring auth line");
    assert_eq!(
        fp + 1,
        unseal,
        "unseal rides directly after the fingerprint auth"
    );
    assert_eq!(
        unseal + 1,
        gkr_auth,
        "the consumer reads it immediately after"
    );

    // Both halves present and paired, so the hand-off actually completes.
    let session_gkr = lines
        .iter()
        .any(|l| l.contains("pam_gnome_keyring.so") && l.contains("auto_start"));
    assert!(
        session_gkr,
        "gnome-keyring needs its session half to unlock"
    );
    // The lines we added are tagged, and use PAM's `-` so a machine without
    // gnome-keyring installed does not get an error logged.
    assert!(w.contains(KEYRING_TAG));
    assert!(w.contains("-auth") && w.contains("-session"));

    // Our OWN session half. On a GNOME account armed with a keyring token
    // (#250) the auth line above only releases the token into PAM data;
    // `open_session` is what delivers it to gnome-keyring's control
    // socket, because the user's runtime directory need not exist yet at
    // auth time. Without this line the token is released and dropped, and
    // the keyring stays locked with nothing naming the reason.
    let ours = lines
        .iter()
        .position(|l| l.contains("pam_irlume.so reseal"))
        .expect("irlume session line: without it a token is never delivered");
    let gkr_session = lines
        .iter()
        .position(|l| l.contains("pam_gnome_keyring.so") && l.contains("auto_start"))
        .expect("gnome-keyring session half");
    assert!(
        ours > gkr_session,
        "ours must run after the line that may START the daemon, or the \
         helper finds nothing listening"
    );
}

/// A stack that already carries an irlume session line must not get a
/// second one: two `reseal` lines mean two reseals and two deliveries per
/// login, and a duplicate that `unwire` would leave half of behind.
#[test]
fn wire_fp_keyring_adds_only_one_irlume_session_line() {
    let (once, _) = wire_fp_keyring(UPSTREAM_GDM_FINGERPRINT, "gdm-fingerprint");
    assert_eq!(once.matches("pam_irlume.so reseal").count(), 1);
    let (twice, _) = wire_fp_keyring(&once, "gdm-fingerprint");
    assert_eq!(
        twice.matches("pam_irlume.so reseal").count(),
        1,
        "re-wiring an already-wired stack duplicated our session line"
    );
}

#[test]
fn wire_fp_keyring_does_not_duplicate_an_existing_keyring_module() {
    // gdm-fingerprint stacks that DO ship a keyring module must get the
    // unseal line only; adding a second consumer would be noise.
    let with_gkr = "#%PAM-1.0\nauth       required      pam_fprintd.so\n\
auth       optional      pam_gnome_keyring.so\n\
session    optional      pam_gnome_keyring.so auto_start\n";
    let (w, changed) = wire_fp_keyring(with_gkr, "gdm-fingerprint");
    assert!(changed);
    assert_eq!(
        w.matches("pam_gnome_keyring.so").count(),
        2,
        "must not add a third keyring line"
    );
    assert!(!w.contains(KEYRING_TAG), "nothing of ours to tag here");
}

/// A complete pam_oo7 pair (auth below the fprintd anchor, plus a session
/// line) consumes the released login password as pam_gnome_keyring's
/// does, so it gets the unseal line only, and irlume adds no
/// pam_gnome_keyring pair of its own beside it.
#[test]
fn wire_fp_keyring_counts_a_pam_oo7_pair_as_a_consumer() {
    let with_oo7 = "#%PAM-1.0\nauth       required      pam_fprintd.so\n\
-auth      optional      pam_oo7.so\n\
-session   optional      pam_oo7.so auto_start\n";
    let (w, changed) = wire_fp_keyring(with_oo7, "gdm-fingerprint");
    assert!(changed);
    assert!(w.contains("pam_irlume.so keyring"), "{w}");
    assert!(!w.contains("pam_gnome_keyring.so"), "{w}");
    assert_eq!(w.matches("pam_oo7.so").count(), 2, "{w}");
}

#[test]
fn unwiring_removes_our_keyring_lines_but_keeps_the_distros() {
    // Ours are tagged; a distro-shipped keyring line is not, and must survive.
    let (wired, _) = wire_fp_keyring(UPSTREAM_GDM_FINGERPRINT, "gdm-fingerprint");
    let (bare, changed) = unwire_lines(&wired);
    assert!(changed);
    assert!(!bare.contains("pam_gnome_keyring.so"), "ours must go");
    assert!(!bare.contains("pam_irlume.so"));
    // Round-trips back to the upstream content.
    assert_eq!(bare.trim_end(), UPSTREAM_GDM_FINGERPRINT.trim_end());

    // A foreign keyring line is untagged and survives.
    let foreign = "auth       required      pam_fprintd.so\n\
auth       optional      pam_gnome_keyring.so\n";
    let (kept, _) = unwire_lines(foreign);
    assert!(kept.contains("pam_gnome_keyring.so"));
}

#[test]
fn upstream_gdm_stacks_wire_into_a_complete_gnome_keyring_handoff() {
    for (os, vendor) in [("redhat", UPSTREAM_GDM_REDHAT), ("arch", UPSTREAM_GDM_ARCH)] {
        let (wired, changed) = wire_greeter_impl(vendor, true, false, false);
        assert!(changed, "{os}: upstream GDM stack must be wirable");
        let h = keyring_handoff(&wired, "plasmalogin")
            .unwrap_or_else(|| panic!("{os}: releases a credential"));
        assert_eq!(
            h.complete,
            Some("pam_gnome_keyring.so"),
            "{os}: expected a complete hand-off, auth_only={:?}",
            h.auth_only
        );
        let face = wired.find("pam_irlume.so unseal").expect("face line");
        let gkr = wired.find("pam_gnome_keyring.so").expect("keyring module");
        assert!(face < gkr, "{os}: our line must precede gnome-keyring's");
    }
}

#[test]
fn a_renamed_gdm_substack_still_anchors_on_the_substack() {
    // The named list cannot keep up with upstream renames, so an unrecognized
    // `substack` must still be preferred over the first-auth-line guess.
    // Otherwise the jump lands above pam_selinux_permit.so and the password
    // substack runs anyway: the openSUSE bug, arriving via a GDM upgrade.
    assert!(!is_passwd_substack(
        "auth        substack      gdm-password-auth-substack",
        "auth"
    ));
    let (w, changed) = wire_greeter_impl(UPSTREAM_GDM_RENAMED_SUBSTACK, true, false, false);
    assert!(changed);
    let lines: Vec<&str> = w.lines().collect();
    let pos = |n: &str| lines.iter().position(|l| l.contains(n));
    let selinux = pos("pam_selinux_permit.so").expect("selinux line");
    let face = pos("pam_irlume.so unseal").expect("face line");
    let substack = pos("gdm-password-auth-substack").expect("substack");
    let landing = pos("irlume-landing").expect("landing");
    assert!(
        selinux < face,
        "pam_selinux_permit must stay above our line"
    );
    assert!(
        face < substack,
        "our line must precede the password substack"
    );
    assert_eq!(
        substack + 1,
        landing,
        "the jump must land past the substack"
    );
    // The hand-off still resolves, so a rename costs nothing else.
    let h = keyring_handoff(&w, "gdm-password").expect("releases a credential");
    assert_eq!(h.complete, Some("pam_gnome_keyring.so"));
}

/// GDM 51 on Fedora 45 lists pam_oo7 beside pam_gnome_keyring, both
/// optional (`-`), after its renamed password substack. The fixture is
/// /usr/lib/pam.d/gdm-password from gdm-51~rc-2.fc45.x86_64, byte for
/// byte the same as GDM 51.0's pam-redhat/gdm-password.pam. pam_oo7 reads
/// PAM_AUTHTOK in its auth half and hands it to oo7-daemon from its
/// session half, so both keyring auth lines must sit below the face line,
/// and oo7's pair alone is a complete hand-off: a stack that keeps only
/// oo7's lines must not be reported as releasing a password nothing reads.
#[test]
fn fedora_45_gdm_password_hands_the_password_to_pam_oo7() {
    let stock = fixture("fedora-45", "gdm-password");
    let (wired, changed) = wire_greeter_impl(&stock, true, true, true);
    assert!(changed, "the Fedora 45 stack must be wirable");
    let lines: Vec<&str> = wired.lines().collect();
    let face = lines
        .iter()
        .position(|l| l.contains("pam_irlume.so unseal"))
        .expect("face line");
    for module in ["pam_gnome_keyring.so", "pam_oo7.so"] {
        let auth = lines
            .iter()
            .position(|l| is_auth_directive(l) && l.contains(module))
            .unwrap_or_else(|| panic!("{module}: vendor auth line kept"));
        assert!(face < auth, "{module} must read the released password");
    }
    let h = keyring_handoff(&wired, "gdm-password").expect("releases a credential");
    assert!(h.complete.is_some(), "auth_only={:?}", h.auth_only);

    let oo7_only: String = stock
        .lines()
        .filter(|l| !l.contains("pam_gnome_keyring.so"))
        .map(|l| format!("{l}\n"))
        .collect();
    let (wired, changed) = wire_greeter_impl(&oo7_only, true, true, true);
    assert!(changed);
    let h = keyring_handoff(&wired, "gdm-password").expect("releases a credential");
    assert_eq!(
        h.complete,
        Some("pam_oo7.so"),
        "auth_only={:?}",
        h.auth_only
    );
    let (_, again) = wire_greeter_impl(&wired, true, true, true);
    assert!(!again, "rewiring must be a no-op");
}

#[test]
fn the_first_auth_line_guess_stays_the_last_resort() {
    // Anchor precedence: named stack, then any substack, then the guess.
    let named = ["auth substack password-auth", "auth substack whatever"];
    assert_eq!(find_auth_anchor(&named), Some(0));
    let unnamed = ["auth required pam_env.so", "auth substack whatever"];
    assert_eq!(
        find_auth_anchor(&unnamed),
        Some(1),
        "substack beats a guess"
    );
    let neither = [
        "auth required pam_unix.so",
        "-auth optional pam_gnome_keyring.so",
    ];
    assert_eq!(
        find_auth_anchor(&neither),
        Some(0),
        "guess is still the floor"
    );
    let none: [&str; 0] = [];
    assert_eq!(find_auth_anchor(&none), None);
}

/// A Debian greeter whose password include is a site's own copy
/// (`@include common-auth-local`) keeps the include layout, as it always
/// has: the face line right above the include, below `pam_nologin`, and
/// the keyring and `reseal` lines below it, after the password step, as
/// they are designed to be. The include is known by how its name starts,
/// not by the exact name.
#[test]
fn a_suffixed_debian_password_include_keeps_the_include_layout() {
    for include in [
        "@include common-auth-local",
        "@include common-authx",
        "@include login-local",
    ] {
        let stock = format!(
            "#%PAM-1.0\n\
             auth    requisite       pam_nologin.so\n\
             auth    required        pam_succeed_if.so user != root quiet_success\n\
             {include}\n\
             -auth   optional        pam_gnome_keyring.so\n\
             @include common-account\n\
             session optional        pam_keyinit.so force revoke\n\
             @include common-session-local\n\
             -session optional       pam_gnome_keyring.so auto_start\n"
        );
        for (face, keyring) in [(true, true), (false, true), (true, false)] {
            let (wired, changed) = wire_greeter_impl(&stock, face, keyring, true);
            assert!(changed, "{include}");
            let lines: Vec<&str> = wired.lines().collect();
            let at = |pred: &dyn Fn(&str) -> bool| lines.iter().position(|l| pred(l));
            let nologin = at(&|l| l.contains("pam_nologin.so")).unwrap();
            let inc = at(&|l| l == include).unwrap();
            assert!(!wired.contains("pam_permit.so"), "{wired}");
            assert!(!wired.contains("success=1"), "{wired}");
            if face {
                let face_at = at(&|l| irlume_rule_has_arg(l, "unseal")).unwrap();
                assert_eq!(face_at + 1, inc, "{wired}");
                assert!(nologin < face_at, "{wired}");
                assert!(lines[face_at].contains("sufficient"), "{wired}");
            }
            let keyring_at = at(&|l| irlume_rule_has_arg(l, "keyring"));
            assert_eq!(keyring_at.is_some(), keyring, "{wired}");
            assert!(keyring_at.is_none_or(|k| k > inc), "{wired}");
            let reseal = at(&|l| l == RESEAL_AUTH).unwrap();
            assert!(reseal > inc, "{wired}");
            // The session `reseal` follows the session include.
            let session_inc = at(&|l| l == "@include common-session-local").unwrap();
            assert_eq!(lines[session_inc + 1], RESEAL_SESSION, "{wired}");
        }
    }
}

/// irlume's permit landing, keyring and `reseal` lines are designed to
/// follow the password step and a line whose failure fails the stack, so
/// the first-auth-line guess, which puts them right below that line, is
/// taken only where that line is such a step (a password module with a
/// control that fails the stack) or an `include` of a stack that runs one,
/// and where no auth line below it can check a password.
#[test]
fn the_first_auth_line_guess_is_refused_above_a_password_step() {
    for lines in [
        &["auth required pam_env.so", "auth required pam_unix.so"][..],
        &[
            "auth [success=done ignore=ignore default=bad] pam_selinux_permit.so",
            "auth include my-auth",
        ],
        &[
            "auth [success=done ignore=ignore default=bad] pam_selinux_permit.so",
            "auth sufficient pam_unix.so nullok",
            "auth required pam_deny.so",
        ],
        &[
            "auth requisite pam_nologin.so",
            "@include my-auth",
            "@include common-account",
        ],
        &["auth requisite pam_nologin.so", "auth required pam_sss.so"],
        &["auth sufficient pam_unix.so nullok"],
        &["auth optional pam_unix.so"],
        &["auth [success=ok default=ignore] pam_unix.so"],
        &[
            "auth [success=1 default=bad] pam_unix.so",
            "auth required pam_permit.so",
        ],
        &["auth [success=ok user_unknown=ignore default=bad] pam_unix.so"],
        // A password step whose success counts nothing: the stack
        // grants no one, and a face match must not grant either.
        &["auth [success=ignore default=die] pam_unix.so"],
        &["auth [success=reset default=bad] pam_unix.so"],
        &["auth"],
        // A first line that checks no password.
        &["auth required pam_env.so"],
        &[
            "auth requisite pam_nologin.so",
            "auth optional pam_gnome_keyring.so",
        ],
        &["auth required pam_faildelay.so delay=2000000"],
        &["auth required pam_sss.so ignore_unknown_user"],
        // An include of a stack irlume cannot read.
        &["auth include xdm", "account include xdm"],
    ] {
        assert_eq!(find_auth_anchor(lines), None, "{lines:?}");
        let text = format!("{}\n", lines.join("\n"));
        for (face, keyring) in [(true, true), (false, true), (true, false)] {
            assert_eq!(
                wire_greeter_impl(&text, face, keyring, true),
                (text.clone(), false),
                "{lines:?}"
            );
        }
        assert_eq!(wire_lock(&text), (text.clone(), false), "{lines:?}");
    }
    for lines in [
        &["auth required pam_unix.so"][..],
        &[
            "auth requisite pam_unix.so",
            "auth optional pam_gnome_keyring.so",
        ],
        &[
            "auth [success=ok new_authtok_reqd=ok ignore=ignore default=bad] pam_unix.so",
            "auth required pam_deny.so",
        ],
        &["auth required pam_sss.so forward_pass"],
        &["auth [success=done default=die] pam_unix.so"],
        &["auth required /usr/lib64/security/pam_unix2.so"],
    ] {
        assert_eq!(find_auth_anchor(lines), Some(0), "{lines:?}");
    }
    // A later `@include` is read where libpam finds it: stacks with no
    // auth line keep the guess, and one that cannot be read refuses it.
    let later = [
        "auth required pam_unix.so",
        "@include common-account",
        "@include common-session",
        "account required pam_unix.so",
        "session optional pam_foo.so",
    ];
    let found = with_stack_reader(
        stacks_of(&[
            ("common-account", "account required pam_unix.so\n"),
            ("common-session", "session optional pam_foo.so\n"),
        ]),
        || find_auth_anchor(&later),
    );
    assert_eq!(found, Some(0));
    assert_eq!(find_auth_anchor(&later), None);
    // Such a file is read as the lines below the anchor are: an auth line
    // in it that checks a password refuses the guess, as it does written
    // in the file itself, and a gate does not.
    for (account, anchored) in [
        ("auth sufficient pam_sss.so\n", false),
        ("@include common-password\n", false),
        ("auth requisite pam_nologin.so\n", true),
        (
            "auth [success=die default=ignore] pam_succeed_if.so user ingroup x\n",
            true,
        ),
    ] {
        let found = with_stack_reader(
            stacks_of(&[
                ("common-account", account),
                ("common-password", "auth required pam_unix.so\n"),
                ("common-session", "session optional pam_foo.so\n"),
            ]),
            || find_auth_anchor(&later),
        );
        assert_eq!(found, anchored.then_some(0), "{account}");
    }
    // openSUSE's `auth include xdm`: its stack runs the password
    // substack, read where libpam finds it.
    let xdm = ["auth include xdm", "account include xdm"];
    let found = with_stack_reader(
        stacks_of(&[
            ("xdm", OPENSUSE_XDM),
            ("postlogin-auth", OPENSUSE_POSTLOGIN_AUTH),
        ]),
        || find_auth_anchor(&xdm),
    );
    assert_eq!(found, Some(0));
}

/// The reviewer's layouts (i01, i02, i04, i05, i06, i07, i10, i11, u01):
/// a first auth line that checks no password, or an include of a stack
/// whose password line fails nothing or that runs a fingerprint line
/// alone. No recipe wires them, with every stack they name readable or
/// none.
#[test]
fn a_first_auth_line_that_decides_nothing_is_no_anchor() {
    let layouts = [
        "auth include my-suff\naccount include system-auth\nsession include system-auth\n",
        "auth include my-suff\n-auth optional pam_gnome_keyring.so\n\
         -auth optional pam_kwallet5.so\naccount include system-auth\n\
         session include system-auth\n",
        "auth include my-fp\naccount include system-auth\nsession include system-auth\n",
        "@include my-suff\nauth requisite pam_nologin.so\n@include common-account\n\
         @include common-session\n",
        "@include my-suff\nauth required pam_env.so\n@include common-account\n\
         @include common-session\n",
        "@include my-fp\nauth required pam_env.so\n-auth optional pam_gnome_keyring.so\n\
         @include common-account\n@include common-session\n",
        "auth requisite pam_nologin.so\naccount include system-auth\n\
         session include system-auth\n",
        "auth required pam_env.so\nauth required pam_faildelay.so delay=2000000\n\
         account include system-auth\nsession include system-auth\n",
        "AUTH requisite pam_nologin.so\nauth required pam_env.so\n\
         -auth optional pam_gnome_keyring.so\naccount include system-auth\n\
         session include system-auth\n",
    ];
    let readable = stacks_of(&[("my-suff", MY_SUFF), ("my-fp", MY_FP)]);
    for text in layouts {
        for reader in [None, Some(readable.clone())] {
            let wire = |text: &str| {
                let (face, keyring, face_only, lock) = (
                    wire_greeter_impl(text, true, true, true),
                    wire_greeter_impl(text, false, true, false),
                    wire_greeter_impl(text, true, false, true),
                    wire_lock(text),
                );
                [face, keyring, face_only, lock]
            };
            let outs = match reader {
                Some(reader) => with_stack_reader(reader, || wire(text)),
                None => wire(text),
            };
            for out in outs {
                assert_eq!(out, (text.to_string(), false), "{text}");
            }
        }
    }
}

/// Real layouts whose first auth line includes a stack that runs the
/// password step: ly and cinnamon-screensaver on Arch (`auth include
/// login`, which includes `system-local-login` below `pam_nologin.so`),
/// LightDM on Alpine (`auth include base-auth`, `pam_unix.so` first) and
/// on openSUSE (`auth include xdm`, its password substack first). libpam
/// puts the included lines in the include's place and the face jump
/// skips the first of them, so a stack whose first line is the password
/// step is wired with the jump, once the stacks it names can be read,
/// and every other line of it still runs on a face match, gates
/// included. One whose first line is anything else is not, nor an
/// include of a stack that includes itself or one too deep.
#[test]
fn a_first_auth_include_of_a_stack_that_decides_is_the_anchor() {
    let opensuse_auth = fixture("opensuse", "common-auth");
    let stacks = stacks_of(&[
        ("login", ARCH_LOGIN),
        ("system-local-login", ARCH_SYSTEM_LOCAL_LOGIN),
        ("base-auth", ALPINE_BASE_AUTH),
        ("xdm", OPENSUSE_XDM),
        ("common-auth", &opensuse_auth),
        ("postlogin-auth", OPENSUSE_POSTLOGIN_AUTH),
        ("loop", "auth include loop\n"),
        ("a", "auth include b\n"),
        ("b", "auth include c\n"),
        ("c", "auth include d\n"),
        ("d", "auth required pam_unix.so\n"),
        ("e", "auth include a\n"),
        (
            "gated",
            "auth [success=die default=ignore] pam_succeed_if.so user ingroup x\n\
             auth required pam_unix.so\n",
        ),
        (
            "gated-after",
            "auth required pam_unix.so\n\
             auth [success=die default=ignore] pam_succeed_if.so user ingroup x\n",
        ),
        ("shared", "auth include system-auth\n"),
        (
            "system-auth",
            "auth required pam_faillock.so preauth\nauth required pam_unix.so\n",
        ),
        (
            "twice",
            "auth required pam_unix.so\nauth required pam_sss.so\n",
        ),
        (
            "jumpy",
            "auth required pam_unix.so\n\
             auth [success=1 default=ignore] pam_succeed_if.so user ingroup x\n",
        ),
        ("ignored", "auth [success=ignore default=die] pam_unix.so\n"),
        ("common-account", "auth requisite pam_nologin.so\n"),
    ]);
    let ly = "#%PAM-1.0\n\nauth       include      login\n\
              -auth      optional     pam_gnome_keyring.so\n\
              -auth      optional     pam_kwallet5.so\n\naccount    include      login\n\n\
              password   include      login\n\
              -password  optional     pam_gnome_keyring.so use_authtok\n\n\
              -session   optional     pam_systemd.so       class=greeter\n\
              -session   optional     pam_elogind.so\nsession    include      login\n\
              -session   optional     pam_gnome_keyring.so auto_start\n\
              -session   optional     pam_kwallet5.so      auto_start\n";
    let alpine = "auth       include      base-auth\n\
                  -auth      optional     pam_gnome_keyring.so\n\
                  account    include      base-account\n\
                  password   include      base-password\n\
                  session    include      base-session\n\
                  -session   optional     pam_gnome_keyring.so auto_start\n";
    let cinnamon = "#%PAM-1.0\nauth include login\n";
    let suse = fixture("opensuse", "lightdm");
    // Arch's `login` checks pam_nologin before the password: the jump
    // would skip that line and leave the password asked.
    for text in [ly, cinnamon] {
        let lines: Vec<&str> = text.lines().collect();
        let (anchor, face) = with_stack_reader(stacks.clone(), || {
            (
                find_auth_anchor(&lines),
                wire_greeter_impl(text, true, true, true),
            )
        });
        assert_eq!(anchor, None, "{text}");
        assert!(!face.1, "{text}");
    }
    for (text, include) in [
        (suse.as_str(), "auth\t include\txdm"),
        (alpine, "auth       include      base-auth"),
        ("auth include d\n", "auth include d"),
        ("auth include a\n", "auth include a"),
        ("auth include gated-after\n", "auth include gated-after"),
        (
            "auth include d\n@include common-account\n",
            "auth include d",
        ),
        (
            "auth include d\nauth requisite pam_nologin.so\n",
            "auth include d",
        ),
    ] {
        let lines: Vec<&str> = text.lines().collect();
        let at = lines.iter().position(|l| *l == include).unwrap();
        let (anchor, face, keyring, lock) = with_stack_reader(stacks.clone(), || {
            (
                find_auth_anchor(&lines),
                wire_greeter_impl(text, true, true, true),
                wire_greeter_impl(text, false, true, false),
                wire_lock(text),
            )
        });
        assert_eq!(anchor, Some(at), "{text}");
        assert!(face.1 && keyring.1 && lock.1, "{text}");
        // The face jump skips the first line the include puts in its
        // place, the password step, onto the landing after the include.
        let wired = face.0.lines().collect::<Vec<_>>();
        let at = at + 1; // The attempt marker precedes all original auth rules.
        assert_eq!(wired[at], GREETER_UNSEAL_COSMIC_JUMP, "{}", face.0);
        assert_eq!(wired[at + 1], include, "{}", face.0);
        assert_eq!(wired[at + 2], PERMIT_LANDING, "{}", face.0);
        assert_eq!(wired[at + 3], KEYRING_UNSEAL, "{}", face.0);
        assert_eq!(wired[at + 4], RESEAL_AUTH, "{}", face.0);
        assert!(!face.0.contains("sufficient   pam_irlume"), "{}", face.0);
        let locked = lock.0.lines().collect::<Vec<_>>();
        let at = at - 1; // Lock-only stacks have no attempt-reset marker.
        assert!(
            locked[at].contains("[success=1 default=ignore]"),
            "{}",
            lock.0
        );
        assert_eq!(locked[at + 1], include, "{}", lock.0);
        assert_eq!(locked[at + 2], PERMIT_LANDING, "{}", lock.0);
        // Without the stack it names, the same file is no anchor.
        assert_eq!(find_auth_anchor(&lines), None, "{text}");
        assert!(!wire_greeter_impl(text, true, true, true).1, "{text}");
    }
    // The first line the include puts in its place must be the step: a
    // gate above it (in a stack it includes too), a stack that includes
    // itself or one too deep, a password check or a jump after the step,
    // or a step that counts no success is no anchor.
    for text in [
        "auth include loop\n",
        "auth include e\n",
        "auth include gated\n",
        "auth include shared\n",
        "auth include twice\n",
        "auth include jumpy\n",
        "auth include ignored\n",
    ] {
        let lines: Vec<&str> = text.lines().collect();
        let anchor = with_stack_reader(stacks.clone(), || find_auth_anchor(&lines));
        assert_eq!(anchor, None, "{text}");
    }
    // The jump layout skips only the password line, so a gate after a
    // password step still runs on a face match.
    let gated = ["auth required pam_unix.so", "auth requisite pam_nologin.so"];
    assert_eq!(find_auth_anchor(&gated), Some(0));
}

#[test]
fn suse_common_auth_substack_is_the_jump_anchor_and_nologin_survives() {
    let (w, changed) = wire_greeter_impl(UPSTREAM_SUSE, true, false, true);
    assert!(changed);
    let lines: Vec<&str> = w.lines().collect();
    let pos = |needle: &str| lines.iter().position(|l| l.contains(needle));
    let nologin = pos("pam_nologin.so").expect("nologin line");
    let face = pos("pam_irlume.so unseal").expect("face line");
    let substack = pos("substack       common-auth").expect("common-auth substack");
    let landing = pos("irlume-landing").expect("permit landing");

    // The anchor is the password substack, NOT the first auth line. Before
    // this, the jump went above pam_nologin.so: a face match skipped the
    // nologin gate and then met `substack common-auth` anyway, so the user
    // typed a password regardless.
    assert!(
        nologin < face,
        "pam_nologin must still run before face auth"
    );
    assert!(
        face < substack,
        "face line must precede the password substack"
    );
    assert!(
        substack + 1 == landing,
        "success=1 must land on the permit directly after the substack"
    );
    // A substack is atomic for jump counting, so the jump form is right here
    // (an include would need the `sufficient` form instead).
    assert!(w.contains("[success=1 default=ignore]   pam_irlume.so unseal ondemand"));
    assert!(!w.contains("sufficient   pam_irlume.so unseal"));
    // The session reseal now anchors on `substack common-session` rather
    // than being appended at EOF.
    let sess = pos("substack       common-session").expect("common-session");
    let reseal = pos("session    optional                     pam_irlume.so reseal")
        .expect("session reseal");
    assert_eq!(
        sess + 1,
        reseal,
        "session reseal follows the session substack"
    );
}

#[test]
fn common_auth_matching_is_kind_aware_and_leaves_other_phases_alone() {
    assert!(is_passwd_substack(
        "auth     substack   common-auth",
        "auth"
    ));
    assert!(is_passwd_substack(
        "session  substack   common-session",
        "session"
    ));
    // An auth line is not matched against a session-phase stack name, and
    // the account/password phases are never anchors at all.
    assert!(!is_passwd_substack(
        "auth     substack   common-session",
        "auth"
    ));
    assert!(!is_passwd_substack(
        "account  substack   common-account",
        "auth"
    ));
    assert!(!is_passwd_substack(
        "password substack   common-password",
        "session"
    ));
    // A bare `auth include common-auth` is an include a jump can't skip, so
    // it takes the `sufficient` path instead of becoming a jump anchor.
    assert!(is_include_auth_layout("auth include common-auth"));
    // Debian's @include form is still caught by the include layout first.
    assert!(is_include_auth_layout("@include common-auth"));
}

#[test]
fn every_irlume_auth_line_but_reseal_counts_as_face() {
    // What reconcile strips from a login screen `remote_seats` keeps the
    // camera off, and what status counts as wiring.
    for line in [
        "auth sufficient pam_irlume.so unseal ondemand kr",
        "auth optional pam_irlume.so keyring",
        "auth sufficient pam_irlume.so wait",
        "auth sufficient pam_irlume.so",
        "auth optional pam_irlume.so keyring reseal",
    ] {
        assert!(irlume_auth_rule_beyond_reseal(line), "{line}");
    }
    for line in [
        "auth optional pam_irlume.so reseal",
        "session optional pam_irlume.so reseal",
        "auth optional pam_permit.so # irlume-landing",
    ] {
        assert!(!irlume_auth_rule_beyond_reseal(line), "{line}");
    }
    let wait = "@include common-auth\nauth sufficient pam_irlume.so wait\n";
    assert_eq!(report::wiring_mode(ROLE_LOGIN, wait), Some("verify"));
    let reseal = "@include common-auth\nauth optional pam_irlume.so reseal\n\
                  session optional pam_irlume.so reseal\n";
    assert_eq!(report::wiring_mode(ROLE_LOGIN, reseal), None);
}

#[test]
fn a_greeter_with_neither_face_nor_keyring_gets_only_the_reseal_lines() {
    // What a login screen `remote_seats` keeps the camera off gets, in
    // both layouts: the keyring hand-off, nothing that reaches the camera.
    let debian = "#%PAM-1.0\n@include common-auth\n@include common-account\n\
                  @include common-session\n";
    for (layout, stack) in [("include", debian), ("substack", UPSTREAM_FEDORA)] {
        let (wired, changed) = wire_greeter_impl(stack, false, false, true);
        assert!(changed, "{layout}");
        assert!(
            wired.contains(RESEAL_AUTH) && wired.contains(RESEAL_SESSION),
            "{layout}"
        );
        assert!(
            !wired
                .lines()
                .any(|l| irlume_rule_has_arg(l, "unseal") || irlume_rule_has_arg(l, "keyring")),
            "{layout}: {wired}"
        );
    }
}

#[test]
fn plasmalogin_fingerprint_keyring_line_lands_above_the_wallet_module() {
    // The KDE fingerprint→KWallet chain. Plasma's greeter runs ONE stack
    // for user auth (plasma-login-manager's PamBackend selects only
    // `plasmalogin` / `plasmalogin-greeter` / `plasmalogin-autologin`, and no
    // fingerprint service, unlike kscreenlocker's kde/kde-fingerprint/
    // kde-smartcard triple). So a greeter fingerprint login happens when
    // the distro's shared stack carries pam_fprintd, provides no password,
    // and the `keyring` line must then release the sealed one ABOVE the
    // vendor's pam_kwallet5 auth line for the wallet to open.
    for (os, vendor, od) in [
        ("fedora", UPSTREAM_FEDORA, true),
        ("arch", UPSTREAM_ARCH, true),
        ("debian", UPSTREAM_DEBIAN, true),
    ] {
        let (w, changed) = wire_greeter_impl(vendor, true, true, od);
        assert!(changed, "{os}");
        let lines: Vec<&str> = w.lines().collect();
        let keyring = lines
            .iter()
            .position(|l| l.contains("pam_irlume.so keyring"))
            .unwrap_or_else(|| panic!("{os}: keyring line missing"));
        let kwallet = lines
            .iter()
            .position(|l| is_auth_directive(l) && l.contains("pam_kwallet5.so"))
            .unwrap_or_else(|| panic!("{os}: kwallet auth line missing"));
        assert!(
            keyring < kwallet,
            "{os}: the released password must be set before pam_kwallet5 reads it"
        );
        let h = keyring_handoff(&w, "plasmalogin").expect("releases a credential");
        assert!(h.complete.is_some(), "{os}");
    }
}

#[test]
fn a_keyring_only_greeter_is_still_checked_for_the_wallet_handoff() {
    // A fingerprint-only box (no face login) wires the greeter with ONLY
    // the `keyring` line and no `unseal` line. The hand-off check used to anchor
    // on `unseal` alone, so this stack was skipped entirely: a missing
    // wallet module after a fingerprint login had no warning at all.
    let (w, changed) = wire_greeter_impl(UPSTREAM_FEDORA, false, true, true);
    assert!(changed);
    assert!(!w.contains("unseal"), "no face line on this box");
    let h = keyring_handoff(&w, "plasmalogin")
        .expect("the keyring line releases a credential and must anchor the check");
    assert!(h.complete.is_some(), "fedora ships the wallet modules");
    // And on the stack that genuinely lacks a wallet module, the warning
    // now fires for the fingerprint path too.
    let (suse, changed) = wire_greeter_impl(UPSTREAM_SUSE, false, true, true);
    assert!(changed);
    let h = keyring_handoff(&suse, "plasmalogin").expect("releases a credential");
    assert_eq!(h.complete, None);
}

#[test]
fn upstream_suse_plasmalogin_ships_no_keyring_module_and_is_flagged() {
    // openSUSE's upstream file has neither pam_kwallet5 nor pam_gnome_keyring,
    // so a face login there releases a password nothing reads. This is the
    // real-world case the warning exists for, not a synthetic one.
    assert!(!UPSTREAM_SUSE.contains("pam_kwallet"));
    assert!(!UPSTREAM_SUSE.contains("pam_gnome_keyring"));
    let (wired, changed) = wire_greeter_impl(UPSTREAM_SUSE, true, false, true);
    assert!(changed);
    let h = keyring_handoff(&wired, "plasmalogin").expect("releases a credential");
    assert_eq!(h.complete, None);
    assert!(h.auth_only.is_empty());
}

#[test]
fn directive_cuts_at_the_comment_exactly_as_pam_does() {
    assert_eq!(
        directive("auth optional pam_unix.so"),
        "auth optional pam_unix.so"
    );
    assert_eq!(
        directive("  auth optional pam_unix.so  # note"),
        "auth optional pam_unix.so  "
    );
    assert_eq!(directive("# whole line comment"), "");
    assert_eq!(directive(""), "");
    // libpam truncates at '#' even mid-token (pam_exec received `arg` from
    // a literal `arg#embedded`), so cutting at the FIRST '#' anywhere is
    // the faithful reading, not an approximation.
    assert_eq!(
        directive("auth optional pam_unix.so arg#embedded"),
        "auth optional pam_unix.so arg"
    );
}

#[test]
fn a_module_named_only_in_a_comment_is_never_treated_as_configured() {
    // libpam strips a trailing comment before tokenizing, so none of these
    // lines load the module they mention. Matching the raw line would make
    // irlume disagree with the thing it is configuring.
    //
    // content_has_module is the dangerous one: it gates the whole wiring
    // path, so a false positive means `login enable` silently writes
    // nothing and reports the stack as already wired.
    assert!(!content_has_module(
        "auth required pam_unix.so  # was pam_irlume.so\n"
    ));
    assert!(content_has_module("auth sufficient pam_irlume.so\n"));

    // Anchors must not be invented out of comment text either.
    assert!(!is_passwd_substack(
        "auth required pam_unix.so # substack password-auth",
        "auth"
    ));
    assert!(!is_include_auth_layout(
        "auth required pam_unix.so # @include common-auth"
    ));
    assert!(!is_auth_substack_anchor(
        "auth required pam_unix.so # substack whatever"
    ));
    assert!(!is_fingerprint_auth(
        "auth required pam_unix.so # substack fingerprint-auth"
    ));
    assert!(!is_auth_directive("# auth required pam_unix.so"));

    // Nor a keyring consumer.
    assert_eq!(
        consumer_active_for(
            "auth required pam_unix.so # see pam_gnome_keyring.so",
            "gdm-password"
        ),
        None
    );

    // A stack whose only mention of a keyring module is a comment has no
    // hand-off, however complete it looks to a grep.
    let commented = "#%PAM-1.0\n\
auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
auth       substack      password-auth\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
auth       optional      pam_deny.so    # pam_gnome_keyring.so would go here\n\
session    optional      pam_deny.so    # pam_gnome_keyring.so auto_start\n";
    let h = keyring_handoff(commented, "gdm-password").expect("releases a credential");
    assert_eq!(h.complete, None);
    assert!(h.auth_only.is_empty());
}

#[test]
fn unwiring_matches_modules_on_the_directive_but_tags_on_the_raw_line() {
    // Our tags ARE comments, so they must still be found there; a foreign
    // line that merely names one of our modules in a comment must survive.
    let stack = "auth required pam_unix.so  # not pam_irlume.so, just a note\n\
auth       optional                     pam_permit.so   # irlume-landing\n\
-auth      optional      pam_gnome_keyring.so   # irlume-keyring\n\
-auth      optional      pam_gnome_keyring.so\n";
    let (out, changed) = unwire_lines(stack);
    assert!(changed);
    assert!(
        out.contains("not pam_irlume.so, just a note"),
        "comment-only mention survives"
    );
    assert!(!out.contains("irlume-landing"), "our tagged landing goes");
    assert!(
        !out.contains("irlume-keyring"),
        "our tagged keyring line goes"
    );
    assert!(
        out.contains("-auth      optional      pam_gnome_keyring.so\n"),
        "the distro's untagged keyring line survives"
    );
}

/// irlume's lines are the rules whose MODULE-PATH field is pam_irlume.so,
/// read with libpam's field syntax: an optional `-` on the type, the
/// type, a one-word or bracketed control (spaces allowed inside the
/// brackets), then the module path, whose file name must be exactly
/// `pam_irlume.so`. Matching the name anywhere in the directive took an
/// administrator's `pam_exec.so .../check-pam_irlume.so` rule for one of
/// irlume's: an override's digest then left it out, and a vendor update
/// rebuilt the file without it.
#[test]
fn irlume_lines_are_told_by_the_module_path_field() {
    let store = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-irlume-0.9.0/lib/security";
    let loads = [
        "auth sufficient pam_irlume.so".to_string(),
        "auth       [success=1 default=ignore]   pam_irlume.so unseal facefirst".to_string(),
        "auth [success=done new_authtok_reqd=done abort=die default=ignore] pam_irlume.so"
            .to_string(),
        "-auth optional pam_irlume.so keyring".to_string(),
        "AUTH optional pam_irlume.so reseal".to_string(),
        "Session optional pam_irlume.so reseal".to_string(),
        "account required pam_irlume.so".to_string(),
        "password optional pam_irlume.so".to_string(),
        "session optional /usr/lib64/security/pam_irlume.so reseal".to_string(),
        "auth sufficient /usr/lib/x86_64-linux-gnu/security/pam_irlume.so".to_string(),
        format!("auth sufficient {store}/pam_irlume.so"),
        "auth\tsufficient\tpam_irlume.so   # a note".to_string(),
        "   auth sufficient pam_irlume.so".to_string(),
        // libpam starts the next field right after a control's `]`.
        "auth [default=ignore]pam_irlume.so".to_string(),
        // An escaped `]` does not close the control.
        "auth [default=ignore \\] x] pam_irlume.so".to_string(),
    ];
    for line in &loads {
        assert!(is_irlume_line(line), "{line}");
        assert!(content_has_module(line), "{line}");
    }
    let names_only = [
        "auth required pam_exec.so /usr/local/libexec/check-pam_irlume.so",
        "auth required pam_exec.so /usr/local/libexec/pam_irlume.so",
        "auth optional pam_exec.so pam_irlume.so keyring",
        "auth required pam_unix.so # was pam_irlume.so",
        "# auth sufficient pam_irlume.so",
        "auth sufficient pam_irlume.so.disabled",
        "auth sufficient /usr/lib64/security/pam_irlume.so.bak",
        "auth sufficient libpam_irlume.so",
        "auth sufficient pam_irlume.so/",
        "auth include pam_irlume.so",
        "auth substack pam_irlume.so",
        "-auth SUBSTACK pam_irlume.so",
        "@include pam_irlume.so",
        "authx sufficient pam_irlume.so",
        "sufficient pam_irlume.so",
        "pam_irlume.so",
        "auth sufficient",
        // Inside the control group, not the module path.
        "auth [success=1 pam_irlume.so default=ignore] pam_unix.so",
        // A control never closed swallows the rest of the line, so PAM
        // finds no module path at all.
        "auth [success=1 default=ignore pam_irlume.so unseal",
    ];
    for line in names_only {
        assert!(!is_irlume_line(line), "{line}");
        assert!(!content_has_module(line), "{line}");
        let (out, changed) = unwire_lines(&format!("{line}\n"));
        assert!(
            !changed && out == format!("{line}\n"),
            "unwiring keeps {line}"
        );
    }

    // Every line irlume writes is one of its own.
    for line in [
        GREETER_UNSEAL_FACEFIRST_JUMP.to_string(),
        GREETER_UNSEAL_COSMIC_JUMP.to_string(),
        include_greeter_line("ondemand", true),
        include_greeter_line("facefirst", false),
        RESEAL_AUTH.to_string(),
        KEYRING_UNSEAL.to_string(),
        RESEAL_SESSION.to_string(),
        VERIFY_STANZA.to_string(),
        POLKIT_VERIFY_STANZA.to_string(),
        PERMIT_LANDING.to_string(),
        FP_GKR_AUTH.to_string(),
        FP_GKR_SESSION.to_string(),
        inert_line("auth", "unseal"),
        inert_line("session", "reseal"),
        inert_line("auth", ""),
    ] {
        assert!(is_irlume_line(&line), "{line}");
    }
    // The tagged lines count by their module path too: a tag on a line
    // loading some other module is not irlume's.
    for (line, ours) in [
        (
            "auth optional /usr/lib64/security/pam_permit.so # irlume-landing",
            true,
        ),
        (
            "auth optional pam_exec.so /usr/bin/pam_permit.so # irlume-landing",
            false,
        ),
        ("auth optional pam_permit.so.old # irlume-landing", false),
        (
            "auth [default=ignore] pam_exec.so pam_permit.so # irlume-inert unseal",
            false,
        ),
        (
            "-auth optional pam_exec.so pam_gnome_keyring.so # irlume-keyring",
            false,
        ),
        ("auth optional pam_permit.so # a foreign landing", false),
        ("-auth optional pam_gnome_keyring.so", false),
    ] {
        assert_eq!(is_irlume_line(line), ours, "{line}");
    }
}

/// The fields of a rule, split as libpam's `_pam_tokenize` splits them.
#[test]
fn rule_fields_are_split_as_libpam_splits_them() {
    let r = irlume_rule("-auth [success=1 default=ignore] pam_irlume.so unseal ondemand kr")
        .expect("a rule");
    assert_eq!(r.phase, "auth");
    assert_eq!(r.control, "success=1 default=ignore");
    assert_eq!(r.module, "pam_irlume.so");
    assert_eq!(r.args, vec!["unseal", "ondemand", "kr"]);
    let r = rule("SESSION\toptional\t/usr/lib64/security/pam_env.so  readenv=1").expect("a rule");
    assert_eq!(
        (r.phase, r.control, r.module, r.args),
        (
            "session",
            "optional",
            "/usr/lib64/security/pam_env.so",
            vec!["readenv=1"]
        )
    );
    // The next field starts right after a control's `]`.
    let r = rule("auth [default=ignore]pam_permit.so").expect("a rule");
    assert_eq!((r.control, r.module), ("default=ignore", "pam_permit.so"));
    // Only space, tab and newline separate fields, as in libpam.
    assert!(rule("auth\u{a0}sufficient pam_irlume.so").is_none());
    assert!(rule("auth [success=1 default=ignore").is_none());
    assert!(rule("account include system-auth").is_none());
    assert!(rule("@include common-auth").is_none());
    assert!(rule_names_module(
        "auth required /usr/lib64/security/pam_faillock.so preauth",
        "pam_faillock.so"
    ));
    assert!(!rule_names_module(
        "auth required pam_exec.so pam_faillock.so",
        "pam_faillock.so"
    ));
    assert!(irlume_rule_has_arg(
        "auth optional pam_irlume.so keyring",
        "keyring"
    ));
    assert!(!irlume_rule_has_arg(
        "auth optional pam_exec.so /opt/pam_irlume.so keyring",
        "keyring"
    ));
    assert!(!irlume_rule_has_arg(
        "auth optional pam_irlume.so reseal # keyring",
        "keyring"
    ));
    assert!(!irlume_rule_has_arg(
        "auth optional pam_irlume.so keyrings",
        "keyring"
    ));
}

/// libpam takes the brackets off ANY field that has them, not only the
/// control, and skips only spaces and tabs before the type. Each shape
/// was run through libpam 1.7.2 with pam_permit.so and pam_exec.so
/// standing in for the module: `[pam_permit.so]` and `[auth]` load the
/// module, `[include]` includes a file, pam_exec receives a bracketed
/// argument without its brackets, and a line led by a vertical tab, a
/// form feed or a no-break space loads nothing (its type is unknown).
#[test]
fn bracketed_fields_and_leading_blanks_are_read_as_libpam_reads_them() {
    for line in [
        "auth sufficient [pam_irlume.so]",
        "auth sufficient [/usr/lib64/security/pam_irlume.so]",
        "[auth] sufficient pam_irlume.so",
        "[-auth] [sufficient] [pam_irlume.so] [unseal]",
    ] {
        assert!(is_irlume_line(line), "{line}");
        assert!(content_has_module(line), "{line}");
        let stack = format!("#%PAM-1.0\n{line}\nauth       include      system-auth\n");
        let (unwired, changed) = unwire_lines(&stack);
        assert!(changed && !unwired.contains("pam_irlume.so"), "{unwired}");
        let (rewired, _) = wire_verify_service(&stack);
        assert_eq!(
            rewired.matches("pam_irlume.so").count(),
            1,
            "a stack that loads the module is not wired twice:\n{rewired}"
        );
    }
    let r = irlume_rule("[-auth] [sufficient] [pam_irlume.so] [unseal]").expect("a rule");
    assert_eq!(
        (r.phase, r.control, r.module, r.args),
        ("auth", "sufficient", "pam_irlume.so", vec!["unseal"])
    );
    assert!(irlume_rule_has_arg(
        "auth optional pam_irlume.so [keyring]",
        "keyring"
    ));
    // A bracketed include or substack names a stack, not a module.
    for line in [
        "auth [include] pam_irlume.so",
        "auth [substack] pam_irlume.so",
        "auth [INCLUDE] pam_irlume.so",
    ] {
        assert!(rule(line).is_none(), "{line}");
        assert!(!is_irlume_line(line), "{line}");
    }
    // `-[auth]` keeps its brackets: libpam strips the `-` from a field
    // that did not open with `[`.
    assert!(rule("-[auth] sufficient pam_irlume.so").is_none());
    for lead in ["\u{b}", "\u{c}", "\u{a0}", "\u{2003}", "\r"] {
        let line = format!("{lead}auth sufficient pam_irlume.so");
        assert!(rule(&line).is_none(), "{line:?}");
        assert!(!is_irlume_line(&line), "{line:?}");
        let (out, changed) = unwire_lines(&format!("{line}\n"));
        assert!(!changed && out == format!("{line}\n"), "{line:?}");
    }
    assert!(is_irlume_line(" \t auth sufficient pam_irlume.so"));
}

/// A stack whose only mention of pam_irlume.so is another module's
/// argument is not wired: every recipe wires it, unwiring leaves that
/// rule alone, and none of the checks that read irlume's lines takes it
/// for one of them.
#[test]
fn a_rule_naming_the_module_in_its_arguments_is_not_wiring() {
    let exec = "auth       required     pam_exec.so /usr/local/libexec/check-pam_irlume.so";
    let stack = format!("#%PAM-1.0\n{exec}\nauth       include      system-auth\n");
    assert!(!content_has_module(&stack));
    for (label, (out, changed)) in [
        ("verify", wire_verify_service(&stack)),
        ("polkit", wire_polkit_service(&stack)),
        ("lock", wire_lock(&stack)),
        ("greeter", wire_greeter_impl(&stack, true, true, false)),
    ] {
        assert!(changed, "{label}: wired");
        assert!(out.contains(exec), "{label}: the rule stays\n{out}");
        let (unwired, _) = unwire_lines(&out);
        assert!(
            unwired.contains(exec),
            "{label}: unwiring keeps it\n{unwired}"
        );
        assert!(!content_has_module(&unwired), "{label}\n{unwired}");
    }
    let fp = "auth       required     pam_fprintd.so\n\
         auth       optional     pam_exec.so /usr/local/libexec/pam_irlume.so keyring\n\
         session    optional     pam_exec.so /usr/local/libexec/pam_irlume.so reseal\n";
    let (out, changed) = wire_fp_keyring(fp, "gdm-fingerprint");
    assert!(changed, "the fingerprint keyring line is added:\n{out}");
    assert!(
        out.contains(KEYRING_UNSEAL) && out.contains(RESEAL_SESSION),
        "{out}"
    );
    let released = format!(
        "{exec} unseal\nauth substack password-auth\n-auth optional pam_gnome_keyring.so\n"
    );
    assert!(
        keyring_handoff(&released, "gdm-password").is_none(),
        "no line of irlume's releases a password here"
    );

    let dir = TestDir::new("exec-arg-polkit");
    let polkit = dir.0.join("polkit-1");
    std::fs::write(&polkit, format!("{POLKIT_VERIFY_STANZA}\n{exec}\n")).unwrap();
    assert!(
        !polkit_stanza_stale(&polkit),
        "only irlume's own rule is judged by its control"
    );
    std::fs::write(&polkit, format!("{VERIFY_STANZA}\n{exec}\n")).unwrap();
    assert!(polkit_stanza_stale(&polkit));
}

#[test]
fn line_continuation_semantics_match_the_pam_assembler() {
    // Each row was executed against libpam via pam_exec.so:
    // a trailing backslash on a directive joins the NEXT physical line into
    // this one (the module received the next line's text as its argument);
    assert!(has_line_continuation(
        "auth optional pam_exec.so run.sh \\\n  CONT\n"
    ));
    // whitespace after the backslash does not defuse it (the follow-up
    // line was still swallowed);
    assert!(has_line_continuation(
        "auth optional pam_exec.so run.sh A \\   \n"
    ));
    // a backslash at the end of a COMMENT does not continue (both modules
    // ran as separate lines);
    assert!(!has_line_continuation(
        "auth optional pam_exec.so run.sh FIRST # note \\\nauth optional pam_exec.so run.sh SECOND\n"
    ));
    // and a whole-line comment ending in a backslash is still just a comment.
    assert!(!has_line_continuation("# just a comment \\\n"));
    // A backslash mid-line is an ordinary character, not a continuation.
    assert!(!has_line_continuation(
        "auth optional pam_unix.so arg\\more\n"
    ));
    // libpam skips only spaces, tabs and the newline back from the end
    // of a line, and looks for a `#` only up to a NUL byte: a backslash
    // before a carriage return or another blank does not continue, and
    // one before a comment is no line end either.
    let crlf = "auth optional pam_exec.so run.sh A \\\r\nauth optional pam_foo.so\r\n";
    assert!(!has_line_continuation(crlf));
    let named = unreadable_line(crlf).unwrap();
    assert_eq!((named.number, named.why), (1, Unread::CrlfEnding));
    assert!(named.why.describe().contains("a carriage return"));
    let nbsp = "auth optional pam_exec.so run.sh A \\\u{a0}\n";
    assert!(!has_line_continuation(nbsp));
    assert_eq!(
        unreadable_line(nbsp).map(|l| l.why),
        Some(Unread::Blank('\u{a0}'))
    );
    assert!(!has_line_continuation(
        "auth optional pam_exec.so run.sh A \\ # note\n"
    ));
    assert!(has_line_continuation(
        "auth optional pam_exec.so run.sh A\0 # note \\\n"
    ));
}

/// A login screen whose face lines are kept out (`remote_seats`) is
/// unwired whole where its reseal-only recipe cannot land, so no face
/// line stays behind. One with a line irlume does not read as PAM does
/// is such a file: the unwire takes irlume's lines out, face lines
/// included, and keeps every other byte, when the `password-auth` its
/// `session include` names keeps its jumps inside it. With a numeric
/// jump above irlume's lines, or CRLF endings (PAM then looks for a
/// `password-auth` with a carriage return in its name, which irlume
/// cannot read), it keeps the file and names the line.
#[test]
fn a_remote_seat_greeter_with_an_unread_line_loses_irlume_lines_on_the_unwire() {
    let wired = "auth     [success=done ignore=ignore default=bad] pam_selinux_permit.so\n\
                 auth       [success=1 default=ignore]   pam_irlume.so unseal ondemand\n\
                 auth        substack      password-auth\n\
                 auth       optional                     pam_permit.so   # irlume-landing\n\
                 auth       optional                     pam_irlume.so keyring\n\
                 auth       optional                     pam_irlume.so reseal\n\
                 -auth        optional      pam_gnome_keyring.so\n\
                 account     include       password-auth\n\
                 session     include       password-auth\n\
                 session    optional                     pam_irlume.so reseal\n";
    let typo = wired.replacen(
        "pam_selinux_permit.so\n",
        "pam_selinux_permit.so\nauht optional pam_foo.so\n",
        1,
    );
    let crlf = wired.replace('\n', "\r\n");
    // Every carriage return at a line's end is taken off before irlume
    // tells its own lines, so doubled ones are stripped too.
    let crcrlf = wired.replace('\n', "\r\r\n");
    let reseal_only = |c: &str| wire_greeter_impl(c, false, false, true);
    for text in [&typo, &crlf, &crcrlf] {
        let dir = TestDir::new("remote-unread");
        let etc = dir.0.join("lightdm");
        std::fs::write(&etc, text).unwrap();
        std::fs::write(dir.0.join("password-auth"), FEDORA_PASSWORD_AUTH).unwrap();
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        assert!(carries_face_lines(svc.etc));
        assert!(!greeter_want(&svc, true, true, &reseal_only), "{text}");
        let off = wire_service(&svc, false, true, &reseal_only).unwrap();
        if text != &typo {
            assert_eq!(off.change, PlannedChange::KeepEditedOverride, "{off}");
            assert!(off.unmet, "{off}");
            assert!(off.message.contains("a CRLF line ending"), "{off}");
            assert_eq!(&std::fs::read_to_string(&etc).unwrap(), text);
            continue;
        }
        assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
        assert!(!off.unmet, "{off}");
        let after = std::fs::read_to_string(&etc).unwrap();
        assert_eq!(after, without_irlume_lines(text));
        assert!(!carries_face_lines(svc.etc), "{after}");
        assert!(!after.lines().any(is_irlume_line), "{after}");
        assert_eq!(after.lines().count() + 5, text.lines().count(), "{after}");
        // A jump above irlume's lines could count them: kept.
        let jumped = format!("auth [success=2 default=ignore] pam_foo.so\n{text}");
        std::fs::write(&etc, &jumped).unwrap();
        let off = wire_service(&svc, false, true, &reseal_only).unwrap();
        assert_eq!(off.change, PlannedChange::KeepEditedOverride, "{off}");
        assert!(off.unmet, "{off}");
        assert_eq!(std::fs::read_to_string(&etc).unwrap(), jumped);
    }
}

/// Every carriage return at a line's end is taken off before irlume
/// tells its own lines, so a verify line that ends in the module name
/// with doubled carriage returns is still irlume's: it is stripped, and
/// a jump above it counts it.
#[test]
fn a_line_of_irlume_s_with_doubled_carriage_returns_is_told() {
    let text = format!("{VERIFY_STANZA}\r\r\nauth       include      system-auth\r\r\n");
    assert_eq!(
        without_irlume_lines(&text),
        "auth       include      system-auth\r\r\n"
    );
    assert!(!jump_could_count_irlume_lines(&text));
    let jumped = format!("auth [success=1 default=ignore] pam_foo.so\r\r\n{text}");
    assert!(jump_could_count_irlume_lines(&jumped));
}

/// libpam reads a line up to its first NUL byte, so a line of irlume's
/// with a NUL right after the module name is still irlume's: a disable
/// finds it and takes it out, every other byte kept. A foreign line
/// with irlume's tag after a NUL is not irlume's.
#[test]
fn a_line_of_irlume_s_followed_by_a_nul_is_told() {
    let line = format!("{VERIFY_STANZA}\0garbage");
    assert!(is_irlume_line(&line));
    // A tag after the NUL marks no line of irlume's: PAM reads only the
    // foreign line before it.
    for foreign in [
        "auth optional pam_permit.so\0 # irlume-landing",
        "auth optional pam_gnome_keyring.so\0 # irlume-keyring",
    ] {
        assert!(!is_irlume_line(foreign), "{foreign:?}");
    }
    let text = format!("{line}\nauth       include      system-auth\n");
    assert!(holds_irlume_line(&text));
    assert_eq!(
        without_irlume_lines(&text),
        "auth       include      system-auth\n"
    );
    let dir = TestDir::new("nul-disable");
    let etc = dir.0.join("sudo");
    std::fs::write(&etc, &text).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let off = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
    assert_eq!(
        std::fs::read_to_string(&etc).unwrap(),
        "auth       include      system-auth\n"
    );
}

/// The disable of a stack irlume edits in place tells a verify line that
/// ends in the module name with doubled carriage returns as irlume's
/// before anything else, and takes it out with every other byte kept.
#[test]
fn a_disable_finds_irlume_s_line_with_doubled_carriage_returns() {
    let dir = TestDir::new("crcrlf-disable");
    let etc = dir.0.join("sudo");
    let text = format!("{VERIFY_STANZA}\r\r\nauth       include      system-auth\r\r\n");
    std::fs::write(&etc, &text).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let off = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
    assert_eq!(
        std::fs::read_to_string(&etc).unwrap(),
        "auth       include      system-auth\r\r\n"
    );
}

/// libpam puts the lines of the stack an `include` names in its place,
/// and all of a Debian `@include`'s file in every type's stack, so a
/// numeric jump among them that lands past them counts the lines after
/// the include. One that lands on the first line after the include skips
/// included lines only: with irlume's lines taken out there, the same
/// lines of the file run as before they were added. Each stack is read
/// where libpam finds it; one that cannot be read counts, as does an
/// include of a type PAM does not know. A `substack` is one line, whose
/// jumps stay inside it.
#[test]
fn a_jump_in_an_included_stack_counts_irlume_s_lines_when_it_lands_past_it() {
    let (common_auth, system_login, system_auth) = (
        fixture("debian", "common-auth"),
        fixture("arch", "system-login"),
        fixture("arch", "system-auth"),
    );
    let stacks = stacks_of(&[
        ("common-auth", &common_auth),
        ("system-login", &system_login),
        ("system-auth", &system_auth),
        ("password-auth", FEDORA_PASSWORD_AUTH),
        ("postlogin", FEDORA_POSTLOGIN),
        ("leaves", "auth [success=1 default=ignore] pam_foo.so\n"),
        (
            "leaves-session",
            "session [success=2 default=ignore] pam_foo.so\nsession optional pam_bar.so\n",
        ),
        ("outer", "auth include leaves\nauth required pam_env.so\n"),
        (
            "outer-leaves",
            "auth required pam_env.so\nauth include leaves\n",
        ),
        ("typo", "auht optional pam_foo.so\n"),
        (
            "lands-after",
            "auth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\n",
        ),
        (
            "lands-past",
            "auth [success=2 default=ignore] pam_unix.so\nauth requisite pam_deny.so\n",
        ),
    ]);
    let auth = format!("{KEYRING_UNSEAL}\n{RESEAL_AUTH}\n");
    let session = format!("{RESEAL_SESSION}\n");
    let counts =
        |text: &str| with_stack_reader(stacks.clone(), || jump_could_count_irlume_lines(text));
    for (above, below, expect) in [
        ("@include common-auth", &auth, false),
        ("auth include system-login", &auth, false),
        (
            "session include password-auth\nsession include postlogin",
            &session,
            false,
        ),
        ("auth include outer", &auth, false),
        ("auth substack leaves", &auth, false),
        ("session include leaves", &session, false),
        ("auth include leaves-session", &auth, false),
        ("account include leaves", &auth, false),
        ("auth include lands-after", &auth, false),
        ("auth include lands-past", &auth, true),
        ("auth include leaves", &auth, true),
        ("@include leaves", &auth, true),
        ("auth include outer-leaves", &auth, true),
        ("session include leaves-session", &session, true),
        ("@include leaves-session", &session, true),
        ("auth include missing", &auth, true),
        ("auth include typo", &auth, true),
        ("auht include postlogin", &auth, true),
    ] {
        let text = format!("{VERIFY_STANZA}\n{above}\n{below}");
        assert_eq!(counts(&text), expect, "{text}");
    }
    // Below irlume's last line, no include counts; with no reader, one
    // above them always does.
    let last = format!("{VERIFY_STANZA}\nauth include leaves\n@include missing\n");
    assert!(!jump_could_count_irlume_lines(&last));
    let unread = format!("{VERIFY_STANZA}\n@include common-auth\n{auth}");
    assert!(jump_could_count_irlume_lines(&unread));
}

/// ly on Arch as an earlier release wired it, with the jump layout
/// around `auth include login`: the include's stack starts with
/// `pam_nologin.so`, so an enable finds no anchor and takes the lines
/// an earlier release wired out, as a disable does, reporting both. A
/// file irlume's lines already left has nothing to take out, so an
/// enable skips it as ever, and a disable finds it not wired.
#[test]
fn a_stack_an_earlier_release_wired_around_an_include_comes_out_on_enable_and_disable() {
    let stock = "#%PAM-1.0\n\nauth       include      login\n\
                 -auth      optional     pam_gnome_keyring.so\n\
                 account    include      login\npassword   include      login\n\
                 session    include      login\n";
    let old = stock.replacen(
        "auth       include      login\n",
        &format!(
            "{GREETER_UNSEAL_COSMIC_JUMP}\nauth       include      login\n\
             {PERMIT_LANDING}\n{KEYRING_UNSEAL}\n{RESEAL_AUTH}\n"
        ),
        1,
    );
    let dir = TestDir::new("old-include-jump");
    let etc = dir.0.join("ly");
    std::fs::write(&etc, &old).unwrap();
    for (name, text) in [
        ("login", ARCH_LOGIN),
        ("system-local-login", ARCH_SYSTEM_LOCAL_LOGIN),
    ] {
        std::fs::write(dir.0.join(name), text).unwrap();
    }
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, true);
    let on = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(on.change, PlannedChange::StripInPlace, "{on}");
    assert!(!on.unmet, "{on}");
    assert!(on.message.contains("no anchor to wire"), "{on}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), stock);
    // The enable leaves nothing of irlume's in the file: a fresh enable
    // has no lines to take out, so it skips the file as it always did.
    let again = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(again.change, PlannedChange::NoAnchor, "{again}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), stock);
    let off = wire_service(&svc, false, true, &wire).unwrap();
    assert_eq!(off.change, PlannedChange::NotWired, "{off}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), stock);
}

/// The same file with the backup the earlier release left behind: the
/// backup is the current file without irlume's lines, so the no-anchor
/// enable restores it, as a disable does, and the backup is consumed.
/// One the file moved on from is kept, and the lines are stripped in
/// place, as a disable keeps and strips.
#[test]
fn a_no_anchor_enable_restores_a_matching_backup_and_keeps_a_moved_one() {
    let stock = "#%PAM-1.0\n\nauth       include      login\n\
                 -auth      optional     pam_gnome_keyring.so\n\
                 account    include      login\npassword   include      login\n\
                 session    include      login\n";
    let old = stock.replacen(
        "auth       include      login\n",
        &format!(
            "{GREETER_UNSEAL_COSMIC_JUMP}\nauth       include      login\n\
             {PERMIT_LANDING}\n{KEYRING_UNSEAL}\n{RESEAL_AUTH}\n"
        ),
        1,
    );
    for matches in [true, false] {
        let dir = TestDir::new("old-include-backup");
        let etc = dir.0.join("ly");
        std::fs::write(&etc, &old).unwrap();
        // The backup the earlier release took: the stock file, or a
        // stale one the stack moved on from after the wiring.
        let bak = dir.0.join(format!("ly{BACKUP}"));
        std::fs::write(&bak, if matches { stock } else { "#%PAM-1.0\n" }).unwrap();
        for (name, text) in [
            ("login", ARCH_LOGIN),
            ("system-local-login", ARCH_SYSTEM_LOCAL_LOGIN),
        ] {
            std::fs::write(dir.0.join(name), text).unwrap();
        }
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        let wire = |c: &str| wire_greeter_impl(c, true, true, true);
        let on = wire_service(&svc, true, true, &wire).unwrap();
        assert!(
            on.message.contains("no anchor to wire"),
            "{on} (backup matches: {matches})"
        );
        assert_eq!(std::fs::read_to_string(&etc).unwrap(), stock);
        if matches {
            assert_eq!(on.change, PlannedChange::RestoreBackup, "{on}");
            assert!(!bak.exists(), "the restore consumes the backup");
        } else {
            assert_eq!(on.change, PlannedChange::StripInPlace, "{on}");
            assert!(bak.exists(), "a backup the file moved on from is kept");
        }
    }
}

/// With no backup, a lost anchor removes old lines even when an unrelated
/// unreadable or continued rule exists. All other physical bytes survive.
#[test]
fn no_anchor_cleanup_keeps_unreadable_and_safe_continued_bytes() {
    let wired = format!("{VERIFY_STANZA}\nsession required pam_limits.so\n");
    for flaw in [
        "auht optional pam_echo.so\n",
        "session optional pam_echo.so note \\\n    argument\n",
    ] {
        let dir = TestDir::new("no-anchor-flaw");
        let etc = dir.0.join("sudo");
        let before = format!("{wired}{flaw}");
        std::fs::write(&etc, &before).unwrap();
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        let on = wire_service(&svc, true, true, &wire_verify_service).unwrap();
        assert_eq!(on.change, PlannedChange::StripInPlace, "{on}");
        assert_eq!(
            std::fs::read_to_string(&etc).unwrap(),
            without_irlume_lines(&before)
        );
    }
}

#[test]
fn an_unreadable_line_does_not_disguise_a_valid_anchor_as_missing() {
    let dir = TestDir::new("unread-with-anchor");
    let etc = dir.0.join("sudo");
    let before = format!("auth required pam_unix.so\n{VERIFY_STANZA}\nauht optional pam_echo.so\n");
    std::fs::write(&etc, &before).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let on = wire_service(&svc, true, true, &wire_verify_service).unwrap();
    assert_eq!(on.change, PlannedChange::KeepEditedOverride, "{on}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), before);
}

#[test]
fn a_nul_tainted_password_anchor_does_not_trigger_no_anchor_cleanup() {
    let dir = TestDir::new("nul-password-anchor");
    let etc = dir.0.join("sudo");
    let before = format!("auth required pam_unix.so\0ignored\n{VERIFY_STANZA}\n");
    std::fs::write(&etc, &before).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let on = wire_service(&svc, true, true, &wire_verify_service).unwrap();
    assert_eq!(on.change, PlannedChange::KeepEditedOverride, "{on}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), before);
}

#[test]
fn a_split_numeric_control_before_our_session_line_stays_untouched() {
    let dir = TestDir::new("split-control-no-anchor");
    let etc = dir.0.join("sudo");
    let before = format!("session [success=\\\n1 default=ignore] pam_echo.so\n{RESEAL_SESSION}\n");
    std::fs::write(&etc, &before).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let on = wire_service(&svc, true, true, &wire_verify_service).unwrap();
    assert_eq!(on.change, PlannedChange::KeepEditedOverride, "{on}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), before);
}

/// A no-anchor enable on a file whose inactive lines hold irlume's
/// places, because a numeric jump another line carries counts them
/// (a disable left them so): nothing comes out and nothing is written,
/// and the file reports no anchor and why its lines stay.
#[test]
fn a_no_anchor_enable_keeps_inactive_lines_a_jump_counts() {
    let stock = "#%PAM-1.0\n\nauth       include      login\n\
                 -auth      optional     pam_gnome_keyring.so\n\
                 account    include      login\npassword   include      login\n\
                 session    include      login\n";
    let old = stock.replacen(
        "auth       include      login\n",
        &format!(
            "{GREETER_UNSEAL_COSMIC_JUMP}\nauth       include      login\n\
             {PERMIT_LANDING}\n{KEYRING_UNSEAL}\n{RESEAL_AUTH}\n"
        ),
        1,
    );
    let jumped = format!("auth [success=2 default=ignore] pam_foo.so\n{old}");
    let dir = TestDir::new("old-include-inert");
    let etc = dir.0.join("ly");
    std::fs::write(&etc, &jumped).unwrap();
    for (name, text) in [
        ("login", ARCH_LOGIN),
        ("system-local-login", ARCH_SYSTEM_LOCAL_LOGIN),
    ] {
        std::fs::write(dir.0.join(name), text).unwrap();
    }
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, true);
    // The disable turns irlume's lines into the inactive lines that keep
    // the jump's landing, so the file holds only those of irlume's.
    let off = wire_service(&svc, false, true, &wire).unwrap();
    assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
    let inert = std::fs::read_to_string(&etc).unwrap();
    assert!(inert.contains(INERT_TAG), "{inert}");
    let on = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(on.change, PlannedChange::NoAnchor, "{on}");
    assert!(!on.unmet, "{on}");
    assert!(on.message.contains("no anchor to wire"), "{on}");
    assert!(on.message.contains("inactive lines"), "{on}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), inert);
}

/// Which surfaces the reconcile regression counts: the active greeter
/// whose recipe this configuration wants, the opt-in scopes, and the
/// lock and fingerprint services this configuration wants; not a
/// remote-seat greeter (remote_seat_change governs it), an unwanted
/// one, or another greeter.
#[test]
fn the_anchor_gone_regression_counts_the_surfaces_reconcile_maintains() {
    for (role, want, blocked, svc, primary, counts) in [
        (ROLE_LOGIN, true, false, "ly", Some("ly"), true),
        (ROLE_LOGIN, true, false, "sddm", Some("ly"), false),
        (ROLE_LOGIN, false, false, "ly", Some("ly"), false),
        (ROLE_LOGIN, true, true, "ly", Some("ly"), false),
        // No active display manager names no greeter.
        (ROLE_LOGIN, true, false, "ly", None, false),
        (ROLE_SUDO, true, false, "sudo", None, true),
        (ROLE_LOCK, true, false, "kde", None, true),
        (ROLE_LOGIN_FP, true, false, "gdm-fingerprint", None, true),
        (ROLE_SUDO, true, false, "sudo", Some("ly"), true),
        (ROLE_POLKIT, true, false, "polkit-1", Some("ly"), true),
        (ROLE_SUDO, false, false, "sudo", Some("ly"), false),
        (ROLE_LOCK, true, false, "kde", Some("ly"), true),
        (ROLE_LOCK, false, false, "kde", Some("ly"), false),
        (
            ROLE_LOGIN_FP,
            true,
            false,
            "gdm-fingerprint",
            Some("ly"),
            true,
        ),
        (
            ROLE_LOGIN_FP,
            false,
            false,
            "gdm-fingerprint",
            Some("ly"),
            false,
        ),
    ] {
        assert_eq!(
            anchor_gone_counts(role, want, blocked, primary, svc),
            counts,
            "{role} {svc}"
        );
    }
}

/// A no-anchor file whose backup matches and which also carries a line
/// that ends in `\`, or one irlume does not read as PAM does: the
/// restore is a rename of the whole file, safe where taking single
/// lines out is not, so it happens first, as a disable does it, and the
/// refusals never fire.
#[test]
fn a_no_anchor_enable_restores_a_matching_backup_before_the_refusals() {
    let stock = "#%PAM-1.0\n\nauth       include      login \\\n\
                 -auth      optional     pam_gnome_keyring.so\n\
                 account    include      login\npassword   include      login\n\
                 session    include      login\n";
    let old = stock.replacen(
        "auth       include      login \\\n",
        &format!(
            "{GREETER_UNSEAL_COSMIC_JUMP}\nauth       include      login \\\n\
             {PERMIT_LANDING}\n{KEYRING_UNSEAL}\n{RESEAL_AUTH}\n"
        ),
        1,
    );
    for unreadable in [false, true] {
        let current = if unreadable {
            old.replacen(
                "-auth      optional     pam_gnome_keyring.so",
                // A vertical tab inside a line: one irlume does not
                // read as PAM does, and no line ends in `\`.
                "-auth      optional\u{0b}    pam_gnome_keyring.so",
                1,
            )
        } else {
            old.clone()
        };
        let dir = TestDir::new("old-include-restore-first");
        let etc = dir.0.join("ly");
        std::fs::write(&etc, &current).unwrap();
        // The backup the earlier release took, of the same flawed file.
        let flawed = if unreadable {
            stock.replacen(
                "-auth      optional     pam_gnome_keyring.so",
                "-auth      optional\u{0b}    pam_gnome_keyring.so",
                1,
            )
        } else {
            stock.to_string()
        };
        std::fs::write(dir.0.join(format!("ly{BACKUP}")), &flawed).unwrap();
        for (name, text) in [
            ("login", ARCH_LOGIN),
            ("system-local-login", ARCH_SYSTEM_LOCAL_LOGIN),
        ] {
            std::fs::write(dir.0.join(name), text).unwrap();
        }
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        let wire = |c: &str| wire_greeter_impl(c, true, true, true);
        let on = wire_service(&svc, true, true, &wire).unwrap();
        assert_eq!(on.change, PlannedChange::RestoreBackup, "{on}");
        assert!(on.message.contains("no anchor to wire"), "{on}");
        assert_eq!(std::fs::read_to_string(&etc).unwrap(), flawed);
        assert!(!dir.0.join(format!("ly{BACKUP}")).exists());
    }
}

/// A remote-seat greeter an earlier release wired around an include
/// whose stack starts with `pam_nologin.so`: the reseal-only recipe
/// finds no anchor, and an enable would only take irlume's lines out,
/// which is the greeter getting none of them; it is unwired whole, as
/// ever, so the run warns about the keyring tokens that stops
/// delivering, and the disable takes every irlume line out.
#[test]
fn a_remote_seat_greeter_with_no_anchor_is_unwired_whole() {
    let stock = "#%PAM-1.0\n\nauth       include      login\n\
                 -auth      optional     pam_gnome_keyring.so\n\
                 account    include      login\npassword   include      login\n\
                 session    include      login\n";
    let old = stock.replacen(
        "auth       include      login\n",
        &format!(
            "{GREETER_UNSEAL_COSMIC_JUMP}\nauth       include      login\n\
             {PERMIT_LANDING}\n{KEYRING_UNSEAL}\n{RESEAL_AUTH}\n"
        ),
        1,
    );
    let dir = TestDir::new("old-include-remote");
    let etc = dir.0.join("ly");
    std::fs::write(&etc, &old).unwrap();
    for (name, text) in [
        ("login", ARCH_LOGIN),
        ("system-local-login", ARCH_SYSTEM_LOCAL_LOGIN),
    ] {
        std::fs::write(dir.0.join(name), text).unwrap();
    }
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let reseal_only = |c: &str| wire_greeter_impl(c, false, false, true);
    assert!(carries_face_lines(svc.etc));
    assert!(!greeter_want(&svc, true, true, &reseal_only));
    let off = wire_service(&svc, false, true, &reseal_only).unwrap();
    assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), stock);
}

/// Reconcile stays quiet after a lost anchor, then can repair the greeter
/// as soon as the included password stack offers a usable anchor again.
/// A blocked LightDM with reseal-only lines must first be unwired when
/// that anchor disappears.
#[test]
fn reconcile_tracks_reseal_only_anchor_loss_and_return() {
    let dir = TestDir::new("reconcile-reseal-anchor");
    let etc = dir.0.join("lightdm");
    let login = dir.0.join("login");
    std::fs::write(&etc, "auth include login\nsession include login\n").unwrap();
    std::fs::write(&login, "auth required pam_unix.so\n").unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let reseal = |c: &str| wire_greeter_impl(c, false, false, true);
    let wired = wire_service(&svc, true, true, &reseal).unwrap();
    assert_eq!(wired.change, PlannedChange::Wire, "{wired}");
    assert!(!carries_face_lines(svc.etc));
    assert!(remote_seat_change_for(&svc, Some("remote seats".into())).is_none());

    std::fs::write(
        &login,
        "auth requisite pam_nologin.so\nauth required pam_unix.so\n",
    )
    .unwrap();
    assert!(matches!(
        remote_seat_change_for(&svc, Some("remote seats".into())),
        Some(RemoteSeat::Unwire)
    ));
    let off = wire_service(&svc, false, true, &reseal).unwrap();
    assert_eq!(off.change, PlannedChange::RestoreBackup, "{off}");
    assert!(!greeter_repairable(&svc, true, &reseal));
    assert!(!greeter_repairable(&svc, false, &reseal));
    std::fs::write(&login, "auth required pam_unix.so\n").unwrap();
    assert!(greeter_repairable(&svc, true, &reseal));
}

#[test]
fn an_unestablished_capability_read_cannot_hide_a_missing_greeter() {
    assert!(missing_greeter_regressed(false, || {
        panic!("factor intent must not be read from transient capabilities")
    }));
    assert!(!missing_greeter_regressed(true, || false));
    assert!(missing_greeter_regressed(true, || true));
}

/// The token guard counts the no-anchor removal as dropping: a wanted
/// surface whose lines an enable only takes out (#932) loses the
/// `reseal` line a keyring token needs, exactly as an unwanted one
/// does, so the run must refuse while a token is armed against it.
#[test]
fn the_token_guard_counts_a_no_anchor_removal_as_dropping() {
    let outcome = |change| WireOutcome {
        change,
        message: String::new(),
        detail: None,
        unmet: false,
        adjustable: false,
    };
    // Unwanted surfaces drop as ever, a remote-seat greeter apart.
    assert!(enable_drops(false, false, None));
    assert!(!enable_drops(false, true, None));
    // A wanted surface drops only when the enable's own decision says
    // its lines come out; wiring, keeping and skipping do not.
    for change in [
        PlannedChange::StripInPlace,
        PlannedChange::RestoreBackup,
        PlannedChange::RemoveOverride,
    ] {
        assert!(
            enable_drops(true, false, Some(&outcome(change))),
            "{change:?}"
        );
    }
    for change in [
        PlannedChange::Wire,
        PlannedChange::AlreadyCorrect,
        PlannedChange::NoAnchor,
        PlannedChange::NotWired,
        PlannedChange::KeepEditedOverride,
    ] {
        assert!(
            !enable_drops(true, false, Some(&outcome(change))),
            "{change:?}"
        );
    }
    assert!(!enable_drops(true, false, None));
    // The ly file itself: the enable's probe takes its lines out.
    let stock = "#%PAM-1.0\n\nauth       include      login\n\
                 -auth      optional     pam_gnome_keyring.so\n\
                 account    include      login\npassword   include      login\n\
                 session    include      login\n";
    let old = stock.replacen(
        "auth       include      login\n",
        &format!(
            "{GREETER_UNSEAL_COSMIC_JUMP}\nauth       include      login\n\
             {PERMIT_LANDING}\n{KEYRING_UNSEAL}\n{RESEAL_AUTH}\n"
        ),
        1,
    );
    let dir = TestDir::new("old-include-guard");
    let etc = dir.0.join("ly");
    std::fs::write(&etc, &old).unwrap();
    for (name, text) in [
        ("login", ARCH_LOGIN),
        ("system-local-login", ARCH_SYSTEM_LOCAL_LOGIN),
    ] {
        std::fs::write(dir.0.join(name), text).unwrap();
    }
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, true);
    let probed = wire_service(&svc, true, false, &wire).unwrap();
    assert_eq!(probed.change, PlannedChange::StripInPlace, "{probed}");
    assert!(enable_drops(true, false, Some(&probed)));
}

/// The disable of a stack irlume edits in place with a line irlume does
/// not read as PAM does reads the stacks its includes name where libpam
/// finds them for that file: Arch's LightDM, which includes
/// `system-login` above irlume's keyring and reseal lines, loses
/// irlume's lines with every other byte kept, and is kept as it is when
/// those stacks cannot be read.
#[test]
fn an_in_place_disable_reads_the_stacks_an_include_names() {
    let (wired, changed) = wire_greeter_impl(&fixture("arch", "lightdm"), true, true, true);
    assert!(changed);
    let typo = wired.replacen("#%PAM-1.0\n", "#%PAM-1.0\nauht optional pam_foo.so\n", 1);
    assert_ne!(typo, wired);
    for readable in [true, false] {
        let dir = TestDir::new("unread-include-disable");
        let etc = dir.0.join("lightdm");
        std::fs::write(&etc, &typo).unwrap();
        if readable {
            for name in ["system-login", "system-auth"] {
                std::fs::write(dir.0.join(name), fixture("arch", name)).unwrap();
            }
        }
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        let off = wire_service(&svc, false, true, &|c: &str| {
            wire_greeter_impl(c, true, true, true)
        })
        .unwrap();
        let after = std::fs::read_to_string(&etc).unwrap();
        if readable {
            assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
            assert_eq!(after, without_irlume_lines(&typo));
            assert!(!holds_irlume_line(&after), "{after}");
        } else {
            assert_eq!(off.change, PlannedChange::KeepEditedOverride, "{off}");
            assert!(off.unmet, "{off}");
            assert_eq!(after, typo);
        }
    }
}

#[test]
fn a_stack_using_line_continuations_is_never_rewritten() {
    // PAM evaluates a continued pair as ONE logical line, so a line-based
    // insertion after the anchor would splice our stanza into the middle of
    // it. Every transform must refuse the whole file: staged-never-written,
    // the same contract as a missing anchor.
    let cont = "#%PAM-1.0\nauth substack \\\n    password-auth\nsession include password-auth\n";
    assert!(has_line_continuation(cont));
    let (g, changed) = wire_greeter_impl(cont, true, true, true);
    assert!(!changed);
    assert_eq!(g, cont);
    let (l, changed) = wire_lock(cont);
    assert!(!changed);
    assert_eq!(l, cont);
    let (v, changed) = wire_verify_service(cont);
    assert!(!changed);
    assert_eq!(v, cont);
    let fp = "auth required pam_fprintd.so \\\n    likeauth\n";
    let (f, changed) = wire_fp_keyring(fp, "gdm-fingerprint");
    assert!(!changed);
    assert_eq!(f, fp);
    // The advisory stays silent too: a verdict from lines PAM does not
    // evaluate as written would be worse than no verdict.
    let wired = "auth sufficient pam_irlume.so unseal ondemand\n\
-auth optional pam_kwallet5.so \\\n    someopt\n";
    assert!(keyring_handoff(wired, "plasmalogin").is_none());
}

#[test]
fn no_upstream_fixture_uses_line_continuations() {
    // What makes the refusal gate behaviour-neutral on real stacks. If a
    // distro starts shipping continuations, this fails and the gate needs
    // real assembly support instead of refusal.
    for (name, body) in [
        ("plasmalogin fedora", UPSTREAM_FEDORA),
        ("plasmalogin arch", UPSTREAM_ARCH),
        ("plasmalogin debian", UPSTREAM_DEBIAN),
        ("plasmalogin suse", UPSTREAM_SUSE),
        ("gdm redhat", UPSTREAM_GDM_REDHAT),
        ("gdm arch", UPSTREAM_GDM_ARCH),
        ("gdm renamed", UPSTREAM_GDM_RENAMED_SUBSTACK),
        ("gdm fingerprint", UPSTREAM_GDM_FINGERPRINT),
    ] {
        assert!(!has_line_continuation(body), "{name}");
    }
}

/// Every upstream stack irlume pins is one irlume reads line by line as
/// libpam does, so the refusal of [`unreadable_line`] changes nothing on
/// them; every vendor fixture too.
#[test]
fn no_upstream_stack_has_a_line_irlume_does_not_read_as_pam_does() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pam");
    let mut stacks: Vec<(String, String)> = [
        ("plasmalogin fedora", UPSTREAM_FEDORA),
        ("plasmalogin arch", UPSTREAM_ARCH),
        ("plasmalogin debian", UPSTREAM_DEBIAN),
        ("plasmalogin suse", UPSTREAM_SUSE),
        ("gdm redhat", UPSTREAM_GDM_REDHAT),
        ("gdm arch", UPSTREAM_GDM_ARCH),
        ("gdm renamed", UPSTREAM_GDM_RENAMED_SUBSTACK),
        ("gdm fingerprint", UPSTREAM_GDM_FINGERPRINT),
    ]
    .iter()
    .map(|(name, body)| ((*name).to_string(), (*body).to_string()))
    .collect();
    for distro in std::fs::read_dir(&root).unwrap() {
        for file in std::fs::read_dir(distro.unwrap().path()).unwrap() {
            let path = file.unwrap().path();
            let body = std::fs::read_to_string(&path).unwrap();
            // Two captures (debian/login, fedora/postlogin) end in the
            // capture tool's own listing, from a `=====` line on, which
            // is not PAM text: only what comes before it is checked.
            let pam = body.split("\n=====").next().unwrap_or_default();
            stacks.push((path.display().to_string(), format!("{pam}\n")));
        }
    }
    assert!(stacks.len() > 8, "the fixtures are found");
    for (name, body) in &stacks {
        assert_eq!(unreadable_line(body), None, "{name}");
        for (label, (out, changed)) in [
            ("verify", wire_verify_service(body)),
            ("greeter", wire_greeter_impl(body, true, true, true)),
        ] {
            if changed {
                assert_eq!(unreadable_line(&out), None, "{name} {label}\n{out}");
            }
        }
    }
}

/// The jumps of a control are the ones libpam's `_pam_parse_control`
/// reads (linux-pam `libpam/pam_misc.c`): blanks before and after each
/// `=`, no blank needed after an action or a jump, a later pair for the
/// same value replacing an earlier one and `default` setting only the
/// values no pair before it set. A control libpam rejects has no jump at
/// all, every value being `bad`.
#[test]
fn a_control_is_parsed_as_libpam_parses_it() {
    let jumps = |control: &str| -> Vec<(String, usize)> {
        let line = format!("auth {control} pam_fprintd.so");
        let h = head(&line).expect("a head");
        numeric_actions(&h)
    };
    let one = |value: &str, n: usize| vec![(value.to_string(), n)];
    for (control, want) in [
        ("[success=1 default=ignore]", one("success", 1)),
        ("[success = 1 default=ignore]", one("success", 1)),
        ("[success =1 default = ignore]", one("success", 1)),
        ("[success=\t1 default=ignore]", one("success", 1)),
        ("[  success=1  ]", one("success", 1)),
        ("[success=1\u{b}default=ignore]", one("success", 1)),
        ("[success=1default=ignore]", one("success", 1)),
        ("[success=okdefault=2]", one("default", 2)),
        ("success=2", one("success", 2)),
        ("[default=1 success=ok]", one("default", 1)),
        ("[default=ignore success=1]", one("success", 1)),
        ("[success=01 default=ignore]", one("success", 1)),
        ("[default=1 default=2]", one("default", 1)),
        ("[success=2147483647]", one("success", 2_147_483_647)),
        (
            "[success=1 new_authtok_reqd=2 default=ignore]",
            vec![
                ("success".to_string(), 1),
                ("new_authtok_reqd".to_string(), 2),
            ],
        ),
        (
            "[authtok_expired=3 auth_err=4]",
            vec![
                ("authtok_expired".to_string(), 3),
                ("auth_err".to_string(), 4),
            ],
        ),
        // A later pair for the same value wins.
        ("[success=1 success=ok default=ignore]", vec![]),
        ("[success=ok success=3]", one("success", 3)),
        // Rejected by libpam: every value `bad`, no jump.
        ("[Success=1 default=ignore]", vec![]),
        ("[success=+1 default=ignore]", vec![]),
        ("[success=0 default=1]", vec![]),
        ("[success=2147483648 default=1]", vec![]),
        ("[success=1 default=ignore bogus=1]", vec![]),
        ("[success=1 default]", vec![]),
        ("[success=1 default=]", vec![]),
        ("[success 1]", vec![]),
        ("[success=1x default=2]", vec![]),
        ("[success=1\\] default=2]", vec![]),
        ("[success=1\u{a0}default=2]", vec![]),
        ("[success=1 pam_irlume.so default=2]", vec![]),
        // Keywords, read case-insensitively after the brackets come off.
        ("required", vec![]),
        ("[SUFFICIENT]", vec![]),
        ("Include", vec![]),
        ("[]", vec![]),
    ] {
        assert_eq!(jumps(control), want, "{control:?}");
    }
    // A line with no control is in its chain with every value `bad`.
    let lone = head("auth").expect("a head");
    assert_eq!((lone.phase, lone.control), ("auth", ""));
    assert!(numeric_actions(&lone).is_empty());
}

/// A line libpam installs in a chain counts there, whatever irlume's
/// other tests make of it: a type libpam does not know puts the line in
/// the auth chain, and a line with a type but no control is in its
/// type's chain. Neither loads a module.
#[test]
fn every_line_libpam_installs_has_a_head() {
    for (line, phase) in [
        ("auht optional pam_foo.so", "auth"),
        ("sessoin [success=1 default=ignore] pam_foo.so", "auth"),
        ("\u{b}auth optional pam_foo.so", "auth"),
        ("\u{feff}auth optional pam_foo.so", "auth"),
        ("-[auth] optional pam_foo.so", "auth"),
        ("[] optional pam_foo.so", "auth"),
        ("-", "auth"),
        ("auth", "auth"),
        ("  -session", "session"),
        ("ACCOUNT [ ]", "account"),
        ("[-password] required pam_foo.so", "password"),
    ] {
        let h = head(line).unwrap_or_else(|| panic!("{line:?}"));
        assert_eq!(h.phase, phase, "{line:?}");
    }
    for line in [
        "auht optional pam_foo.so",
        "\u{b}auth optional pam_foo.so",
        "-[auth] optional pam_foo.so",
        "auth",
        "auth [success=1 default=ignore]",
    ] {
        assert!(rule(line).is_none(), "{line:?}");
    }
    assert!(rule("[-auth] optional pam_foo.so").is_some());
    for line in [
        "",
        "   ",
        "# auth optional x",
        "@include common-auth",
        "@INCLUDE x",
    ] {
        assert!(head(line).is_none(), "{line:?}");
    }
}

/// Debian's `@include` is a type field (its patch `031_pam_include`
/// compares the type with `strcasecmp` after taking off the `-`), so it
/// is read case-insensitively and must stand alone as a field; the file
/// it names is the whole next field.
#[test]
fn a_debian_include_is_read_from_the_type_field() {
    for line in [
        "@include common-auth",
        "@INCLUDE common-auth",
        "-@include common-auth",
        "[@include] common-auth",
        " \t@include\tcommon-auth",
        "@include   common-auth   # note",
    ] {
        assert!(is_at_include(line), "{line:?}");
        assert!(is_include_auth_layout(line), "{line:?}");
    }
    // The file an `@include` names counts by its start, as it always
    // has: a site's own copy of the password stack is the password step
    // too, so irlume's keyring line never goes above it.
    for line in [
        "@include common-auth-local",
        "@include common-authx",
        "@include login-local",
        "@include logind",
    ] {
        assert!(is_include_auth_layout(line), "{line:?}");
        assert!(is_password_step(line), "{line:?}");
    }
    for line in [
        "@includecommon-auth",
        "# @include common-auth",
        "auth include common-auth-extra",
        "@include my-auth",
        "@include common-account",
    ] {
        assert!(!is_include_auth_layout(line), "{line:?}");
    }
    assert!(is_session_include("@include common-session"));
    assert!(is_session_include(
        "@include   common-session-noninteractive"
    ));
    assert!(!is_session_include("@include common-account"));
    assert!(!is_at_include("@includecommon-auth"));
    assert_eq!(at_include_target("@include   login"), Some("login"));
    assert_eq!(at_include_target("@include"), None);
}

/// The anchors irlume wires next to are read with libpam's field syntax:
/// the type and the `include`/`substack` keyword case-insensitively and
/// without brackets, and the stack as the third field, not any word of
/// the line.
#[test]
fn anchor_lines_are_read_as_libpam_reads_them() {
    for line in [
        "auth substack password-auth",
        "AUTH SUBSTACK password-auth",
        "-auth [substack] password-auth",
        "[auth] include system-auth",
    ] {
        assert!(is_passwd_substack(line, "auth"), "{line}");
        assert!(is_password_step(line), "{line}");
    }
    for line in [
        "auth required pam_exec.so substack password-auth",
        "auth [success=1 default=ignore] pam_x.so include system-auth",
        "session substack password-auth",
        "auth substack password-auth-extra",
    ] {
        assert!(!is_passwd_substack(line, "auth"), "{line}");
    }
    assert!(is_passwd_substack(
        "Session Include password-auth",
        "session"
    ));
    assert!(is_auth_substack_anchor(
        "auth [SUBSTACK] gdm-password-auth-substack"
    ));
    assert!(!is_auth_substack_anchor(
        "auth required pam_exec.so substack"
    ));
    assert!(is_auth_directive("[auth] required pam_unix.so"));
    assert!(is_auth_directive("-AUTH optional pam_foo.so"));
    assert!(is_auth_directive("auth"));
    assert!(!is_auth_directive("auht required pam_unix.so"));
    assert!(!is_auth_directive("\u{a0}auth required pam_unix.so"));
    assert!(!is_auth_directive("@include common-auth"));
    assert!(is_include_auth_layout("auth INCLUDE system-auth"));
    assert!(is_include_auth_layout("-auth include system-login"));
    assert!(!is_include_auth_layout("auth include system-auth-extra"));
    assert!(is_fingerprint_auth("AUTH [substack] fingerprint-auth"));
    assert!(is_fingerprint_auth(
        "auth sufficient /usr/lib64/security/pam_fprintd.so"
    ));
    assert!(!is_fingerprint_auth(
        "auth optional pam_exec.so include /usr/bin/fingerprint-check"
    ));
    assert!(!is_fingerprint_auth("session optional pam_fprintd.so"));
    // The module is the module path, not an argument naming one.
    for line in [
        "auth optional pam_exec.so /usr/local/libexec/check-pam_fprintd.so",
        "[auth] optional pam_exec.so /usr/local/libexec/check-pam_fprintd.so",
        "auth substack password-auth fingerprint",
    ] {
        assert!(!is_fingerprint_auth(line), "{line}");
    }
    assert!(is_fingerprint_auth("[auth] sufficient pam_fprintd.so"));
    assert!(is_session_directive("-SESSION optional pam_kwallet5.so"));
    assert!(!is_session_directive("auth optional pam_kwallet5.so"));
}

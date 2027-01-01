// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Vendor-only PAM service overrides, sudo, continued, and unread-rule tests.

use super::*;

/// Fedora 45 moved greetd's service to /usr/lib/pam.d. Wiring must find it
/// there, materialize the override with the face line, and remove only
/// that override on disable.
#[test]
fn fedora45_vendor_only_greetd_is_wired() {
    let dir = TestDir::new("f45-greetd");
    let declared = greeter("/etc/pam.d/greetd");
    let stock = fixture("fedora-45", "greetd");
    ship_vendor_only(&dir.0, "greetd", &stock);
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, declared);
    let ondemand = dm_profile(declared.etc, None).ondemand;
    assert!(ondemand, "greetd arms on an empty Enter");
    let wire = |c: &str| wire_greeter_impl(c, true, true, ondemand);
    let outcome = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(
        outcome.change,
        PlannedChange::MaterializeOverride,
        "the vendor-only greetd must be wired: {outcome}"
    );
    let wired = std::fs::read_to_string(svc.etc).unwrap();
    assert!(wired.starts_with(CREATED_PREFIX), "{wired}");
    assert_jump_around_carrier(&wired, "substack    system-auth");
    let again = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(again.change, PlannedChange::AlreadyCorrect, "{again}");
    let off = wire_service(&svc, false, true, &wire).unwrap();
    assert_eq!(off.change, PlannedChange::RemoveOverride, "{off}");
    assert!(!Path::new(svc.etc).exists());
    assert_eq!(
        std::fs::read_to_string(svc.vendor.unwrap()).unwrap(),
        stock,
        "the vendor file is never written"
    );
}

/// GDM 51 (Fedora 45) moved gdm-password to /usr/lib/pam.d, behind a
/// `gdm-password-auth-substack` service and a leading
/// `pam_selinux_permit` line. The face line must still wrap that carrier,
/// below the SELinux line.
#[test]
fn fedora45_vendor_only_gdm_password_is_wired() {
    let dir = TestDir::new("f45-gdm-password");
    let declared = greeter("/etc/pam.d/gdm-password");
    let stock = fixture("fedora-45", "gdm-password");
    ship_vendor_only(&dir.0, "gdm-password", &stock);
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, declared);
    let ondemand = dm_profile(declared.etc, Some(51)).ondemand;
    let wire = |c: &str| wire_greeter_impl(c, true, true, ondemand);
    let outcome = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(
        outcome.change,
        PlannedChange::MaterializeOverride,
        "{outcome}"
    );
    let wired = std::fs::read_to_string(svc.etc).unwrap();
    assert_jump_around_carrier(&wired, "substack      gdm-password-auth-substack");
    let lines: Vec<&str> = wired.lines().collect();
    let selinux = lines
        .iter()
        .position(|l| directive(l).contains("pam_selinux_permit.so"))
        .unwrap_or_else(|| panic!("the SELinux line is gone: {wired}"));
    let face = lines
        .iter()
        .position(|l| *l == GREETER_UNSEAL_COSMIC_JUMP)
        .unwrap();
    assert!(selinux < face, "the SELinux line still runs first: {wired}");
}

/// Tumbleweed ships sudo only in /usr/lib/pam.d, where `--with-sudo` said
/// "not installed (skipped)" and wired nothing.
#[test]
fn opensuse_vendor_only_sudo_is_wired_on_request() {
    let dir = TestDir::new("suse-sudo");
    assert_eq!(SUDO.etc, "/etc/pam.d/sudo");
    let stock = fixture("opensuse", "sudo");
    ship_vendor_only(&dir.0, "sudo", &stock);
    ship_opensuse_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, &SUDO);
    let outcome = wire_service(&svc, true, true, &wire_verify_service).unwrap();
    assert_eq!(
        outcome.change,
        PlannedChange::MaterializeOverride,
        "{outcome}"
    );
    let wired = std::fs::read_to_string(svc.etc).unwrap();
    let lines: Vec<&str> = wired.lines().collect();
    let stanza = lines
        .iter()
        .position(|l| *l == VERIFY_STANZA)
        .unwrap_or_else(|| panic!("no verify stanza: {wired}"));
    assert_eq!(
        lines.get(stanza + 1).copied(),
        Some("auth     include        common-auth"),
        "the stanza sits above the password stack: {wired}"
    );
    let off = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert_eq!(off.change, PlannedChange::RemoveOverride, "{off}");
    assert!(!Path::new(svc.etc).exists());
}

/// `--with-sudo` and `--with-polkit` are explicit requests: when the
/// surface resolves to nothing (no stack at all, no auth line to anchor
/// to, or an anchor gone from a file an earlier release wired, whose
/// lines an enable then takes out, override included) the run fails
/// instead of reporting success. Reconcile replays the marker rather
/// than a request, and disable has nothing to deliver, so neither counts.
#[test]
fn a_requested_surface_that_resolves_to_nothing_fails_the_run() {
    use PlannedChange::*;
    use ScopeOrigin::{Command, Marker};
    for change in [
        NotInstalled,
        NoAnchor,
        RestoreBackup,
        StripInPlace,
        RemoveOverride,
    ] {
        assert!(
            requested_scope_unmet(Command, true, true, change),
            "{change:?}"
        );
        assert!(
            !requested_scope_unmet(Command, true, false, change),
            "{change:?}"
        );
        assert!(
            !requested_scope_unmet(Command, false, true, change),
            "{change:?}"
        );
        assert!(
            !requested_scope_unmet(Marker, true, true, change),
            "{change:?}"
        );
    }
    // A kept or rewired override is a met request: irlume's lines are
    // correct, whatever else the file carries.
    for change in [
        MaterializeOverride,
        Wire,
        AlreadyCorrect,
        RewireOverride,
        KeepEditedOverride,
        NotWired,
    ] {
        assert!(
            !requested_scope_unmet(Command, true, true, change),
            "{change:?}"
        );
    }
    // The closing line says which of the two it was, and claims nothing
    // about what an older run left in the file: an enable that took the
    // earlier lines out still found no line to wire next to.
    assert_eq!(
        unmet_scope_line("--with-sudo", "sudo", NotInstalled),
        "[login] --with-sudo: not wired (this machine has no sudo PAM service)"
    );
    assert_eq!(
        unmet_scope_line("--with-polkit", "polkit-1", NoAnchor),
        "[login] --with-polkit: not wired (irlume finds no line in the polkit-1 PAM \
         service to wire next to)"
    );
    assert_eq!(
        unmet_scope_line("--with-polkit", "polkit-1", StripInPlace),
        "[login] --with-polkit: not wired (irlume finds no line in the polkit-1 PAM \
         service to wire next to)"
    );
}

// Regression: 0be786b. disable restored the stale .pre-irlume backup,
// silently reverting admin PAM edits made after wiring (e.g. a faillock
// line added to sudo). When backup != current-minus-our-lines, the
// strip-in-place path must run: the foreign line survives, the irlume
// lines go, and the backup is kept for inspection.
#[test]
fn disable_strips_in_place_when_the_file_changed_after_wiring() {
    let dir = TestDir::new("strip");
    let (wired, changed) = wire_verify_service(SUDO_STOCK);
    assert!(changed);
    let admin_line = "auth       required   pam_faillock.so preauth";
    let current = format!("{wired}{admin_line}\n");
    let etc = dir.0.join("sudo");
    std::fs::write(&etc, &current).unwrap();
    std::fs::write(dir.0.join(format!("sudo{BACKUP}")), SUDO_STOCK).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let msg = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert!(msg.message.contains("stripped irlume lines"), "{msg}");
    let after = std::fs::read_to_string(&etc).unwrap();
    assert!(
        after.contains(admin_line),
        "admin's post-wiring line must survive disable, got:\n{after}"
    );
    assert!(!content_has_module(&after));
    assert!(
        dir.0.join(format!("sudo{BACKUP}")).exists(),
        "backup must be kept for inspection"
    );
}

// Companion to the strip-in-place case: when nothing changed since wiring
// (current minus our lines equals the backup), the backup-restore path is
// still the one taken and the backup is consumed.
#[test]
fn disable_restores_the_backup_when_nothing_else_changed() {
    let dir = TestDir::new("restore");
    let (wired, _) = wire_verify_service(SUDO_STOCK);
    let etc = dir.0.join("sudo");
    std::fs::write(&etc, &wired).unwrap();
    std::fs::write(dir.0.join(format!("sudo{BACKUP}")), SUDO_STOCK).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let msg = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert!(msg.message.contains("restored from backup"), "{msg}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), SUDO_STOCK);
    assert!(!dir.0.join(format!("sudo{BACKUP}")).exists());
}

/// `login disable` on a stack irlume edits in place, whose backup no
/// longer matches it because a rule that ends in `\` was added directly
/// above irlume's line after wiring. Taking irlume's line out would make
/// that rule take in `@include common-auth`, so the file is kept byte
/// for byte, irlume's line included, and so is the backup.
#[test]
fn disable_keeps_an_in_place_stack_with_a_continued_line_when_the_backup_differs() {
    let dir = TestDir::new("continued-backup");
    let current = continued_above_irlume(VERIFY_STANZA, &wire_verify_service);
    let etc = dir.0.join("sudo");
    let bak = dir.0.join(format!("sudo{BACKUP}"));
    std::fs::write(&etc, &current).unwrap();
    std::fs::write(&bak, DEBIAN_SUDO).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    for apply in [false, true] {
        let off = wire_service(&svc, false, apply, &wire_verify_service).unwrap();
        assert_kept_continued(&off, false);
    }
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), current);
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), DEBIAN_SUDO);
}

/// The same without a backup, for both verify recipes, and also where a
/// numeric jump counts irlume's line (which would otherwise turn it into
/// an inactive line in its place): the file is kept byte for byte.
#[test]
fn disable_keeps_an_in_place_stack_with_a_continued_line_without_a_backup() {
    type Wire = fn(&str) -> (String, bool);
    for (tag, stanza, wire) in [
        ("continued-sudo", VERIFY_STANZA, wire_verify_service as Wire),
        (
            "continued-polkit",
            POLKIT_VERIFY_STANZA,
            wire_polkit_service as Wire,
        ),
    ] {
        let plain = continued_above_irlume(stanza, &wire);
        let counted = continue_into_irlume(&counted_verify_stack(stanza), stanza);
        assert!(
            !overrides::jump_shifts(&counted, &unwire_lines(&counted).0).is_empty(),
            "{counted}"
        );
        for current in [plain, counted] {
            let dir = TestDir::new(tag);
            let etc = dir.0.join("stack");
            std::fs::write(&etc, &current).unwrap();
            let svc = Svc {
                etc: leak(&etc),
                vendor: None,
            };
            for apply in [false, true] {
                let off = wire_service(&svc, false, apply, &wire).unwrap();
                assert_kept_continued(&off, false);
            }
            assert_eq!(std::fs::read_to_string(&etc).unwrap(), current, "{tag}");
            assert!(!dir.0.join(format!("stack{BACKUP}")).exists(), "{tag}");
        }
    }
}

/// `login enable` on a stack irlume edits in place keeps it as it is
/// when it holds irlume's line and a line that ends in `\`, irlume's own
/// line included: the recipe sees the stack without irlume's lines, where
/// that `\` is gone, and rewriting irlume's line would part it from the
/// line PAM now joins to it. A stack without irlume's lines is judged by
/// the recipe, which finds no anchor in it, as before.
#[test]
fn enable_keeps_an_in_place_stack_with_a_continued_line() {
    let dir = TestDir::new("continued-enable");
    let etc = dir.0.join("sudo");
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let (wired, _) = wire_verify_service(DEBIAN_SUDO);
    let own = wired.replacen(VERIFY_STANZA, &format!("{VERIFY_STANZA} \\"), 1);
    let above = continued_above_irlume(VERIFY_STANZA, &wire_verify_service);
    for current in [own, above] {
        std::fs::write(&etc, &current).unwrap();
        for apply in [false, true] {
            let on = wire_service(&svc, true, apply, &wire_verify_service).unwrap();
            assert_kept_continued(&on, true);
        }
        assert_eq!(std::fs::read_to_string(&etc).unwrap(), current);
        assert!(!dir.0.join(format!("sudo{BACKUP}")).exists());
    }
    let bare = DEBIAN_SUDO.replacen(
        "@include common-auth",
        &format!("{CONTINUED_RULE}\n@include common-auth"),
        1,
    );
    std::fs::write(&etc, &bare).unwrap();
    let on = wire_service(&svc, true, true, &wire_verify_service).unwrap();
    assert_eq!(on.change, PlannedChange::NoAnchor, "{on}");
    assert!(!on.unmet, "{on}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), bare);
}

/// A machine-API disable of that stack fails its surface as kept, as for
/// an override (see `a_kept_override_fails_its_surface_in_a_machine_apply`),
/// with nothing written.
#[test]
fn a_kept_in_place_stack_fails_its_surface_in_a_machine_apply() {
    let dir = TestDir::new("continued-apply");
    let current = continued_above_irlume(VERIFY_STANZA, &wire_verify_service);
    let etc = dir.0.join("sudo");
    std::fs::write(&etc, &current).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let planned = [plan_surface(
        &svc,
        ROLE_SUDO,
        &wire_verify_service,
        false,
        false,
    )];
    assert_eq!(planned[0].change, PlannedChange::KeepEditedOverride);
    let applied = apply_surface(
        &svc,
        ROLE_SUDO,
        &wire_verify_service,
        false,
        false,
        &planned,
    );
    let error = applied.error.clone().expect("the surface fails");
    assert!(error.contains("kept as it is"), "{error}");
    assert!(applied.kept);
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), current);
}

/// `login enable` keeps a bare stack it cannot read as PAM does. When an
/// earlier wiring remains but its anchor no longer qualifies, it removes
/// irlume's lines byte-exactly and names the unreadable line. `login disable`
/// takes irlume's lines out and keeps every other byte, unless a numeric
/// jump could count irlume's lines: then it keeps the file too. A
/// disable still puts back a backup that is the file without irlume's
/// lines, as for a continued line: that is the file irlume first read. A
/// stack with none of irlume's lines has nothing to take out.
#[test]
fn an_in_place_stack_with_a_line_irlume_does_not_read_as_pam_does_is_kept() {
    let dir = TestDir::new("unread-in-place");
    std::fs::write(dir.0.join("common-auth"), fixture("debian", "common-auth")).unwrap();
    let etc = dir.0.join("sudo");
    let bak = dir.0.join(format!("sudo{BACKUP}"));
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let bare = unread_above_include(DEBIAN_SUDO);
    let (wired, changed) = wire_verify_service(DEBIAN_SUDO);
    assert!(changed);
    let wired = unread_above_include(&wired);
    for current in [&bare, &wired] {
        for apply in [false, true] {
            std::fs::write(&etc, current).unwrap();
            let on = wire_service(&svc, true, apply, &wire_verify_service).unwrap();
            if current == &wired {
                assert_eq!(on.change, PlannedChange::StripInPlace, "{on}");
                assert!(on.message.contains("no anchor to wire"), "{on}");
            } else {
                assert_kept_unread(&on, current, true);
            }
            let expected = if current == &wired && apply {
                &bare
            } else {
                current
            };
            assert_eq!(&std::fs::read_to_string(&etc).unwrap(), expected);
        }
        assert!(!bak.exists());
    }
    // Disable without a backup, and with one that differs: irlume's
    // lines come out, every other byte stays.
    let number = wired.lines().position(|l| l == UNREAD_RULE).unwrap() + 1;
    let named = format!("irlume does not read line {number} as PAM does");
    for backup in [None, Some(DEBIAN_SUDO)] {
        std::fs::write(&etc, &wired).unwrap();
        if let Some(backup) = backup {
            std::fs::write(&bak, backup).unwrap();
        }
        for apply in [false, true] {
            let off = wire_service(&svc, false, apply, &wire_verify_service).unwrap();
            assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
            assert!(!off.unmet, "{off}");
            assert!(off.message.contains(&named), "{off}");
            assert_eq!(
                off.message.contains("backup kept"),
                backup.is_some(),
                "{off}"
            );
            let expect = if apply { &bare } else { &wired };
            assert_eq!(&std::fs::read_to_string(&etc).unwrap(), expect);
        }
        assert_eq!(bak.exists(), backup.is_some());
    }
    // A numeric jump above irlume's lines could count them: kept.
    let jumped = format!("auth [success=1 default=ignore] pam_foo.so\n{wired}");
    std::fs::write(&etc, &jumped).unwrap();
    for apply in [false, true] {
        let off = wire_service(&svc, false, apply, &wire_verify_service).unwrap();
        assert_kept_unread(&off, &jumped, false);
    }
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), jumped);
    // Nothing of irlume's to take out: not wired, nothing written.
    std::fs::write(&etc, &bare).unwrap();
    let off = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert_eq!(off.change, PlannedChange::NotWired, "{off}");
    assert!(!off.unmet, "{off}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), bare);
    // The backup is the file without irlume's lines: it goes back.
    std::fs::write(&etc, &wired).unwrap();
    std::fs::write(&bak, &bare).unwrap();
    let off = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert_eq!(off.change, PlannedChange::RestoreBackup, "{off}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), bare);
    assert!(!bak.exists());
}

/// libpam reads the carriage return of a CRLF ending as part of the
/// line: `pam_warn.so\r` names a module it cannot load, and a Debian
/// `@include common-auth\r` a file it does not find. An enable keeps a
/// bare stack as it is; a wired one has no usable anchor and removes only
/// irlume's lines byte-exactly. A disable takes irlume's lines out
/// and keeps every other byte, carriage returns included. A backup goes
/// back only when it is the file without irlume's lines byte for byte.
#[test]
fn an_in_place_stack_with_crlf_endings_is_kept() {
    let dir = TestDir::new("crlf-in-place");
    let etc = dir.0.join("sudo");
    let bak = dir.0.join(format!("sudo{BACKUP}"));
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let lf = format!("{DEBIAN_SUDO}auth optional pam_warn.so\n");
    let (wired_lf, changed) = wire_verify_service(&lf);
    assert!(changed);
    let bare = lf.replace('\n', "\r\n");
    let wired = wired_lf.replace('\n', "\r\n");
    let kept = |outcome: &WireOutcome| {
        assert_eq!(
            outcome.change,
            PlannedChange::KeepEditedOverride,
            "{outcome}"
        );
        assert!(outcome.unmet, "{outcome}");
        assert!(outcome.message.contains("a CRLF line ending"), "{outcome}");
    };
    for current in [&bare, &wired] {
        for apply in [false, true] {
            std::fs::write(&etc, current).unwrap();
            let on = wire_service(&svc, true, apply, &wire_verify_service).unwrap();
            if current == &wired {
                assert_eq!(on.change, PlannedChange::StripInPlace, "{on}");
                assert!(on.message.contains("a CRLF line ending"), "{on}");
            } else {
                kept(&on);
            }
            let expected = if current == &wired && apply {
                &bare
            } else {
                current
            };
            assert_eq!(&std::fs::read_to_string(&etc).unwrap(), expected);
        }
        assert!(!bak.exists());
    }
    // An LF backup of the file without irlume's lines stays where it is,
    // and irlume's lines come out with every other byte kept.
    std::fs::write(&etc, &wired).unwrap();
    std::fs::write(&bak, &lf).unwrap();
    for apply in [false, true] {
        let off = wire_service(&svc, false, apply, &wire_verify_service).unwrap();
        assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
        assert!(off.message.contains("a CRLF line ending"), "{off}");
        let expect = if apply { &bare } else { &wired };
        assert_eq!(&std::fs::read_to_string(&etc).unwrap(), expect);
    }
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), lf);
    // The same file with CRLF endings goes back.
    std::fs::write(&etc, &wired).unwrap();
    std::fs::write(&bak, &bare).unwrap();
    let off = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert_eq!(off.change, PlannedChange::RestoreBackup, "{off}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), bare);
    assert!(!bak.exists());
}

/// A machine-API enable of such a stack fails its surface as kept, with
/// nothing written, as for a continued line.
#[test]
fn a_stack_irlume_does_not_read_as_pam_does_fails_its_surface_in_a_machine_apply() {
    let dir = TestDir::new("unread-apply");
    let current = unread_above_include(DEBIAN_SUDO);
    let etc = dir.0.join("sudo");
    std::fs::write(&etc, &current).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let planned = [plan_surface(
        &svc,
        ROLE_SUDO,
        &wire_verify_service,
        true,
        false,
    )];
    assert_eq!(planned[0].change, PlannedChange::KeepEditedOverride);
    assert!(planned[0].kept);
    let applied = apply_surface(&svc, ROLE_SUDO, &wire_verify_service, true, false, &planned);
    let error = applied.error.clone().expect("the surface fails");
    assert!(error.contains("irlume does not read line"), "{error}");
    assert!(applied.kept);
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), current);
}

/// No recipe wires a stack with a line irlume does not read as PAM does,
/// and the keyring hand-off report stays silent on one, as for a
/// continued line: every conclusion would rest on lines PAM does not
/// read as irlume does.
#[test]
fn no_recipe_wires_a_stack_irlume_does_not_read_as_pam_does() {
    let with = |stack: &str| format!("{stack}{UNREAD_RULE}\n");
    let greeter = with(UPSTREAM_FEDORA);
    let sudo = with(DEBIAN_SUDO);
    let fingerprint = with(UPSTREAM_GDM_FINGERPRINT);
    for (label, (out, changed), before) in [
        ("verify", wire_verify_service(&sudo), &sudo),
        ("polkit", wire_polkit_service(&sudo), &sudo),
        ("omarchy lock", wire_omarchy_lock(&sudo), &sudo),
        ("lock", wire_lock(&greeter), &greeter),
        (
            "greeter",
            wire_greeter_impl(&greeter, true, true, true),
            &greeter,
        ),
        (
            "fingerprint",
            wire_fp_keyring(&fingerprint, "gdm-fingerprint"),
            &fingerprint,
        ),
    ] {
        assert!(!changed, "{label}");
        assert_eq!(&out, before, "{label}");
    }
    let (wired, ok) = wire_greeter_impl(UPSTREAM_FEDORA, true, true, true);
    assert!(ok);
    assert!(keyring_handoff(&wired, "plasmalogin").is_some());
    assert!(keyring_handoff(&with(&wired), "plasmalogin").is_none());
}

/// libpam installs an auth line with no control, or with no module, as
/// one that always fails, and runs one whose control it rejects as a line
/// that is `bad` whatever its module returns: a stack that reaches it
/// lets no one through unless a line before it ends the stack. No recipe
/// wires such a file, wherever the line is, since a `sufficient` face
/// line above it would let a face match through; a sudo stack of that
/// line alone included. faillock's `[default=die]` branch, which a
/// correct password jumps past, is no such line.
#[test]
fn no_recipe_wires_a_stack_with_an_auth_line_that_always_fails() {
    for failing in [
        "auth",
        "-auth",
        "auth       required",
        "auth       [default=ignore]",
        "auth       [success=bogus]   pam_unix.so",
        "AUTH       [success=bogus]   pam_unix.so",
        "auth       bogus             pam_unix.so",
    ] {
        let only = format!("#%PAM-1.0\n{failing}\n");
        let sudo_below = format!("{DEBIAN_SUDO}{failing}\n");
        let sudo_above = format!("#%PAM-1.0\n{failing}\n@include common-auth\n");
        let greeter = format!("{UPSTREAM_FEDORA}{failing}\n");
        let debian = format!("{}{failing}\n", fixture("debian", "lightdm"));
        for verify in [&only, &sudo_below, &sudo_above] {
            for (label, (out, changed)) in [
                ("verify", wire_verify_service(verify)),
                ("polkit", wire_polkit_service(verify)),
                ("omarchy lock", wire_omarchy_lock(verify)),
            ] {
                assert!(!changed, "{label}: {verify}");
                assert_eq!(&out, verify, "{label}");
            }
        }
        for stack in [&greeter, &debian, &only] {
            for (label, (out, changed)) in [
                ("lock", wire_lock(stack)),
                ("greeter", wire_greeter_impl(stack, true, true, true)),
                ("keyring", wire_greeter_impl(stack, false, true, false)),
            ] {
                assert!(!changed, "{label}: {stack}");
                assert_eq!(&out, stack, "{label}");
            }
        }
    }
    // The same lines of another type leave the auth stack as it was.
    let session = format!("{DEBIAN_SUDO}session\n");
    assert!(wire_verify_service(&session).1);
    assert!(!has_failing_auth_line(
        "auth [success=1 default=bad] pam_unix.so\n\
         auth [default=die] pam_faillock.so authfail\n"
    ));
}

#[test]
fn a_missing_shared_auth_stack_is_not_wired() {
    for (label, content) in [
        ("include", "auth include system-auth\n"),
        ("substack", "auth substack system-auth\n"),
        ("debian include", "@include common-auth\n"),
    ] {
        let (wired, changed) = with_stack_reader(stacks_of(&[]), || {
            wire_greeter_impl(content, true, true, true)
        });
        assert!(!changed, "{label}: {wired}");
        assert_eq!(wired, content, "{label}");
    }
}

#[test]
fn a_shared_auth_stack_with_an_unreadable_nested_stack_is_not_wired() {
    for nested in [
        "auth include system-auth\n",
        "auth substack system-auth\n",
        "@include system-auth\n",
    ] {
        let (wired, changed) = with_stack_reader(stacks_of(&[("system-login", nested)]), || {
            wire_greeter_impl("auth include system-login\n", true, true, true)
        });
        assert!(!changed, "{nested}: {wired}");
        assert_eq!(wired, "auth include system-login\n");
    }

    let (wired, changed) = with_stack_reader(
        stacks_of(&[
            ("system-login", "auth include system-auth\n"),
            ("system-auth", "auth include system-login\n"),
        ]),
        || wire_greeter_impl("auth include system-login\n", true, true, true),
    );
    assert!(!changed, "cyclic include: {wired}");

    let (wired, changed) = with_stack_reader(
        stacks_of(&[
            ("system-login", "auth include system-auth\n"),
            ("system-auth", "auth required pam_unix.so\n"),
        ]),
        || wire_greeter_impl("auth include system-login\n", true, true, true),
    );
    assert!(changed, "readable nested include: {wired}");
}

#[test]
fn nested_auth_unknown_types_leave_the_service_unchanged() {
    assert_nested_auth_syntax_refused("unknown-type", "autx required pam_deny.so\n");
}

#[test]
fn nested_auth_crlf_leaves_the_service_unchanged() {
    assert_nested_auth_syntax_refused("crlf", "auth required pam_deny.so\r\n");
}

#[test]
fn nested_auth_continuations_leave_the_service_unchanged() {
    assert_nested_auth_syntax_refused("continuation", "auth requisite \\\n  pam_deny.so\n");
}

#[test]
fn nested_auth_other_unsupported_syntax_leaves_the_service_unchanged() {
    for (tag, nested) in [
        ("nul", "auth required pam_unix.so\0\n"),
        ("blank", "auth\u{b}required pam_unix.so\n"),
        ("module-name", "auth required ?.so\n"),
        ("include-without-file", "@include\n"),
        ("substack-without-file", "auth substack\n"),
    ] {
        assert_nested_auth_syntax_refused(tag, nested);
    }
}

#[test]
fn nested_auth_supported_control_blanks_remain_wirable() {
    for (tag, nested) in [
        ("plain", "auth required pam_unix.so\n"),
        ("cr-control", "auth [success=ok\rdefault=bad] pam_unix.so\n"),
        (
            "vt-control",
            "auth [success=ok\u{b}default=bad] pam_unix.so\n",
        ),
        (
            "ff-control",
            "auth [success=ok\u{c}default=bad] pam_unix.so\n",
        ),
    ] {
        let dir = TestDir::new(&format!("nested-valid-{tag}"));
        let etc = dir.0.join("kde");
        let original = "auth substack common-auth\n";
        std::fs::write(&etc, original).unwrap();
        std::fs::write(dir.0.join("common-auth"), "auth include common-auth-leaf\n").unwrap();
        std::fs::write(dir.0.join("common-auth-leaf"), nested).unwrap();
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        let result = wire_service(&svc, true, false, &wire_lock).unwrap();
        assert_eq!(result.change, PlannedChange::Wire, "{tag}: {result}");
        assert_eq!(std::fs::read_to_string(&etc).unwrap(), original);
        assert_eq!(
            std::fs::read_to_string(dir.0.join("common-auth-leaf")).unwrap(),
            nested
        );
        assert!(!dir.0.join(format!("kde{BACKUP}")).exists());
    }
}

#[test]
fn a_service_is_wired_only_after_its_shared_password_stack_can_be_read() {
    let dir = TestDir::new("missing-password-stack");
    let etc = dir.0.join("kde");
    let stack = dir.0.join("password-auth");
    let original = "auth substack password-auth\n";
    std::fs::write(&etc, original).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };

    for unreadable in [false, true] {
        if unreadable {
            std::fs::create_dir(&stack).unwrap();
        }
        let result = wire_service(&svc, true, true, &wire_lock).unwrap();
        assert_eq!(result.change, PlannedChange::NoAnchor, "{result}");
        assert_eq!(std::fs::read_to_string(&etc).unwrap(), original);
        assert!(!dir.0.join(format!("kde{BACKUP}")).exists());
        if unreadable {
            std::fs::remove_dir(&stack).unwrap();
        }
    }

    std::fs::write(&stack, "auth required pam_unix.so\n").unwrap();
    let result = wire_service(&svc, true, true, &wire_lock).unwrap();
    assert_eq!(result.change, PlannedChange::Wire, "{result}");
    assert!(content_has_module(&std::fs::read_to_string(&etc).unwrap()));
}

#[test]
fn a_service_is_not_wired_while_a_nested_shared_stack_is_missing() {
    let dir = TestDir::new("missing-nested-stack");
    let etc = dir.0.join("lightdm");
    let original = "auth include system-login\n";
    std::fs::write(&etc, original).unwrap();
    std::fs::write(dir.0.join("system-login"), "auth include system-auth\n").unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };

    let missing = wire_service(&svc, true, true, &wire_lock).unwrap();
    assert_eq!(missing.change, PlannedChange::NoAnchor, "{missing}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), original);
    assert!(!dir.0.join(format!("lightdm{BACKUP}")).exists());

    std::fs::write(dir.0.join("system-auth"), "auth required pam_unix.so\n").unwrap();
    let readable = wire_service(&svc, true, true, &wire_lock).unwrap();
    assert_eq!(readable.change, PlannedChange::Wire, "{readable}");
    assert!(content_has_module(&std::fs::read_to_string(&etc).unwrap()));
}

/// A dangling symlink on a `vendor: None` service (such as `ly` or
/// `cinnamon-screensaver`) must fail closed on both enable and disable
/// instead of silently reporting `NotInstalled` or `NotWired`.
#[test]
fn dangling_symlink_on_vendor_none_service_fails_closed_on_enable_and_disable() {
    let dir = TestDir::new("dangling-vendor-none");
    let etc = dir.0.join("ly");
    let bak = dir.0.join(format!("ly{BACKUP}"));
    std::os::unix::fs::symlink(dir.0.join("missing-target"), &etc).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let wire = |c: &str| wire_greeter_impl(c, true, false, true);

    for apply in [false, true] {
        let on_err = wire_service(&svc, true, apply, &wire)
            .err()
            .expect("dangling symlink must fail closed on enable");
        assert!(
            on_err.contains("dangling") || on_err.contains("symlink"),
            "apply={apply}: {on_err}"
        );
        assert!(std::fs::symlink_metadata(&etc)
            .unwrap()
            .file_type()
            .is_symlink());

        let off_err = wire_service(&svc, false, apply, &wire)
            .err()
            .expect("dangling symlink must fail closed on disable without backup");
        assert!(
            off_err.contains("dangling") || off_err.contains("symlink"),
            "apply={apply}: {off_err}"
        );
        assert!(std::fs::symlink_metadata(&etc)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    // Even when a `.pre-irlume` backup sits beside it, disable still fails closed
    // and never touches the symlink or the backup.
    std::fs::write(&bak, "auth include system-login\n").unwrap();
    for apply in [false, true] {
        let off_err = wire_service(&svc, false, apply, &wire)
            .err()
            .expect("dangling symlink must fail closed on disable with backup");
        assert!(
            off_err.contains("dangling") || off_err.contains("symlink"),
            "apply={apply}: {off_err}"
        );
        assert!(std::fs::symlink_metadata(&etc)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(&bak).unwrap(),
            "auth include system-login\n"
        );
    }
}

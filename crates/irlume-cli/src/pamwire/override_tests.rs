// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! irlume-created overrides end to end: `wire_service`, the machine plan state
//! and apply, and reconcile's maintenance step, on files under a temp root.
//!
//! The case these start from was found on a Fedora 44 ThinkPad. Its
//! `/etc/pam.d/plasmalogin` was an override irlume had created, with a
//! fingerprint line an administrator added by hand. Installing GDM made the
//! reconcile unit re-apply the wiring, which rebuilt the override from the
//! vendor file (by then carrying `pam_oo7` lines) and dropped the hand-added
//! line without a message, so fingerprint at the login screen stopped working.

use super::tests::{
    fixture, greeter, ship_fedora_stacks, ship_opensuse_stacks, ship_vendor_only, under_root,
    TestDir, FEDORA_PASSWORD_AUTH, FEDORA_POSTLOGIN, UPSTREAM_FEDORA,
};
use super::*;

/// A fingerprint line an administrator adds after the SELinux line. Its
/// `success=2` counts irlume's face line and the password substack, so it
/// lands on irlume's permit landing and the keyring line runs after it.
const LOCAL_JUMP: &str =
    "auth       [success=2 default=ignore]   pam_fprintd.so max-tries=1 timeout=15   # local";

/// An administrator's line with no jump in it.
const LOCAL_LINE: &str = "auth       required     pam_faillock.so preauth   # local";

fn with_line(text: &str, line: &str) -> String {
    let anchor = "pam_selinux_permit.so\n";
    assert!(text.contains(anchor), "{text}");
    text.replacen(anchor, &format!("{anchor}{line}\n"), 1)
}

/// The vendor update the ThinkPad received: `pam_oo7` in both phases.
fn fedora_with_oo7() -> String {
    UPSTREAM_FEDORA
        .replacen(
            "-auth        optional      pam_kwallet.so\n",
            "-auth        optional      pam_kwallet.so\n-auth        optional      pam_oo7.so\n",
            1,
        )
        .replacen(
            "-session     optional      pam_kwallet.so auto_start\n",
            "-session     optional      pam_kwallet.so auto_start\n-session     optional      pam_oo7.so auto_start\n",
            1,
        )
}

/// The override an older irlume wrote: the first header line only.
fn legacy_override(vendor_path: &str, wired: &str) -> String {
    let wired = scope_attempt_markers(wired, service_name(vendor_path));
    format!("{CREATED_PREFIX}{vendor_path}; delete this file to restore the vendor copy\n{wired}")
}

fn face_and_keyring(content: &str) -> (String, bool) {
    wire_greeter_impl(content, true, true, true)
}

fn keyring_only(content: &str) -> (String, bool) {
    wire_greeter_impl(content, false, true, false)
}

/// A vendor-only plasmalogin under `root`, shipping `vendor`.
fn plasmalogin(root: &Path, vendor: &str) -> Svc {
    ship_vendor_only(root, "plasmalogin", vendor);
    ship_fedora_stacks(&root.join("usr/lib/pam.d"));
    under_root(root, greeter("/etc/pam.d/plasmalogin"))
}

/// The ThinkPad's file before the reconcile that dropped its line: written by
/// an older irlume from the vendor file without `pam_oo7`, plus the hand-added
/// fingerprint line.
fn thinkpad_before(vendor_path: &str) -> String {
    let (wired, ok) = face_and_keyring(&unwire_lines(UPSTREAM_FEDORA).0);
    assert!(ok);
    with_line(&legacy_override(vendor_path, &wired), LOCAL_JUMP)
}

fn read_file(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn exists(path: &str) -> bool {
    Path::new(path).exists()
}

fn backup_of(svc: &Svc) -> String {
    format!("{}{BACKUP}", svc.etc)
}

fn change_id(outcome: &WireOutcome) -> &'static str {
    outcome.change.id()
}

fn detail_text(outcome: &WireOutcome) -> String {
    outcome.detail.clone().unwrap_or_default()
}

/// The `-`/`+` lines of a detail block.
fn diff_lines(detail: &str) -> Vec<String> {
    detail
        .lines()
        .map(str::trim_start)
        .filter(|l| l.starts_with("- ") || l.starts_with("+ "))
        .map(str::to_string)
        .collect()
}

fn maintain(svc: &Svc, recipe: overrides::Recipe) -> Option<String> {
    maintain_override(svc, recipe).expect("maintenance must not fail")
}

fn track_line(text: &str) -> String {
    text.lines().nth(1).unwrap_or_default().to_string()
}

// ---- the ThinkPad reproduction ---------------------------------------------------

/// The reported failure, end to end: a vendor update and a re-apply must keep
/// an administrator's line in an override, say so, and show the difference.
#[test]
fn an_admin_line_in_a_legacy_override_survives_a_vendor_update() {
    let dir = TestDir::new("ovr-thinkpad");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let before = thinkpad_before(vendor_path);
    std::fs::write(svc.etc, &before).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    // The dry run first, then the apply: both keep it and say the same.
    for apply in [false, true] {
        let outcome = wire_service(&svc, true, apply, &face_and_keyring).unwrap();
        assert_eq!(change_id(&outcome), "keep-edited-override", "{outcome}");
        assert!(outcome.message.starts_with('⚠'), "{outcome}");
        assert_eq!(read_file(svc.etc), before, "the file is byte-identical");
        assert!(!exists(&backup_of(&svc)), "and nothing was copied");
        assert_eq!(
            diff_lines(&detail_text(&outcome)),
            vec![
                format!("- {LOCAL_JUMP}"),
                "+ -auth        optional      pam_oo7.so".to_string(),
                "+ -session     optional      pam_oo7.so auto_start".to_string(),
            ],
            "{}",
            detail_text(&outcome)
        );
        assert!(
            detail_text(&outcome).contains("sudo irlume login enable --apply --force"),
            "the way to rebuild it is named"
        );
    }
    assert_eq!(
        read_file(vendor_path),
        fedora_with_oo7(),
        "vendor untouched"
    );
}

/// The ThinkPad as it stands after the line was restored by hand on the new
/// vendor base: the only difference from the vendor copy is that line, and
/// irlume's lines are already where the recipe puts them.
#[test]
fn the_restored_thinkpad_override_is_left_alone() {
    let dir = TestDir::new("ovr-thinkpad-restored");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let vendor_path = svc.vendor.unwrap();
    let (wired, _) = face_and_keyring(&unwire_lines(&fedora_with_oo7()).0);
    let body = with_line(&wired, LOCAL_JUMP);
    let (rewired, _) = face_and_keyring(&unwire_lines(&body).0);
    assert_eq!(rewired, body, "wire(base(body)) == body for this file");
    let before = legacy_override(vendor_path, &body);
    std::fs::write(svc.etc, &before).unwrap();
    let outcome = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&outcome), "keep-edited-override", "{outcome}");
    assert_eq!(read_file(svc.etc), before);
    assert_eq!(
        diff_lines(&detail_text(&outcome)),
        vec![format!("- {LOCAL_JUMP}")]
    );
}

/// Whatever the capability reading makes a re-apply want, an edited override
/// is never rebuilt from its vendor copy and never loses the admin's line.
#[test]
fn an_edited_override_keeps_its_lines_under_every_greeter_recipe() {
    for line in [LOCAL_JUMP, LOCAL_LINE] {
        for (face, keyring, ondemand) in [
            (true, true, true),
            (true, true, false),
            (true, false, true),
            (true, false, false),
            (false, true, false),
            (false, true, true),
        ] {
            let dir = TestDir::new("ovr-every-recipe");
            let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
            let vendor_path = svc.vendor.unwrap();
            wire_service(&svc, true, true, &face_and_keyring).unwrap();
            let edited = with_line(&read_file(svc.etc), line);
            std::fs::write(svc.etc, &edited).unwrap();
            std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
            let wire = |c: &str| wire_greeter_impl(c, face, keyring, ondemand);
            let outcome = wire_service(&svc, true, true, &wire).unwrap();
            let label = format!("{line} face={face} keyring={keyring} ondemand={ondemand}");
            assert_ne!(
                change_id(&outcome),
                "materialize-override",
                "{label}: {outcome}"
            );
            let after = read_file(svc.etc);
            assert!(after.contains(line), "{label}: the line survives\n{after}");
            assert!(!after.contains("pam_oo7.so"), "{label}: not rebuilt");
            assert_eq!(
                after.lines().take(2).collect::<Vec<_>>(),
                edited.lines().take(2).collect::<Vec<_>>(),
                "{label}: the header is unchanged"
            );
        }
    }
}

/// The jump the ThinkPad's line carries counts irlume's lines. A recipe
/// without the face line would move where it lands if the face line were
/// removed, so the face line's place is kept by an inactive line instead:
/// the update is made and the jump lands where it did.
#[test]
fn a_recipe_change_under_an_admin_jump_keeps_the_places_it_counts() {
    let dir = TestDir::new("ovr-jump");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let vendor_path = svc.vendor.unwrap();
    let (wired, _) = face_and_keyring(&unwire_lines(&fedora_with_oo7()).0);
    let before = legacy_override(vendor_path, &with_line(&wired, LOCAL_JUMP));
    std::fs::write(svc.etc, &before).unwrap();
    let outcome = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&outcome), "rewire-override", "{outcome}");
    let after = read_file(svc.etc);
    assert!(!has_live(&after, "auth", "unseal"), "{after}");
    assert!(after.contains(&format!("{INERT_TAG} unseal")), "{after}");
    assert_eq!(after.lines().count(), before.lines().count(), "{after}");
    assert_eq!(
        lands_after(&after, "pam_fprintd.so", 2),
        lands_after(&before, "pam_fprintd.so", 2),
        "{after}"
    );
}

// ---- following the vendor copy -----------------------------------------------------

#[test]
fn an_unedited_override_is_rebuilt_when_its_vendor_copy_changes() {
    let dir = TestDir::new("ovr-follow");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let outcome = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&outcome), "materialize-override", "{outcome}");
    assert!(
        outcome.message.contains("changed since irlume created"),
        "{outcome}"
    );
    let after = read_file(svc.etc);
    assert_eq!(after.matches("pam_oo7.so").count(), 2, "{after}");
    let vendor_sha = crate::logintx::sha256_hex(fedora_with_oo7().as_bytes());
    assert!(
        track_line(&after).starts_with(&format!(
            "# irlume: override v1 vendor-sha256={vendor_sha} "
        )),
        "the digests describe the new generation: {after}"
    );
    assert_eq!(
        read_file(vendor_path),
        fedora_with_oo7(),
        "vendor untouched"
    );
    assert!(!exists(&backup_of(&svc)), "nothing of anybody's to keep");
    let again = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&again), "already-correct", "{again}");
}

/// openSUSE Tumbleweed ships sudo only in /usr/lib/pam.d. A sudo update must
/// reach the override irlume made of it, through reconcile's maintenance step
/// and without a re-apply.
#[test]
fn an_unedited_sudo_override_follows_a_vendor_update() {
    let dir = TestDir::new("ovr-sudo");
    let stock = fixture("opensuse", "sudo");
    ship_vendor_only(&dir.0, "sudo", &stock);
    ship_opensuse_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, &SUDO);
    wire_service(&svc, true, true, &wire_verify_service).unwrap();
    let updated = format!("{stock}auth     required       pam_faildelay.so delay=2000000\n");
    std::fs::write(svc.vendor.unwrap(), &updated).unwrap();
    let logged = maintain(&svc, overrides::Recipe::Verify);
    let after = read_file(svc.etc);
    assert!(after.contains("pam_faildelay.so"), "{after}");
    assert!(after.contains(VERIFY_STANZA), "{after}");
    assert!(
        logged.is_some_and(|l| l.contains("rebuilt from")),
        "the write is logged"
    );
    assert!(
        maintain(&svc, overrides::Recipe::Verify).is_none(),
        "idempotent"
    );
}

const FEDORA_POLKIT: &str = "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    include      system-auth\n";

#[test]
fn an_unedited_polkit_override_follows_a_vendor_update() {
    let dir = TestDir::new("ovr-polkit");
    ship_vendor_only(&dir.0, "polkit-1", FEDORA_POLKIT);
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, &POLKIT);
    wire_service(&svc, true, true, &wire_polkit_service).unwrap();
    let updated = format!("{FEDORA_POLKIT}session    optional     pam_keyinit.so revoke\n");
    std::fs::write(svc.vendor.unwrap(), &updated).unwrap();
    assert!(
        refresh_due_for(&svc, overrides::Recipe::Polkit),
        "a repair is offered"
    );
    maintain(&svc, overrides::Recipe::Polkit);
    let after = read_file(svc.etc);
    assert!(after.contains("pam_keyinit.so revoke"), "{after}");
    assert!(after.contains(POLKIT_VERIFY_STANZA), "{after}");
    assert!(
        !refresh_due_for(&svc, overrides::Recipe::Polkit),
        "and then not"
    );
}

/// An older irlume wired polkit-1 with a plain `sufficient` line. Migrating
/// that line is irlume's own business; the faillock line an administrator
/// added is not, and must survive the migration.
#[test]
fn an_edited_polkit_override_keeps_its_faillock_line_while_its_stanza_migrates() {
    let dir = TestDir::new("ovr-polkit-edited");
    ship_vendor_only(&dir.0, "polkit-1", FEDORA_POLKIT);
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, &POLKIT);
    let faillock = "auth       required     pam_faillock.so preauth   # local";
    let old = legacy_override(
        svc.vendor.unwrap(),
        &format!(
            "#%PAM-1.0\n{VERIFY_STANZA}\n{faillock}\nauth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    include      system-auth\n"
        ),
    );
    std::fs::write(svc.etc, &old).unwrap();
    let outcome = wire_service(&svc, true, true, &wire_polkit_service).unwrap();
    assert_eq!(change_id(&outcome), "rewire-override", "{outcome}");
    let after = read_file(svc.etc);
    assert!(after.contains("abort=die"), "{after}");
    assert!(after.contains(faillock), "{after}");
    assert!(
        !after.contains(VERIFY_STANZA),
        "the old stanza is gone: {after}"
    );
    assert_eq!(after.lines().next(), old.lines().next(), "header unchanged");
}

/// Written by an older irlume and still matching its vendor copy: the first
/// reconcile records the vendor file in the header and changes no PAM line.
#[test]
fn a_legacy_override_that_matches_its_vendor_copy_is_recorded_without_changing_a_line() {
    let dir = TestDir::new("ovr-record");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let (wired, _) = face_and_keyring(&unwire_lines(UPSTREAM_FEDORA).0);
    let old = legacy_override(vendor_path, &wired);
    std::fs::write(svc.etc, &old).unwrap();
    let logged = maintain(&svc, overrides::Recipe::Greeter);
    assert!(
        logged.is_some_and(|l| l.contains("no PAM line changed")),
        "the write is logged"
    );
    let after = read_file(svc.etc);
    let mut lines: Vec<&str> = after.lines().collect();
    let track = lines.remove(1);
    assert!(track.starts_with("# irlume: override v1 "), "{after}");
    assert_eq!(
        format!("{}\n", lines.join("\n")),
        old,
        "no other line moved"
    );
    assert!(
        maintain(&svc, overrides::Recipe::Greeter).is_none(),
        "idempotent"
    );
    assert!(
        !refresh_due_for(&svc, overrides::Recipe::Greeter),
        "not a repair"
    );
}

/// Reconcile's maintenance step never writes a file with lines irlume did not
/// write, whatever its vendor copy did, and does not offer it as a repair.
#[test]
fn maintenance_never_writes_an_edited_or_differing_override() {
    let dir = TestDir::new("ovr-maint-edited");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let tracked = read_file(svc.etc);
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    for text in [
        with_line(&tracked, LOCAL_LINE),
        thinkpad_before(vendor_path),
        legacy_override(
            vendor_path,
            &face_and_keyring(&unwire_lines(UPSTREAM_FEDORA).0).0,
        ),
    ] {
        std::fs::write(svc.etc, &text).unwrap();
        assert!(maintain(&svc, overrides::Recipe::Greeter).is_none());
        assert_eq!(read_file(svc.etc), text);
        assert!(!refresh_due_for(&svc, overrides::Recipe::Greeter));
    }
}

/// A symlinked override is refused by every write, so maintenance skips it
/// rather than failing the unit every half hour, and offers no repair.
#[test]
fn maintenance_skips_a_symlinked_override() {
    let dir = TestDir::new("ovr-maint-symlink");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let real = dir.0.join("real-plasmalogin");
    std::fs::rename(svc.etc, &real).unwrap();
    std::os::unix::fs::symlink(&real, svc.etc).unwrap();
    std::fs::write(svc.vendor.unwrap(), fedora_with_oo7()).unwrap();
    assert!(!refresh_due_for(&svc, overrides::Recipe::Greeter));
    assert!(maintain(&svc, overrides::Recipe::Greeter).is_none());
    assert!(std::fs::symlink_metadata(svc.etc)
        .unwrap()
        .file_type()
        .is_symlink());
}

// ---- --force -----------------------------------------------------------------------

fn force_apply() -> WireOpts {
    WireOpts {
        apply: true,
        force: true,
        adjust_jumps: false,
        enabling: false,
        expect_vendor: None,
        silent: false,
    }
}

#[test]
fn force_rebuilds_an_edited_override_and_keeps_the_old_file() {
    let dir = TestDir::new("ovr-force");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let before = thinkpad_before(vendor_path);
    std::fs::write(svc.etc, &before).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let outcome = wire_service_with(&svc, true, &force_apply(), &face_and_keyring).unwrap();
    assert_eq!(change_id(&outcome), "materialize-override", "{outcome}");
    assert!(outcome.message.contains(&backup_of(&svc)), "{outcome}");
    assert_eq!(read_file(&backup_of(&svc)), before, "the old file is kept");
    let after = read_file(svc.etc);
    assert!(!after.contains("pam_fprintd.so"), "{after}");
    assert_eq!(after.matches("pam_oo7.so").count(), 2);
    assert!(track_line(&after).starts_with("# irlume: override v1 "));
    assert_eq!(read_file(vendor_path), fedora_with_oo7());
}

/// Both machines this was found on carry a stale `.pre-irlume` beside an
/// override. `--force` must refuse rather than keep that file and report the
/// new copy, and the preview must say so too.
#[test]
fn force_refuses_when_a_different_backup_is_in_the_way() {
    let dir = TestDir::new("ovr-force-backup");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let before = thinkpad_before(vendor_path);
    std::fs::write(svc.etc, &before).unwrap();
    std::fs::write(backup_of(&svc), "an older stack\n").unwrap();
    for apply in [false, true] {
        let opts = WireOpts {
            apply,
            ..force_apply()
        };
        let err = wire_service_with(&svc, true, &opts, &face_and_keyring)
            .map_err(String::from)
            .err()
            .expect("a different backup is in the way");
        assert!(err.contains("already holds a different file"), "{err}");
        assert_eq!(read_file(svc.etc), before);
        assert_eq!(read_file(&backup_of(&svc)), "an older stack\n");
    }
    // A backup holding exactly this file is no obstacle.
    std::fs::write(backup_of(&svc), &before).unwrap();
    let outcome = wire_service_with(&svc, true, &force_apply(), &face_and_keyring).unwrap();
    assert_eq!(change_id(&outcome), "materialize-override", "{outcome}");
    assert_eq!(read_file(&backup_of(&svc)), before);
}

// ---- disable -----------------------------------------------------------------------

#[test]
fn disable_removes_an_unedited_override_and_strips_an_edited_one() {
    let dir = TestDir::new("ovr-disable");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let tracked = read_file(svc.etc);
    let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "remove-override", "{off}");
    assert!(!exists(svc.etc));

    let edited = with_line(&tracked, LOCAL_LINE);
    std::fs::write(svc.etc, &edited).unwrap();
    let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{off}");
    let after = read_file(svc.etc);
    assert_eq!(
        after.lines().take(2).collect::<Vec<_>>(),
        tracked.lines().take(2).collect::<Vec<_>>(),
        "both header lines are kept"
    );
    assert!(after.contains(LOCAL_LINE), "{after}");
    assert!(!content_has_module(&after), "{after}");
    assert_eq!(read_file(vendor_path), UPSTREAM_FEDORA);
    // Nothing of irlume's is left, so a second disable has nothing to do.
    let again = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&again), "not-wired", "{again}");
}

/// Deleting an unedited override hands the service back to its vendor copy.
/// A package that removes that copy while irlume removes the override would
/// leave the service with neither, and PAM would fall through to `other`,
/// which refuses every login: the override is put back instead.
#[test]
fn disable_keeps_the_override_when_the_vendor_copy_goes_meanwhile() {
    let dir = TestDir::new("ovr-disable-vendor-goes");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let tracked = read_file(svc.etc);
    arm(&VENDOR_GONE_DURING_REMOVE, Path::new(vendor_path));
    let Err(err) = wire_service(&svc, false, true, &face_and_keyring) else {
        panic!("the removal is refused");
    };
    disarm(&VENDOR_GONE_DURING_REMOVE, Path::new(vendor_path));
    assert!(
        err.to_string()
            .contains("changed while irlume was removing"),
        "{err}"
    );
    assert!(!exists(vendor_path), "the package removed it");
    assert_eq!(
        read_file(svc.etc),
        tracked,
        "the override is back, byte for byte"
    );
    let leftovers: Vec<String> = std::fs::read_dir(Path::new(svc.etc).parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("irlume-removing"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// The ThinkPad file on disable. Its `success=2` counts irlume's face line
/// and lands on irlume's permit landing; without irlume's lines it would land
/// on a wallet line. The lines become inactive in their places, so the jump
/// lands where it did.
#[test]
fn disable_keeps_a_legacy_override_that_differs_from_its_vendor_copy() {
    let dir = TestDir::new("ovr-disable-legacy");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let before = thinkpad_before(vendor_path);
    std::fs::write(svc.etc, &before).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{off}");
    let after = read_file(svc.etc);
    assert!(after.contains(LOCAL_JUMP), "{after}");
    assert!(!content_has_module(&after), "{after}");
    assert!(after.contains(PERMIT_LANDING), "the landing stays: {after}");
    assert_eq!(
        after.lines().count(),
        before.lines().count(),
        "every line keeps its place"
    );
    assert_eq!(
        lands_after(&after, "pam_fprintd.so", 2),
        lands_after(&before, "pam_fprintd.so", 2),
        "{after}"
    );
    // The lines are named by their numbers in this legacy override, which
    // has no tracking line: the jump, and the wallet line it would land on.
    let number = |line: &str| before.lines().position(|l| l == line).unwrap() + 1;
    let named = format!(
        "without them the jump on line {} would land on line {};",
        number(LOCAL_JUMP),
        number("-auth        optional      pam_kwallet5.so")
    );
    assert!(
        off.message.contains("inactive") && off.message.contains(&named),
        "the run says why: {off}"
    );
    assert!(!off.message.contains("timeout=15"), "{off}");
    // A second disable finds nothing live of irlume's and writes nothing.
    let again = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&again), "not-wired", "{again}");
    assert_eq!(read_file(svc.etc), after);
}

/// A jump written with a bracketed type counts irlume's lines like any other:
/// libpam reads `[auth]` as `auth`. Disable keeps irlume's lines as inactive
/// lines and the jump lands where it did.
#[test]
fn a_jump_with_a_bracketed_type_keeps_its_landing_on_disable() {
    let dir = TestDir::new("ovr-disable-bracketed-type");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let before = thinkpad_before(vendor_path).replacen(
        "auth       [success=2 default=ignore]   pam_fprintd.so",
        "[auth]     [success=2 default=ignore]   pam_fprintd.so",
        1,
    );
    assert!(before.contains("[auth]     [success=2"), "{before}");
    std::fs::write(svc.etc, &before).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{off}");
    let after = read_file(svc.etc);
    assert!(!content_has_module(&after), "{after}");
    assert_eq!(
        after.lines().count(),
        before.lines().count(),
        "every line keeps its place: {after}"
    );
    assert_eq!(
        lands_after(&after, "pam_fprintd.so", 2),
        lands_after(&before, "pam_fprintd.so", 2),
        "{after}"
    );
}

/// The auth line `n` modules after the first line containing `needle`: where
/// a `success=n` or `default=n` on that line lands.
fn lands_after(text: &str, needle: &str, n: usize) -> String {
    let chain: Vec<&str> = text
        .lines()
        .filter(|l| grammar::head(l).is_some_and(|h| h.phase == "auth"))
        .collect();
    let at = chain
        .iter()
        .position(|l| l.contains(needle))
        .expect("the jump line");
    chain
        .get(at + n + 1)
        .map_or_else(|| "(end)".to_string(), |l| l.to_string())
}

/// An administrator's failure jump above irlume's face line skips the face
/// line and lands on the password stack. After disable, and after disable
/// with the vendor copy gone, it still lands there, and enabling again puts
/// irlume's lines back where they were.
#[test]
fn disable_keeps_a_failure_jump_landing_on_the_password_stack() {
    let fail_jump =
        "auth       [success=done default=1]   pam_fprintd.so max-tries=1 timeout=15   # local";
    for vendor_gone in [false, true] {
        let dir = TestDir::new("ovr-fail-jump");
        let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
        wire_service(&svc, true, true, &face_and_keyring).unwrap();
        let edited = with_line(&read_file(svc.etc), fail_jump);
        std::fs::write(svc.etc, &edited).unwrap();
        assert_eq!(
            lands_after(&edited, "pam_fprintd.so", 1),
            "auth        substack      password-auth"
        );
        if vendor_gone {
            std::fs::remove_file(svc.vendor.unwrap()).unwrap();
        }
        let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
        assert_eq!(change_id(&off), "strip-in-place", "{off}");
        let after = read_file(svc.etc);
        assert!(!content_has_module(&after), "{after}");
        assert!(after.contains(fail_jump), "{after}");
        assert_eq!(
            lands_after(&after, "pam_fprintd.so", 1),
            "auth        substack      password-auth",
            "vendor gone: {vendor_gone}\n{after}"
        );
        // Enabling again puts irlume's lines back where they were.
        let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
        assert!(!on.unmet, "{on}");
        assert_eq!(read_file(svc.etc), edited, "vendor gone: {vendor_gone}");
    }
}

/// Taking irlume's lines out and putting them back with the same recipe
/// returns the file byte for byte, header and the admin's jump included.
#[test]
fn strip_then_rewire_returns_an_edited_override_byte_for_byte() {
    let dir = TestDir::new("ovr-round-trip");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let vendor_path = svc.vendor.unwrap();
    let (wired, _) = face_and_keyring(&unwire_lines(&fedora_with_oo7()).0);
    let before = legacy_override(vendor_path, &with_line(&wired, LOCAL_JUMP));
    std::fs::write(svc.etc, &before).unwrap();
    let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{off}");
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "rewire-override", "{on}");
    assert!(
        !on.message.contains("jump"),
        "irlume's lines go back where they were, so no jump moves: {on}"
    );
    assert_eq!(read_file(svc.etc), before);
}

/// An administrator's rule that names pam_irlume.so only in its arguments.
const EXEC_CHECK: &str =
    "auth       required     pam_exec.so /usr/local/libexec/check-pam_irlume.so";

/// irlume tells its own lines by their module path. A rule that only names
/// pam_irlume.so in an argument is an administrator's line like any other:
/// it counts in the recorded digest, so a vendor update does not rebuild the
/// file without it, and disable and enable leave it where it is.
#[test]
fn an_admin_rule_naming_irlume_in_its_arguments_survives_vendor_updates() {
    let dir = TestDir::new("ovr-exec-arg");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let edited = with_line(&read_file(svc.etc), EXEC_CHECK);
    std::fs::write(svc.etc, &edited).unwrap();

    // The vendor update, then the reconcile unit's run.
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let logged = maintain(&svc, overrides::Recipe::Greeter);
    let after = read_file(svc.etc);
    assert!(
        after.contains(EXEC_CHECK),
        "reconcile ({logged:?}) left:\n{after}"
    );
    assert_eq!(after, edited, "reconcile wrote nothing");
    assert_eq!(logged, None);
    assert!(
        !refresh_due_for(&svc, overrides::Recipe::Greeter),
        "no rebuild is offered for an edited file"
    );

    // A re-apply keeps the file and shows the rule as the difference.
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "keep-edited-override", "{on}");
    assert_eq!(read_file(svc.etc), edited);
    let diff = diff_lines(&detail_text(&on));
    assert!(diff.contains(&format!("- {EXEC_CHECK}")), "{diff:?}");

    // Disable removes irlume's lines and keeps the rule.
    let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{off}");
    let stripped = read_file(svc.etc);
    assert!(stripped.contains(EXEC_CHECK), "{stripped}");
    assert!(
        !content_has_module(&stripped),
        "the rule is not irlume's wiring: {stripped}"
    );
    assert!(!stripped.contains("irlume-inert"), "{stripped}");

    // Enable puts irlume's lines back where they were.
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "rewire-override", "{on}");
    assert_eq!(read_file(svc.etc), edited, "byte for byte");
    assert_eq!(
        read_file(vendor_path),
        fedora_with_oo7(),
        "vendor untouched"
    );
}

/// Lines PAM reads differently from how they look: one led by a no-break
/// space or a vertical tab loads no module at all (libpam skips only spaces
/// and tabs, so its type is unknown), and `[include]` includes a file. Added
/// by an administrator, each is theirs, not irlume's: it counts in the
/// recorded digest, and a vendor update does not rebuild the file without it.
#[test]
fn admin_lines_pam_does_not_load_as_the_module_survive_vendor_updates() {
    for (n, line) in [
        "\u{a0}auth       required     pam_irlume.so",
        "\u{b}auth       required     pam_irlume.so",
        "auth       [include]    pam_irlume.so",
    ]
    .into_iter()
    .enumerate()
    {
        let dir = TestDir::new(&format!("ovr-not-loaded-{n}"));
        let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
        wire_service(&svc, true, true, &face_and_keyring).unwrap();
        let edited = with_line(&read_file(svc.etc), line);
        std::fs::write(svc.etc, &edited).unwrap();
        std::fs::write(svc.vendor.unwrap(), fedora_with_oo7()).unwrap();
        let logged = maintain(&svc, overrides::Recipe::Greeter);
        assert_eq!(logged, None, "{line:?}");
        assert_eq!(
            read_file(svc.etc),
            edited,
            "{line:?}: reconcile wrote nothing"
        );
        assert!(
            !refresh_due_for(&svc, overrides::Recipe::Greeter),
            "{line:?}: no rebuild is offered for an edited file"
        );
    }
}

/// openSUSE Tumbleweed ships sudo only in /usr/lib/pam.d. A faillock line an
/// administrator put above irlume's line stays above it through a disable
/// and an enable, and the file comes back byte for byte.
#[test]
fn a_sudo_override_keeps_irlume_below_faillock_through_disable_and_enable() {
    let dir = TestDir::new("ovr-sudo-faillock");
    let stock = fixture("opensuse", "sudo");
    ship_vendor_only(&dir.0, "sudo", &stock);
    ship_opensuse_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, &SUDO);
    wire_service(&svc, true, true, &wire_verify_service).unwrap();
    let created = read_file(svc.etc);
    let faillock = "auth       required     pam_faillock.so preauth   # local";
    let edited = created.replacen(
        &format!("{VERIFY_STANZA}\n"),
        &format!("{faillock}\n{VERIFY_STANZA}\n"),
        1,
    );
    assert_ne!(edited, created);
    std::fs::write(svc.etc, &edited).unwrap();
    let pos = |t: &str, n: &str| t.lines().position(|l| l.contains(n)).unwrap();
    let off = wire_service(&svc, false, true, &wire_verify_service).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{off}");
    assert!(!content_has_module(&read_file(svc.etc)));
    let on = wire_service(&svc, true, true, &wire_verify_service).unwrap();
    assert_eq!(change_id(&on), "rewire-override", "{on}");
    let after = read_file(svc.etc);
    assert!(
        pos(&after, "pam_faillock") < pos(&after, "pam_irlume"),
        "{after}"
    );
    assert_eq!(after, edited, "byte for byte");
}

fn polkit_override(root: &Path, above: &str) -> (Svc, String) {
    ship_vendor_only(root, "polkit-1", FEDORA_POLKIT);
    ship_fedora_stacks(&root.join("usr/lib/pam.d"));
    let svc = under_root(root, &POLKIT);
    let old = legacy_override(
        svc.vendor.unwrap(),
        &format!(
            "#%PAM-1.0\n{above}{VERIFY_STANZA}\nauth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    include      system-auth\n"
        ),
    );
    std::fs::write(svc.etc, &old).unwrap();
    (svc, old)
}

/// The polkit stanza migration changes irlume's line only. With a faillock
/// line or a group gate an administrator put above it, the new stanza takes
/// the old one's place instead of going above them, the gate's jump still
/// lands on irlume's line, and the file no longer reads as stale, so
/// reconcile does not re-apply it at every run.
#[test]
fn the_polkit_migration_keeps_irlume_below_an_admin_gate() {
    for above in [
        "auth       required     pam_faillock.so preauth   # local\n",
        "auth       [success=1 default=ignore]   pam_succeed_if.so user ingroup wheel   # local\n\
         auth       requisite    pam_deny.so   # local\n",
    ] {
        let dir = TestDir::new("ovr-polkit-gate");
        let (svc, old) = polkit_override(&dir.0, above);
        assert!(polkit_stanza_stale(Path::new(svc.etc)));
        let outcome = wire_service(&svc, true, true, &wire_polkit_service).unwrap();
        assert_eq!(change_id(&outcome), "rewire-override", "{outcome}");
        let after = read_file(svc.etc);
        assert_eq!(
            after,
            old.replacen(VERIFY_STANZA, POLKIT_VERIFY_STANZA, 1),
            "only irlume's line changed, in its place"
        );
        assert!(!polkit_stanza_stale(Path::new(svc.etc)), "{after}");
        // Kept as it is from now on: irlume's line is right, and the file
        // keeps the administrator's lines.
        let again = wire_service(&svc, true, true, &wire_polkit_service).unwrap();
        assert_eq!(change_id(&again), "keep-edited-override", "{again}");
        assert!(!again.unmet);
        assert_eq!(read_file(svc.etc), after);
    }
}

/// A method switch the file cannot take leaves irlume's earlier lines as they
/// are: here face login is wanted in a file whose fingerprint jump skips only
/// the password line, so a face line would need a new place inside that
/// jump. A person's run then fails and says so, rather than report success
/// while the file does not do what was asked; reconcile, which replays what
/// an earlier run saw, does not count it.
#[test]
fn a_refused_update_is_an_unmet_request_for_a_person_only() {
    let dir = TestDir::new("ovr-unmet");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let vendor_path = svc.vendor.unwrap();
    let (rebuilt, _) = keyring_only(&unwire_lines(&fedora_with_oo7()).0);
    let jump =
        "auth       [success=1 default=ignore]   pam_fprintd.so max-tries=1 timeout=5   # local";
    let before = legacy_override(vendor_path, &with_line(&rebuilt, jump));
    std::fs::write(svc.etc, &before).unwrap();
    let outcome = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&outcome), "keep-edited-override", "{outcome}");
    assert!(outcome.unmet, "{outcome}");
    assert_eq!(read_file(svc.etc), before);
    assert!(kept_unmet(ScopeOrigin::Command, &outcome));
    assert!(!kept_unmet(ScopeOrigin::Marker, &outcome));
    // Keeping a file whose irlume lines are right is no unmet request.
    let same = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&same), "keep-edited-override", "{same}");
    assert!(!same.unmet);
    assert!(!kept_unmet(ScopeOrigin::Command, &same));
    // The plan tells the two apart over the same file: the apply fails on
    // the first and not on the second.
    let refused = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
    let right = plan_surface(&svc, ROLE_LOGIN, &keyring_only, true, false);
    for planned in [&refused, &right] {
        assert_eq!(planned.change, PlannedChange::KeepEditedOverride);
    }
    assert_eq!(refused.state, right.state);
    assert!(refused.kept);
    assert!(!right.kept);
    assert_eq!(read_file(svc.etc), before, "planning wrote nothing");
}

/// A person at the terminal sees how a kept override differs and how to
/// rebuild it; the reconcile unit's journal gets the one line only.
#[test]
fn only_a_person_gets_the_detail_block() {
    let dir = TestDir::new("ovr-detail");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    std::fs::write(svc.etc, thinkpad_before(svc.vendor.unwrap())).unwrap();
    std::fs::write(svc.vendor.unwrap(), fedora_with_oo7()).unwrap();
    let outcome = wire_service(&svc, true, false, &face_and_keyring).unwrap();
    let person = outcome_lines(&outcome, ScopeOrigin::Command);
    let journal = outcome_lines(&outcome, ScopeOrigin::Marker);
    assert_eq!(journal, vec![format!("  {}", outcome.message)]);
    assert_eq!(person.len(), 2, "{person:?}");
    assert!(person[1].contains("--apply --force"), "{person:?}");
}

#[test]
fn the_root_hint_repeats_the_flags_given() {
    let force = RunFlags {
        force: true,
        adjust_jumps: false,
    };
    assert_eq!(
        sudo_rerun_hint(true, true, true, force),
        "sudo irlume login enable --with-sudo --with-polkit --apply --force"
    );
    assert_eq!(
        sudo_rerun_hint(true, false, false, RunFlags::default()),
        "sudo irlume login enable --apply"
    );
    // A disable takes --force too: past a GNOME keyring token refusal.
    assert_eq!(
        sudo_rerun_hint(false, false, true, force),
        "sudo irlume login disable --with-polkit --apply --force"
    );
    // And --adjust-jumps, which both take.
    let adjust = RunFlags {
        force: false,
        adjust_jumps: true,
    };
    assert_eq!(
        sudo_rerun_hint(true, false, false, adjust),
        "sudo irlume login enable --apply --adjust-jumps"
    );
    assert_eq!(
        sudo_rerun_hint(false, true, false, adjust),
        "sudo irlume login disable --with-sudo --apply --adjust-jumps"
    );
}

// ---- a vendor copy that went away --------------------------------------------------

/// A package that moves its service out of /usr/lib/pam.d leaves irlume's
/// override as the only configuration PAM has for it. Deleting it would put
/// the service on the denying `other` stack, password included.
#[test]
fn a_vendor_removal_never_deletes_an_override() {
    let dir = TestDir::new("ovr-vendor-gone-disable");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let tracked = read_file(svc.etc);
    for text in [tracked.clone(), with_line(&tracked, LOCAL_LINE)] {
        std::fs::write(svc.etc, &text).unwrap();
        let _ = std::fs::remove_file(vendor_path);
        let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
        assert_eq!(change_id(&off), "strip-in-place", "{off}");
        let after = read_file(svc.etc);
        assert!(!content_has_module(&after), "{after}");
        assert!(after.contains("pam_selinux_permit.so"), "{after}");
        assert!(off.message.contains("only configuration"), "{off}");
    }
}

/// A faillock line an administrator put above irlume's sudo or polkit line
/// stays above it when the vendor file goes away, whether that happens
/// before or after a disable, and with reconcile's maintenance step run in
/// between.
#[test]
fn a_faillock_line_stays_above_irlume_when_the_vendor_file_goes() {
    let faillock = "auth       required     pam_faillock.so preauth   # local";
    let pos = |t: &str, n: &str| t.lines().position(|l| l.contains(n)).unwrap();
    let suse = fixture("opensuse", "sudo");
    let surfaces: [(&str, &str, &Svc, overrides::Recipe, WireFn); 2] = [
        (
            "sudo",
            &suse,
            &SUDO,
            overrides::Recipe::Verify,
            &wire_verify_service,
        ),
        (
            "polkit-1",
            FEDORA_POLKIT,
            &POLKIT,
            overrides::Recipe::Polkit,
            &wire_polkit_service,
        ),
    ];
    for (service, vendor, declared, recipe, wire) in surfaces {
        // 0: disable, vendor gone, enable; 1: vendor gone, disable, enable;
        // 2: disable, vendor gone, reconcile's maintenance, enable.
        for sequence in 0..3 {
            let dir = TestDir::new("ovr-gone-faillock");
            ship_vendor_only(&dir.0, service, vendor);
            if service == "sudo" {
                ship_opensuse_stacks(&dir.0.join("usr/lib/pam.d"));
            } else {
                ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
            }
            let svc = under_root(&dir.0, declared);
            wire_service(&svc, true, true, wire).unwrap();
            let created = read_file(svc.etc);
            let at = pos(&created, "pam_irlume.so");
            let mut lines: Vec<&str> = created.lines().collect();
            lines.insert(at, faillock);
            let edited = format!("{}\n", lines.join("\n"));
            std::fs::write(svc.etc, &edited).unwrap();
            if sequence == 1 {
                std::fs::remove_file(svc.vendor.unwrap()).unwrap();
            }
            let off = wire_service(&svc, false, true, wire).unwrap();
            assert_eq!(change_id(&off), "strip-in-place", "{off}");
            if sequence != 1 {
                std::fs::remove_file(svc.vendor.unwrap()).unwrap();
            }
            if sequence == 2 {
                assert!(maintain(&svc, recipe).is_none());
            }
            let on = wire_service(&svc, true, true, wire).unwrap();
            let after = read_file(svc.etc);
            assert!(
                pos(&after, "pam_faillock") < pos(&after, "pam_irlume"),
                "{service} {sequence}: {on}\n{after}"
            );
            assert_eq!(after, edited, "{service} {sequence}: {on}");
        }
    }
}

type WireFn = &'static dyn Fn(&str) -> (String, bool);

/// A display manager's package removed with its vendor PAM file leaves
/// irlume's override behind, unedited. A later enable that adds face to it
/// (for example after a move from fingerprint to face) wires it rather than
/// failing the run.
#[test]
fn an_unedited_override_left_by_a_removed_package_can_gain_face() {
    let dir = TestDir::new("ovr-gone-gain-face");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &keyring_only).unwrap();
    std::fs::remove_file(svc.vendor.unwrap()).unwrap();
    let out = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&out), "rewire-override", "{out}");
    assert!(!kept_unmet(ScopeOrigin::Command, &out), "{out}");
    let after = read_file(svc.etc);
    assert!(after.contains("pam_irlume.so unseal"), "{after}");
    let (fresh, _) = face_and_keyring(&unwire_lines(UPSTREAM_FEDORA).0);
    assert!(
        after.ends_with(&scope_attempt_markers(&fresh, service_name(svc.etc))),
        "wired as a rebuild would: {after}"
    );
}

/// An administrator's verbatim copy of the vendor's password include above
/// irlume's polkit line: irlume cannot tell which copy is the vendor's, so a
/// disable keeps an inactive line in irlume's place and an enable puts the
/// line back there, never above the copy.
#[test]
fn a_copied_password_include_stays_above_the_polkit_line() {
    for vendor_gone in [false, true] {
        let dir = TestDir::new("ovr-copied-include");
        ship_vendor_only(&dir.0, "polkit-1", FEDORA_POLKIT);
        ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
        let svc = under_root(&dir.0, &POLKIT);
        wire_service(&svc, true, true, &wire_polkit_service).unwrap();
        let copy = "auth       include      system-auth";
        let edited = read_file(svc.etc).replacen(
            &format!("{POLKIT_VERIFY_STANZA}\n"),
            &format!("{copy}\n{POLKIT_VERIFY_STANZA}\n"),
            1,
        );
        std::fs::write(svc.etc, &edited).unwrap();
        if vendor_gone {
            std::fs::remove_file(svc.vendor.unwrap()).unwrap();
        }
        let off = wire_service(&svc, false, true, &wire_polkit_service).unwrap();
        assert_eq!(change_id(&off), "strip-in-place", "{off}");
        let disabled = read_file(svc.etc);
        assert!(!content_has_module(&disabled), "{disabled}");
        assert!(disabled.contains("# irlume-inert"), "{off}\n{disabled}");
        let on = wire_service(&svc, true, true, &wire_polkit_service).unwrap();
        assert_eq!(change_id(&on), "rewire-override", "{on}");
        assert_eq!(
            read_file(svc.etc),
            edited,
            "vendor gone: {vendor_gone}: {on}"
        );
    }
}

#[test]
fn an_override_whose_vendor_copy_is_gone_is_wired_in_place() {
    let dir = TestDir::new("ovr-vendor-gone-enable");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let tracked = read_file(svc.etc);
    std::fs::remove_file(svc.vendor.unwrap()).unwrap();
    let same = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&same), "already-correct", "{same}");
    let other = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&other), "rewire-override", "{other}");
    let after = read_file(svc.etc);
    assert!(!after.contains("unseal"), "{after}");
    assert!(after.contains("pam_irlume.so keyring"), "{after}");
    assert_eq!(track_line(&after), track_line(&tracked), "header kept");
    // A rollback of the transaction that created it must not delete it now.
    assert!(removal_orphans_for(true, false));
    assert!(!removal_orphans_for(true, true));
    assert!(!removal_orphans_for(false, false));
    // A path that is no surface is never guarded.
    assert!(!removal_orphans_service(Path::new(svc.etc)));
}

// ---- the machine plan and apply ------------------------------------------------------

/// A vendor update between `login plan` and `login apply` changes what the
/// apply would write, so it must change the plan state and hence the plan id.
#[test]
fn the_plan_state_covers_the_vendor_copy() {
    let dir = TestDir::new("ovr-plan-state");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let absent = surface_state_for(&svc);
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    assert_ne!(surface_state_for(&svc), absent, "before an override exists");
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let materialized = surface_state_for(&svc);
    std::fs::write(vendor_path, UPSTREAM_FEDORA).unwrap();
    assert_ne!(surface_state_for(&svc), materialized, "and after");
    // A surface without a vendor path keeps its old two-field state.
    let plain = Svc {
        etc: svc.etc,
        vendor: None,
    };
    assert_eq!(surface_state_for(&plain), surface_state(Path::new(svc.etc)));
}

/// The enable plan a panel shows covers the greeters and the lock screen but
/// not polkit or sudo, which only the human command opts into; a vendor change
/// to polkit-1 therefore cannot make an enable plan stale. Each surface the
/// plan does cover carries its vendor copy's digest.
#[test]
fn the_enable_plan_covers_each_greeter_vendor_copy_and_not_polkit() {
    assert!(!polkit_in_scope(true, false));
    assert!(!sudo_in_scope(true, false));
    assert!(polkit_in_scope(false, false) && sudo_in_scope(false, false));
    let dir = TestDir::new("ovr-plan-scope");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    assert_eq!(surface_state_for(&svc).split(' ').count(), 3);
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
    assert_eq!(planned.change, PlannedChange::MaterializeOverride);
    assert_eq!(planned.state, surface_state_for(&svc));
    std::fs::write(svc.vendor.unwrap(), fedora_with_oo7()).unwrap();
    let later = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
    assert_ne!(later.state, planned.state, "a vendor update makes it stale");
}

#[test]
fn apply_refuses_a_surface_whose_vendor_copy_changed_after_the_plan() {
    let dir = TestDir::new("ovr-apply-drift");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let planned = PlannedSurface {
        id: service_name(svc.etc),
        role: ROLE_LOGIN,
        change: PlannedChange::MaterializeOverride,
        state: surface_state_for(&svc),
        want: true,
        face_blocked: false,
        kept: false,
        adjustable: false,
    };
    std::fs::write(svc.vendor.unwrap(), fedora_with_oo7()).unwrap();
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &[planned]);
    let error = applied.error.expect("the surface is refused");
    assert!(
        error.contains("changed between the plan and the write"),
        "{error}"
    );
    assert!(!exists(svc.etc), "nothing was written");
}

/// What the run wants for a surface can change after the plan with no file
/// it digests changing (LightDM's remote-login settings live elsewhere), and
/// the apply then refuses the surface instead of acting on a decision nobody
/// was shown.
#[test]
fn apply_refuses_a_surface_whose_want_changed_after_the_plan() {
    let dir = TestDir::new("ovr-apply-want");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let planned = PlannedSurface {
        id: service_name(svc.etc),
        role: ROLE_LOGIN,
        change: PlannedChange::NotWired,
        state: surface_state_for(&svc),
        want: false,
        face_blocked: false,
        kept: false,
        adjustable: false,
    };
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &[planned]);
    let error = applied.error.expect("the surface is refused");
    assert!(
        error.contains("how it should be wired changed between the plan and the write"),
        "{error}"
    );
    assert!(!exists(svc.etc), "nothing was written");
    // The same for face lines the plan kept out and the apply would not.
    let planned = PlannedSurface {
        id: service_name(svc.etc),
        role: ROLE_LOGIN,
        change: PlannedChange::MaterializeOverride,
        state: surface_state_for(&svc),
        want: true,
        face_blocked: true,
        kept: false,
        adjustable: false,
    };
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &[planned]);
    assert!(applied.error.is_some(), "the surface is refused");
    assert!(!exists(svc.etc), "nothing was written");
}

/// A partial machine apply: one surface written, another refused because its
/// vendor copy changed after the plan. The refused surface is recorded as it
/// stands, its backup included, so `login verify` finds it as applied and
/// `login rollback` puts the written one back.
#[test]
fn a_surface_refused_for_vendor_drift_does_not_block_the_rollback() {
    let dir = TestDir::new("ovr-partial-apply");
    // Written: a vendor-only plasmalogin the enable creates an override of.
    let written = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    // Refused: an sddm override irlume created earlier, with a backup next
    // to it.
    ship_vendor_only(&dir.0, "sddm", UPSTREAM_FEDORA);
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let refused = under_root(&dir.0, greeter("/etc/pam.d/sddm"));
    wire_service(&refused, true, true, &face_and_keyring).unwrap();
    let refused_before = read_file(refused.etc);
    std::fs::write(backup_of(&refused), "an older sddm\n").unwrap();

    let plan = |svc: &Svc| plan_surface(svc, ROLE_LOGIN, &face_and_keyring, true, false);
    let planned = [plan(&written), plan(&refused)];
    std::fs::write(refused.vendor.unwrap(), fedora_with_oo7()).unwrap();
    let applied = [
        apply_surface(
            &written,
            ROLE_LOGIN,
            &face_and_keyring,
            true,
            false,
            &planned,
        ),
        apply_surface(
            &refused,
            ROLE_LOGIN,
            &face_and_keyring,
            true,
            false,
            &planned,
        ),
    ];
    assert_eq!(applied[0].error, None);
    assert!(content_has_module(&read_file(written.etc)));
    let error = applied[1]
        .error
        .as_deref()
        .expect("the sddm surface is refused");
    assert!(
        error.contains("changed between the plan and the write"),
        "{error}"
    );
    assert_eq!(read_file(refused.etc), refused_before, "and left alone");

    let record = record_of(&applied);
    assert_eq!(
        applied[1].before.as_deref(),
        Some(refused_before.as_str()),
        "the refused surface is recorded as it stands"
    );
    let pairs = [
        (written.etc, written.vendor.unwrap()),
        (refused.etc, refused.vendor.unwrap()),
    ];
    roll_back(&record, &pairs).expect("the rollback runs");
    assert!(!exists(written.etc), "the created override is gone again");
    assert_eq!(read_file(refused.etc), refused_before);
    assert_eq!(read_file(&backup_of(&refused)), "an older sddm\n");
}

/// The transaction record `login apply` writes for these surfaces.
fn record_of(applied: &[AppliedSurface]) -> crate::logintx::Transaction {
    crate::logintx::Transaction {
        id: "0123456789abcdef0123456789abcdef".into(),
        schema_version: crate::logintx::SCHEMA_VERSION,
        status: crate::logintx::TransactionStatus::Applied,
        action: "enable".into(),
        plan_id: "f".repeat(32),
        engine_version: "0.0.0".into(),
        surfaces: crate::machine::surface_records(applied),
        wired_marker_before: None,
        wired_marker_after: None,
        login_recipes_before: None,
        login_recipes_after: None,
    }
}

/// `login verify`, then `login rollback --apply`, for surfaces under a temp
/// root (`pairs` are their `/etc` and vendor paths): the record must read as
/// applied and pass the gate over every surface, then each surface and its
/// backup are restored in order, stopping at the first failure as the
/// rollback does.
fn roll_back(record: &crate::logintx::Transaction, pairs: &[(&str, &str)]) -> Result<(), String> {
    let orphans = |p: &Path| removal_orphans_in(pairs, p);
    let vendor_gone = |p: &Path| vendor_gone_in(pairs, p);
    let (states, drifted) = crate::machine::verify_surfaces_with(record, &orphans);
    if drifted != 0 {
        return Err(format!("verify: {states:?}"));
    }
    let none = crate::logintx::RollbackProgress::default();
    let blockers = crate::machine::rollback_blockers_with(record, &none, &orphans);
    if blockers.any() {
        return Err(format!(
            "changed {:?}, unreadable {:?}",
            blockers.changed, blockers.unreadable
        ));
    }
    let attrs = |mode: Option<u32>, uid: Option<u32>, gid: Option<u32>| match (mode, uid, gid) {
        (Some(mode), Some(uid), Some(gid)) => Some((mode, uid, gid)),
        _ => None,
    };
    for surface in &record.surfaces {
        restore_surface_with(
            Path::new(&surface.path),
            surface.before.as_deref(),
            attrs(surface.mode, surface.uid, surface.gid),
            Some(&surface.after_sha256),
            &vendor_gone,
        )
        .map_err(|e| format!("{}: {e}", surface.id))?;
        if let Some(sidecar) = &surface.sidecar {
            restore_surface_with(
                Path::new(&sidecar.path),
                sidecar.before.as_deref(),
                attrs(sidecar.mode, sidecar.uid, sidecar.gid),
                sidecar.after_sha256.as_deref(),
                &vendor_gone,
            )
            .map_err(|e| format!("{} backup: {e}", surface.id))?;
        }
    }
    Ok(())
}

fn inode(path: &str) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).unwrap().ino()
}

fn mode(path: &str) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// `Svc.etc` is `&'static str`, so a test path is leaked to satisfy it. Each
/// leaked path stays listed in `KEPT`, which keeps it reachable: LeakSanitizer
/// reports none of them, and the ASan job needs no suppression for this module.
fn leak_path(path: &Path) -> &'static str {
    static KEPT: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());
    let leaked: &'static str = Box::leak(path.to_string_lossy().into_owned().into_boxed_str());
    KEPT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(leaked);
    leaked
}

/// An administrator's own stack, wired in place rather than overridden.
const ADMIN_STACK: &str =
    "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n";

/// A rollback writes nothing over a surface the apply left alone, or over its
/// backup: the same files stay, and a mode an administrator set after the
/// apply is kept. Rewriting them replaced each file with a new one carrying
/// the recorded mode, although the transaction had not changed either.
#[test]
fn a_rollback_does_not_rewrite_a_surface_the_apply_left_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TestDir::new("ovr-rollback-untouched");
    let written = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    // An administrator's /etc/pam.d/sddm with a backup, whose vendor copy
    // changes after the plan, so the apply leaves both alone.
    ship_vendor_only(&dir.0, "sddm", UPSTREAM_FEDORA);
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let untouched = under_root(&dir.0, greeter("/etc/pam.d/sddm"));
    std::fs::write(untouched.etc, ADMIN_STACK).unwrap();
    std::fs::set_permissions(untouched.etc, std::fs::Permissions::from_mode(0o644)).unwrap();
    let bak = backup_of(&untouched);
    std::fs::write(&bak, "an older sddm\n").unwrap();
    std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o644)).unwrap();

    let plan = |svc: &Svc| plan_surface(svc, ROLE_LOGIN, &face_and_keyring, true, false);
    let planned = [plan(&written), plan(&untouched)];
    std::fs::write(untouched.vendor.unwrap(), fedora_with_oo7()).unwrap();
    let applied = [
        apply_surface(
            &written,
            ROLE_LOGIN,
            &face_and_keyring,
            true,
            false,
            &planned,
        ),
        apply_surface(
            &untouched,
            ROLE_LOGIN,
            &face_and_keyring,
            true,
            false,
            &planned,
        ),
    ];
    assert_eq!(applied[0].error, None);
    assert!(applied[1].error.is_some(), "the sddm surface is left alone");
    let record = record_of(&applied);

    // After the apply, the administrator tightens both files.
    for path in [untouched.etc, bak.as_str()] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let files = (inode(untouched.etc), inode(&bak));
    let pairs = [
        (written.etc, written.vendor.unwrap()),
        (untouched.etc, untouched.vendor.unwrap()),
    ];
    roll_back(&record, &pairs).expect("the rollback runs");
    assert!(!exists(written.etc), "the created override is gone again");
    assert_eq!(read_file(untouched.etc), ADMIN_STACK);
    assert_eq!(read_file(&bak), "an older sddm\n");
    assert_eq!(
        (inode(untouched.etc), inode(&bak)),
        files,
        "the same files, not replacements"
    );
    assert_eq!(
        (mode(untouched.etc), mode(&bak)),
        (0o600, 0o600),
        "the later chmod is kept"
    );
}

/// A surface refused because it is a symlink, or one of several names for a
/// file, does not stop the rollback: it is left as it is, and the surfaces
/// before and after it in the walk are restored. The restore used to write
/// it, the write refused the link, and the rollback stopped there on every
/// retry, with `login verify` saying it was available.
#[test]
fn a_rollback_passes_over_a_symlinked_surface_the_apply_refused() {
    rollback_passes_over_a_linked_surface("symlink");
}

#[test]
fn a_rollback_passes_over_a_hard_linked_surface_the_apply_refused() {
    rollback_passes_over_a_linked_surface("hardlink");
}

fn rollback_passes_over_a_linked_surface(kind: &str) {
    let dir = TestDir::new(&format!("ovr-rollback-{kind}"));
    let written = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let target = dir.0.join("alternatives-stack");
    std::fs::write(&target, ADMIN_STACK).unwrap();
    let linked_path = |name: &str| {
        let path = dir.0.join("etc/pam.d").join(name);
        if kind == "symlink" {
            std::os::unix::fs::symlink(&target, &path).unwrap();
        } else {
            std::fs::hard_link(&target, &path).unwrap();
        }
        Svc {
            etc: leak_path(&path),
            vendor: None,
        }
    };
    // One before the written surface and one after it.
    let first = linked_path("gdm-password");
    let last = linked_path("kde");
    let target_inode = inode(leak_path(&target));

    let plan = |svc: &Svc| plan_surface(svc, ROLE_LOGIN, &face_and_keyring, true, false);
    let planned = [plan(&first), plan(&written), plan(&last)];
    let applied = [
        apply_surface(&first, ROLE_LOGIN, &face_and_keyring, true, false, &planned),
        apply_surface(
            &written,
            ROLE_LOGIN,
            &face_and_keyring,
            true,
            false,
            &planned,
        ),
        apply_surface(&last, ROLE_LOGIN, &face_and_keyring, true, false, &planned),
    ];
    assert!(applied[0].error.is_some(), "{kind}: refused");
    assert_eq!(applied[1].error, None, "{kind}");
    assert!(applied[2].error.is_some(), "{kind}: refused");
    let record = record_of(&applied);
    let pairs = [(written.etc, written.vendor.unwrap())];
    roll_back(&record, &pairs).unwrap_or_else(|e| panic!("{kind}: {e}"));
    assert!(!exists(written.etc), "{kind}: the created override is gone");
    for svc in [&first, &last] {
        let meta = std::fs::symlink_metadata(svc.etc).unwrap();
        assert_eq!(meta.is_symlink(), kind == "symlink", "{kind}: {}", svc.etc);
        assert_eq!(read_file(svc.etc), ADMIN_STACK, "{kind}: {}", svc.etc);
    }
    assert_eq!(read_file(leak_path(&target)), ADMIN_STACK, "{kind}");
    assert_eq!(inode(leak_path(&target)), target_inode, "{kind}");
    if kind == "hardlink" {
        assert_eq!(inode(first.etc), target_inode, "still one file");
        assert_eq!(inode(last.etc), target_inode, "still one file");
    }
}

/// Another writer's file that a checked write refused to replace is recorded
/// as it stands, so a rollback of the transaction keeps it. Here the /etc
/// file appears between irlume's scratch write and its rename. Recorded as
/// the absent file the apply had read, the rollback deleted it.
#[test]
fn a_rollback_keeps_the_file_a_refused_write_left_in_place() {
    let dir = TestDir::new("ovr-refused-create");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let planned = [plan_surface(
        &svc,
        ROLE_LOGIN,
        &face_and_keyring,
        true,
        false,
    )];
    arm(&SWAP_DURING_WRITE, Path::new(svc.etc));
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &planned);
    disarm(&SWAP_DURING_WRITE, Path::new(svc.etc));
    let error = applied.error.clone().expect("the write is refused");
    assert!(error.contains("left alone"), "{error}");
    assert_eq!(read_file(svc.etc), "SOMEONE ELSE'S FILE\n");
    roll_back(&record_of(&[applied]), &[(svc.etc, svc.vendor.unwrap())])
        .expect("the rollback runs");
    assert_eq!(read_file(svc.etc), "SOMEONE ELSE'S FILE\n", "and kept");
}

/// The same for a removal: a package renames its file over irlume's
/// override after the removal checked it, so the removal puts that file
/// back, and a rollback does not write the override over it.
#[test]
fn a_rollback_keeps_the_file_a_refused_removal_put_back() {
    let dir = TestDir::new("ovr-refused-remove");
    ship_vendor_only(&dir.0, "sddm", UPSTREAM_FEDORA);
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = under_root(&dir.0, greeter("/etc/pam.d/sddm"));
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let planned = [plan_surface(
        &svc,
        ROLE_LOGIN,
        &face_and_keyring,
        false,
        false,
    )];
    assert_eq!(planned[0].change.id(), "remove-override");
    arm(&SWAP_DURING_WRITE, Path::new(svc.etc));
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false, &planned);
    disarm(&SWAP_DURING_WRITE, Path::new(svc.etc));
    let error = applied.error.clone().expect("the removal is refused");
    assert!(error.contains("not touched"), "{error}");
    assert_eq!(read_file(svc.etc), "SOMEONE ELSE'S FILE\n");
    roll_back(&record_of(&[applied]), &[(svc.etc, svc.vendor.unwrap())])
        .expect("the rollback runs");
    assert_eq!(read_file(svc.etc), "SOMEONE ELSE'S FILE\n", "and kept");
}

/// The same for a stack wired in place: the backup is made, then the stack
/// is replaced before the rename. The replacement stays through a rollback,
/// and the backup this run made goes.
#[test]
fn a_rollback_keeps_the_stack_a_refused_in_place_write_left() {
    let dir = TestDir::new("ovr-refused-in-place");
    std::fs::create_dir_all(dir.0.join("etc/pam.d")).unwrap();
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = Svc {
        etc: leak_path(&dir.0.join("etc/pam.d/sudo")),
        vendor: None,
    };
    std::fs::write(svc.etc, ADMIN_STACK).unwrap();
    let planned = [plan_surface(
        &svc,
        ROLE_SUDO,
        &wire_verify_service,
        true,
        false,
    )];
    arm(&SWAP_DURING_WRITE, Path::new(svc.etc));
    let applied = apply_surface(&svc, ROLE_SUDO, &wire_verify_service, true, false, &planned);
    disarm(&SWAP_DURING_WRITE, Path::new(svc.etc));
    assert!(applied.error.is_some(), "the write is refused");
    assert_eq!(read_file(svc.etc), "SOMEONE ELSE'S FILE\n");
    assert!(exists(&backup_of(&svc)), "the backup was made first");
    roll_back(&record_of(&[applied]), &[]).expect("the rollback runs");
    assert_eq!(read_file(svc.etc), "SOMEONE ELSE'S FILE\n", "and kept");
    assert!(
        !exists(&backup_of(&svc)),
        "the backup this run made is gone"
    );
}

/// A write that failed only after it landed, when the directory sync that
/// makes it durable failed, did change the file, so it is recorded as a
/// change and a rollback puts back what was there. Only a write that did not
/// land is recorded as the file stands.
#[test]
fn a_write_that_failed_after_landing_is_rolled_back() {
    let dir = TestDir::new("ovr-landed-create");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let planned = [plan_surface(
        &svc,
        ROLE_LOGIN,
        &face_and_keyring,
        true,
        false,
    )];
    arm(&FAIL_SYNC_AFTER_CHANGE, Path::new(svc.etc));
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &planned);
    disarm(&FAIL_SYNC_AFTER_CHANGE, Path::new(svc.etc));
    let error = applied.error.clone().expect("the sync failed");
    assert!(error.contains("failed for the test"), "{error}");
    assert!(
        content_has_module(&read_file(svc.etc)),
        "the override landed"
    );
    assert_eq!(applied.before, None, "where there was none");
    roll_back(&record_of(&[applied]), &[(svc.etc, svc.vendor.unwrap())])
        .expect("the rollback runs");
    assert!(!exists(svc.etc), "the override is gone again");

    let dir = TestDir::new("ovr-landed-remove");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let created = read_file(svc.etc);
    let planned = [plan_surface(
        &svc,
        ROLE_LOGIN,
        &face_and_keyring,
        false,
        false,
    )];
    arm(&FAIL_SYNC_AFTER_CHANGE, Path::new(svc.etc));
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false, &planned);
    disarm(&FAIL_SYNC_AFTER_CHANGE, Path::new(svc.etc));
    assert!(applied.error.is_some(), "the sync failed");
    assert!(!exists(svc.etc), "the removal landed");
    roll_back(&record_of(&[applied]), &[(svc.etc, svc.vendor.unwrap())])
        .expect("the rollback runs");
    assert_eq!(read_file(svc.etc), created, "the override is back");
}

/// Wiring a stack in place makes its `.pre-irlume` backup, and a rollback of
/// that transaction removes it again: the record names the backup the run
/// created, not only one that was there before.
#[test]
fn a_rollback_removes_the_backup_the_apply_made() {
    let dir = TestDir::new("ovr-rollback-made-backup");
    std::fs::create_dir_all(dir.0.join("etc/pam.d")).unwrap();
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let svc = Svc {
        etc: leak_path(&dir.0.join("etc/pam.d/sudo")),
        vendor: None,
    };
    std::fs::write(svc.etc, ADMIN_STACK).unwrap();
    let planned = [plan_surface(
        &svc,
        ROLE_SUDO,
        &wire_verify_service,
        true,
        false,
    )];
    let applied = apply_surface(&svc, ROLE_SUDO, &wire_verify_service, true, false, &planned);
    assert_eq!(applied.error, None);
    assert!(content_has_module(&read_file(svc.etc)));
    assert_eq!(read_file(&backup_of(&svc)), ADMIN_STACK);
    let record = record_of(&[applied]);
    let sidecar = record.surfaces[0]
        .sidecar
        .as_ref()
        .expect("the backup is recorded");
    assert_eq!(sidecar.before, None, "it was not there before");
    roll_back(&record, &[]).expect("the rollback runs");
    assert_eq!(read_file(svc.etc), ADMIN_STACK);
    assert!(!exists(&backup_of(&svc)), "no backup is left behind");
}

/// The vendor digest the per-surface check compared is handed to the write,
/// which compares it with the bytes it reads, so a vendor file replaced in
/// between is refused rather than used.
#[test]
fn the_write_refuses_a_vendor_copy_other_than_the_one_checked() {
    let dir = TestDir::new("ovr-apply-late-drift");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let opts = WireOpts {
        apply: true,
        force: false,
        adjust_jumps: false,
        enabling: false,
        expect_vendor: Some(crate::logintx::sha256_hex(UPSTREAM_FEDORA.as_bytes())),
        silent: false,
    };
    std::fs::write(svc.vendor.unwrap(), fedora_with_oo7()).unwrap();
    let err = wire_service_with(&svc, true, &opts, &face_and_keyring)
        .map_err(String::from)
        .err()
        .expect("refused");
    assert!(err.contains("or its vendor copy changed"), "{err}");
    assert!(!exists(svc.etc));
}

// ---- file helpers ------------------------------------------------------------------

#[test]
fn a_checked_write_refuses_a_file_edited_in_place_meanwhile() {
    let dir = TestDir::new("ovr-checked-write");
    let path = dir.0.join("stack");
    std::fs::write(&path, "edited in place\n").unwrap();
    let err = write_atomic_checked(&path, "irlume's\n", Some("decided on this\n"))
        .map_err(String::from)
        .expect_err("the bytes changed");
    assert!(err.contains("left alone"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "edited in place\n");
    write_atomic_checked(&path, "irlume's\n", Some("edited in place\n")).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "irlume's\n");
}

#[test]
fn a_checked_removal_keeps_a_file_edited_meanwhile() {
    let dir = TestDir::new("ovr-checked-remove");
    let path = dir.0.join("plasmalogin");
    std::fs::write(&path, "saved by an editor\n").unwrap();
    let err = remove_checked(&path, Some("decided on this\n"))
        .map_err(String::from)
        .expect_err("the bytes changed");
    assert!(err.contains("not touched"), "{err}");
    assert!(path.exists());
    remove_checked(&path, Some("saved by an editor\n")).unwrap();
    assert!(!path.exists());
    assert!(leftovers(&dir.0).is_empty(), "{:?}", leftovers(&dir.0));
}

/// Names irlume made in `dir` for its own use and should not have left.
fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".irlume-") || n.contains("irlume-swap-source"))
        .collect()
}

/// A package manager or an editor that replaces the file (a rename over its
/// name) after irlume checked it keeps its file: the removal acts on the
/// file irlume checked, never on whatever holds the name when it unlinks.
/// Reachable only from inside the removal, hence the test hook.
#[test]
fn a_checked_removal_keeps_a_file_that_replaced_it_after_the_check() {
    let dir = TestDir::new("ovr-remove-swapped");
    let path = dir.0.join("plasmalogin");
    std::fs::write(&path, "decided on this\n").unwrap();
    arm(&SWAP_DURING_WRITE, &path);
    let err = remove_checked(&path, Some("decided on this\n"));
    disarm(&SWAP_DURING_WRITE, &path);
    let err = err
        .map_err(String::from)
        .expect_err("the file was replaced after the check");
    assert!(err.contains("not touched"), "{err}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "SOMEONE ELSE'S FILE\n",
        "the replacement survives"
    );
    assert!(leftovers(&dir.0).is_empty(), "{:?}", leftovers(&dir.0));
}

/// The same for an editor that saves in place after the check: the bytes
/// are compared again once the file is out of the way, and it goes back.
#[test]
fn a_checked_removal_keeps_a_file_edited_in_place_after_the_check() {
    let dir = TestDir::new("ovr-remove-edited");
    let path = dir.0.join("plasmalogin");
    std::fs::write(&path, "decided on this\n").unwrap();
    arm(&EDIT_DURING_REMOVE, &path);
    let err = remove_checked(&path, Some("decided on this\n"));
    disarm(&EDIT_DURING_REMOVE, &path);
    let err = err
        .map_err(String::from)
        .expect_err("the file was edited after the check");
    assert!(err.contains("not touched"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "EDITED IN PLACE\n");
    assert!(leftovers(&dir.0).is_empty(), "{:?}", leftovers(&dir.0));
}

/// A file that replaced the checked one is put back without replacing a
/// newer file that took the name meanwhile; when it cannot be, it stays at
/// its private name and the error says where.
#[test]
fn a_file_that_cannot_be_put_back_is_named_and_nothing_is_replaced() {
    let dir = TestDir::new("ovr-remove-occupied");
    let path = dir.0.join("plasmalogin");
    std::fs::write(&path, "decided on this\n").unwrap();
    arm(&SWAP_DURING_WRITE, &path);
    arm(&OCCUPY_AFTER_ASIDE, &path);
    let err = remove_checked(&path, Some("decided on this\n"));
    disarm(&SWAP_DURING_WRITE, &path);
    disarm(&OCCUPY_AFTER_ASIDE, &path);
    let err = err
        .map_err(String::from)
        .expect_err("the file was replaced after the check");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "A NEWER FILE\n");
    let left = leftovers(&dir.0);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].contains(".irlume-removing."), "{left:?}");
    assert!(
        err.contains("could not be put back") && err.contains(&left[0]),
        "{err}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.0.join(&left[0])).unwrap(),
        "SOMEONE ELSE'S FILE\n",
        "the replacement is kept under its private name"
    );
    assert!(
        !is_abandoned_scratch(&left[0]),
        "the scratch sweep never deletes it"
    );
}

/// A symlink, a file with a second name, other bytes, and a file where none
/// was expected are refused as before, each leaving everything in place.
#[test]
fn a_checked_removal_refuses_links_and_other_files() {
    let dir = TestDir::new("ovr-remove-refusals");
    let target = dir.0.join("real");
    std::fs::write(&target, "decided on this\n").unwrap();

    let link = dir.0.join("sddm");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let err = remove_checked(&link, Some("decided on this\n"))
        .map_err(String::from)
        .expect_err("a symlink");
    assert!(err.contains("symlink"), "{err}");
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());

    let second = dir.0.join("lightdm");
    std::fs::hard_link(&target, &second).unwrap();
    let err = remove_checked(&second, Some("decided on this\n"))
        .map_err(String::from)
        .expect_err("two names");
    assert!(err.contains("hard links"), "{err}");
    assert!(second.exists() && target.exists());
    std::fs::remove_file(&second).unwrap();

    let err = remove_checked(&target, Some("other bytes\n"))
        .map_err(String::from)
        .expect_err("other bytes");
    assert!(err.contains("not touched"), "{err}");
    let err = remove_checked(&target, None)
        .map_err(String::from)
        .expect_err("expected absent");
    assert!(err.contains("not touched"), "{err}");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "decided on this\n"
    );

    let absent = dir.0.join("gdm-password");
    let err = remove_checked(&absent, Some("decided on this\n"))
        .map_err(String::from)
        .expect_err("gone");
    assert!(err.contains("not touched"), "{err}");
    assert!(leftovers(&dir.0).is_empty(), "{:?}", leftovers(&dir.0));
}

/// A removal decided on an absent file finds nothing to remove.
#[test]
fn a_checked_removal_of_a_file_expected_absent_does_nothing() {
    let dir = TestDir::new("ovr-remove-absent");
    remove_checked(&dir.0.join("gdm-password"), None).expect("nothing to remove");
    assert!(leftovers(&dir.0).is_empty(), "{:?}", leftovers(&dir.0));
}

/// Reconcile leaves an override it may not write (made immutable, or on a
/// read-only mount) and says so, instead of failing at every timer run.
#[test]
fn an_immutable_or_read_only_override_is_left_without_failing_reconcile() {
    for code in [1, 30] {
        let e = format!(
            "rename into /etc/pam.d/sddm: {}",
            std::io::Error::from_raw_os_error(code)
        );
        assert!(write_refused_by_admin(&e), "{e}");
    }
    for code in [2, 13, 28] {
        let e = format!(
            "rename into /etc/pam.d/sddm: {}",
            std::io::Error::from_raw_os_error(code)
        );
        assert!(!write_refused_by_admin(&e), "{e}");
    }
}

/// The TUI runs as the person, who cannot look inside the root-only state
/// directory. A marker that cannot be seen is judged by the wiring; one that
/// is plainly absent means reconcile maintains nothing.
#[test]
fn the_refresh_offer_needs_the_marker_or_the_wiring() {
    use std::io::ErrorKind::{NotFound, PermissionDenied};
    let never = || -> bool { panic!("not asked") };
    assert!(marked_for_maintenance(Ok(()), || true, never));
    assert!(!marked_for_maintenance(Ok(()), || false, never));
    assert!(!marked_for_maintenance(Err(NotFound), never, never));
    assert!(marked_for_maintenance(Err(PermissionDenied), never, || {
        true
    }));
    assert!(!marked_for_maintenance(
        Err(PermissionDenied),
        never,
        || false
    ));
}

/// Recording the tracking line changes no PAM line, so a re-apply skips it
/// on a file it may not write, as reconcile's maintenance step does, rather
/// than failing where an older release reported the file as correct. Any
/// other write that fails is still an error.
#[test]
fn a_header_only_write_that_cannot_be_made_is_skipped() {
    let error = |code: i32| {
        WriteError::from(format!(
            "create /etc/pam.d/.polkit-1.irlume-new.2.3.tmp: {}",
            std::io::Error::from_raw_os_error(code)
        ))
    };
    for code in [1, 30] {
        let out = header_write_refused("/etc/pam.d/polkit-1", true, error(code)).expect("skipped");
        assert_eq!(change_id(&out), "already-correct", "{out}");
        assert!(out.message.starts_with('⚠'), "{out}");
        assert!(
            header_write_refused("/etc/pam.d/polkit-1", false, error(code)).is_err(),
            "a write that changes a PAM line"
        );
    }
    assert!(header_write_refused("/etc/pam.d/polkit-1", true, error(13)).is_err());
}

#[test]
fn keeping_a_copy_accepts_only_an_identical_existing_one() {
    let dir = TestDir::new("ovr-keep-copy");
    let path = dir.0.join("plasmalogin");
    let copy = dir.0.join(format!("plasmalogin{BACKUP}"));
    std::fs::write(&path, "the file\n").unwrap();
    keep_copy(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), "the file\n");
    keep_copy(&path).expect("the same bytes are already kept");
    std::fs::write(&copy, "something else\n").unwrap();
    assert!(keep_copy(&path).is_err());
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), "something else\n");
}

// ---- checked writes: the check and the install are one step ---------------------

/// The names in `dir`, sorted: what a write left behind.
fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Another writer's file that replaces the checked one after irlume's last
/// check, before irlume's file is installed, is kept: the write swaps its
/// file in, sees the file that came out is not the one it checked, and puts
/// the other writer's back.
#[test]
fn a_checked_write_keeps_a_file_that_replaced_the_checked_one() {
    let dir = TestDir::new("ovr-write-interloper");
    let path = dir.0.join("sudo");
    std::fs::write(&path, "decided on this\n").unwrap();
    arm(&INTERLOPE_BEFORE_INSTALL, &path);
    let err = write_atomic_checked(&path, "IRLUME'S FILE\n", Some("decided on this\n"))
        .expect_err("the write is refused");
    disarm(&INTERLOPE_BEFORE_INSTALL, &path);
    assert!(
        err.message.contains("changed while irlume was writing"),
        "{err}"
    );
    assert!(!err.landed, "nothing of irlume's is at the path");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "SOMEONE ELSE'S FILE\n"
    );
    assert_eq!(entries(&dir.0), ["sudo"], "no scratch file is left");
}

/// A second writer that replaces the path after the write swapped its file
/// in, and before it swaps the first writer's back, keeps its file in place;
/// the first writer's file is kept under a private name the scratch sweep
/// never takes.
#[test]
fn a_checked_write_keeps_a_second_file_that_replaced_it_meanwhile() {
    let dir = TestDir::new("ovr-write-two-interlopers");
    let path = dir.0.join("sudo");
    std::fs::write(&path, "decided on this\n").unwrap();
    arm(&INTERLOPE_BEFORE_INSTALL, &path);
    arm(&SECOND_INTERLOPER, &path);
    let err = write_atomic_checked(&path, "IRLUME'S FILE\n", Some("decided on this\n"))
        .expect_err("the write is refused");
    disarm(&INTERLOPE_BEFORE_INSTALL, &path);
    disarm(&SECOND_INTERLOPER, &path);
    assert!(!err.landed, "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "A NEWER FILE\n");
    let names = entries(&dir.0);
    assert_eq!(names.len(), 2, "{names:?}");
    let kept = names.iter().find(|n| *n != "sudo").unwrap();
    assert!(!is_abandoned_scratch(kept), "{kept}");
    assert!(err.message.contains(kept.as_str()), "{err}");
    assert_eq!(
        std::fs::read_to_string(dir.0.join(kept)).unwrap(),
        "SOMEONE ELSE'S FILE\n"
    );
}

/// A run killed after exchanging its file into the path and before it looks
/// at the file that came out leaves that file under a name the next run's
/// scratch sweep does not take: here another writer's, which replaced the
/// checked file just before the exchange, and there the checked file itself.
#[test]
fn a_file_exchanged_out_survives_a_stop_and_the_next_sweep() {
    for (label, interloper, came_out) in [
        ("other", true, "SOMEONE ELSE'S FILE\n"),
        ("checked", false, "decided on this\n"),
    ] {
        let dir = TestDir::new(&format!("ovr-write-stop-after-exchange-{label}"));
        let path = dir.0.join("sudo");
        std::fs::write(&path, "decided on this\n").unwrap();
        if interloper {
            arm(&INTERLOPE_BEFORE_INSTALL, &path);
        }
        arm(&STOP_AFTER_EXCHANGE, &path);
        let stopped = write_atomic_checked(&path, "IRLUME'S FILE\n", Some("decided on this\n"));
        disarm(&INTERLOPE_BEFORE_INSTALL, &path);
        disarm(&STOP_AFTER_EXCHANGE, &path);
        assert!(stopped.is_err(), "{label}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "IRLUME'S FILE\n",
            "{label}"
        );
        sweep_abandoned_scratch_in(&dir.0);
        let names = entries(&dir.0);
        assert_eq!(names.len(), 2, "{label}: {names:?}");
        let aside = names.iter().find(|n| *n != "sudo").unwrap();
        assert!(aside.contains(".irlume-exchange."), "{label}: {aside}");
        assert!(!is_abandoned_scratch(aside), "{label}: {aside}");
        assert_eq!(
            std::fs::read_to_string(dir.0.join(aside)).unwrap(),
            came_out,
            "{label}"
        );
    }
}

/// The move to the exchange name is synced before the exchange; when that
/// sync fails, the write is refused before the live file is touched and
/// leaves nothing behind.
#[test]
fn a_failed_sync_before_the_exchange_refuses_the_write_untouched() {
    let dir = TestDir::new("ovr-write-sync-before-exchange");
    let path = dir.0.join("sudo");
    std::fs::write(&path, "decided on this\n").unwrap();
    arm(&FAIL_SYNC_BEFORE_EXCHANGE, &path);
    let err = write_atomic_checked(&path, "IRLUME'S FILE\n", Some("decided on this\n"))
        .expect_err("the write is refused");
    disarm(&FAIL_SYNC_BEFORE_EXCHANGE, &path);
    assert!(!err.landed, "{err}");
    assert!(err.message.contains("fsync"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "decided on this\n");
    assert_eq!(
        entries(&dir.0),
        ["sudo"],
        "no scratch or exchange file is left"
    );
}

/// A file that appears where irlume is creating one, after irlume saw none,
/// is never replaced.
#[test]
fn a_checked_create_keeps_a_file_that_appeared() {
    let dir = TestDir::new("ovr-create-interloper");
    let path = dir.0.join("sudo");
    arm(&INTERLOPE_BEFORE_INSTALL, &path);
    let err = write_atomic_checked(&path, "IRLUME'S FILE\n", None).expect_err("refused");
    disarm(&INTERLOPE_BEFORE_INSTALL, &path);
    assert!(
        err.message.contains("changed while irlume was writing"),
        "{err}"
    );
    assert!(!err.landed);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "SOMEONE ELSE'S FILE\n"
    );
    assert_eq!(entries(&dir.0), ["sudo"]);
    // With nothing in the way the file is created and replaced as before.
    let fresh = dir.0.join("polkit-1");
    write_atomic_checked(&fresh, "first\n", None).unwrap();
    write_atomic_checked(&fresh, "second\n", Some("first\n")).unwrap();
    assert_eq!(std::fs::read_to_string(&fresh).unwrap(), "second\n");
    assert_eq!(entries(&dir.0), ["polkit-1", "sudo"]);
}

/// On a filesystem without RENAME_NOREPLACE and RENAME_EXCHANGE a creation
/// still never replaces a file that appeared (it links the file in, which
/// refuses an existing name). A checked replacement is refused rather than
/// made with a plain rename, which would replace a file another writer put
/// there after the check; a write that checks nothing still falls back.
#[test]
fn checked_writes_work_without_the_rename_flags() {
    let dir = TestDir::new("ovr-write-no-flags");
    let path = dir.0.join("sudo");
    arm(&NO_RENAME_FLAGS, &path);
    arm(&INTERLOPE_BEFORE_INSTALL, &path);
    let err = write_atomic_checked(&path, "IRLUME'S FILE\n", None).expect_err("refused");
    assert!(
        err.message.contains("changed while irlume was writing"),
        "{err}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "SOMEONE ELSE'S FILE\n"
    );
    std::fs::remove_file(&path).unwrap();
    write_atomic_checked(&path, "created\n", None).unwrap();
    let err = write_atomic_checked(&path, "replaced\n", Some("created\n"))
        .expect_err("no checked replacement without RENAME_EXCHANGE");
    assert!(err.message.contains("RENAME_EXCHANGE"), "{err}");
    assert!(!err.landed);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "created\n");
    write_atomic(&path, "replaced\n").unwrap();
    disarm(&NO_RENAME_FLAGS, &path);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "replaced\n");
    assert_eq!(entries(&dir.0), ["sudo"], "no scratch file is left");
}

/// An override is made from the vendor copy read at the start. A package
/// that replaces that copy before the override is in place gets the file
/// back as it was: the created override is removed, a replaced one is put
/// back (the same file, not a copy), and the run says to decide afresh.
#[test]
fn an_override_whose_vendor_copy_changes_during_the_write_is_not_kept() {
    let opts = WireOpts {
        apply: true,
        force: false,
        adjust_jumps: false,
        enabling: false,
        expect_vendor: None,
        silent: false,
    };
    let dir = TestDir::new("ovr-write-vendor-race");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor = svc.vendor.unwrap();
    let etc_dir = Path::new(svc.etc).parent().unwrap();
    arm(&VENDOR_CHANGES_DURING_WRITE, Path::new(vendor));
    let err = wire_service_with(&svc, true, &opts, &face_and_keyring)
        .map_err(String::from)
        .err()
        .expect("refused");
    disarm(&VENDOR_CHANGES_DURING_WRITE, Path::new(vendor));
    assert!(err.contains("changed while irlume was writing"), "{err}");
    assert!(!exists(svc.etc), "the created override is taken back");
    assert!(entries(etc_dir).is_empty(), "{:?}", entries(etc_dir));

    std::fs::write(vendor, UPSTREAM_FEDORA).unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let before = read_file(svc.etc);
    let before_inode = inode(svc.etc);
    arm(&VENDOR_CHANGES_DURING_WRITE, Path::new(vendor));
    let err = wire_service_with(&svc, true, &opts, &keyring_only)
        .map_err(String::from)
        .err()
        .expect("refused");
    disarm(&VENDOR_CHANGES_DURING_WRITE, Path::new(vendor));
    assert!(err.contains("changed while irlume was writing"), "{err}");
    assert_eq!(read_file(svc.etc), before, "the replaced override is back");
    assert_eq!(inode(svc.etc), before_inode, "the same file");
    assert_eq!(entries(etc_dir), ["plasmalogin"]);
}

/// A creation decided on no file refuses a file that is there when the
/// write starts: one a package or an administrator created after the caller
/// read none. Taking it as the file to replace swapped irlume's in over it.
#[test]
fn a_checked_create_keeps_a_file_that_was_there_when_it_started() {
    let dir = TestDir::new("ovr-create-already-there");
    let path = dir.0.join("sudo");
    std::fs::write(&path, "the package's stack\n").unwrap();
    let err = write_atomic_checked(&path, "IRLUME'S FILE\n", None).expect_err("refused");
    assert!(
        err.message.contains("changed while irlume was writing"),
        "{err}"
    );
    assert!(!err.landed);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "the package's stack\n"
    );
    assert_eq!(entries(&dir.0), ["sudo"], "no scratch file is left");
}

/// A `chmod` made after a write's last check, before its file is swapped in,
/// is not reverted: the file that comes out of the path no longer has the
/// mode irlume carried over, so it goes back and the write is refused.
#[test]
fn a_checked_write_keeps_a_mode_changed_meanwhile() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TestDir::new("ovr-write-chmod");
    let path = dir.0.join("sudo");
    std::fs::write(&path, "decided on this\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    arm(&CHMOD_BEFORE_INSTALL, &path);
    let err = write_atomic_checked(&path, "IRLUME'S FILE\n", Some("decided on this\n"))
        .expect_err("refused");
    disarm(&CHMOD_BEFORE_INSTALL, &path);
    assert!(
        err.message.contains("changed while irlume was writing"),
        "{err}"
    );
    assert!(!err.landed);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "decided on this\n");
    assert_eq!(mode(path.to_str().unwrap()), 0o600, "the new mode stays");
    assert_eq!(entries(&dir.0), ["sudo"], "no scratch file is left");
    // Written again with the new mode in view, the write carries it.
    write_atomic_checked(&path, "IRLUME'S FILE\n", Some("decided on this\n")).unwrap();
    assert_eq!(mode(path.to_str().unwrap()), 0o600);
}

/// The sweep of abandoned scratch files takes exactly the names irlume makes
/// and nothing that only looks like one.
#[test]
fn the_scratch_sweep_takes_only_names_irlume_makes() {
    for kind in ["new", "bak"] {
        let made = scratch_path(Path::new("/etc/pam.d/polkit-1"), kind);
        let name = made.file_name().unwrap().to_str().unwrap();
        assert!(is_abandoned_scratch(name), "{name}");
    }
    assert!(is_abandoned_scratch(".sudo.irlume-new.1234.0.tmp"));
    for name in [
        ".sudo.irlume-review.tmp",
        ".sudo.irlume-new.tmp",
        ".sudo.irlume-new.1234.tmp",
        ".sudo.irlume-new.12a4.0.tmp",
        ".sudo.irlume-new.1234..tmp",
        ".sudo.irlume-old.1234.0.tmp",
        ".sudo.irlume-removing.1234.0",
        ".sudo.irlume-removing.1234.0.tmp",
        ".sudo.irlume-exchange.1234.0",
        ".sudo.irlume-exchange.1234.0.tmp",
        ".sudo.irlume-kept.1234.0",
        ".sudo.irlume-new.1234.0.tmp.swp",
        "..irlume-new.1234.0.tmp",
        ".irlume-new.1234.0.tmp",
        "sudo.irlume-new.1234.0.tmp",
    ] {
        assert!(!is_abandoned_scratch(name), "{name}");
    }
}

/// A backup another writer puts where an apply was about to publish its own
/// is not the run's: the record keeps it as it stands, and a rollback leaves
/// it, whether the stack write then lands or is refused.
#[test]
fn a_backup_another_writer_published_meanwhile_survives_the_rollback() {
    for refused in [false, true] {
        let dir = TestDir::new(if refused {
            "ovr-foreign-backup-refused"
        } else {
            "ovr-foreign-backup"
        });
        std::fs::create_dir_all(dir.0.join("etc/pam.d")).unwrap();
        ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
        let svc = Svc {
            etc: leak_path(&dir.0.join("etc/pam.d/sudo")),
            vendor: None,
        };
        std::fs::write(svc.etc, ADMIN_STACK).unwrap();
        let bak = backup_of(&svc);
        let planned = [plan_surface(
            &svc,
            ROLE_SUDO,
            &wire_verify_service,
            true,
            false,
        )];
        arm(&BACKUP_APPEARS, Path::new(&bak));
        if refused {
            arm(&SWAP_DURING_WRITE, Path::new(svc.etc));
        }
        let applied = apply_surface(&svc, ROLE_SUDO, &wire_verify_service, true, false, &planned);
        disarm(&BACKUP_APPEARS, Path::new(&bak));
        disarm(&SWAP_DURING_WRITE, Path::new(svc.etc));
        assert_eq!(applied.error.is_some(), refused, "{:?}", applied.error);
        assert_eq!(read_file(&bak), "SOMEONE ELSE'S BACKUP\n");
        let record = record_of(&[applied]);
        let sidecar = record.surfaces[0]
            .sidecar
            .as_ref()
            .expect("the backup is recorded");
        assert_eq!(
            sidecar.before.as_deref(),
            Some("SOMEONE ELSE'S BACKUP\n"),
            "as it stands"
        );
        roll_back(&record, &[]).expect("the rollback runs");
        assert_eq!(read_file(&bak), "SOMEONE ELSE'S BACKUP\n", "and kept");
        let stack = if refused {
            "SOMEONE ELSE'S FILE\n"
        } else {
            ADMIN_STACK
        };
        assert_eq!(read_file(svc.etc), stack);
    }
}

/// A rollback deletes an override apply created only while its vendor copy is
/// there. A package can remove that copy right after the rollback's first
/// look: the copy is checked again once the override is out of the way, and
/// the override goes back, so the service keeps a configuration.
#[test]
fn a_rollback_keeps_an_override_whose_vendor_copy_goes_during_the_removal() {
    let dir = TestDir::new("ovr-rollback-vendor-race");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let created = read_file(svc.etc);
    let vendor = svc.vendor.unwrap();
    let pairs = [(svc.etc, vendor)];
    let looks = std::cell::Cell::new(0);
    // The package removes the vendor copy right after the first look.
    let vendor_gone = |p: &Path| {
        let gone = vendor_gone_in(&pairs, p);
        if looks.replace(looks.get() + 1) == 0 {
            std::fs::remove_file(vendor).unwrap();
        }
        gone
    };
    let after = crate::logintx::sha256_hex(created.as_bytes());
    let err = restore_surface_with(Path::new(svc.etc), None, None, Some(&after), &vendor_gone)
        .expect_err("the override is kept");
    assert!(err.contains("only PAM configuration"), "{err}");
    assert_eq!(read_file(svc.etc), created, "back where it was");
    let etc_dir = Path::new(svc.etc).parent().unwrap();
    assert_eq!(entries(etc_dir), ["plasmalogin"], "nothing left aside");
    // With the vendor copy there throughout, the override is removed.
    std::fs::write(vendor, UPSTREAM_FEDORA).unwrap();
    restore_surface_with(Path::new(svc.etc), None, None, Some(&after), &|p: &Path| {
        vendor_gone_in(&pairs, p)
    })
    .expect("removed");
    assert!(!exists(svc.etc));
}

/// Reconcile's refresh is made from the vendor copy it read. A package that
/// replaces that copy before the refreshed file is in place gets the
/// override back as it was; the unit logs it and does not fail.
#[test]
fn a_refresh_whose_vendor_copy_changes_during_the_write_is_not_kept() {
    let dir = TestDir::new("ovr-refresh-vendor-race");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor = svc.vendor.unwrap();
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let before = read_file(svc.etc);
    let before_inode = inode(svc.etc);
    std::fs::write(vendor, fedora_with_oo7()).unwrap();
    arm(&VENDOR_CHANGES_DURING_WRITE, Path::new(vendor));
    let logged = maintain(&svc, overrides::Recipe::Greeter);
    disarm(&VENDOR_CHANGES_DURING_WRITE, Path::new(vendor));
    let logged = logged.expect("the refusal is logged");
    assert!(
        logged.contains("left as it is") && logged.contains("changed while irlume was writing"),
        "{logged}"
    );
    assert_eq!(read_file(svc.etc), before, "the override is back");
    assert_eq!(inode(svc.etc), before_inode, "the same file");
    let etc_dir = Path::new(svc.etc).parent().unwrap();
    assert_eq!(entries(etc_dir), ["plasmalogin"]);
}

/// A rollback changes a file only while it is still the one the transaction
/// left. One a package or an editor put there after the rollback's own check
/// is kept, whether the rollback would remove it or write the old content
/// over it, and so is a file where the transaction left none.
#[test]
fn a_rollback_keeps_a_file_that_replaced_the_one_the_transaction_left() {
    let dir = TestDir::new("ovr-rollback-replaced");
    let path = dir.0.join("sudo");
    let left = "IRLUME'S FILE\n";
    let after = crate::logintx::sha256_hex(left.as_bytes());
    let never = |_: &Path| false;
    std::fs::write(&path, "A PACKAGE'S FILE\n").unwrap();
    let err =
        restore_surface_with(&path, None, None, Some(&after), &never).expect_err("not removed");
    assert!(err.contains("changed since the transaction"), "{err}");
    assert_eq!(read_file(path.to_str().unwrap()), "A PACKAGE'S FILE\n");
    let err = restore_surface_with(&path, Some("the original\n"), None, Some(&after), &never)
        .expect_err("not overwritten");
    assert!(err.contains("changed while irlume was writing"), "{err}");
    assert_eq!(read_file(path.to_str().unwrap()), "A PACKAGE'S FILE\n");
    let absent = crate::logintx::ABSENT;
    restore_surface_with(&path, Some("the original\n"), None, Some(absent), &never)
        .expect_err("a file where the transaction left none is kept");
    assert_eq!(read_file(path.to_str().unwrap()), "A PACKAGE'S FILE\n");
    // With the transaction's own file there, both go ahead.
    std::fs::write(&path, left).unwrap();
    restore_surface_with(&path, Some("the original\n"), None, Some(&after), &never).unwrap();
    assert_eq!(read_file(path.to_str().unwrap()), "the original\n");
    std::fs::write(&path, left).unwrap();
    restore_surface_with(&path, None, None, Some(&after), &never).unwrap();
    assert!(!path.exists());
    assert!(entries(&dir.0).is_empty(), "{:?}", entries(&dir.0));
}

/// A vendor path that holds something PAM cannot use as the service's stack
/// (a directory a package transaction left there, say) counts as gone:
/// verify reports the override apply created, and a rollback keeps it.
#[test]
fn a_rollback_keeps_an_override_whose_vendor_path_is_not_a_file() {
    let dir = TestDir::new("ovr-rollback-vendor-dir");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let created = read_file(svc.etc);
    let vendor = svc.vendor.unwrap();
    std::fs::remove_file(vendor).unwrap();
    std::fs::create_dir(vendor).unwrap();
    let pairs = [(svc.etc, vendor)];
    assert!(vendor_gone_in(&pairs, Path::new(svc.etc)));
    assert!(removal_orphans_in(&pairs, Path::new(svc.etc)));
    let after = crate::logintx::sha256_hex(created.as_bytes());
    let err = restore_surface_with(Path::new(svc.etc), None, None, Some(&after), &|p: &Path| {
        vendor_gone_in(&pairs, p)
    })
    .expect_err("the override is kept");
    assert!(err.contains("only PAM configuration"), "{err}");
    assert_eq!(read_file(svc.etc), created);
}

/// An override irlume keeps rather than changing as asked (here a disable
/// of a file with a continued line, which leaves irlume's lines live) fails
/// its surface in a machine apply, as it fails the human command. As there,
/// it does not hold back the self-heal marker: otherwise the marker kept
/// saying "wired" after a disable, and reconcile wired again every surface
/// the disable had unwired. A surface that failed for another reason still
/// holds it back.
#[test]
fn a_kept_override_fails_its_surface_in_a_machine_apply() {
    let dir = TestDir::new("ovr-apply-unmet");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let continued = read_file(svc.etc).replacen(
        "auth        substack      password-auth\n",
        "auth       optional     pam_echo.so before the password \\\nauth        substack      password-auth\n",
        1,
    );
    std::fs::write(svc.etc, &continued).unwrap();
    let planned = [plan_surface(
        &svc,
        ROLE_LOGIN,
        &face_and_keyring,
        false,
        false,
    )];
    assert_eq!(planned[0].change, PlannedChange::KeepEditedOverride);
    assert!(planned[0].kept, "the plan says the apply fails here");
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false, &planned);
    let error = applied.error.clone().expect("the surface fails");
    assert!(error.contains("kept as it is"), "{error}");
    assert!(applied.kept);
    assert_eq!(planned[0].kept, applied.kept);
    assert_eq!(read_file(svc.etc), continued, "nothing written");
    assert!(content_has_module(&read_file(svc.etc)));
    assert!(crate::machine::marker_follows(std::slice::from_ref(
        &applied
    )));

    let drift_dir = TestDir::new("ovr-apply-unmet-drift");
    let drifted = plasmalogin(&drift_dir.0, UPSTREAM_FEDORA);
    let planned = [plan_surface(
        &drifted,
        ROLE_LOGIN,
        &face_and_keyring,
        true,
        false,
    )];
    std::fs::write(drifted.vendor.unwrap(), fedora_with_oo7()).unwrap();
    let refused = apply_surface(
        &drifted,
        ROLE_LOGIN,
        &face_and_keyring,
        true,
        false,
        &planned,
    );
    assert!(refused.error.is_some() && !refused.kept);
    assert!(!crate::machine::marker_follows(&[applied, refused]));
}

// ---- updating irlume's lines where a jump counts them ------------------------------

/// Whether `text` has a live rule loading pam_irlume.so with `arg`, in `phase`.
fn has_live(text: &str, phase: &str, arg: &str) -> bool {
    text.lines()
        .any(|l| irlume_rule(l).is_some_and(|r| r.phase == phase) && irlume_rule_has_arg(l, arg))
}

/// The laptop's round trip with a plan change in between. Wired with face on,
/// then disabled (irlume's lines become inactive and the fingerprint jump
/// keeps its landing), then enabled for a camera that no longer does face
/// login: the keyring and reseal lines come back in their own places, the
/// face line's place stays inactive, and the jump lands where it did. With
/// face wanted again the file is the original one.
#[test]
fn enable_after_a_plan_change_fills_the_places_a_jump_counts() {
    let dir = TestDir::new("ovr-refill-after-disable");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let wired = thinkpad_before(vendor_path);
    std::fs::write(svc.etc, &wired).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let landing = lands_after(&wired, "pam_fprintd.so", 2);

    wire_service(&svc, false, true, &face_and_keyring).unwrap();
    let disabled = read_file(svc.etc);
    assert!(!content_has_module(&disabled), "{disabled}");

    let on = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&on), "rewire-override", "{on}");
    assert!(!on.unmet, "{on}");
    let after = read_file(svc.etc);
    assert!(has_live(&after, "auth", "keyring"), "{after}");
    assert!(has_live(&after, "auth", "reseal"), "{after}");
    assert!(has_live(&after, "session", "reseal"), "{after}");
    assert!(!has_live(&after, "auth", "unseal"), "no face line: {after}");
    assert!(
        after.contains(&format!("{INERT_TAG} unseal")),
        "its place is held: {after}"
    );
    assert!(after.contains(LOCAL_JUMP), "{after}");
    assert_eq!(after.lines().count(), wired.lines().count(), "{after}");
    assert_eq!(lands_after(&after, "pam_fprintd.so", 2), landing, "{after}");
    assert!(on.message.contains("inactive line holds the place"), "{on}");

    let again = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(
        read_file(svc.etc),
        after,
        "a second enable changes nothing: {again}"
    );

    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(
        read_file(svc.etc),
        wired,
        "face wanted again: the original file"
    );
}

/// The same file while wired: a plan without face login makes the face line
/// inactive in its place instead of refusing the update, so the keyring line
/// the jump lands before keeps working and the jump lands where it did.
#[test]
fn enable_makes_an_unwanted_face_line_inactive_where_a_jump_counts_it() {
    let dir = TestDir::new("ovr-refill-face-off");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let wired = thinkpad_before(vendor_path);
    std::fs::write(svc.etc, &wired).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let on = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&on), "rewire-override", "{on}");
    let after = read_file(svc.etc);
    assert!(!has_live(&after, "auth", "unseal"), "{after}");
    assert!(has_live(&after, "auth", "keyring"), "{after}");
    assert_eq!(after.lines().count(), wired.lines().count(), "{after}");
    assert_eq!(
        lands_after(&after, "pam_fprintd.so", 2),
        lands_after(&wired, "pam_fprintd.so", 2),
        "{after}"
    );
}

/// A line irlume wants that has no place in the file, where adding one would
/// move a jump, is still refused: here face login is wanted again in a file
/// rebuilt without it, whose fingerprint jump skips only the password line.
#[test]
fn enable_still_refuses_a_line_that_needs_a_new_place_inside_a_jump() {
    let dir = TestDir::new("ovr-refill-no-place");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let (rebuilt, ok) = keyring_only(&unwire_lines(UPSTREAM_FEDORA).0);
    assert!(ok);
    let jump =
        "auth       [success=1 default=ignore]   pam_fprintd.so max-tries=1 timeout=5   # local";
    let before = with_line(&legacy_override(vendor_path, &rebuilt), jump);
    std::fs::write(svc.etc, &before).unwrap();
    std::fs::write(vendor_path, fedora_with_oo7()).unwrap();
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "keep-edited-override", "{on}");
    assert!(on.unmet, "{on}");
    assert_eq!(read_file(svc.etc), before, "nothing written");
}

// ---- lines read as libpam reads them ---------------------------------------------

/// libpam's `_pam_parse_control` skips blanks before and after each `=` and
/// needs none after a jump, so each of these spellings is the same jump as
/// `[success=1 default=ignore]`: the fingerprint's success jumps to irlume's
/// keyring line. Enabling face login would move that landing, so the file
/// is kept, as it is for the compact spelling; and a disable keeps irlume's
/// lines as inactive lines, so the jump lands where it did. irlume used to
/// see no jump in them at all and moved its landing (#858).
#[test]
fn a_jump_spelled_with_blanks_around_its_equals_sign_counts_as_a_jump() {
    let outcomes = |spelling: &str| {
        let dir = TestDir::new("ovr-spelled-jump");
        let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
        wire_service(&svc, true, true, &keyring_only).unwrap();
        let jump = format!("auth       {spelling}   pam_fprintd.so   # local");
        let before = with_line(&read_file(svc.etc), &jump);
        std::fs::write(svc.etc, &before).unwrap();
        assert_eq!(
            lands_after(&before, "pam_fprintd.so", 1),
            KEYRING_UNSEAL,
            "{spelling}: {before}"
        );
        let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
        assert_eq!(change_id(&on), "keep-edited-override", "{spelling}: {on}");
        assert!(on.unmet, "{spelling}: {on}");
        assert!(on.message.contains("move a jump"), "{spelling}: {on}");
        assert_eq!(read_file(svc.etc), before, "{spelling}: nothing written");
        let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
        assert_eq!(change_id(&off), "strip-in-place", "{spelling}: {off}");
        let after = read_file(svc.etc);
        assert!(!content_has_module(&after), "{spelling}: {after}");
        assert_eq!(
            lands_after(&after, "pam_fprintd.so", 1),
            lands_after(&before, "pam_fprintd.so", 1).replace(
                KEYRING_UNSEAL,
                &crate::pamwire::stanzas::inert_line("auth", "keyring")
            ),
            "{spelling}: the jump lands on the keyring line's place\n{after}"
        );
        after.replace(spelling, "JUMP")
    };
    let compact = outcomes("[success=1 default=ignore]");
    for spelling in [
        "[success = 1 default=ignore]",
        "[success =1 default = ignore]",
        "[success=\t1 default=ignore]",
        "[success=1default=ignore]",
        "[default=ignore success = 1]",
    ] {
        assert_eq!(outcomes(spelling), compact, "{spelling}");
    }
}

/// Lines irlume does not read as libpam does, each added by an administrator
/// to an override with irlume's lines in it. An enable and a method switch
/// keep the file byte for byte and name the line; doctor says why; reconcile
/// writes nothing to such an edited file. A disable takes irlume's lines out
/// and keeps every other byte, since no numeric jump counts them: the
/// `password-auth` and `postlogin` the file includes above irlume's session
/// line keep their jumps inside them.
#[test]
fn an_override_with_a_line_irlume_does_not_read_as_pam_does_is_kept() {
    for (n, line) in [
        "auht       optional     pam_foo.so",
        "\u{a0}auth       optional     pam_foo.so",
        "\u{b}session    optional     pam_foo.so",
        "\u{c}auth       optional     pam_foo.so",
        "\u{feff}auth       optional     pam_foo.so",
        "auth\u{b}optional     pam_foo.so",
        "auth       optional\rpam_foo.so",
        "auth       [success=1\u{a0}default=ignore]   pam_foo.so",
        "-[auth]    optional     pam_foo.so",
        "auht       include      postlogin",
        "auth       substack",
        "auth       optional     .so",
        "auth       optional     pam_foo.so\0",
        "@include",
    ]
    .into_iter()
    .enumerate()
    {
        let dir = TestDir::new(&format!("ovr-unread-{n}"));
        let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
        let pam_d = dir.0.join("etc/pam.d");
        std::fs::write(pam_d.join("password-auth"), FEDORA_PASSWORD_AUTH).unwrap();
        std::fs::write(pam_d.join("postlogin"), FEDORA_POSTLOGIN).unwrap();
        let vendor_path = svc.vendor.unwrap();
        wire_service(&svc, true, true, &face_and_keyring).unwrap();
        let edited = with_line(&read_file(svc.etc), line);
        std::fs::write(svc.etc, &edited).unwrap();
        let number = edited.lines().position(|l| l == line).unwrap() + 1;
        let named = format!("irlume does not read line {number} as PAM does (");
        for wire in [
            &face_and_keyring as &dyn Fn(&str) -> (String, bool),
            &keyring_only,
        ] {
            for apply in [false, true] {
                let o = wire_service(&svc, true, apply, wire).unwrap();
                assert_eq!(change_id(&o), "keep-edited-override", "{line:?}: {o}");
                assert!(o.unmet, "{line:?}: {o}");
                assert!(o.message.contains(&named), "{line:?}: {o}");
                assert!(!o.message.contains("delete it to use"), "{line:?}: {o}");
                assert_eq!(read_file(svc.etc), edited, "{line:?}: byte for byte");
            }
        }
        assert!(!exists(&backup_of(&svc)), "{line:?}");
        assert_eq!(maintain(&svc, overrides::Recipe::Greeter), None, "{line:?}");
        let (level, note) = overrides::assess(
            overrides::Recipe::Greeter,
            &edited,
            vendor_path,
            Some(UPSTREAM_FEDORA),
            &[],
            None,
            "",
        );
        let note = note.unwrap_or_default();
        assert_eq!(level, overrides::Level::Warn, "{line:?}: {note}");
        assert!(
            note.starts_with(&format!(
                "irlume does not read line {number} of it as PAM does ("
            )),
            "{line:?}: {note}"
        );
        assert!(!note.contains("pam_foo"), "no PAM line is quoted: {note}");
        // PAM reads these two as includes in the auth chain, above irlume's
        // auth lines: a jump in the stack they name could count them.
        let include = line.contains("include");
        for apply in [false, true] {
            let off = wire_service(&svc, false, apply, &face_and_keyring).unwrap();
            let expect = if include {
                "keep-edited-override"
            } else {
                "strip-in-place"
            };
            assert_eq!(change_id(&off), expect, "{line:?}: {off}");
            assert_eq!(off.unmet, include, "{line:?}: {off}");
            assert!(off.message.contains(&named), "{line:?}: {off}");
            assert!(
                off.message
                    .contains(&format!("delete it to use {vendor_path}")),
                "{line:?}: {off}"
            );
        }
        let after = read_file(svc.etc);
        if include {
            assert_eq!(after, edited, "{line:?}: kept byte for byte");
            continue;
        }
        assert_eq!(after, without_irlume_lines(&edited), "{line:?}");
        assert!(!after.lines().any(is_irlume_line), "{line:?}: {after}");
        assert!(after.contains(line), "{line:?}: every other byte kept");
    }
}

/// Such a line in an override whose numeric jump counts irlume's lines: a
/// disable keeps the file as it is and names the line, since taking irlume's
/// lines out would move where that jump lands.
#[test]
fn an_unread_override_whose_jump_counts_irlume_lines_is_kept_on_disable() {
    let dir = TestDir::new("ovr-unread-jump");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let jump = "auth       [success=1 default=ignore]   pam_fprintd.so   # local";
    let typo = "auht       optional     pam_foo.so secret=kept-out-of-logs";
    let edited = with_line(&with_line(&read_file(svc.etc), jump), typo);
    std::fs::write(svc.etc, &edited).unwrap();
    let number = edited.lines().position(|l| l == typo).unwrap() + 1;
    for apply in [false, true] {
        let off = wire_service(&svc, false, apply, &face_and_keyring).unwrap();
        assert_eq!(change_id(&off), "keep-edited-override", "{off}");
        assert!(off.unmet, "{off}");
        let named = format!("irlume does not read line {number} as PAM does (");
        assert!(off.message.contains(&named), "{off}");
        assert!(!off.message.contains("kept-out-of-logs"), "{off}");
    }
    assert_eq!(read_file(svc.etc), edited);
}

/// A vertical tab, form feed or carriage return inside a bracketed control
/// is a blank libpam skips there as a space (#931). An override with such a
/// line an administrator added is wired, wired again, reconciled, assessed
/// and taken apart as with a space in its place, the line kept byte for
/// byte; a carriage return there is not taken for one in a comment or a
/// CRLF ending, and `--adjust-jumps` lowers a jump written that way as it
/// lowers one written with a space.
#[test]
fn a_blank_pam_skips_in_a_bracketed_control_of_an_override_reads_as_a_space() {
    let transcript = |b: &str, name: &str| -> Vec<String> {
        let local = format!("auth       [success=ok{b}default=ignore]   pam_foo.so   # local");
        let gate = format!(
            "auth       [success=2{b}default=ignore]   pam_succeed_if.so user ingroup fpusers"
        );
        let mut steps = Vec::new();
        let dir = TestDir::new(&format!("ovr-control-blank-{name}"));
        let root = dir.0.display().to_string();
        let mut step = |label: &str, text: String| {
            steps.push(format!(
                "{label}: {}",
                text.replace(&root, "<root>").replace(b, " ")
            ));
        };
        let outcome = |o: &WireOutcome| {
            format!(
                "{} unmet={} adjustable={} {} | {}",
                change_id(o),
                o.unmet,
                o.adjustable,
                o.message,
                detail_text(o)
            )
        };
        let svc = plasmalogin(&dir.0.join("a"), UPSTREAM_FEDORA);
        let pam_d = dir.0.join("a/etc/pam.d");
        std::fs::write(pam_d.join("password-auth"), FEDORA_PASSWORD_AUTH).unwrap();
        std::fs::write(pam_d.join("postlogin"), FEDORA_POSTLOGIN).unwrap();
        let vendor_path = svc.vendor.unwrap();
        wire_service(&svc, true, true, &face_and_keyring).unwrap();
        std::fs::write(svc.etc, with_line(&read_file(svc.etc), &local)).unwrap();
        for apply in [false, true, true] {
            let o = wire_service(&svc, true, apply, &keyring_only).unwrap();
            step("enable", outcome(&o));
            assert!(read_file(svc.etc).contains(&local), "{b:?}: byte for byte");
        }
        step(
            "maintain",
            format!("{:?}", maintain(&svc, overrides::Recipe::Greeter)),
        );
        let assessed = overrides::assess(
            overrides::Recipe::Greeter,
            &read_file(svc.etc),
            vendor_path,
            Some(UPSTREAM_FEDORA),
            &[],
            None,
            "",
        );
        step("assess", format!("{assessed:?}"));
        let off = wire_service(&svc, false, true, &face_and_keyring).unwrap();
        step("disable", outcome(&off));
        let after = read_file(svc.etc);
        assert!(after.contains(&local), "{b:?}: byte for byte");
        step("disabled", after);

        let svc = plasmalogin(&dir.0.join("b"), &fedora_with_oo7());
        ship_stack(&svc, "password-auth");
        wire_service(&svc, true, true, &face_and_keyring).unwrap();
        std::fs::write(svc.etc, with_line(&read_file(svc.etc), &gate)).unwrap();
        let held = wire_service(&svc, false, false, &face_and_keyring).unwrap();
        step("disable preview", outcome(&held));
        let off = wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
        step("disable --adjust-jumps", outcome(&off));
        let after = read_file(svc.etc);
        let lowered = gate.replacen("success=2", "success=1", 1);
        assert!(
            after.contains(&lowered),
            "{b:?}: only the digit changes\n{after}"
        );
        step("adjusted", after);

        // The line in the vendor file: an override is made from it, and
        // reconcile rebuilds that unedited override when the vendor file
        // changes.
        let svc = plasmalogin(&dir.0.join("c"), &with_line(UPSTREAM_FEDORA, &local));
        let pam_d = dir.0.join("c/etc/pam.d");
        std::fs::write(pam_d.join("password-auth"), FEDORA_PASSWORD_AUTH).unwrap();
        std::fs::write(pam_d.join("postlogin"), FEDORA_POSTLOGIN).unwrap();
        let made = wire_service(&svc, true, true, &face_and_keyring).unwrap();
        step("override made", outcome(&made));
        let vendor_path = svc.vendor.unwrap();
        std::fs::write(vendor_path, with_line(&fedora_with_oo7(), &local)).unwrap();
        step(
            "reconcile",
            format!("{:?}", maintain(&svc, overrides::Recipe::Greeter)),
        );
        let after = read_file(svc.etc);
        assert!(after.contains(&local), "{b:?}: byte for byte");
        // The digests are of the vendor file's bytes, the blank included.
        step("reconciled", after.replacen(&track_line(&after), "", 1));
        steps
    };
    let plain = transcript(" ", "space");
    // What a space gives: enabled, then already wired, never refused, and a
    // jump lowered.
    assert!(
        plain[0].starts_with("enable: rewire-override unmet=false"),
        "{plain:#?}"
    );
    assert!(
        plain[2].starts_with("enable: already-correct"),
        "{plain:#?}"
    );
    assert!(
        plain.iter().any(|s| s.contains("adjustable=true")),
        "{plain:#?}"
    );
    assert!(
        !plain.iter().any(|s| s.contains("carriage return")),
        "{plain:#?}"
    );
    for (b, name) in [("\u{b}", "vt"), ("\u{c}", "ff"), ("\r", "cr")] {
        assert_eq!(transcript(b, name), plain, "{name}");
    }
}

#[test]
fn a_mid_line_carriage_return_in_a_comment_does_not_rewrite_an_override() {
    let dir = TestDir::new("ovr-comment-mid-cr");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    ship_stack(&svc, "password-auth");
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let edited = with_line(
        &read_file(svc.etc),
        "# local comment with\ra carriage return",
    );
    std::fs::write(svc.etc, &edited).unwrap();
    let outcome = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&outcome), "already-correct");
    assert!(!outcome.unmet);
    assert_eq!(read_file(svc.etc), edited);
}

/// A vendor file with such a line is not made into an override, and a
/// `--force` rebuild from one is refused: irlume makes no file from one it
/// cannot read as PAM does.
#[test]
fn no_override_is_made_from_a_vendor_copy_irlume_does_not_read_as_pam_does() {
    let typo = "auht       optional     pam_foo.so";
    let vendor = with_line(UPSTREAM_FEDORA, typo);
    let number = vendor.lines().position(|l| l == typo).unwrap() + 1;
    let dir = TestDir::new("ovr-unread-vendor");
    let svc = plasmalogin(&dir.0, &vendor);
    let vendor_path = svc.vendor.unwrap();
    for apply in [false, true] {
        let on = wire_service(&svc, true, apply, &face_and_keyring).unwrap();
        assert_eq!(change_id(&on), "keep-edited-override", "{on}");
        assert!(on.unmet, "{on}");
        assert!(
            on.message.contains(&format!(
                ": not created: irlume does not read line {number} of {vendor_path} as PAM does ("
            )),
            "{on}"
        );
        assert!(!exists(svc.etc), "no override is made");
    }
    // An edited override of a readable vendor copy, which then gains the
    // line: `--force` does not rebuild from it.
    let dir = TestDir::new("ovr-unread-vendor-force");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    std::fs::write(svc.etc, thinkpad_before(vendor_path)).unwrap();
    std::fs::write(vendor_path, &vendor).unwrap();
    let before = read_file(svc.etc);
    let on = wire_service_with(&svc, true, &force_apply(), &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "keep-edited-override", "{on}");
    assert!(on.unmet, "{on}");
    assert!(
        on.message.contains(&format!(
            ": not rebuilt from {vendor_path}: irlume does not read line {number} of"
        )),
        "{on}"
    );
    assert_eq!(read_file(svc.etc), before);
    assert!(!exists(&backup_of(&svc)));
    // A vendor copy saved with CRLF endings: PAM reads each carriage return
    // as part of its line, so irlume makes no LF copy of it, which PAM would
    // read differently.
    let dir = TestDir::new("ovr-crlf-vendor");
    let svc = plasmalogin(&dir.0, &UPSTREAM_FEDORA.replace('\n', "\r\n"));
    let vendor_path = svc.vendor.unwrap();
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "keep-edited-override", "{on}");
    assert!(on.unmet, "{on}");
    assert!(
        on.message.contains(&format!(
            ": not created: irlume does not read line 1 of {vendor_path} as PAM does ("
        )) && on.message.contains("a CRLF line ending"),
        "{on}"
    );
    assert!(!exists(svc.etc), "no override is made");
}

/// Reconcile keeps an override nobody edited as it is when it, or the vendor
/// copy it would be rebuilt from, has a line irlume does not read as PAM
/// does, and says so in its log; no rebuild is offered. A file that predates
/// tracking does not get its tracking line either. `login enable` keeps
/// irlume's lines on the old vendor text instead of rebuilding from such a
/// vendor copy.
#[test]
fn reconcile_keeps_an_override_with_a_line_irlume_does_not_read_as_pam_does() {
    // Its argument stands for one that holds a secret: no message quotes it.
    let typo = "auht       optional     pam_foo.so secret=kept-out-of-logs";
    let (wired, ok) = face_and_keyring(&unwire_lines(UPSTREAM_FEDORA).0);
    assert!(ok);
    let unread_vendor = with_line(UPSTREAM_FEDORA, typo);
    let unread_body = with_line(&wired, typo);
    let dir = TestDir::new("ovr-unread-reconcile");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let vendor_path = svc.vendor.unwrap();
    let unedited = overrides::render(vendor_path, &unread_vendor, &unread_body);
    let legacy = legacy_override(vendor_path, &unread_body);
    let readable = overrides::render(vendor_path, UPSTREAM_FEDORA, &wired);
    let unread_update = with_line(&fedora_with_oo7(), typo);
    for (label, file, vendor_now) in [
        // Nobody edited it, and its vendor copy changed since.
        ("unedited", unedited.as_str(), fedora_with_oo7()),
        // It matches its vendor copy but predates tracking.
        ("legacy", legacy.as_str(), unread_vendor.clone()),
        // Readable, but the vendor copy it would be rebuilt from is not.
        ("vendor", readable.as_str(), unread_update.clone()),
        // Its vendor copy was saved with CRLF endings since.
        (
            "vendor-crlf",
            readable.as_str(),
            fedora_with_oo7().replace('\n', "\r\n"),
        ),
    ] {
        std::fs::write(svc.etc, file).unwrap();
        std::fs::write(vendor_path, &vendor_now).unwrap();
        let logged = maintain(&svc, overrides::Recipe::Greeter)
            .unwrap_or_else(|| panic!("{label}: reconcile says why"));
        assert!(
            logged.contains(": left as it is: irlume does not read line "),
            "{label}: {logged}"
        );
        assert!(!logged.contains("kept-out-of-logs"), "{label}: {logged}");
        assert!(
            logged.ends_with("and reconcile changes no file it cannot read as PAM does"),
            "{label}: {logged}"
        );
        assert_eq!(read_file(svc.etc), file, "{label}: nothing written");
        assert!(
            !refresh_due_for(&svc, overrides::Recipe::Greeter),
            "{label}"
        );
        let (level, note) = overrides::assess(
            overrides::Recipe::Greeter,
            file,
            vendor_path,
            Some(&vendor_now),
            &[],
            None,
            "",
        );
        assert_ne!(level, overrides::Level::Pass, "{label}: {note:?}");
        assert!(
            note.as_deref()
                .is_some_and(|n| n.contains("does not read line")),
            "{label}: {note:?}"
        );
    }
    // `login enable` on the readable file: not rebuilt from the vendor copy
    // it cannot read, irlume's lines kept on the text they were built from.
    std::fs::write(svc.etc, &readable).unwrap();
    std::fs::write(vendor_path, &unread_update).unwrap();
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "already-correct", "{on}");
    assert!(!on.unmet, "{on}");
    assert!(
        on.message.contains(&format!(
            "not rebuilt from {vendor_path}, which changed since irlume created this \
             override: irlume does not read line "
        )),
        "{on}"
    );
    assert_eq!(read_file(svc.etc), readable);
}

// ---- the stack a first auth include names ----------------------------------------

/// A login screen whose first auth line includes a stack irlume does not
/// know is wired only when that stack starts with the password step, read
/// where libpam finds it for the file: under the root the file sits in, in
/// `etc/pam.d` and then `usr/lib/pam.d`. That holds for a stack irlume edits
/// in place, for an override made from a vendor file, and for reconcile's
/// rebuild of one; without the stack, or with another line first, which the
/// face jump would skip in the step's place, each is left as it is.
#[test]
fn the_stack_a_first_auth_include_names_is_read_where_libpam_finds_it() {
    let vendor = "#%PAM-1.0\nauth       include      site-auth\n-auth      optional     \
                  pam_gnome_keyring.so\naccount    include      site-auth\n\
                  session    include      site-auth\n";
    let decides = "auth       required     pam_unix.so\nauth       required     pam_nologin.so\n";
    // In place: the stack in /etc/pam.d, then only in /usr/lib/pam.d.
    for dir_of_stack in ["etc/pam.d", "usr/lib/pam.d"] {
        let dir = TestDir::new("include-in-place");
        let etc = dir.0.join("etc/pam.d/ly");
        std::fs::create_dir_all(etc.parent().unwrap()).unwrap();
        std::fs::write(&etc, vendor).unwrap();
        let svc = Svc {
            etc: leak_path(&etc),
            vendor: None,
        };
        let on = wire_service(&svc, true, false, &face_and_keyring).unwrap();
        assert_eq!(on.change, PlannedChange::NoAnchor, "{on}");
        let stacks = dir.0.join(dir_of_stack);
        std::fs::create_dir_all(&stacks).unwrap();
        std::fs::write(stacks.join("site-auth"), decides).unwrap();
        let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
        assert_eq!(on.change, PlannedChange::Wire, "{dir_of_stack}: {on}");
        let wired = with_stack_reader(stack_reader(svc.etc), || face_and_keyring(vendor));
        assert!(wired.1);
        assert_eq!(
            read_file(svc.etc),
            scope_attempt_markers(&wired.0, service_name(svc.etc))
        );
        // A stack whose password line fails nothing is no anchor.
        std::fs::write(&etc, vendor).unwrap();
        std::fs::remove_file(format!("{}{BACKUP}", svc.etc)).unwrap();
        for stack in [
            "auth sufficient pam_unix.so\n",
            // A gate the face jump would skip in the password step's place.
            "auth requisite pam_nologin.so\nauth required pam_unix.so\n",
        ] {
            std::fs::write(stacks.join("site-auth"), stack).unwrap();
            let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
            assert_eq!(on.change, PlannedChange::NoAnchor, "{stack}: {on}");
            assert_eq!(read_file(svc.etc), vendor);
        }
    }
    // An override made from a vendor file, and reconcile's rebuild of one.
    let dir = TestDir::new("include-override");
    let svc = plasmalogin(&dir.0, vendor);
    let on = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(on.change, PlannedChange::NoAnchor, "{on}");
    assert!(!exists(svc.etc));
    let stack = dir.0.join("usr/lib/pam.d/site-auth");
    std::fs::write(&stack, decides).unwrap();
    let on = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&on), "materialize-override", "{on}");
    let vendor_path = svc.vendor.unwrap();
    let updated = format!("{vendor}-session   optional     pam_kwallet5.so auto_start\n");
    std::fs::write(vendor_path, &updated).unwrap();
    std::fs::remove_file(&stack).unwrap();
    assert_eq!(maintain(&svc, overrides::Recipe::Greeter), None);
    std::fs::write(&stack, decides).unwrap();
    let logged = maintain(&svc, overrides::Recipe::Greeter).expect("rebuilt");
    assert!(logged.contains("rebuilt"), "{logged}");
    let body = read_file(svc.etc);
    assert!(body.contains("pam_kwallet5.so auto_start"), "{body}");
    assert!(body.contains(KEYRING_UNSEAL), "{body}");
}

// ---- a wired override whose include stops qualifying (#932) -----------------------

/// A vendor file whose first auth line includes `site-auth`, and the stacks
/// that stack can be: one whose first line is the password step, and one a
/// gate comes first in, which no recipe anchors to.
const SITE_AUTH_VENDOR: &str = "#%PAM-1.0\nauth       include      site-auth\n\
                                -auth      optional     pam_gnome_keyring.so\n\
                                account    include      site-auth\n\
                                session    include      site-auth\n";
const SITE_AUTH_ANCHORS: &str = "auth       required     pam_unix.so\n\
                                 auth       required     pam_nologin.so\n";
const SITE_AUTH_GATE_FIRST: &str = "auth requisite pam_nologin.so\nauth required pam_unix.so\n";

/// An override irlume created from `SITE_AUTH_VENDOR`, wired while the stack
/// its include names started with the password step.
fn wired_site_auth_override(tag: &str, wire: &dyn Fn(&str) -> (String, bool)) -> (TestDir, Svc) {
    let dir = TestDir::new(tag);
    let svc = plasmalogin(&dir.0, SITE_AUTH_VENDOR);
    let pam_d = dir.0.join("etc/pam.d");
    std::fs::create_dir_all(&pam_d).unwrap();
    std::fs::write(pam_d.join("site-auth"), SITE_AUTH_ANCHORS).unwrap();
    let on = wire_service(&svc, true, true, wire).unwrap();
    assert_eq!(change_id(&on), "materialize-override", "{on}");
    assert!(read_file(svc.etc).contains("pam_irlume.so"));
    (dir, svc)
}

/// The stack the include names stops starting with the password step: an
/// enable that finds no anchor takes irlume's lines out of a wired override,
/// as it takes them out of a stack irlume edits in place. One nobody edited
/// comes out whole (the vendor copy is restored); one an administrator put
/// lines in keeps them and loses irlume's only.
#[test]
fn an_override_loses_irlumes_lines_when_its_include_stops_qualifying() {
    for edited in [false, true] {
        let (dir, svc) =
            wired_site_auth_override(&format!("ovr-noanchor-{edited}"), &face_and_keyring);
        if edited {
            let with_admin = read_file(svc.etc).replacen(
                "auth       include      site-auth\n",
                &format!("auth       include      site-auth\n{LOCAL_LINE}\n"),
                1,
            );
            assert_ne!(with_admin, read_file(svc.etc));
            std::fs::write(svc.etc, &with_admin).unwrap();
        }
        std::fs::write(dir.0.join("etc/pam.d/site-auth"), SITE_AUTH_GATE_FIRST).unwrap();
        let again = wire_service(&svc, true, true, &face_and_keyring).unwrap();
        assert!(
            again.message.contains("no anchor to wire"),
            "{again} (edited: {edited})"
        );
        if edited {
            assert_eq!(change_id(&again), "strip-in-place", "{again}");
            let after = read_file(svc.etc);
            assert!(!after.contains("pam_irlume.so"), "{after}");
            assert!(after.contains(LOCAL_LINE), "{after}");
        } else {
            assert_eq!(change_id(&again), "remove-override", "{again}");
            assert!(!exists(svc.etc), "the vendor copy serves the service again");
            assert!(exists(svc.vendor.unwrap()), "the vendor copy stays");
        }
    }
}

/// The same override after its vendor copy is gone: the file is the
/// service's only configuration, so the no-anchor enable strips irlume's
/// lines in place and keeps every other line, as a disable does. `--force`
/// rebuilds from the vendor when it can; with the anchor gone it takes the
/// lines out the same way, rather than keep them.
#[test]
fn a_vendor_gone_override_loses_irlumes_lines_when_its_include_stops_qualifying() {
    let (dir, svc) = wired_site_auth_override("ovr-noanchor-vendor-gone", &face_and_keyring);
    std::fs::remove_file(svc.vendor.unwrap()).unwrap();
    std::fs::write(dir.0.join("etc/pam.d/site-auth"), SITE_AUTH_GATE_FIRST).unwrap();
    let again = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&again), "strip-in-place", "{again}");
    assert!(again.message.contains("no anchor to wire"), "{again}");
    let after = read_file(svc.etc);
    assert!(!after.contains("pam_irlume.so"), "{after}");
    assert!(
        after.contains("auth       include      site-auth"),
        "{after}"
    );
}

/// A parser refusal must not preserve stale wiring after the included stack
/// loses its anchor. An unedited override can be removed whole; an edited one
/// keeps every other byte, including the unusual line.
#[test]
fn no_anchor_override_cleanup_handles_unreadable_and_continued_lines() {
    for flaw in [
        "auht optional pam_echo.so\n",
        "session optional pam_echo.so note \\\n    argument\n",
    ] {
        for edited in [false, true] {
            let (dir, svc) = wired_site_auth_override("ovr-noanchor-flaw", &face_and_keyring);
            let original = read_file(svc.etc);
            let flawed = if edited {
                format!("{original}{flaw}")
            } else {
                let vendor = format!("{SITE_AUTH_VENDOR}{flaw}");
                std::fs::write(svc.vendor.unwrap(), &vendor).unwrap();
                let body = format!(
                    "{}\n{flaw}",
                    original.lines().skip(2).collect::<Vec<_>>().join("\n")
                );
                overrides::render(svc.vendor.unwrap(), &vendor, &body)
            };
            std::fs::write(svc.etc, &flawed).unwrap();
            std::fs::write(dir.0.join("etc/pam.d/site-auth"), SITE_AUTH_GATE_FIRST).unwrap();
            let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
            if edited {
                assert_eq!(on.change, PlannedChange::StripInPlace, "{on}");
                assert_eq!(read_file(svc.etc), without_irlume_lines(&flawed));
            } else {
                assert_eq!(on.change, PlannedChange::RemoveOverride, "{on}");
                assert!(!exists(svc.etc));
            }
        }
    }
}

#[test]
fn a_greeter_keeps_face_wiring_when_an_unreadable_rule_may_be_its_anchor() {
    let (_dir, svc) = wired_site_auth_override("ovr-nul-password-anchor", &face_and_keyring);
    let before = read_file(svc.etc).replacen(
        "auth       include      site-auth\n",
        "auth required pam_unix.so\0ignored\n",
        1,
    );
    std::fs::write(svc.etc, &before).unwrap();
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(on.change, PlannedChange::KeepEditedOverride, "{on}");
    assert_eq!(read_file(svc.etc), before);
    assert!(before.contains("pam_irlume.so"));
}

#[test]
fn a_changed_vendor_with_a_new_anchor_rebuilds_the_unedited_override() {
    let (dir, svc) = wired_site_auth_override("ovr-new-vendor-anchor", &face_and_keyring);
    std::fs::write(dir.0.join("etc/pam.d/site-auth"), SITE_AUTH_GATE_FIRST).unwrap();
    let updated = SITE_AUTH_VENDOR.replacen(
        "auth       include      site-auth",
        "auth       required     pam_unix.so",
        1,
    );
    std::fs::write(svc.vendor.unwrap(), &updated).unwrap();
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(on.change, PlannedChange::MaterializeOverride, "{on}");
    let after = read_file(svc.etc);
    assert!(after.contains("pam_irlume.so"), "{after}");
    assert!(
        after.contains("auth       required     pam_unix.so"),
        "{after}"
    );
}

/// `--force` on an edited override whose include stopped qualifying: the
/// rebuild has no anchor to land either, so the lines an earlier release
/// wired come out as in the plain enable, and the administrator's lines are
/// kept.
#[test]
fn a_forced_enable_removes_irlumes_lines_when_the_include_stops_qualifying() {
    let (dir, svc) = wired_site_auth_override("ovr-noanchor-forced", &face_and_keyring);
    let with_admin = read_file(svc.etc).replacen(
        "auth       include      site-auth\n",
        &format!("auth       include      site-auth\n{LOCAL_LINE}\n"),
        1,
    );
    std::fs::write(svc.etc, &with_admin).unwrap();
    std::fs::write(dir.0.join("etc/pam.d/site-auth"), SITE_AUTH_GATE_FIRST).unwrap();
    let forced = wire_service_with(
        &svc,
        true,
        &WireOpts {
            apply: true,
            force: true,
            ..WireOpts::default()
        },
        &face_and_keyring,
    )
    .unwrap();
    assert_eq!(change_id(&forced), "strip-in-place", "{forced}");
    assert!(forced.message.contains("no anchor to wire"), "{forced}");
    let after = read_file(svc.etc);
    assert!(!after.contains("pam_irlume.so"), "{after}");
    assert!(after.contains(LOCAL_LINE), "{after}");
}

/// A remote-seat greeter whose edited override already holds exactly the
/// reseal-only lines irlume wants there: the enable keeps them (a kept,
/// unrefused override is a landed recipe), so `greeter_want` counts it wired
/// and the unwire-whole path never runs. The vendor copy moved on after the
/// wiring, so the file is kept rather than rebuilt, exactly the shape a
/// kept-and-correct override has.
#[test]
fn a_remote_seat_greeter_whose_edited_override_is_right_keeps_it() {
    let reseal_only = |c: &str| wire_greeter_impl(c, false, false, true);
    let (_dir, svc) = wired_site_auth_override("ovr-remote-right", &reseal_only);
    let with_admin = read_file(svc.etc).replacen(
        "auth       include      site-auth\n",
        &format!("auth       include      site-auth\n{LOCAL_LINE}\n"),
        1,
    );
    std::fs::write(svc.etc, &with_admin).unwrap();
    // The vendor copy the override was created from changed afterwards.
    std::fs::write(
        svc.vendor.unwrap(),
        format!("{SITE_AUTH_VENDOR}-session   optional     pam_kwallet5.so auto_start\n"),
    )
    .unwrap();
    let probe = wire_service(&svc, true, false, &reseal_only).unwrap();
    assert_eq!(probe.change, PlannedChange::KeepEditedOverride, "{probe}");
    assert!(!probe.unmet, "{probe}");
    assert!(greeter_want(&svc, true, true, &reseal_only));
    let again = wire_service(&svc, true, true, &reseal_only).unwrap();
    assert_eq!(read_file(svc.etc), with_admin, "{again}");
    assert_eq!(change_id(&again), "keep-edited-override", "{again}");
    assert!(!again.unmet, "{again}");
}

// ---- --adjust-jumps (#875) ---------------------------------------------------------

/// The fingerprint line of #875, as an administrator wrote it on a Fedora 44
/// ThinkPad whose plasmalogin had irlume's keyring lines only (an RGB camera),
/// right above the password substack.
const ISSUE_JUMP: &str = "auth [success=1 default=ignore] pam_fprintd.so max-tries=1 timeout=5   \
                          # fingerprint at the login screen (local)";

/// Fedora's password stack next to `svc`, which its `substack password-auth`
/// line names: `--adjust-jumps` counts a substack only when PAM loads its
/// file as one stack (`substack_loads`).
fn ship_stack(svc: &Svc, name: &str) {
    let dir = Path::new(svc.etc).parent().unwrap();
    std::fs::write(dir.join(name), "auth required pam_unix.so\n").unwrap();
}

/// The #875 file: an override irlume created from the Fedora 44 vendor copy
/// with its keyring lines, and the administrator's fingerprint line added.
fn issue_override(svc: &Svc, jump: &str) -> String {
    ship_stack(svc, "password-auth");
    wire_service(svc, true, true, &keyring_only).unwrap();
    let edited = with_line(&read_file(svc.etc), jump);
    std::fs::write(svc.etc, &edited).unwrap();
    edited
}

fn adjusting(apply: bool) -> WireOpts {
    WireOpts {
        apply,
        adjust_jumps: true,
        ..WireOpts::default()
    }
}

/// The part of `message` about `--adjust-jumps`, which names lines by their
/// numbers and never quotes one: a module's arguments can hold a secret, and
/// reconcile's messages reach the system journal. So neither the arguments
/// nor the comment of the #875 line are in it.
fn adjust_offer_of(message: &str) -> &str {
    let (_, offer) = message
        .split_once("\n    --adjust-jumps")
        .unwrap_or_else(|| panic!("no --adjust-jumps line: {message}"));
    for quoted in ["max-tries", "timeout=5", "at the login screen"] {
        assert!(!offer.contains(quoted), "{quoted}: {message}");
    }
    offer
}

/// How the `--adjust-jumps` lines name the change to `line` of `text`: by
/// its number in the file.
fn changed_line(text: &str, line: &str, change: &str) -> String {
    let number = text
        .lines()
        .position(|l| l == line)
        .unwrap_or_else(|| panic!("`{line}` is not in the file"))
        + 1;
    format!("line {number}: {change}")
}

/// Without `--adjust-jumps` the #875 file is kept and the run fails as
/// before (#860), and both the dry run and the apply name the line the flag
/// would change and the flag. The plan marks the surface kept and
/// adjustable. With the flag the preview shows the change, and the apply
/// makes it: irlume's face lines go in and `success=1` becomes `success=2`,
/// every other byte of the administrator's line as it was.
#[test]
fn the_issue_file_takes_face_login_with_adjust_jumps_only() {
    let dir = TestDir::new("ovr-adjust-issue");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let before = issue_override(&svc, ISSUE_JUMP);
    let raised = ISSUE_JUMP.replacen("success=1", "success=2", 1);
    for apply in [false, true] {
        let kept = wire_service(&svc, true, apply, &face_and_keyring).unwrap();
        assert_eq!(change_id(&kept), "keep-edited-override", "{kept}");
        assert!(kept.unmet && kept.adjustable, "{kept}");
        assert!(kept_unmet(ScopeOrigin::Command, &kept));
        let offer = adjust_offer_of(&kept.message);
        for named in [
            changed_line(&before, ISSUE_JUMP, "`success=1` becomes `success=2`"),
            "irlume login enable --adjust-jumps   (preview)".to_string(),
            "sudo irlume login enable --apply --adjust-jumps".to_string(),
        ] {
            assert!(offer.contains(&named), "{named}\n{kept}");
        }
        assert_eq!(read_file(svc.etc), before);
    }
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
    assert_eq!(planned.change, PlannedChange::KeepEditedOverride);
    assert!(planned.kept && planned.adjustable);
    // The same file under the keyring recipe it has is no refusal at all.
    let right = plan_surface(&svc, ROLE_LOGIN, &keyring_only, true, false);
    assert!(!right.kept && !right.adjustable);

    let preview = wire_service_with(&svc, true, &adjusting(false), &face_and_keyring).unwrap();
    assert_eq!(change_id(&preview), "rewire-override", "{preview}");
    assert!(!preview.unmet && !preview.adjustable, "{preview}");
    assert!(
        adjust_offer_of(&preview.message).contains(&changed_line(
            &before,
            ISSUE_JUMP,
            "`success=1` becomes `success=2`"
        )),
        "{preview}"
    );
    assert_eq!(read_file(svc.etc), before, "a preview writes nothing");
    let on = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    assert_eq!(on.message, preview.message);
    let after = read_file(svc.etc);
    // The header lines are comments the recipe passes over.
    let (wired, _) = face_and_keyring(&unwire_lines(&before).0);
    assert_eq!(
        after,
        scope_attempt_markers(&wired, service_name(svc.etc)).replacen(ISSUE_JUMP, &raised, 1)
    );
    assert_eq!(
        lands_after(&after, "pam_fprintd.so", 2),
        PERMIT_LANDING,
        "the fingerprint's success lands on irlume's permit line"
    );
    // irlume's keyring and reseal lines run after it, as they did.
    let lines: Vec<&str> = after.lines().collect();
    let at = lines.iter().position(|l| *l == PERMIT_LANDING).unwrap();
    assert_eq!(&lines[at + 1..at + 3], &[KEYRING_UNSEAL, RESEAL_AUTH]);
    // From then on an enable without the flag finds the file right.
    let again = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert!(!again.unmet, "{again}");
    assert!(!again.message.contains("--adjust-jumps"), "{again}");
    assert_eq!(read_file(svc.etc), after);
}

/// `enable --adjust-jumps` then `disable --adjust-jumps` gives the
/// administrator's jump back its value, and the file is the one before the
/// enable without irlume's lines, byte for byte: for the issue's line with
/// `default=ignore` and `default=die`, and for a failure jump, which lands
/// on the same line as before rather than on the permit landing. A disable
/// without the flag keeps inactive lines in irlume's places, as it did, and
/// names the flag, and the disable plan marks the surface adjustable.
/// Enabling again from the file without irlume's lines raises the
/// fingerprint's success the same way; the failure jump, which there lands
/// on the gnome-keyring line, skips irlume's keyring lines too and still
/// lands on it.
#[test]
fn adjust_jumps_round_trip_returns_the_administrators_jump() {
    let fail_jump =
        ISSUE_JUMP.replacen("[success=1 default=ignore]", "[success=done default=1]", 1);
    for (jump, raised, again, lowered) in [
        (
            ISSUE_JUMP.to_string(),
            ISSUE_JUMP.replacen("success=1", "success=2", 1),
            None,
            "`success=2` becomes `success=1`",
        ),
        (
            ISSUE_JUMP.replacen("default=ignore", "default=die", 1),
            ISSUE_JUMP.replacen("[success=1 default=ignore]", "[success=2 default=die]", 1),
            None,
            "`success=2` becomes `success=1`",
        ),
        (
            fail_jump.clone(),
            fail_jump.replacen("default=1", "default=3", 1),
            Some(fail_jump.replacen("default=1", "default=5", 1)),
            "`default=3` becomes `default=1`",
        ),
    ] {
        let dir = TestDir::new("ovr-adjust-round-trip");
        let svc = plasmalogin(&dir.0, &fedora_with_oo7());
        let before = issue_override(&svc, &jump);
        wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
        let wired = read_file(svc.etc);
        assert!(wired.contains(&raised), "{wired}");

        let held = wire_service(&svc, false, false, &face_and_keyring).unwrap();
        assert_eq!(change_id(&held), "strip-in-place", "{held}");
        assert!(held.message.contains("inactive"), "{held}");
        assert!(held.adjustable, "{held}");
        let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false);
        assert_eq!(planned.change, PlannedChange::StripInPlace);
        assert!(!planned.kept && planned.adjustable);
        assert!(
            held.message
                .contains("sudo irlume login disable --apply --adjust-jumps"),
            "{held}"
        );
        assert!(
            adjust_offer_of(&held.message).contains(&changed_line(&wired, &raised, lowered)),
            "{held}"
        );

        let off = wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
        assert_eq!(change_id(&off), "strip-in-place", "{off}");
        assert!(!off.adjustable, "{off}");
        let after = read_file(svc.etc);
        assert_eq!(after, unwire_lines(&before).0, "{jump}: {off}");
        assert!(after.contains(&jump), "{after}");
        assert!(!after.lines().any(is_irlume_line), "{after}");
        // With irlume's lines gone the disable plan has nothing left to do.
        let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false);
        assert!(!planned.adjustable);

        // Enabling again, now from a file with none of irlume's lines, puts
        // them next to the password substack and adjusts the jump again.
        let on = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
        assert!(!on.unmet, "{on}");
        let expected = match &again {
            Some(line) => wired.replacen(&raised, line, 1),
            None => wired.clone(),
        };
        assert_eq!(read_file(svc.etc), expected, "{jump}: {on}");
        if again.is_some() {
            assert_eq!(
                lands_after(&expected, "pam_fprintd.so", 5),
                "-auth        optional      pam_gnome_keyring.so"
            );
        }
    }
}

/// What `--adjust-jumps` cannot show keeps its landing is refused with the
/// flag too, and the file is kept: a control not in brackets, a jump past
/// the end of the stack, and a file with a continued line. None of them is
/// offered, and the plan does not mark them adjustable.
#[test]
fn adjust_jumps_keeps_what_it_cannot_prove() {
    let continued = ISSUE_JUMP.replacen("# fingerprint", "\\\n# fingerprint", 1);
    for (label, jump) in [
        (
            "not in brackets",
            "auth       success=1   pam_fprintd.so".to_string(),
        ),
        (
            "past the end",
            "auth       [success=12 default=ignore]   pam_fprintd.so".to_string(),
        ),
        ("continued", continued),
    ] {
        let dir = TestDir::new("ovr-adjust-refused");
        let svc = plasmalogin(&dir.0, &fedora_with_oo7());
        let before = issue_override(&svc, &jump);
        let plain = wire_service(&svc, true, false, &face_and_keyring).unwrap();
        assert!(plain.unmet && !plain.adjustable, "{label}: {plain}");
        assert!(
            !plain.message.contains("--adjust-jumps"),
            "{label}: {plain}"
        );
        let with = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
        assert_eq!(change_id(&with), "keep-edited-override", "{label}: {with}");
        assert!(with.unmet && !with.adjustable, "{label}: {with}");
        if label != "continued" {
            assert!(
                with.message.contains("--adjust-jumps cannot keep"),
                "{label}: {with}"
            );
        }
        assert_eq!(read_file(svc.etc), before, "{label}");
        let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
        assert!(planned.kept && !planned.adjustable, "{label}");
    }
}

/// The machine API never changes an administrator's jump: a surface the
/// plan marks adjustable is kept by `login apply` and fails it, as any kept
/// surface does.
#[test]
fn a_machine_apply_keeps_an_adjustable_surface() {
    let dir = TestDir::new("ovr-adjust-machine");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let before = issue_override(&svc, ISSUE_JUMP);
    let planned = [plan_surface(
        &svc,
        ROLE_LOGIN,
        &face_and_keyring,
        true,
        false,
    )];
    assert!(planned[0].kept && planned[0].adjustable);
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &planned);
    assert!(applied.kept, "{:?}", applied.error);
    assert!(applied.error.is_some());
    assert_eq!(read_file(svc.etc), before, "nothing written");
}

/// A file with a line irlume does not read as PAM does, here inside the
/// range of the administrator's jump: a type PAM does not know, a type led
/// by a no-break space, a carriage return (on a line of its own, after
/// blanks, or at the end of the jump's line) and a `substack` that names no
/// stack. Every enable leaves such a file as it is, and so does every
/// disable while a jump could count irlume's lines, with or without the
/// flag: each names the line by its number, none offers the flag, and the
/// plan does not mark the surface adjustable. The same in a file with none
/// of irlume's lines.
#[test]
fn adjust_jumps_changes_nothing_in_a_file_irlume_does_not_read_as_pam_does() {
    let gate = "auth       [success=1 default=ignore]   pam_succeed_if.so user ingroup fpusers";
    let fail = "auth       [success=done default=1]   pam_fprintd.so";
    for tail in [
        "\nauht       optional     pam_foo.so",
        "\n\u{a0}session    optional     pam_foo.so",
        "\n\r",
        "\n   \r",
        "\n\t\r",
        "\r",
        "\nauth        substack",
    ] {
        for (jump, raised) in [
            (gate, gate.replacen("success=1", "success=3", 1)),
            (fail, fail.replacen("default=1", "default=3", 1)),
        ] {
            kept_by_every_run(&format!("{jump}{tail}"), &format!("{raised}{tail}"));
        }
    }
    // A file with none of irlume's lines, a gate over a carriage return and
    // the password substack.
    let dir = TestDir::new("ovr-adjust-cr-bare");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let with = issue_override(&svc, &format!("{gate}\n\r"));
    let bare: String = with
        .split_inclusive('\n')
        .filter(|l| !is_irlume_line(l.trim_end_matches(['\r', '\n'])))
        .collect();
    assert!(bare.contains("\n\r\n"), "{bare:?}");
    std::fs::write(svc.etc, &bare).unwrap();
    let plain = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert!(plain.unmet && !plain.adjustable, "{plain}");
    let on = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    assert!(on.unmet && !on.adjustable, "{on}");
    assert!(on.message.contains("carriage return"), "{on}");
    assert!(!on.message.contains("--adjust-jumps"), "{on}");
    assert_eq!(read_file(svc.etc), bare);
}

/// With `lines` in the #875 file, and with `raised` in the stack a raise
/// would have written: every enable and every disable, with or without
/// `--adjust-jumps`, keeps the file as it is and names the line irlume does
/// not read as PAM does, and none offers the flag.
fn kept_by_every_run(lines: &str, raised: &str) {
    // Tests run in parallel in one process: a root of its own for each call.
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let label = format!("{lines:?}");
    let plain = || WireOpts {
        apply: true,
        ..WireOpts::default()
    };
    let dir = TestDir::new(&format!("ovr-adjust-unread-{n}"));
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let before = issue_override(&svc, lines);
    for opts in [plain(), adjusting(true)] {
        let on = wire_service_with(&svc, true, &opts, &face_and_keyring).unwrap();
        assert_eq!(change_id(&on), "keep-edited-override", "{label}: {on}");
        assert!(on.unmet && !on.adjustable, "{label}: {on}");
        assert!(
            on.message.contains("irlume does not read line "),
            "{label}: {on}"
        );
        assert!(!on.message.contains("--adjust-jumps"), "{label}: {on}");
        assert_eq!(read_file(svc.etc), before, "{label}");
    }
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
    assert!(planned.kept && !planned.adjustable, "{label}");

    let dir = TestDir::new(&format!("ovr-adjust-unread-off-{n}"));
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    ship_stack(&svc, "password-auth");
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let wired = with_line(&read_file(svc.etc), raised);
    std::fs::write(svc.etc, &wired).unwrap();
    for opts in [plain(), adjusting(true)] {
        let off = wire_service_with(&svc, false, &opts, &face_and_keyring).unwrap();
        assert_eq!(change_id(&off), "keep-edited-override", "{label}: {off}");
        assert!(off.unmet && !off.adjustable, "{label}: {off}");
        assert!(
            off.message.contains("irlume does not read line "),
            "{label}: {off}"
        );
        assert!(!off.message.contains("--adjust-jumps"), "{label}: {off}");
        assert_eq!(read_file(svc.etc), wired, "{label}");
    }
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false);
    assert!(!planned.adjustable, "{label}");
}

/// Messages about a numeric jump irlume's lines would move name each line
/// by its number, and irlume's lines by what they are, never by their text:
/// a module's arguments can hold a secret, and reconcile's messages reach
/// the system journal (#933). Here the jump's line carries such an argument,
/// through a materialization's warning, an enable's refusal as a person runs
/// it and as reconcile logs it, the `--adjust-jumps` offer and preview, and
/// a disable that keeps inactive lines.
#[test]
fn no_jump_message_quotes_a_line() {
    const SECRET: &str = "kept-out-of-logs";
    let jump = format!("auth [success=1 default=ignore] pam_fprintd.so token={SECRET}");
    let substack = "auth        substack      password-auth\n";
    // A vendor copy with the jump right above its password substack:
    // making the override moves it, with a warning.
    let dir = TestDir::new("ovr-no-quote-made");
    let vendor = UPSTREAM_FEDORA.replacen(substack, &format!("{jump}\n{substack}"), 1);
    let svc = plasmalogin(&dir.0, &vendor);
    ship_stack(&svc, "password-auth");
    let made = wire_service(&svc, true, false, &face_and_keyring).unwrap();
    let number = vendor.lines().position(|l| l == jump).unwrap() + 1;
    // Onto the substack below it, past irlume's face line.
    let vendor_path = svc.vendor.unwrap();
    assert!(
        made.message.contains(&format!(
            "⚠ the jump on line {number} of {vendor_path} now lands on line {} of {vendor_path}",
            number + 1
        )),
        "{made}"
    );
    assert!(!made.message.contains(SECRET), "{made}");

    // The #875 file with that jump: the enable is refused.
    let dir = TestDir::new("ovr-no-quote-enable");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let before = issue_override(&svc, &jump);
    let at = before.lines().position(|l| l == jump).unwrap() + 1;
    let person = wire_service(&svc, true, false, &face_and_keyring).unwrap();
    assert!(
        person.message.contains(&format!(
            "the jump on line {at} would then land on line {}",
            at + 1
        )),
        "{person}"
    );
    let reconcile = WireOpts {
        apply: true,
        enabling: true,
        ..WireOpts::default()
    };
    let reconciled = wire_service_with(&svc, true, &reconcile, &face_and_keyring).unwrap();
    let logged = outcome_lines(&reconciled, ScopeOrigin::Marker).join("\n");
    assert!(
        logged.contains(&format!("the jump on line {at}")),
        "{logged}"
    );
    let preview = wire_service_with(&svc, true, &adjusting(false), &face_and_keyring).unwrap();
    for message in [&person.message, &logged, &preview.message] {
        assert!(!message.contains(SECRET), "{message}");
    }
    assert_eq!(read_file(svc.etc), before);

    // With irlume's face lines in, a disable without the flag keeps
    // inactive lines and says why.
    wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    let wired = read_file(svc.etc);
    let held = wire_service(&svc, false, false, &face_and_keyring).unwrap();
    assert!(held.message.contains("inactive"), "{held}");
    let raised = jump.replacen("success=1", "success=2", 1);
    let at = wired.lines().position(|l| l == raised).unwrap() + 1;
    assert!(
        held.message
            .contains(&format!("without them the jump on line {at} would land on")),
        "{held}"
    );
    let logged = outcome_lines(&held, ScopeOrigin::Marker).join("\n");
    for message in [&held.message, &logged] {
        assert!(!message.contains(SECRET), "{message}");
    }
}

/// Auth lines PAM installs as modules that always fail: a type with no
/// control, or with no module. No recipe wires a file with one, so an enable
/// inside the range of the administrator's jump, with the flag or without
/// it, finds no anchor: irlume's lines come out of the file (#932), the
/// jump lowered past them with the flag, the administrator's lines kept. A
/// session line with no control is in no auth chain: there the plain enable
/// offers the flag, `enable --adjust-jumps` raises the jump over irlume's
/// lines, and `disable --adjust-jumps` gives the file back.
#[test]
fn adjust_jumps_and_a_line_with_a_type_and_no_control() {
    let gate = "auth       [success=1 default=ignore]   pam_succeed_if.so user ingroup fpusers";
    let fail = "auth       [success=done default=1]   pam_fprintd.so";
    let plain = || WireOpts {
        apply: true,
        ..WireOpts::default()
    };
    for odd in FAILING_AUTH_LINES {
        for jump in [gate, fail] {
            let label = format!("{jump} / {odd:?}");
            let dir = TestDir::new("ovr-adjust-failing-line");
            let svc = plasmalogin(&dir.0, &fedora_with_oo7());
            let before = issue_override(&svc, &format!("{jump}\n{odd}"));
            assert!(before.contains("pam_irlume.so"), "{label}: {before}");
            for opts in [plain(), adjusting(true)] {
                let on = wire_service_with(&svc, true, &opts, &face_and_keyring).unwrap();
                assert!(on.message.contains("no anchor to wire"), "{label}: {on}");
                assert!(!on.unmet, "{label}: {on}");
                let after = read_file(svc.etc);
                assert!(!after.contains("pam_irlume.so"), "{label}: {after}");
                assert!(after.contains(odd), "{label}: {after}");
                let module = jump.rsplit("   ").next().unwrap_or(jump);
                assert!(after.contains(module), "{label}: {after}");
                assert_ne!(after, before, "{label}");
                // the next enable has nothing of irlume's to take out
                let again = wire_service_with(&svc, true, &opts, &face_and_keyring).unwrap();
                assert_eq!(change_id(&again), "no-anchor", "{label}: {again}");
                assert_eq!(read_file(svc.etc), after, "{label}");
            }
        }
    }
    for (jump, raised, module) in [
        (
            gate,
            gate.replacen("success=1", "success=3", 1),
            "pam_succeed_if.so",
        ),
        (
            fail,
            fail.replacen("default=1", "default=3", 1),
            "pam_fprintd.so",
        ),
    ] {
        let dir = TestDir::new("ovr-adjust-session-no-control");
        let svc = plasmalogin(&dir.0, &fedora_with_oo7());
        let before = issue_override(&svc, &format!("{jump}\nsession"));
        let plain = wire_service(&svc, true, false, &face_and_keyring).unwrap();
        assert!(plain.unmet && plain.adjustable, "{jump}: {plain}");
        let on = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
        assert!(!on.unmet, "{jump}: {on}");
        let after = read_file(svc.etc);
        assert!(after.contains(&raised), "{after}");
        assert_eq!(lands_after(&after, module, 3), KEYRING_UNSEAL);
        wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
        assert_eq!(read_file(svc.etc), unwire_lines(&before).0, "{jump}");
    }
}

/// The auth lines PAM installs as modules that always fail, which no recipe
/// wires around: a type with no control, or with no module.
const FAILING_AUTH_LINES: [&str; 4] = [
    "auth",
    "-auth",
    "auth       required",
    "auth       [default=ignore]",
];

/// A disable counts an auth line PAM installs as a module that always fails
/// as PAM does. No enable wires around one, but an administrator can add one
/// to a file irlume's lines are already in, inside the range of a jump that
/// counts them: the plain disable keeps inactive lines and offers the flag,
/// and `disable --adjust-jumps` takes irlume's lines out and lowers the jump
/// past that line, so it still lands on the password substack.
#[test]
fn disable_adjust_jumps_counts_an_auth_line_that_always_fails() {
    let gate = "auth       [success=1 default=ignore]   pam_succeed_if.so user ingroup fpusers";
    let fail = "auth       [success=done default=1]   pam_fprintd.so";
    let substack = "auth        substack      password-auth";
    for odd in FAILING_AUTH_LINES {
        for (jump, raised, module) in [
            (
                gate,
                gate.replacen("success=1", "success=2", 1),
                "pam_succeed_if.so",
            ),
            (
                fail,
                fail.replacen("default=1", "default=2", 1),
                "pam_fprintd.so",
            ),
        ] {
            let label = format!("{jump} / {odd:?}");
            let dir = TestDir::new("ovr-adjust-failing-line-off");
            let svc = plasmalogin(&dir.0, &fedora_with_oo7());
            ship_stack(&svc, "password-auth");
            wire_service(&svc, true, true, &face_and_keyring).unwrap();
            let wired = with_line(&read_file(svc.etc), &format!("{raised}\n{odd}"));
            std::fs::write(svc.etc, &wired).unwrap();
            assert_eq!(lands_after(&wired, module, 2), substack, "{label}");
            let held = wire_service(&svc, false, false, &face_and_keyring).unwrap();
            assert_eq!(change_id(&held), "strip-in-place", "{label}: {held}");
            assert!(held.adjustable, "{label}: {held}");
            assert!(
                held.message
                    .contains("sudo irlume login disable --apply --adjust-jumps"),
                "{label}: {held}"
            );
            assert_eq!(
                read_file(svc.etc),
                wired,
                "{label}: a preview writes nothing"
            );
            let off = wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
            assert_eq!(change_id(&off), "strip-in-place", "{label}: {off}");
            let after = read_file(svc.etc);
            assert_eq!(
                after,
                unwire_lines(&wired).0.replacen(&raised, jump, 1),
                "{label}"
            );
            assert_eq!(lands_after(&after, module, 1), substack, "{label}");
        }
    }
}

/// An enable takes irlume's lines out of a surface its configuration no
/// longer wants them in (face login turned off, say) the way a disable does,
/// and there offers the command the person ran: `login enable
/// --adjust-jumps`, which acts on that surface, never `login disable`, which
/// would unwire every other surface too. The plan marks the surface
/// adjustable and not kept, as an enable plan does for a surface it unwires,
/// and the enable with the flag removes irlume's lines and lowers the jump.
#[test]
fn an_enable_that_unwires_a_surface_offers_the_enable_with_the_flag() {
    let dir = TestDir::new("ovr-adjust-enable-unwire");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let before = issue_override(&svc, ISSUE_JUMP);
    wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    let wired = read_file(svc.etc);
    let enabling = |apply: bool, adjust_jumps: bool| WireOpts {
        apply,
        adjust_jumps,
        enabling: true,
        ..WireOpts::default()
    };
    let held = wire_service_with(&svc, false, &enabling(false, false), &face_and_keyring).unwrap();
    assert_eq!(change_id(&held), "strip-in-place", "{held}");
    assert!(held.adjustable && !held.unmet, "{held}");
    for named in [
        "irlume login enable --adjust-jumps   (preview)",
        "sudo irlume login enable --apply --adjust-jumps",
    ] {
        assert!(held.message.contains(named), "{named}\n{held}");
    }
    assert!(!held.message.contains("disable --adjust-jumps"), "{held}");
    assert!(
        !held.message.contains("disable --apply --adjust-jumps"),
        "{held}"
    );
    assert_eq!(read_file(svc.etc), wired, "a preview writes nothing");
    // What an enable plan computes for a surface it no longer wants wired.
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false);
    assert_eq!(planned.change, PlannedChange::StripInPlace);
    assert!(!planned.kept && planned.adjustable);
    let off = wire_service_with(&svc, false, &enabling(true, true), &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{off}");
    assert!(!off.adjustable, "{off}");
    assert_eq!(read_file(svc.etc), unwire_lines(&before).0);
}

/// The applied enable names the administrator's line it changed, and so no
/// longer says it kept every line irlume did not write: it kept the other
/// ones.
#[test]
fn the_applied_enable_says_it_kept_the_other_lines() {
    let dir = TestDir::new("ovr-adjust-applied-message");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    issue_override(&svc, ISSUE_JUMP);
    let on = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    assert_eq!(change_id(&on), "rewire-override", "{on}");
    assert!(
        on.message
            .contains("updated irlume's lines and kept the other lines irlume did not write"),
        "{on}"
    );
    assert!(
        on.message.contains("--adjust-jumps changed this line"),
        "{on}"
    );
    assert!(!on.message.contains("{other}"), "{on}");
    // Without an adjusted line, every line irlume did not write is kept.
    let dir = TestDir::new("ovr-adjust-applied-plain");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    issue_override(&svc, LOCAL_LINE);
    let on = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert!(
        on.message
            .contains("updated irlume's lines and kept the lines irlume did not write"),
        "{on}"
    );
    assert!(!on.message.contains("{other}"), "{on}");
}

/// What `refused_both_ways` checks, for one line next to the administrator's
/// jump that `--adjust-jumps` cannot count as PAM does (a `substack` whose
/// file PAM cannot load).
struct Odd<'a> {
    /// The administrator's jump and the line, as they go into the file.
    lines: &'a str,
    /// The jump as a raise would have written it, and the line.
    raised: &'a str,
    /// Part of the reason the flag gives.
    why: &'a str,
}

/// With `odd.lines` in the #875 file, the broken shared stack now makes the
/// plain enable remove irlume's active lines while keeping the administrator's
/// jump. Neither the plan nor an enable with the flag offers an adjustment.
/// With `odd.raised` in the stack a raise would have written, the plain
/// disable does not offer the flag either, and the disable with the flag
/// keeps inactive lines, as without it, and says why. `setup` prepares each
/// temporary root.
fn refused_both_ways(odd: &Odd<'_>, setup: &dyn Fn(&Svc)) {
    // Tests run in parallel in one process: a root of its own for each call.
    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let label = format!("{:?}", odd.lines);
    let dir = TestDir::new(&format!("ovr-adjust-odd-{n}"));
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    setup(&svc);
    let before = issue_override(&svc, odd.lines);
    let plain = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&plain), "strip-in-place", "{label}: {plain}");
    assert!(!plain.adjustable, "{label}: {plain}");
    assert!(
        !plain.message.contains("--apply --adjust-jumps"),
        "{label}: {plain}"
    );
    let cleaned = read_file(svc.etc);
    assert_ne!(cleaned, before, "{label}: unreadable stack is unwired");
    assert!(!content_has_module(&cleaned), "{label}: {cleaned}");
    assert!(cleaned.contains(odd.lines), "{label}: {cleaned}");
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
    assert_eq!(planned.change, PlannedChange::NoAnchor, "{label}");
    assert!(!planned.adjustable, "{label}");
    let with = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    assert_eq!(change_id(&with), "no-anchor", "{label}: {with}");
    assert!(!with.adjustable, "{label}: {with}");
    assert!(!content_has_module(&read_file(svc.etc)), "{label}: {with}");
    assert_eq!(read_file(svc.etc), cleaned, "{label}");

    let dir = TestDir::new(&format!("ovr-adjust-odd-off-{n}"));
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    setup(&svc);
    ship_stack(&svc, "password-auth");
    wire_service(&svc, true, true, &face_and_keyring).unwrap();
    let wired = with_line(&read_file(svc.etc), odd.raised);
    std::fs::write(svc.etc, &wired).unwrap();
    let plain = wire_service(&svc, false, false, &face_and_keyring).unwrap();
    assert_eq!(change_id(&plain), "strip-in-place", "{label}: {plain}");
    assert!(!plain.adjustable, "{label}: {plain}");
    assert!(
        !plain.message.contains("--adjust-jumps"),
        "{label}: {plain}"
    );
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, false, false);
    assert!(!planned.kept && !planned.adjustable, "{label}");
    let off = wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
    assert_eq!(change_id(&off), "strip-in-place", "{label}: {off}");
    for named in ["inactive", "--adjust-jumps cannot keep", odd.why] {
        assert!(off.message.contains(named), "{label}: {named}\n{off}");
    }
    let after = read_file(svc.etc);
    let raised_jump = odd.raised.lines().next().unwrap().trim_end_matches('\r');
    assert!(
        after.contains(raised_jump),
        "{label}: the jump keeps its value"
    );
    assert!(after.contains(INERT_TAG), "{label}: {after}");
}

/// A `substack` whose file PAM cannot load is two modules to PAM: the
/// substack, then one that always fails. irlume counts one line. A gate's
/// success or a failed fingerprint over it and the password substack,
/// raised by irlume's count, would land a line further in PAM, on irlume's
/// permit landing. The enable unwires the face lines and keeps the
/// administrator's jump, whether the file is missing or the name is a
/// directory in `/etc/pam.d` over a file in `/usr/lib/pam.d` (PAM opens the
/// first). A substack whose file PAM loads is adjusted like any line, in
/// `/etc/pam.d` or `/usr/lib/pam.d`, and the
/// disable with the flag gives the file back. One that names no stack is a
/// line irlume does not read as PAM does
/// (`adjust_jumps_changes_nothing_in_a_file_irlume_does_not_read_as_pam_does`).
#[test]
fn adjust_jumps_refuses_a_substack_pam_cannot_open() {
    let gate = "auth       [success=2 default=ignore]   pam_succeed_if.so user ingroup fpusers";
    let fail = "auth       [success=done default=2]   pam_fprintd.so";
    let shadowed = |svc: &Svc| {
        let etc = Path::new(svc.etc).parent().unwrap();
        std::fs::create_dir(etc.join("fingerprint-dir")).unwrap();
        let usr = Path::new(svc.vendor.unwrap()).parent().unwrap();
        std::fs::write(usr.join("fingerprint-dir"), "auth required pam_unix.so\n").unwrap();
    };
    for (jump, raised) in [
        (gate, gate.replacen("success=2", "success=4", 1)),
        (fail, fail.replacen("default=2", "default=4", 1)),
    ] {
        for (odd, setup) in [
            (
                "auth        substack      fingerprint-missing",
                &(|_: &Svc| {}) as &dyn Fn(&Svc),
            ),
            ("auth        substack      fingerprint-dir", &shadowed),
        ] {
            refused_both_ways(
                &Odd {
                    lines: &format!("{jump}\n{odd}"),
                    raised: &format!("{raised}\n{odd}"),
                    why: "two modules",
                },
                setup,
            );
        }
        for in_etc in [true, false] {
            let dir = TestDir::new("ovr-adjust-substack-found");
            let svc = plasmalogin(&dir.0, &fedora_with_oo7());
            if in_etc {
                ship_stack(&svc, "fingerprint-auth");
            } else {
                let usr = Path::new(svc.vendor.unwrap()).parent().unwrap();
                std::fs::write(usr.join("fingerprint-auth"), "auth required pam_unix.so\n")
                    .unwrap();
            }
            let known = "auth        substack      fingerprint-auth";
            let before = issue_override(&svc, &format!("{jump}\n{known}"));
            let on = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
            assert!(!on.unmet, "{jump}: {on}");
            let wired = read_file(svc.etc);
            assert!(wired.contains(&raised), "{wired}");
            wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
            assert_eq!(read_file(svc.etc), unwire_lines(&before).0, "{jump}");
        }
    }
}

/// `--adjust-jumps` counts a `substack` as one module only where libpam
/// loads its file as one stack, which `substack_loads` reads through the
/// reader the recipe uses for the file ([`stack_reader`]): in `/etc/pam.d`,
/// then `/usr/lib/pam.d`, the first that exists (a dangling link does not),
/// here under a temporary root. A directory, a name with a `/` in it, a
/// missing file and a file with a line irlume does not read as PAM does
/// (one with a module path libpam takes no name from makes it add a module
/// that always fails after the substack) read as not loaded, and a service
/// path that is not under `etc/pam.d` looks next to itself only.
#[test]
fn a_substack_file_is_looked_up_as_pam_looks_it_up() {
    let dir = TestDir::new("stack-opens");
    let svc = plasmalogin(&dir.0, UPSTREAM_FEDORA);
    let etc = Path::new(svc.etc).parent().unwrap();
    let usr = Path::new(svc.vendor.unwrap()).parent().unwrap();
    let stack = "auth required pam_unix.so\n";
    std::fs::write(etc.join("in-etc"), stack).unwrap();
    std::fs::write(usr.join("in-usr"), stack).unwrap();
    std::fs::create_dir(etc.join("shadowed")).unwrap();
    std::fs::write(usr.join("shadowed"), stack).unwrap();
    std::os::unix::fs::symlink(etc.join("nowhere"), etc.join("dangling")).unwrap();
    std::fs::write(usr.join("dangling"), stack).unwrap();
    std::fs::write(
        etc.join("no-name"),
        "auth required pam_unix.so\nauth required .so\n",
    )
    .unwrap();
    std::fs::write(etc.join("typo"), "auht required pam_unix.so\n").unwrap();
    std::fs::write(
        etc.join("continued"),
        "auth required pam_unix.so \\\n  nullok\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.0.join("opt/pam")).unwrap();
    std::fs::write(dir.0.join("opt/pam/stack"), stack).unwrap();
    let reader = stack_reader(svc.etc);
    for (name, loads) in [
        ("in-etc", true),
        ("in-usr", true),
        ("dangling", true),
        ("shadowed", false),
        ("missing", false),
        ("no-name", false),
        ("typo", false),
        ("continued", false),
        ("/opt/pam/stack", false),
        ("/opt/pam/missing", false),
        ("/opt/pam", false),
        ("", false),
    ] {
        assert_eq!(substack_loads(&reader, name), loads, "{name:?}");
    }
    let elsewhere = leak_path(&dir.0.join("srv/plasmalogin"));
    assert!(!substack_loads(&stack_reader(elsewhere), "in-etc"));
}

/// After a disable without the flag, which leaves inactive lines in irlume's
/// places, an enable that would move the #875 jump cannot adjust it: the
/// inactive lines change as well, and the adjustment counts only lines
/// irlume adds. Both the plain enable and the enable with the flag keep the
/// file and name the two commands that get there, and the plan does not
/// mark the surface adjustable. The disable with the flag takes the
/// inactive lines out, and the enable with the flag then lands the
/// fingerprint's success on irlume's permit landing, as from the issue's
/// file. Where the disable with the flag would keep the inactive lines as
/// well, here for a jump that crosses an include, the enable says so
/// instead of naming the commands.
#[test]
fn an_enable_over_inactive_lines_names_the_disable_with_the_flag() {
    let dir = TestDir::new("ovr-adjust-after-plain-disable-include");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let across = "auth       [success=12 default=ignore]   pam_fprintd.so";
    issue_override(&svc, across);
    wire_service(&svc, false, true, &face_and_keyring).unwrap();
    let inert = read_file(svc.etc);
    assert!(inert.contains(INERT_TAG), "{inert}");
    let kept = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    assert!(kept.unmet && !kept.adjustable, "{kept}");
    for named in [
        "irlume's lines already in the file",
        "`irlume login disable --adjust-jumps` cannot take them out either",
        "include",
    ] {
        assert!(kept.message.contains(named), "{named}\n{kept}");
    }
    assert!(
        !kept
            .message
            .contains("sudo irlume login disable --apply --adjust-jumps"),
        "{kept}"
    );
    let off = wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
    assert!(off.message.contains("--adjust-jumps cannot keep"), "{off}");
    assert_eq!(read_file(svc.etc), inert, "the disable keeps them too");

    let dir = TestDir::new("ovr-adjust-after-plain-disable");
    let svc = plasmalogin(&dir.0, &fedora_with_oo7());
    let before = issue_override(&svc, ISSUE_JUMP);
    let held = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert!(held.adjustable, "{held}");
    let inert = read_file(svc.etc);
    assert!(inert.contains(INERT_TAG), "{inert}");
    for adjust_jumps in [false, true] {
        let opts = WireOpts {
            apply: true,
            adjust_jumps,
            ..WireOpts::default()
        };
        let kept = wire_service_with(&svc, true, &opts, &face_and_keyring).unwrap();
        assert_eq!(change_id(&kept), "keep-edited-override", "{kept}");
        assert!(kept.unmet && !kept.adjustable, "{kept}");
        for named in [
            "irlume's lines already in the file",
            "sudo irlume login disable --apply --adjust-jumps",
            "sudo irlume login enable --apply --adjust-jumps",
        ] {
            assert!(kept.message.contains(named), "{named}\n{kept}");
        }
        assert_eq!(read_file(svc.etc), inert);
    }
    let planned = plan_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false);
    assert!(planned.kept && !planned.adjustable);

    wire_service_with(&svc, false, &adjusting(true), &face_and_keyring).unwrap();
    assert_eq!(read_file(svc.etc), unwire_lines(&before).0);
    let on = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    assert!(!on.unmet, "{on}");
    let after = read_file(svc.etc);
    let raised = ISSUE_JUMP.replacen("success=1", "success=2", 1);
    assert!(after.contains(&raised), "{after}");
    assert_eq!(lands_after(&after, "pam_fprintd.so", 2), PERMIT_LANDING);
}

/// A numeric jump in a stack an `include` of the file names that lands past
/// that stack counts the lines after the include, irlume's among them
/// (#934). An override made from a vendor file with such an include above
/// irlume's lines is created with a warning naming the include's line; an
/// enable of the edited file is refused, and `--adjust-jumps` cannot help,
/// for the jump is not in this file; a disable turns irlume's lines into
/// inactive ones so the count stays. An include whose stack's jumps land
/// inside it, and one below irlume's lines of the phase it feeds, hold
/// nothing. Unreadable included stacks are tracked separately by #935.
#[test]
fn a_jump_in_an_included_stack_holds_an_override_write_that_moves_it() {
    let leaves = "auth [success=3 default=die] pam_foo.so\n";
    let stays = "auth [success=1 default=die] pam_foo.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n";
    let include_of = |stack: &str| format!("auth       include       {stack}");
    // The TestDir must outlive the service: dropping it removes the tree.
    let setup = |name: &str, stack: Option<&str>, vendor: &str| -> (TestDir, Svc) {
        let dir = TestDir::new(&format!("ovr-included-jump-{name}"));
        let svc = plasmalogin(&dir.0, vendor);
        let pam_d = Path::new(svc.etc).parent().unwrap();
        if let Some(text) = stack {
            std::fs::write(pam_d.join("leap-auth"), text).unwrap();
        }
        std::fs::write(pam_d.join("password-auth"), FEDORA_PASSWORD_AUTH).unwrap();
        std::fs::write(pam_d.join("postlogin"), FEDORA_POSTLOGIN).unwrap();
        (dir, svc)
    };
    let with_local = |svc: &Svc, line: &str| -> String {
        let edited = with_line(&read_file(svc.etc), line);
        std::fs::write(svc.etc, &edited).unwrap();
        edited
    };
    let local = "auth       required      pam_local.so   # local";

    // The stack's jump lands past it: the override is created, warning about
    // the include by its line in the vendor file.
    let vendor = with_line(UPSTREAM_FEDORA, &include_of("leap-auth"));
    let (_dir, svc) = setup("leaps", Some(leaves), &vendor);
    let made = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&made), "materialize-override", "{made}");
    assert!(made.message.contains("the include on line 2 of"), "{made}");
    assert!(
        made.message.contains("counts the lines irlume adds"),
        "{made}"
    );

    // An administrator's line, then a face line the existing keyring-only
    // wiring has no place for: the write that would move the include's jump
    // is refused; the flag cannot raise a jump that is not in this file.
    let edited = with_local(&svc, local);
    let tail = "auth       optional      pam_tail.so   # local tail";
    let edited = edited.replacen(
        &format!("{}\n", include_of("leap-auth")),
        &format!("{}\n{tail}\n", include_of("leap-auth")),
        1,
    );
    std::fs::write(svc.etc, &edited).unwrap();
    let rewire = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&rewire), "keep-edited-override", "{rewire}");
    assert!(rewire.unmet, "{rewire}");
    let include_line = edited
        .lines()
        .position(|line| line == include_of("leap-auth"))
        .unwrap()
        + 1;
    assert!(
        rewire
            .message
            .contains(&format!("the include on line {include_line}")),
        "{rewire}"
    );
    assert_eq!(read_file(svc.etc), edited);
    let flagged = wire_service_with(&svc, true, &adjusting(true), &face_and_keyring).unwrap();
    assert_eq!(change_id(&flagged), "keep-edited-override", "{flagged}");
    assert!(
        flagged.message.contains("--adjust-jumps cannot"),
        "{flagged}"
    );
    assert!(
        flagged.message.contains("a stack this file includes"),
        "{flagged}"
    );
    assert_eq!(read_file(svc.etc), edited);

    // A disable keeps every jump's landing: irlume's lines turn into
    // inactive ones in their places, with or without the flag.
    for opts in [
        WireOpts {
            apply: true,
            ..WireOpts::default()
        },
        adjusting(true),
    ] {
        let off = wire_service_with(&svc, false, &opts, &keyring_only).unwrap();
        let after = read_file(svc.etc);
        assert!(after.contains(&include_of("leap-auth")), "{after}");
        assert!(after.contains(INERT_TAG), "{off}\n{after}");
        assert!(
            off.message
                .contains(&format!("the include on line {include_line}")),
            "{off}"
        );
        std::fs::write(svc.etc, &edited).unwrap();
    }

    // Once the only edit after the include is gone, removing irlume's lines
    // restores the vendor's landing and needs no inactive placeholders.
    let vendor_landing = edited.replacen(&format!("{tail}\n"), "", 1);
    std::fs::write(svc.etc, vendor_landing).unwrap();
    let off = wire_service(&svc, false, true, &keyring_only).unwrap();
    assert!(!read_file(svc.etc).contains(INERT_TAG), "{off}");

    // The stack's jumps land inside it: nothing holds the write.
    let (_dir, svc) = setup("stays", Some(stays), &vendor);
    let made = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&made), "materialize-override", "{made}");
    assert!(!made.message.contains("the include on line 2 of"), "{made}");
    let edited = with_local(&svc, local);
    let rewire = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&rewire), "rewire-override", "{rewire}");
    assert!(!rewire.unmet, "{rewire}");
    assert!(read_file(svc.etc) != edited);
    let off = wire_service(&svc, false, true, &keyring_only).unwrap();
    assert!(!off.message.contains("the include on line 5"), "{off}");

    // Below irlume's lines of the phase it feeds: no include holds the
    // write, whatever its stack does.
    let tail = UPSTREAM_FEDORA.replacen(
        "auth        include       postlogin\n",
        "auth        include       postlogin\nauth       include       leap-auth\n",
        1,
    );
    let (_dir, svc) = setup("below", Some(leaves), &tail);
    let made = wire_service(&svc, true, true, &keyring_only).unwrap();
    assert_eq!(change_id(&made), "materialize-override", "{made}");
    let tail_line = tail
        .lines()
        .position(|line| line.contains("leap-auth"))
        .unwrap()
        + 1;
    assert!(
        !made
            .message
            .contains(&format!("the include on line {tail_line} of")),
        "{made}"
    );
    let edited = with_local(&svc, local);
    let rewire = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&rewire), "rewire-override", "{rewire}");
    assert!(!rewire.unmet, "{rewire}");
    assert_ne!(read_file(svc.etc), edited);
}

#[test]
fn silent_dry_run_preview_handles_admin_edited_backup_without_writes() {
    let dir = TestDir::new("silent-preview");
    ship_fedora_stacks(&dir.0.join("etc/pam.d"));
    let svc = under_root(
        &dir.0,
        &Svc {
            etc: "/etc/pam.d/sddm",
            vendor: None,
        },
    );
    let bak = backup_of(&svc);
    std::fs::write(&bak, UPSTREAM_FEDORA).unwrap();
    let current = with_line(UPSTREAM_FEDORA, LOCAL_LINE);
    std::fs::write(svc.etc, &current).unwrap();
    let opts = WireOpts {
        apply: false,
        silent: true,
        ..WireOpts::default()
    };
    let outcome = wire_service_with(&svc, true, &opts, &face_and_keyring).unwrap();
    assert_eq!(outcome.change, PlannedChange::Wire);
    assert_eq!(read_file(svc.etc), current);
}

#[test]
fn non_utf8_and_symlink_pre_existing_backups_are_refused_and_never_deleted() {
    let dir = TestDir::new("non-utf8-sidecar");
    ship_fedora_stacks(&dir.0.join("etc/pam.d"));
    let svc = under_root(
        &dir.0,
        &Svc {
            etc: "/etc/pam.d/sddm",
            vendor: None,
        },
    );
    std::fs::write(svc.etc, UPSTREAM_FEDORA).unwrap();
    let bak = backup_of(&svc);
    let non_utf8 = b"# raw backup \xff\xfe\xfd\nauth required pam_unix.so\n";
    std::fs::write(&bak, non_utf8).unwrap();

    // prepare_surface must refuse to capture a non-UTF-8 backup losslessly
    // and never emit a SidecarRecord with `before: None`.
    let prepared = prepare_surface(&svc, ROLE_LOGIN, &face_and_keyring, true);
    assert_eq!(prepared.sidecar_before, SidecarBefore::Unreadable);
    assert!(
        prepared.error.is_some(),
        "prepare_surface must flag unreadable non-UTF-8 backup"
    );
    let prep_records = crate::machine::surface_records(&[prepared]);
    assert!(
        prep_records[0].sidecar.is_none(),
        "uncaptured pre-existing backup must never become a deletable sidecar record"
    );

    // apply_surface must refuse BEFORE writing the PAM file, leave both the
    // PAM file and the non-UTF-8 backup untouched, and produce a rollbackable
    // record that does NOT delete the non-UTF-8 backup.
    let planned = [plan_surface(
        &svc,
        ROLE_LOGIN,
        &face_and_keyring,
        true,
        false,
    )];
    let applied = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &planned);
    assert!(applied.error.is_some(), "apply_surface must refuse");
    assert_eq!(applied.sidecar_before, SidecarBefore::Unreadable);
    assert_eq!(read_file(svc.etc), UPSTREAM_FEDORA, "PAM file untouched");
    assert_eq!(
        std::fs::read(&bak).unwrap(),
        non_utf8,
        "non-UTF-8 backup untouched"
    );
    let record = record_of(&[applied]);
    assert!(
        record.surfaces[0].sidecar.is_none(),
        "sidecar omitted so rollback cannot delete uncaptured backup"
    );
    roll_back(&record, &[]).expect("rollback succeeds without touching uncaptured backup");
    assert_eq!(read_file(svc.etc), UPSTREAM_FEDORA);
    assert_eq!(
        std::fs::read(&bak).unwrap(),
        non_utf8,
        "rollback must preserve pre-existing non-UTF-8 backup"
    );

    // Pre-existing symlink backup is likewise refused and preserved.
    let target = dir.0.join("elsewhere.bak");
    std::fs::write(&target, "precious\n").unwrap();
    std::fs::remove_file(&bak).unwrap();
    std::os::unix::fs::symlink(&target, &bak).unwrap();
    let prep_link = prepare_surface(&svc, ROLE_LOGIN, &face_and_keyring, true);
    assert_eq!(prep_link.sidecar_before, SidecarBefore::Unreadable);
    assert!(prep_link.error.is_some());
    let applied_link = apply_surface(&svc, ROLE_LOGIN, &face_and_keyring, true, false, &planned);
    assert!(applied_link.error.is_some());
    assert_eq!(read_file(svc.etc), UPSTREAM_FEDORA);
    assert!(std::fs::symlink_metadata(&bak)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious\n");
}

/// A vendor PAM file reached through a symlink (such as a store link or
/// alternatives target) must support override creation, digest tracking,
/// maintenance refresh after vendor updates, and clean removal on disable.
/// A dangling symlink vendor must fail closed (`vendor_digest_now` -> `None`).
#[test]
fn symlinked_vendor_pam_file_supports_override_write_refresh_and_removal() {
    let dir = TestDir::new("ovr-symlinked-vendor");
    let store = dir.0.join("vendor-store");
    let usr_pam = dir.0.join("usr/lib/pam.d");
    let etc_pam = dir.0.join("etc/pam.d");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::create_dir_all(&usr_pam).unwrap();
    std::fs::create_dir_all(&etc_pam).unwrap();
    ship_fedora_stacks(&usr_pam);

    let real_vendor = store.join("plasmalogin");
    std::fs::write(&real_vendor, UPSTREAM_FEDORA).unwrap();
    let vendor_link = usr_pam.join("plasmalogin");
    std::os::unix::fs::symlink(&real_vendor, &vendor_link).unwrap();

    let svc = under_root(&dir.0, greeter("/etc/pam.d/plasmalogin"));
    assert_eq!(
        vendor_digest_now(svc.vendor.unwrap()).as_deref(),
        Some(crate::logintx::sha256_hex(UPSTREAM_FEDORA.as_bytes()).as_str())
    );

    // Enable materializes the override and records the vendor target's digest.
    let created = wire_service(&svc, true, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&created), "materialize-override", "{created}");
    let after_enable = read_file(svc.etc);
    let expected_sha = crate::logintx::sha256_hex(UPSTREAM_FEDORA.as_bytes());
    assert!(
        track_line(&after_enable).starts_with(&format!(
            "# irlume: override v1 vendor-sha256={expected_sha} "
        )),
        "tracking line must record the symlink target's digest: {after_enable}"
    );
    assert!(!refresh_due_for(&svc, overrides::Recipe::Greeter));

    // Updating the real vendor file behind the symlink triggers maintenance refresh.
    let updated = fedora_with_oo7();
    std::fs::write(&real_vendor, &updated).unwrap();
    assert!(refresh_due_for(&svc, overrides::Recipe::Greeter));
    let logged = maintain(&svc, overrides::Recipe::Greeter);
    assert!(
        logged.is_some_and(|line| line.contains("rebuilt from")),
        "maintenance must refresh override from symlinked vendor"
    );
    let after_refresh = read_file(svc.etc);
    assert_eq!(
        after_refresh.matches("pam_oo7.so").count(),
        2,
        "{after_refresh}"
    );
    let updated_sha = crate::logintx::sha256_hex(updated.as_bytes());
    assert!(
        track_line(&after_refresh).starts_with(&format!(
            "# irlume: override v1 vendor-sha256={updated_sha} "
        )),
        "{after_refresh}"
    );
    assert!(maintain(&svc, overrides::Recipe::Greeter).is_none());

    // Disable cleanly removes the unedited override and preserves the vendor symlink.
    let removed = wire_service(&svc, false, true, &face_and_keyring).unwrap();
    assert_eq!(change_id(&removed), "remove-override", "{removed}");
    assert!(!exists(svc.etc));
    assert!(std::fs::symlink_metadata(&vendor_link)
        .unwrap()
        .file_type()
        .is_symlink());

    // A dangling vendor symlink yields no digest and does not panic.
    std::fs::remove_file(&real_vendor).unwrap();
    assert_eq!(vendor_digest_now(svc.vendor.unwrap()), None);
}

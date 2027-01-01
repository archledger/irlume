// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Core PAM stack wiring, stripping, jump handling, and greeter rules tests.

use super::*;

/// Re-wiring rebuilds from the CURRENT file stripped of irlume's lines, not
/// from the `.pre-irlume` backup.
///
/// Taking the backup as origin discarded every change made to the stack
/// after irlume first wired it. A distro update adding `pam_faillock` is the
/// ordinary case, and `login enable --apply` then deleted it: a security
/// control removed without a word, by a command whose job is to add a line.
/// This pins the property the rebuild rests on, that stripping is a complete
/// inverse which touches irlume's lines and nothing else.
/// The warning names a login manager, so every entry must be one irlume
/// actually knows; a typo would warn about a DM that never runs, or stay
/// silent on the one that does. The list is deliberately short: absence means
/// "not measured", never "displays it fine".
#[test]
fn every_dm_that_hides_pam_text_info_is_a_login_manager_irlume_knows() {
    for dm in DM_HIDES_PAM_TEXT_INFO {
        assert!(
            DM_PAM_SERVICES.iter().any(|(name, _, _)| name == dm),
            "{dm} is not in DM_PAM_SERVICES, so the warning names a login \
             manager irlume cannot otherwise identify"
        );
    }
    // The finding that motivated this: measured on hardware, twice.
    assert!(DM_HIDES_PAM_TEXT_INFO.contains(&"plasmalogin"));
    // An unmeasured login manager must not be warned about. sddm is the
    // near miss: same KDE family, different greeter, never checked here.
    assert!(!DM_HIDES_PAM_TEXT_INFO.contains(&"sddm"));
}

#[test]
fn stripping_a_wired_stack_keeps_what_the_distro_added_later() {
    // A password substack below the gate, where the keyring line goes
    // after the password step.
    let stock = "auth       required     pam_env.so\n                     auth       substack     password-auth\n";
    let (wired, changed) = wire_greeter_impl(stock, true, true, false);
    assert!(changed, "the fixture must actually wire");

    // The distro later adds faillock above and below, as it does on a real
    // update; irlume never saw these lines and has no backup containing them.
    let after_update = wired.replace(
        "auth       required     pam_env.so",
        "auth       required     pam_faillock.so preauth\n             auth       required     pam_env.so",
    ) + "account    required     pam_faillock.so\n";

    let (base, _) = super::unwire_lines(&after_update);
    assert!(
        base.contains("pam_faillock.so preauth")
            && base.contains("account    required     pam_faillock.so"),
        "stripping must keep every line irlume did not add: {base}"
    );
    assert!(
        !base.contains("pam_irlume.so"),
        "and must remove every line irlume did add: {base}"
    );
    assert!(base.contains("substack     password-auth"), "{base}");
}

/// `flock` is per open file description, so a second `lock_pam()` from the
/// SAME process blocks on the first one forever rather than succeeding.
///
/// `reconcile` took the lock, found a regression, and called `act`, which
/// took it again: the self-heal deadlocked on exactly the condition it
/// exists to repair, so it had never once worked. The hung process is root
/// and holds the lock exclusively, so every other irlume PAM operation
/// queued behind it, and the unit's `Type=oneshot` default of
/// `TimeoutStartUSec=infinity` meant systemd never killed it.
///
/// This pins the hazard rather than the call graph, because the call graph
/// is what drifts. If `lock_pam` is ever made reentrant this test fails and
/// the split in `act`/`act_holding_lock` can be revisited.
#[test]
fn a_second_pam_lock_in_the_same_process_does_not_succeed() {
    let _guard = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("irlume-lock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // In a directory the lock creates at 0700: one the umask left group
    // writable would be refused.
    let lock_path = dir.join("run").join("pam.lock");
    std::env::set_var("IRLUME_PAM_LOCK", &lock_path);

    let first = super::lock_pam().expect("the first lock must be granted");

    // The second attempt runs on a thread so a deadlock cannot hang the
    // suite: we assert on whether it reports back, not on it returning.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _second = super::lock_pam();
        let _ = tx.send(());
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(2)).is_err(),
        "a second lock_pam() returned, so re-locking is now safe and the \
         act/act_holding_lock split should be re-examined"
    );

    drop(first);
    std::env::remove_var("IRLUME_PAM_LOCK");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A wiring ENABLE must refuse a capability reading nothing established,
/// because enabling unwires whatever reads unsupported. Demonstrated on
/// the shipped 0.9.0 binary against an unanswering socket with no
/// configured pair: it planned `face login: off  face lock: off` and
/// exited 0, which with --apply strips the face line from every greeter.
/// A DISABLE needs no capabilities: removal is what the user asked for.
#[test]
fn enable_refuses_an_unestablished_capability_reading_and_disable_does_not() {
    assert!(enable_permitted(true, true).is_ok(), "established: proceed");
    assert!(
        enable_permitted(false, false).is_ok(),
        "a disable removes wiring on purpose and needs no capabilities"
    );
    assert!(
        enable_permitted(false, true).is_ok(),
        "a disable is unaffected by an established reading too"
    );
    let refused =
        enable_permitted(true, false).expect_err("an enable on a guessed capability must refuse");
    assert!(
        refused.contains("could not be") && refused.contains("Nothing was changed"),
        "the refusal must say what was not established and that nothing changed: {refused}"
    );
}

/// The PAM lock actually excludes, and releases on drop.
///
/// Asserted against a SECOND PROCESS, because `flock` is per open file
/// description: two locks taken in one process from separate opens do not
/// block each other on Linux the way two processes do, so an in-process test
/// could report exclusion that does not exist between the commands this is
/// meant to serialise.
#[test]
fn the_pam_lock_excludes_another_process_and_frees_on_drop() {
    let _guard = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = scratch_dir("pamlock");
    // The lock refuses a directory group or others can write, as the umask
    // may leave `dir`, so it gets one of its own at 0700.
    let lock_dir = dir.join("run");
    std::fs::create_dir(&lock_dir).expect("create the lock directory");
    std::fs::set_permissions(
        &lock_dir,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .expect("make the lock directory private");
    let lock_path = lock_dir.join("pam.lock");
    let previous = std::env::var_os("IRLUME_PAM_LOCK");
    // SAFETY: the env lock is held for the whole test.
    unsafe { std::env::set_var("IRLUME_PAM_LOCK", &lock_path) };

    // `flock -n` exits 1 when the lock is held; the shell is a separate
    // process, which is the case that matters.
    let contended = || {
        std::process::Command::new("flock")
            .arg("-n")
            .arg(&lock_path)
            .arg("true")
            .status()
            .expect("run flock")
            .success()
    };

    assert!(contended(), "nothing held the lock yet");
    let held = lock_pam().expect("take the lock");
    assert!(
        !contended(),
        "a second process took the PAM lock while irlume held it"
    );
    drop(held);
    assert!(contended(), "the lock was not released when dropped");

    // SAFETY: as above.
    unsafe {
        match previous {
            Some(value) => std::env::set_var("IRLUME_PAM_LOCK", value),
            None => std::env::remove_var("IRLUME_PAM_LOCK"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two writes must never share a scratch name.
///
/// Every write used to go through `.{service}.irlume.tmp`. Two irlume
/// processes writing one PAM file opened that single inode and interleaved
/// their bodies; whichever renamed first published whatever was in it. An
/// atomic rename makes the NAME change indivisible, it does not make
/// concurrent production of the source safe.
#[test]
fn each_write_gets_its_own_scratch_file() {
    let target = Path::new("/etc/pam.d/sudo");
    let a = scratch_path(target, "new");
    let b = scratch_path(target, "new");
    assert_ne!(a, b, "two writes shared one scratch path");
    assert_eq!(
        a.parent(),
        target.parent(),
        "scratch must be same-directory"
    );
    for p in [&a, &b] {
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with('.'), "{name} is not hidden");
        assert!(name.contains("sudo"), "{name} does not name its target");
    }
    // A scratch file left by a crashed run is dropped, not written into: its
    // contents are somebody else's.
    let dir = scratch_dir("scratch");
    let stale = dir.join(".sudo.irlume-new.stale.tmp");
    std::fs::write(&stale, "SOMEBODY ELSE'S HALF-WRITTEN BODY").unwrap();
    create_scratch(&stale).expect("stale scratch must be replaced");
    assert_eq!(std::fs::read_to_string(&stale).unwrap(), "");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A write carries the mode and owner across, and leaves nothing behind.
#[test]
fn a_write_preserves_attributes_and_leaves_no_scratch() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch_dir("attrs");
    let target = dir.join("sudo");
    std::fs::write(&target, "old\n").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
    let before_inode = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&target).unwrap().ino()
    };

    write_atomic(&target, "new\n").expect("write");

    assert_eq!(std::fs::read_to_string(&target).unwrap(), "new\n");
    let meta = std::fs::metadata(&target).unwrap();
    assert_eq!(
        meta.permissions().mode() & 0o7777,
        0o640,
        "the replacement did not carry the mode across"
    );
    use std::os::unix::fs::MetadataExt;
    assert_ne!(meta.ino(), before_inode, "the file was rewritten in place");
    assert!(strays(&dir).is_empty(), "left scratch: {:?}", strays(&dir));

    // Restoring a file apply had REMOVED: there is no current file to copy
    // attributes from, so the recorded ones are the only source. Recorded as
    // this account rather than root, because the test does not run as root
    // and a chown to another owner is refused; production rollback --apply
    // is root-only and the refusal is reported there rather than ignored.
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let gone = dir.join("kde-fingerprint");
    restore_surface(&gone, Some("restored\n"), Some((0o600, uid, gid)), None).expect("restore");
    assert_eq!(
        std::fs::metadata(&gone).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert!(strays(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A symlink and a multiply-linked file are refused by EVERY write path.
///
/// The check lived only in the machine `apply` path, so human
/// enable/disable, reconcile and rollback would silently replace a symlink
/// with a regular file. Nothing anywhere refused a hard link: a rename
/// replaces one directory entry, so the other names keep referring to the
/// old inode, PAM reads one and package tooling updates the other, and the
/// link topology is recorded nowhere so it could not be restored.
///
/// Asserted through `write_atomic`, the funnel every path uses, rather than
/// on the checker alone: what matters is that a write is refused.
#[test]
fn a_symlink_or_a_hard_link_is_never_replaced_by_any_write_path() {
    let dir = scratch_dir("links");

    // A symlink standing in for the authselect/alternatives layout.
    let real = dir.join("password-auth");
    std::fs::write(&real, "the shared target\n").unwrap();
    let link = dir.join("gdm-password");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let refused =
        String::from(write_atomic(&link, "wired\n").expect_err("a symlink must be refused"));
    assert!(refused.contains("symlink"), "{refused}");
    assert_eq!(
        std::fs::read_to_string(&real).unwrap(),
        "the shared target\n",
        "the symlink's target was written through"
    );
    assert!(link.is_symlink(), "the symlink was replaced");

    // Two names for one inode.
    let a = dir.join("sudo");
    std::fs::write(&a, "the original stack\n").unwrap();
    let b = dir.join("sudo-peer");
    std::fs::hard_link(&a, &b).unwrap();
    let refused =
        String::from(write_atomic(&a, "wired\n").expect_err("a hard link must be refused"));
    assert!(refused.contains("hard link"), "{refused}");
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "the original stack\n");
    assert_eq!(
        std::fs::read_to_string(&b).unwrap(),
        "the original stack\n",
        "the peer name was detached from the content"
    );
    // Restore refuses on the same terms; it used to have no check at all.
    assert!(restore_surface(&a, Some("restored\n"), None, None).is_err());

    // REMOVING a surface is a write path too. Rollback removes a file that
    // was absent before the transaction, and that branch called remove_file
    // directly: a path now holding a symlink was unlinked despite the claim
    // that every path refuses one, and a multiply-linked file lost a name
    // irlume cannot put back.
    let gone_link = dir.join("was-absent");
    std::os::unix::fs::symlink(&real, &gone_link).unwrap();
    let refused = restore_surface(&gone_link, None, None, None)
        .expect_err("removing a symlink must be refused too");
    assert!(refused.contains("symlink"), "{refused}");
    assert!(gone_link.is_symlink(), "the symlink was unlinked");
    let peer = dir.join("linked-peer");
    std::fs::hard_link(&a, &peer).unwrap();
    assert!(
        restore_surface(&a, None, None, None).is_err(),
        "removing one name of a multiply-linked file must be refused"
    );
    std::fs::remove_file(&peer).unwrap();

    // Unlinking the peer makes it an ordinary file again, and writable.
    std::fs::remove_file(&b).unwrap();
    write_atomic(&a, "wired\n").expect("a single-linked regular file is fine");
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "wired\n");
    assert!(strays(&dir).is_empty(), "left scratch: {:?}", strays(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A target replaced DURING the write is not overwritten.
///
/// The first look at the file and the rename that replaces it are two
/// moments. Checking once up front proves what the name meant when the write
/// started, and the rename acts on what it means when it finishes; between
/// them a package, an administrator or another tool can put a different file
/// — or a symlink into /etc/authselect — under that name.
///
/// Reachable only from inside the write, hence the test hook. Removing the
/// pre-rename recheck left every other test green.
#[test]
fn a_target_swapped_mid_write_is_left_alone() {
    let dir = scratch_dir("swap");
    let target = dir.join("sudo");
    std::fs::write(&target, "the original stack\n").unwrap();

    arm(&SWAP_DURING_WRITE, &target);
    let refused = write_atomic(&target, "wired\n")
        .map_err(String::from)
        .expect_err("a target replaced mid-write must not be overwritten");
    disarm(&SWAP_DURING_WRITE, &target);

    assert!(
        refused.contains("changed while irlume was writing"),
        "{refused}"
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "SOMEONE ELSE'S FILE\n",
        "irlume overwrote the file that replaced its target"
    );
    assert!(strays(&dir).is_empty(), "left scratch: {:?}", strays(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A backup is complete or absent, and an existing one is never replaced.
///
/// `std::fs::copy` straight to `.pre-irlume` could be killed part way, and a
/// later enable treats an existing backup as the pristine origin to rebuild
/// the live stack from. A truncated backup therefore became the authority
/// for what the machine's PAM should contain.
#[test]
fn a_backup_is_never_published_half_written() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch_dir("backup");
    let target = dir.join("sudo");
    std::fs::write(&target, "the original stack\n").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();

    backup(&target).expect("backup");
    let bak = dir.join(format!("sudo{BACKUP}"));
    assert_eq!(
        std::fs::read_to_string(&bak).unwrap(),
        "the original stack\n"
    );
    assert_eq!(
        std::fs::metadata(&bak).unwrap().permissions().mode() & 0o7777,
        0o644,
        "the backup did not carry the mode across"
    );
    assert!(strays(&dir).is_empty(), "left scratch: {:?}", strays(&dir));

    // The live file is now wired. A second backup must NOT overwrite the
    // pristine one with the already-wired content.
    std::fs::write(
        &target,
        "auth sufficient pam_irlume.so\nthe original stack\n",
    )
    .unwrap();
    backup(&target).expect("second backup");
    assert_eq!(
        std::fs::read_to_string(&bak).unwrap(),
        "the original stack\n",
        "a retry overwrote the pristine backup with wired content"
    );
    assert!(strays(&dir).is_empty());

    // An EXISTING backup is held to the same standard as the stack, and was
    // not. `exists()` follows a symlink, so a `.pre-irlume` pointing
    // elsewhere was accepted and then used as the pristine origin a later
    // enable rebuilds from.
    let linked = dir.join("sddm");
    std::fs::write(&linked, "the stack\n").unwrap();
    let elsewhere = dir.join("somewhere-else");
    std::fs::write(&elsewhere, "not this camera's business\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join(format!("sddm{BACKUP}"))).unwrap();
    let refused = backup(&linked).expect_err("a symlinked backup must be refused");
    assert!(refused.contains("symlink"), "{refused}");

    // A DANGLING one was worse: `exists()` said no, and publishing then
    // failed with EEXIST against the symlink's own name, which read as "a
    // backup is already there" when there was none at all.
    let dangling = dir.join("lightdm");
    std::fs::write(&dangling, "the stack\n").unwrap();
    std::os::unix::fs::symlink(
        dir.join("nothing-here"),
        dir.join(format!("lightdm{BACKUP}")),
    )
    .unwrap();
    let refused = backup(&dangling).expect_err("a dangling backup link must be refused");
    assert!(refused.contains("symlink"), "{refused}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A backup has the mode (set-ID and sticky bits included) and owner of
/// the file it copies, read from the same open file as its bytes; through
/// a symlink, that is the file the link names, the one PAM reads. A
/// set-user-ID bit is kept because the owner is set before the mode, and
/// setting the owner clears that bit. The set-group-ID row keeps its bit
/// in either order (this process is in the file's group, and the file is
/// not group-executable), and so does the sticky row, so these two guard
/// the bits rather than the order. `keep_copy` is made the same way. Run
/// as an ordinary user, the test can only see the owner kept, not
/// changed.
#[test]
fn a_backup_has_the_mode_and_owner_of_the_file_it_reads() {
    use std::os::unix::fs::MetadataExt as _;
    let (dir, _guard) = scratch("backup-mode");
    let at = |name: &str, mode: u32| {
        let path = dir.join(name);
        file_at(&path, &format!("{name} stack\n"), mode);
        path
    };
    for (name, mode) in [
        ("sudo", 0o600),
        ("polkit-1", 0o4644),
        ("kde", 0o2640),
        ("greetd", 0o1644),
    ] {
        let path = at(name, mode);
        backup(&path).expect("backup");
        let bak = std::fs::symlink_metadata(dir.join(format!("{name}{BACKUP}"))).unwrap();
        assert!(bak.file_type().is_file(), "{name}");
        assert_eq!(bak.mode() & 0o7777, mode, "the backup of a {mode:o} file");
        let original = std::fs::metadata(&path).unwrap();
        assert_eq!(
            (bak.uid(), bak.gid()),
            (original.uid(), original.gid()),
            "{name}"
        );
    }
    let real = at("real-sddm", 0o600);
    let link = dir.join("sddm");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    backup(&link).expect("backup through a symlink");
    let bak = dir.join(format!("sddm{BACKUP}"));
    let meta = std::fs::symlink_metadata(&bak).unwrap();
    assert!(meta.file_type().is_file(), "a file, not a link");
    assert_eq!(meta.mode() & 0o7777, 0o600, "the linked file's mode");
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), "real-sddm stack\n");
    let kept = at("lightdm", 0o4644);
    keep_copy(&kept).expect("keep a copy");
    assert_eq!(
        std::fs::symlink_metadata(dir.join(format!("lightdm{BACKUP}")))
            .unwrap()
            .mode()
            & 0o7777,
        0o4644
    );
    assert!(strays(&dir).is_empty(), "left scratch: {:?}", strays(&dir));
}

/// A backup takes its bytes and its mode from the file it opened: another
/// file renamed over the path after that open, with other bytes and
/// another mode, changes neither. Its owner is read from the same open
/// file; run as an ordinary user, the test cannot tell owners apart.
/// `keep_copy` reads its file the same way.
#[test]
fn a_backup_takes_its_mode_and_bytes_from_the_file_it_opened() {
    use std::os::unix::fs::MetadataExt as _;
    let (dir, _guard) = scratch("backup-one-open");
    let check = |name: &str, copy: fn(&Path) -> Result<(), String>| {
        let target = dir.join(name);
        file_at(&target, "the stack opened\n", 0o600);
        arm(&SOURCE_REPLACED, &target);
        copy(&target).expect(name);
        disarm(&SOURCE_REPLACED, &target);
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "A NEWER FILE\n",
            "precondition: {name} was replaced after the open"
        );
        let bak = dir.join(format!("{name}{BACKUP}"));
        assert_eq!(
            std::fs::read_to_string(&bak).unwrap(),
            "the stack opened\n",
            "{name}: the bytes of the file opened"
        );
        assert_eq!(
            std::fs::symlink_metadata(&bak).unwrap().mode() & 0o7777,
            0o600,
            "{name}: the mode of the file opened"
        );
    };
    check("sudo", backup);
    check("kde", keep_copy);
    assert_eq!(
        names_in(&dir),
        ["kde", "kde.pre-irlume", "sudo", "sudo.pre-irlume"]
    );
}

/// A finished backup is published with a hard link, which never replaces
/// a name: what appears at the backup's name after the check and before
/// the link keeps its bytes and its inode. A complete backup there is
/// kept as the backup. Anything else, such as a second name of the file
/// being backed up, or nothing there any more, refuses the backup, so the
/// caller does not edit a file whose backup was not kept. The name was the
/// only reason: once it is free, the same backup goes through.
#[test]
fn a_backup_never_replaces_a_name_that_appears_before_its_link() {
    use std::os::unix::fs::MetadataExt as _;
    let (dir, _guard) = scratch("backup-appears");
    let target = dir.join("sudo");
    file_at(&target, "the original stack\n", 0o644);
    let bak = dir.join(format!("sudo{BACKUP}"));

    arm(&BACKUP_APPEARS, &bak);
    backup(&target).expect("a complete backup there is kept");
    disarm(&BACKUP_APPEARS, &bak);
    assert_eq!(
        std::fs::read_to_string(&bak).unwrap(),
        "SOMEONE ELSE'S BACKUP\n",
        "the backup that appeared was replaced"
    );
    assert!(!published_here(&bak), "taken for this run's own");
    std::fs::remove_file(&bak).unwrap();

    arm(&BACKUP_LINK_APPEARS, &bak);
    let refused = backup(&target).expect_err("a second name is no backup to keep");
    disarm(&BACKUP_LINK_APPEARS, &bak);
    assert!(refused.contains("2 hard links"), "{refused}");
    assert_eq!(
        std::fs::symlink_metadata(&bak).unwrap().ino(),
        std::fs::symlink_metadata(&target).unwrap().ino(),
        "the second name was replaced"
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "the original stack\n"
    );
    std::fs::remove_file(&bak).unwrap();

    let refused = backup_already_there(&bak).expect_err("nothing there is no backup");
    assert!(
        refused.contains("changed while the backup was made"),
        "{refused}"
    );

    backup(&target).expect("backup");
    assert_eq!(
        std::fs::read_to_string(&bak).unwrap(),
        "the original stack\n"
    );
    assert!(published_here(&bak), "this run's own backup");
    assert_eq!(names_in(&dir), ["sudo", "sudo.pre-irlume"]);
}

/// `keep_copy` publishes its copy with a hard link too, so a file with
/// other bytes that appears at the copy's name after its check and before
/// its link keeps its bytes. As with a different copy found at the check,
/// that file is not taken for this one and the copy is refused. The name
/// was the only reason: once it is free, the same copy goes through.
#[test]
fn a_kept_copy_never_replaces_a_name_that_appears_before_its_link() {
    let (dir, _guard) = scratch("keep-appears");
    let target = dir.join("plasmalogin");
    file_at(&target, "the edited override\n", 0o644);
    let bak = dir.join(format!("plasmalogin{BACKUP}"));

    arm(&BACKUP_APPEARS, &bak);
    let refused = keep_copy(&target).expect_err("another file there is no copy of this one");
    disarm(&BACKUP_APPEARS, &bak);
    assert!(
        refused.contains("already holds a different file"),
        "{refused}"
    );
    assert_eq!(
        std::fs::read_to_string(&bak).unwrap(),
        "SOMEONE ELSE'S BACKUP\n",
        "the file that appeared was replaced"
    );
    assert!(!published_here(&bak), "taken for this run's own");
    assert_eq!(names_in(&dir), ["plasmalogin", "plasmalogin.pre-irlume"]);
    std::fs::remove_file(&bak).unwrap();

    keep_copy(&target).expect("keep a copy");
    assert_eq!(
        std::fs::read_to_string(&bak).unwrap(),
        "the edited override\n"
    );
    assert!(published_here(&bak), "this run's own copy");
    assert_eq!(names_in(&dir), ["plasmalogin", "plasmalogin.pre-irlume"]);
}

/// A copy's bytes are never readable more widely than the file they come
/// from: its scratch file is created readable and writable by its owner
/// only, also at a name a killed run left, and takes the original's mode
/// and owner only once it holds the bytes. That moment is inside one
/// call, so a test hook looks at it there. The check runs in a child
/// process with umask 000 (see [`run_with_umask_000`]), so it does not
/// depend on the umask of the test run.
#[test]
fn a_backup_is_owner_only_until_it_takes_the_original_mode() {
    let (dir, _guard) = scratch("backup-owner-only");
    run_with_umask_000("backup_scratch_mode_child", &dir);
}

/// A write whose mode and owner are known when its scratch file is
/// created (those of the file it replaces, or ones the caller gives, as a
/// rollback and the LightDM private view do) creates that file readable
/// and writable by its owner only and gives it the mode and owner once it
/// holds the bytes. A new file with nothing to carry is created with the
/// default mode. The check runs in a child process with umask 000 (see
/// [`run_with_umask_000`]).
#[test]
fn a_write_with_known_attributes_starts_owner_only() {
    let (dir, _guard) = scratch("write-owner-only");
    run_with_umask_000("write_scratch_mode_child", &dir);
}

/// `login enable` checks a file before it keeps a copy of it, as the
/// write checks it, so a file the write refuses (a symlink, or one of
/// several names for a file) is left with no `.pre-irlume` copy beside
/// it. The file was the only reason: once it is a regular file with one
/// name, the same enable wires it and keeps the copy.
#[test]
fn an_enable_makes_no_copy_of_a_file_it_refuses() {
    let (dir, _guard) = scratch("refused-no-copy");
    std::fs::write(
        dir.join("password-auth"),
        "auth required pam_unix.so\nsession required pam_unix.so\n",
    )
    .unwrap();
    let wire = |c: &str| wire_greeter_impl(c, true, true, false);
    let etc = dir.join("gdm-password");
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let bak = dir.join(format!("gdm-password{BACKUP}"));

    let real = dir.join("real-gdm-password");
    std::fs::write(&real, GDM).unwrap();
    std::os::unix::fs::symlink(&real, &etc).unwrap();
    let refused = wire_service(&svc, true, true, &wire)
        .err()
        .expect("a symlink is refused");
    assert!(refused.contains("symlink"), "{refused}");
    assert!(etc.is_symlink(), "the link was replaced");
    assert_eq!(std::fs::read_to_string(&real).unwrap(), GDM);
    assert_eq!(
        names_in(&dir),
        ["gdm-password", "password-auth", "real-gdm-password"]
    );

    std::fs::rename(&real, &etc).unwrap();
    let peer = dir.join("gdm-password-peer");
    std::fs::hard_link(&etc, &peer).unwrap();
    let refused = wire_service(&svc, true, true, &wire)
        .err()
        .expect("a second name is refused");
    assert!(refused.contains("hard link"), "{refused}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), GDM);
    assert_eq!(
        names_in(&dir),
        ["gdm-password", "gdm-password-peer", "password-auth"]
    );

    std::fs::remove_file(&peer).unwrap();
    let wired = wire_service(&svc, true, true, &wire).unwrap();
    assert!(wired.message.contains("wired (backup"), "{wired}");
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), GDM);
    assert!(strays(&dir).is_empty(), "left scratch: {:?}", strays(&dir));
}

/// `login enable --force` checks an override before it keeps a copy of
/// it, as the write checks it, so one the write refuses (here a symlink)
/// is left with no `.pre-irlume` copy beside it. The link was the only
/// reason: once the override is a regular file again, the same rebuild
/// keeps the copy.
#[test]
fn a_forced_rebuild_makes_no_copy_of_a_file_it_refuses() {
    let (root, _guard) = scratch("force-refused-no-copy");
    ship_vendor_only(&root, "plasmalogin", UPSTREAM_FEDORA);
    ship_fedora_stacks(&root.join("usr/lib/pam.d"));
    let svc = under_root(&root, greeter("/etc/pam.d/plasmalogin"));
    let wire = |c: &str| wire_greeter_impl(c, true, true, true);
    wire_service(&svc, true, true, &wire).unwrap();
    // A line irlume did not write, which only `--force` rebuilds over.
    let anchor = "pam_selinux_permit.so\n";
    let created = std::fs::read_to_string(svc.etc).unwrap();
    assert!(created.contains(anchor), "{created}");
    let edited = created.replacen(
        anchor,
        &format!("{anchor}auth       required     pam_faillock.so preauth   # local\n"),
        1,
    );
    let real = root.join("real-plasmalogin");
    std::fs::write(&real, &edited).unwrap();
    std::fs::remove_file(svc.etc).unwrap();
    std::os::unix::fs::symlink(&real, svc.etc).unwrap();
    let force = WireOpts {
        apply: true,
        force: true,
        ..WireOpts::default()
    };
    let bak = format!("{}{BACKUP}", svc.etc);

    let refused = wire_service_with(&svc, true, &force, &wire)
        .err()
        .map(String::from)
        .expect("a symlink is refused");
    assert!(refused.contains("symlink"), "{refused}");
    assert!(Path::new(svc.etc).is_symlink(), "the link was replaced");
    assert_eq!(std::fs::read_to_string(&real).unwrap(), edited);
    assert_eq!(names_in(&root.join("etc/pam.d")), ["plasmalogin"]);

    std::fs::rename(&real, svc.etc).unwrap();
    let rebuilt = wire_service_with(&svc, true, &force, &wire).unwrap();
    assert_eq!(
        rebuilt.change,
        PlannedChange::MaterializeOverride,
        "{rebuilt}"
    );
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), edited);
}

#[test]
fn path_regressed_flags_only_a_stripped_existing_file() {
    let dir = std::env::temp_dir().join("irlume-pamwire-regress-test");
    let _ = std::fs::create_dir_all(&dir);
    let wired = dir.join("kde-wired");
    let stripped = dir.join("kde-stripped");
    let absent = dir.join("kde-absent");
    std::fs::write(&wired, "auth sufficient pam_irlume.so unseal ondemand\n").unwrap();
    std::fs::write(&stripped, "auth include system-local-login\n").unwrap();
    let _ = std::fs::remove_file(&absent);
    // Stripped: the file is there (it was wired) but lost the module -> repair.
    assert!(path_regressed(&stripped));
    // Still wired: not a regression.
    assert!(!path_regressed(&wired));
    // Absent (non-KDE box / never wired): nothing to maintain, not a regression.
    assert!(!path_regressed(&absent));

    // lock_regressed adds the deleted-override case: /etc gone but the vendor
    // service remains (a KDE box) is a regression; gone with no vendor is not.
    let vendor = dir.join("vendor-kde");
    std::fs::write(&vendor, "auth include something\n").unwrap();
    assert!(lock_regressed(&stripped, Some(&vendor))); // stripped in place
    assert!(!lock_regressed(&wired, Some(&vendor))); // still wired
    assert!(lock_regressed(&absent, Some(&vendor))); // deleted, vendor present
    assert!(!lock_regressed(&absent, None)); // deleted, no vendor (non-KDE)
    let missing_vendor = dir.join("no-such-vendor");
    assert!(!lock_regressed(&absent, Some(&missing_vendor))); // vendor also gone
                                                              // The marker gate: if we never wired the lock (with_lock=false), no state
                                                              // of /etc/pam.d/kde counts as a regression (a Plasma vendor file on a
                                                              // GNOME box must not loop reconcile).
    assert!(!lockscreen_regressed(false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn greeter_block_wraps_password_substack() {
    let (w, changed) = wire_greeter_impl(GDM, true, true, false);
    assert!(changed);
    let lines: Vec<&str> = w.lines().collect();
    let unseal = lines.iter().position(|l| l.contains("unseal")).unwrap();
    let substack = lines
        .iter()
        .position(|l| l.contains("auth     substack      password-auth"))
        .unwrap();
    let permit = lines
        .iter()
        .position(|l| l.contains("pam_permit.so"))
        .unwrap();
    let reseal_auth = lines.iter().position(|l| *l == RESEAL_AUTH).unwrap();
    assert!(lines.iter().position(|line| *line == RESEAL_BEGIN).unwrap() < unseal);
    // unseal BEFORE substack; permit + reseal AFTER it.
    assert!(unseal < substack && substack < permit && permit < reseal_auth);
    // session reseal present after the session substack.
    assert!(lines
        .iter()
        .any(|l| l.starts_with("session") && l.contains("reseal")));
}

// Regression: the substack (Fedora) branch emitted a BARE `unseal` where the
// @include branch emitted `unseal facefirst`. Without the arg the module runs
// the active probe and blocks until the user types, so on the greeters this
// branch serves (old GDM below the GNOME gate, any unvalidated DM) the face
// never fired at all.
#[test]
fn substack_greeter_without_ondemand_still_gets_facefirst() {
    let (w, changed) = wire_greeter_impl(GDM, true, false, false);
    assert!(changed);
    assert!(w.contains("pam_irlume.so unseal facefirst"), "{w}");
    assert!(!w.contains("unseal ondemand"));
    // Still the jump form (a substack IS skippable by success=1), with the
    // landing that jump needs.
    assert!(w.contains("[success=1 default=ignore]"));
    assert!(w.contains("irlume-landing"));
}

#[test]
fn cosmic_greeter_wires_ondemand_not_facefirst() {
    // ondemand=true → explicit on-demand choice (yes on COSMIC), placed
    // before the password include so the password stays a fallback.
    let (w, changed) = wire_greeter_impl(COSMIC, true, false, true);
    assert!(changed);
    assert!(w.contains("pam_irlume.so unseal ondemand"));
    assert!(!w.contains("facefirst"));
    let lines: Vec<&str> = w.lines().collect();
    let unseal = lines
        .iter()
        .position(|l| l.contains("unseal ondemand"))
        .unwrap();
    let inc = lines
        .iter()
        .position(|l| l.trim_start().starts_with("@include common-auth"))
        .unwrap();
    assert!(unseal < inc);
    // A non-cosmic Debian greeter (ondemand=false) still gets facefirst.
    let (g, _) = wire_greeter_impl(COSMIC, true, false, false);
    assert!(g.contains("facefirst") && !g.contains("ondemand"));
}

#[test]
fn greetd_include_login_layout_wires_before_the_include() {
    // The face line must land before `@include login` (so face runs ahead of
    // the password stack), NOT before greetd's post-include keyring modules.
    let (w, changed) = wire_greeter_impl(GREETD, true, true, true);
    assert!(changed);
    assert!(w.contains("pam_irlume.so unseal ondemand"));
    let lines: Vec<&str> = w.lines().collect();
    let unseal = lines
        .iter()
        .position(|l| l.contains("unseal ondemand"))
        .unwrap();
    let inc = lines
        .iter()
        .position(|l| l.trim_start().starts_with("@include login"))
        .unwrap();
    assert!(unseal < inc, "face line must precede @include login");
    // keyring-unseal rides just after the include, ahead of greetd's own
    // pam_gnome_keyring so the unsealed AUTHTOK is in place for it.
    let kr = lines
        .iter()
        .position(|l| l.contains("pam_irlume.so keyring"))
        .unwrap();
    assert!(kr > inc);
}

#[test]
fn dm_profile_tailors_per_login_manager() {
    // COSMIC answers a nonempty yes selection → ondemand.
    assert!(dm_profile("/etc/pam.d/cosmic-greeter", Some(50)).ondemand);
    // GDM: ondemand is version-gated (modern GNOME) → facefirst below.
    assert!(dm_profile("/etc/pam.d/gdm-password", Some(50)).ondemand);
    assert!(!dm_profile("/etc/pam.d/gdm-password", Some(3)).ondemand); // old GNOME → facefirst
    assert!(!dm_profile("/etc/pam.d/gdm-password", None).ondemand); // undetected → facefirst
                                                                    // LightDM + SDDM: validated → on-demand.
    assert!(dm_profile("/etc/pam.d/lightdm", None).ondemand);
    assert!(dm_profile("/etc/pam.d/sddm", None).ondemand);
    // greetd and ly: submit-driven TUI greeters -> on-demand.
    assert!(dm_profile("/etc/pam.d/greetd", None).ondemand);
    assert!(dm_profile("/etc/pam.d/ly", None).ondemand);
    // plasmalogin (SDDM fork): submit-driven → on-demand.
    assert!(dm_profile("/etc/pam.d/plasmalogin", None).ondemand);
    // an untested/unknown greeter defaults to the safe facefirst.
    assert!(!dm_profile("/etc/pam.d/xdm", None).ondemand);
}

#[test]
fn attempt_boundary_precedes_every_supported_include_spelling() {
    for keyword in ["@include", "@INCLUDE", "-@include", "[@include]"] {
        let source = format!("{keyword} common-auth\nsession optional pam_permit.so\n");
        let reader: StackReader = std::rc::Rc::new(|name| {
            (name == "common-auth").then(|| "auth required pam_unix.so\n".to_owned())
        });
        let (wired, changed) =
            with_stack_reader(reader, || wire_greeter_impl(&source, false, true, false));
        assert!(changed, "{keyword}");
        assert_eq!(wired.lines().next(), Some(RESEAL_BEGIN), "{wired}");
    }
}

#[test]
fn login_recipes_reset_before_any_authentication_factor() {
    let stock =
        "auth sufficient pam_example.so\nauth include system-login\nsession include system-login\n";
    for face in [false, true] {
        let (wired, changed) = wire_greeter_impl(stock, face, false, true);
        assert!(changed);
        assert!(wired
            .lines()
            .find(|line| is_auth_directive(line))
            .unwrap()
            .contains("begin reseal"));
    }
    let (wired, changed) = wire_fp_keyring(
        "auth sufficient pam_fprintd.so\nsession optional pam_permit.so\n",
        "gdm-fingerprint",
    );
    assert!(changed);
    assert!(wired.lines().next().unwrap().contains("begin reseal"));
}

#[test]
fn only_greeters_with_session_delivery_defer_wallet_keys() {
    for stock in [
        "auth include system-login\naccount include system-login\nsession include system-login\n",
        "auth substack password-auth\naccount required pam_permit.so\nsession substack password-auth\n",
    ] {
        for ondemand in [false, true] {
            let (greeter, changed) = wire_greeter_impl(stock, true, false, ondemand);
            assert!(changed);
            let face = greeter.lines().find(|line| line.contains("unseal")).unwrap();
            assert!(face.split_whitespace().any(|arg| arg == "defer_wallet"));
            assert!(greeter.lines().any(|line| line == RESEAL_SESSION));
        }
        let (lock, changed) = wire_lock(stock);
        assert!(changed);
        assert!(!lock.contains("defer_wallet"));
        assert!(!lock.contains(RESEAL_SESSION));
    }
}

#[test]
fn include_greeter_line_is_sufficient_plus_kr() {
    // Uniform `sufficient` for every DM; the module's `kr` arg (not the
    // control) drives cold-login keyring-continue. Greeters carry `kr`.
    let greeter = include_greeter_line("ondemand", true);
    assert!(greeter.contains("sufficient"));
    assert!(greeter.contains("pam_irlume.so unseal ondemand kr"));
    assert!(!greeter.contains("success=ok"));
    // A separate warm lock service short-circuits without `kr`.
    let lock = include_greeter_line("ondemand", false);
    assert!(lock.contains("sufficient") && lock.ends_with("unseal ondemand"));
    assert!(!lock.contains(" kr"));
}

#[test]
fn arch_include_layout_uses_sufficient_not_jump() {
    // Arch greeters/lockers use `auth include system-login`/`system-local-login`,
    // an inline include a `success=N` jump can't skip. Both must get the
    // `sufficient` form, not the [success=1] jump that lands mid-include at
    // pam_unix (the bug that made face login/unlock still ask for a password).
    let arch_greeter = "#%PAM-1.0\nauth       include     system-login\naccount    include     system-login\npassword   include     system-login\nsession    include     system-login\n";
    let (g, changed) = wire_greeter_impl(arch_greeter, true, false, true);
    assert!(changed);
    assert!(g.contains("sufficient   pam_irlume.so unseal ondemand kr"));
    assert!(!g.contains("[success=1 default=ignore]   pam_irlume.so unseal"));
    // The face line lands BEFORE the auth include, not after it.
    let face_at = g.find("pam_irlume.so unseal").unwrap();
    let inc_at = g.find("auth       include     system-login").unwrap();
    assert!(face_at < inc_at);

    let arch_lock = "#%PAM-1.0\nauth       include     system-local-login\naccount    include     system-local-login\n";
    let (l, changed) = wire_lock(arch_lock);
    assert!(changed);
    assert!(l.contains("sufficient   pam_irlume.so unseal ondemand"));
    assert!(!l.contains(" kr")); // warm lock: no keyring-continue
    assert!(!l.contains("[success=1"));
}

#[test]
fn fedora_substack_still_uses_the_jump_form() {
    // Regression guard: a Fedora `substack` is atomic for jump counting, so
    // it must keep the [success=1] jump, not switch to sufficient.
    let fedora = "#%PAM-1.0\nauth       substack     password-auth\nauth        optional     pam_permit.so\n";
    let (l, _) = wire_lock(fedora);
    assert!(l.contains("[success=1 default=ignore]   pam_irlume.so unseal ondemand"));
}

/// #583-era research, live-validated on a fresh Omarchy thinkpad: the
/// stock lock's password lane carries the polkit-style consent line
/// (type `yes` in the lock's field fires the camera), the KDE on-demand
/// shape does not apply there, and the line lands ABOVE the whole auth
/// stack because the first auth directive is the faillock preauth.
#[test]
fn omarchy_lock_surface_uses_the_stock_lane_with_the_polkit_recipe() {
    let (svc, wire) = lock_surface_for(true, false);
    assert_eq!(svc.etc, "/etc/pam.d/omarchy-lock-password");
    assert!(svc.vendor.is_none(), "omarchy ships a real /etc file");

    // Byte-for-byte the stock file from a fresh Omarchy 4.0.1 install.
    let stock = "#%PAM-1.0\nauth       required                    pam_faillock.so preauth silent deny=10 unlock_time=120\n-auth      [success=2 default=ignore]  pam_systemd_home.so\nauth       [success=1 default=bad]     pam_unix.so try_first_pass nullok\nauth       [default=die]               pam_faillock.so authfail deny=10 unlock_time=120\nauth       optional                    pam_permit.so\nauth       required                    pam_env.so\nauth       required                    pam_faillock.so authsucc\naccount    include                     system-local-login\n";
    let (wired, changed) = wire(stock);
    assert!(changed);
    let face_at = wired
        .find("auth       [success=done new_authtok_reqd=done abort=die default=ignore]   pam_irlume.so")
        .expect("the exact line the live experiment validated");
    let first_auth = wired
        .find("pam_faillock.so")
        .expect("the stack's first auth line");
    assert!(
        face_at < first_auth,
        "the face line must precede the whole auth stack: {wired}"
    );
    // Idempotent: the module present means a second pass changes nothing.
    let (_, again) = wire(&wired);
    assert!(!again);

    // Non-omarchy keeps the KDE lane and its own recipe, untouched.
    let (kde_svc, kde_wire) = lock_surface_for(false, false);
    assert_eq!(kde_svc.etc, "/etc/pam.d/kde");
    let kde_stock = "#%PAM-1.0\nauth       include     system-local-login\naccount    include     system-local-login\n";
    let (w, changed) = kde_wire(kde_stock);
    assert!(changed);
    assert!(w.contains("ondemand"), "KDE keeps the on-demand shape");
}

/// Live-validated on Mint 22.3 (#585-era): the Cinnamon screensaver's
/// Debian include-layout takes the SAME on-demand recipe as KDE, and its
/// dialog submits empty fields, so empty-Enter arms the camera there.
/// Omarchy, when present, still wins the lock.
#[test]
fn cinnamon_lock_surface_takes_the_kde_recipe_when_present() {
    let (svc, wire) = lock_surface_for(false, true);
    assert_eq!(svc.etc, "/etc/pam.d/cinnamon-screensaver");

    // Byte-for-byte the stock file from a Mint 22.3 install.
    let stock = "@include common-auth\nauth optional pam_gnome_keyring.so\n";
    let (wired, changed) = wire(stock);
    assert!(changed);
    assert!(
        wired.contains("sufficient   pam_irlume.so unseal ondemand"),
        "the on-demand line the live experiment validated: {wired}"
    );
    let face_at = wired.find("pam_irlume.so").expect("face line");
    let inc_at = wired.find("@include common-auth").expect("the include");
    assert!(face_at < inc_at, "face line leads the include");
    // Idempotent.
    let (_, again) = wire(&wired);
    assert!(!again);

    // Omarchy outranks Cinnamon when both signals somehow exist.
    let (omarchy_svc, _) = lock_surface_for(true, true);
    assert_eq!(omarchy_svc.etc, "/etc/pam.d/omarchy-lock-password");
}

#[test]
fn gdm_ondemand_is_version_gated() {
    // Modern GNOME (validated on 50) → on-demand; older → facefirst; unknown
    // → facefirst (conservative). Boundary at the documented cutoff.
    assert!(gdm_uses_ondemand(Some(50)));
    assert!(gdm_uses_ondemand(Some(GDM_ONDEMAND_MIN_GNOME)));
    assert!(!gdm_uses_ondemand(Some(GDM_ONDEMAND_MIN_GNOME - 1)));
    assert!(!gdm_uses_ondemand(Some(3))); // GNOME 3.x-era
    assert!(!gdm_uses_ondemand(None)); // undetected → facefirst
}

#[test]
fn greeter_wiring_is_idempotent() {
    let (w1, _) = wire_greeter_impl(GDM, true, true, false);
    let (w2, changed) = wire_greeter_impl(&w1, true, true, false);
    assert!(!changed);
    assert_eq!(w1, w2);
}

#[test]
fn method_switch_reconciles_the_line_set() {
    // face-only → (strip) → keyring-only must actually change the lines
    // (the method-switch case the old skip-if-present logic silently no-op'd).
    let (face_only, _) = wire_greeter_impl(GDM, true, false, false);
    assert!(
        face_only.contains("pam_irlume.so unseal") && !face_only.contains("pam_irlume.so keyring")
    );
    let (base, stripped) = unwire_lines(&face_only);
    assert!(stripped && !base.contains(MODULE));
    let (keyring_only, _) = wire_greeter_impl(&base, false, true, false);
    assert!(
        keyring_only.contains("pam_irlume.so keyring")
            && !keyring_only.contains("pam_irlume.so unseal")
    );
    assert_ne!(face_only, keyring_only);
}

#[test]
fn unwire_keeps_a_foreign_pam_permit() {
    let stack = "auth optional pam_permit.so\nauth substack password-auth\n";
    let (clean, _) = unwire_lines(stack);
    assert!(clean.contains("pam_permit.so")); // foreign permit survives
}

#[test]
fn single_stanza_and_unwire_roundtrip() {
    let base = "#%PAM-1.0\nauth required pam_unix.so\nsession required pam_unix.so\n";
    let (w, c) = wire_verify_service(base);
    assert!(c && content_has_module(&w));
    let (back, changed) = unwire_lines(&w);
    assert!(changed && !content_has_module(&back));
}

#[test]
fn kde_lock_is_ondemand_not_ambient_wait() {
    let (w, changed) = wire_lock(KDE_LOCK);
    assert!(changed);
    // consent-driven on-demand, never the ambient `wait` mode, no reseal.
    assert!(w.contains("pam_irlume.so unseal ondemand"));
    assert!(!w.contains("pam_irlume.so wait"));
    assert!(!w.contains("reseal"));
    // face-first before the password substack, with the permit landing.
    let lines: Vec<&str> = w.lines().collect();
    let face = lines
        .iter()
        .position(|l| l.contains("unseal ondemand"))
        .unwrap();
    let substack = lines
        .iter()
        .position(|l| l.contains("substack      password-auth"))
        .unwrap();
    assert!(face < substack);
    assert!(w.contains("pam_permit.so") && w.contains("irlume-landing"));
    // fully reversible.
    let (back, undone) = unwire_lines(&w);
    assert!(undone && !content_has_module(&back));
}

// Regression: 0956be5. `login disable --apply` without --with-sudo left
// /etc/pam.d/sudo wired; disable must put sudo in scope regardless of the
// flag, while enable keeps face-sudo opt-in.
#[test]
fn disable_always_unwires_sudo_even_without_the_flag() {
    assert!(sudo_in_scope(false, false)); // the bug: this used to be false
    assert!(sudo_in_scope(false, true));
    assert!(sudo_in_scope(true, true));
    assert!(!sudo_in_scope(true, false)); // enable stays opt-in
}

#[test]
fn disable_always_unwires_polkit_even_without_the_flag() {
    assert!(polkit_in_scope(false, false));
    assert!(polkit_in_scope(false, true));
    assert!(polkit_in_scope(true, true));
    assert!(!polkit_in_scope(true, false)); // enable stays opt-in
}

#[test]
fn verify_service_inserts_the_stanza_before_the_first_auth_line() {
    // Fedora vendor layout (include system-auth) and Debian's @include
    // layout both anchor on the first auth directive; the stanza must land
    // above it so the face runs before the password modules, and the line
    // must be plain verify: no `unseal` (the daemon refuses credential
    // release for polkit anyway) and no mode arg.
    for stock in [
        "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n",
        "#%PAM-1.0\n@include common-auth\n@include common-account\n",
    ] {
        let (wired, changed) = wire_verify_service(stock);
        assert!(changed, "{stock:?}");
        let face = wired
            .lines()
            .position(|l| l.contains(MODULE))
            .expect("stanza present");
        let first_auth = wired
            .lines()
            .position(|l| {
                !l.contains(MODULE) && (l.starts_with("auth") || l.starts_with("@include"))
            })
            .unwrap();
        assert!(face < first_auth, "{wired}");
        let line = wired.lines().nth(face).unwrap();
        assert!(
            !line.contains("unseal") && !line.contains("ondemand"),
            "{line}"
        );
        // Idempotent and fully reversible.
        assert!(!wire_verify_service(&wired).1);
        let (back, undone) = unwire_lines(&wired);
        assert!(undone && !content_has_module(&back));
    }
}

/// A kept surface is this run's to record only while the file reads as it
/// did before: replaced or removed meanwhile, it is recorded as it stands.
#[test]
fn a_kept_surface_must_read_as_before() {
    let text = "auth include system-auth\n";
    let digest = crate::logintx::sha256_hex(text.as_bytes());
    assert!(!changed_since_read(Some(text), &digest));
    assert!(changed_since_read(Some(text), crate::logintx::ABSENT));
    assert!(changed_since_read(
        Some(text),
        &crate::logintx::sha256_hex(b"auth include other\n")
    ));
    assert!(!changed_since_read(None, crate::logintx::ABSENT));
    assert!(changed_since_read(None, &digest));
}

/// A kept surface stays kept only once its after-state was read; a read
/// failure after the decision leads with the I/O error and is not kept,
/// so the marker does not follow it as a plain refusal.
#[test]
fn a_kept_surface_needs_its_after_state() {
    let refusal = Some("kept: would move a jump".to_string());
    let io = Some("read /etc/pam.d/x after changing it: Is a directory".to_string());
    assert_eq!(
        settle_surface(refusal.clone(), None, true),
        (refusal.clone(), true)
    );
    let (error, kept) = settle_surface(refusal.clone(), io.clone(), true);
    assert!(!kept);
    let error = error.unwrap();
    assert!(
        error.starts_with("read /etc/pam.d/x after changing it"),
        "{error}"
    );
    assert!(error.contains("would move a jump"), "{error}");
    // Not kept: the write's error leads as before, else the read's.
    assert_eq!(
        settle_surface(Some("write failed".into()), io.clone(), false),
        (Some("write failed".to_string()), false)
    );
    assert_eq!(settle_surface(None, io.clone(), false), (io, false));
    assert_eq!(settle_surface(None, None, false), (None, false));
}

/// An administrator's gate above the password step stays above irlume's
/// line, so a face cannot answer a prompt the gate refuses: the stanza
/// goes just above the password step, not above the first auth line. A
/// numeric jump that would then count irlume's line keeps the stanza
/// above that jump, where nothing counts it.
#[test]
fn verify_stanza_stays_below_an_administrators_gate() {
    let gated = "#%PAM-1.0\n\
                 auth       requisite    pam_succeed_if.so user ingroup wheel\n\
                 auth       include      system-auth\n\
                 account    include      system-auth\n";
    for (wired, changed) in [wire_verify_service(gated), wire_polkit_service(gated)] {
        assert!(changed);
        let at = |needle: &str| wired.lines().position(|l| l.contains(needle)).unwrap();
        assert!(at("pam_succeed_if.so") < at(MODULE), "{wired}");
        assert!(at(MODULE) < at("auth       include"), "{wired}");
    }
    let unix = "auth required pam_env.so\n\
                auth requisite pam_nologin.so\n\
                auth required pam_unix.so\n";
    let (wired, _) = wire_verify_service(unix);
    let at = |needle: &str| wired.lines().position(|l| l.contains(needle)).unwrap();
    assert!(
        at("pam_nologin.so") < at(MODULE) && at(MODULE) < at("pam_unix.so"),
        "{wired}"
    );
    // `success=1` skips the password include for some users; a line between
    // them would be what it skips instead, so the stanza goes above it.
    let jumped = "auth [success=1 default=ignore] pam_succeed_if.so user ingroup nopasswd\n\
                  auth include system-auth\n\
                  auth required pam_deny.so\n";
    let (wired, _) = wire_verify_service(jumped);
    assert_eq!(
        wired.lines().position(|l| l.contains(MODULE)),
        Some(0),
        "{wired}"
    );
}

/// Disabling a stack irlume edits in place removes its lines, unless a
/// numeric jump another line carries counts them: then they become
/// inactive lines in their places, as in an override, so the jump lands
/// where it did.
#[test]
fn an_in_place_strip_keeps_jumps_that_count_irlumes_lines() {
    let plain = format!("{VERIFY_STANZA}\nauth include system-auth\n");
    let (body, _, message) = strip_in_place("/etc/pam.d/sudo", &plain, false);
    assert_eq!(body.as_deref(), Some("auth include system-auth\n"));
    assert!(message.contains("stripped irlume lines"), "{message}");

    let counted = format!(
        "auth [success=2 default=ignore] pam_succeed_if.so user ingroup fast\n\
         {VERIFY_STANZA}\n\
         auth required pam_unix.so\n\
         auth required pam_deny.so\n\
         auth required pam_permit.so\n"
    );
    let (body, change, message) = strip_in_place("/etc/pam.d/sudo", &counted, false);
    let body = body.expect("inactive lines written");
    assert_eq!(change, PlannedChange::StripInPlace);
    assert!(!body.contains(MODULE), "{body}");
    assert_eq!(body.lines().count(), counted.lines().count(), "{body}");
    assert!(body.lines().nth(1).unwrap().contains(INERT_TAG), "{body}");
    assert!(
        message.contains("inactive pam_permit.so lines"),
        "{message}"
    );
    // The jump and the line it would land on, by their numbers, not
    // their text.
    assert!(
        message.contains("without them the jump on line 1 would land on line 5"),
        "{message}"
    );
    assert!(!message.contains("ingroup fast"), "{message}");
    // The next disable while the jump still counts them writes nothing;
    // once the jump is gone it takes the inactive lines out.
    let (again, change, message) = strip_in_place("/etc/pam.d/sudo", &body, false);
    assert_eq!(
        (again, change),
        (None, PlannedChange::NotWired),
        "{message}"
    );
    let unjumped = body.replacen("[success=2 default=ignore]", "requisite", 1);
    let (clean, change, _) = strip_in_place("/etc/pam.d/sudo", &unjumped, false);
    assert_eq!(change, PlannedChange::StripInPlace);
    assert!(!clean.unwrap().contains(INERT_TAG));
}

/// `login disable` then `login enable` on a stack irlume edits in place,
/// where a numeric jump counts irlume's line: the disable leaves an
/// inactive line in its place, and the enable puts irlume's line back in
/// that place, so the jump lands on the same module throughout. Taking
/// the inactive line out and wiring the stack without it made the jump
/// land one module further (#859).
#[test]
fn an_in_place_disable_and_enable_keep_every_landing() {
    type Wire = fn(&str) -> (String, bool);
    for (tag, stanza, wire) in [
        ("refill-sudo", VERIFY_STANZA, wire_verify_service as Wire),
        (
            "refill-polkit",
            POLKIT_VERIFY_STANZA,
            wire_polkit_service as Wire,
        ),
    ] {
        let dir = TestDir::new(tag);
        let etc = dir.0.join("stack");
        let wired = counted_verify_stack(stanza);
        std::fs::write(&etc, &wired).unwrap();
        let svc = Svc {
            etc: leak(&etc),
            vendor: None,
        };
        let off = wire_service(&svc, false, true, &wire).unwrap();
        assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
        let held = std::fs::read_to_string(&etc).unwrap();
        assert!(held.lines().nth(1).unwrap().contains(INERT_TAG), "{held}");
        assert!(overrides::jump_shifts(&wired, &held).is_empty(), "{held}");

        let on = wire_service(&svc, true, true, &wire).unwrap();
        assert_eq!(on.change, PlannedChange::Wire, "{on}");
        assert!(!on.unmet, "{on}");
        let rewired = std::fs::read_to_string(&etc).unwrap();
        assert!(
            overrides::jump_shifts(&held, &rewired).is_empty(),
            "the jump must land where it did while the inactive line held the \
             place:\n{held}\n{rewired}"
        );
        assert_eq!(rewired, wired, "the round trip gives back the wired stack");
        assert!(on.message.contains("inactive lines held"), "{on}");
        let again = wire_service(&svc, true, true, &wire).unwrap();
        assert_eq!(again.change, PlannedChange::AlreadyCorrect, "{again}");
    }
}

/// The enable decision for a stack irlume edits in place, by the lines it
/// holds: inactive lines a jump counts are refilled, or the stack is left
/// as it is when irlume's lines do not fit them; every other stack is
/// wired as the recipe has it, except one whose irlume lines are already
/// the recipe's in the places a jump counts, which is already correct.
/// A gate an administrator adds between a held place and the password
/// step after a disable is a line the recipe puts above irlume's line;
/// refilling the place would put irlume's `sufficient` line above the
/// gate, and a face match would end the stack before the gate ran. The
/// refill is refused; a line the recipe puts below irlume's line (the
/// jump the place is kept for) may stay above it.
#[test]
fn an_in_place_refill_keeps_the_recipes_gates_above_irlumes_line() {
    let jump = "auth [success=1 default=ignore] pam_succeed_if.so user ingroup fast";
    let gate = "auth requisite pam_succeed_if.so user ingroup wheel";
    let step = "auth substack system-login";
    let current = overrides::neutralize(&format!("{jump}\n{VERIFY_STANZA}\n{gate}\n{step}\n"));
    assert!(current.contains(INERT_TAG), "{current}");
    let below_gate = format!("{jump}\n{gate}\n{VERIFY_STANZA}\n{step}\n");
    assert_eq!(overrides::refill(&current, &below_gate), None);
    assert!(!overrides::recipe_lines_above_stay_above(
        &format!("{jump}\n{VERIFY_STANZA}\n{gate}\n{step}\n"),
        &below_gate
    ));
    // The recipe putting the line above the jump and the gate leaves the
    // refill free to hold the jump's place.
    let on_top = format!("{VERIFY_STANZA}\n{jump}\n{gate}\n{step}\n");
    assert!(overrides::recipe_lines_above_stay_above(
        &format!("{jump}\n{VERIFY_STANZA}\n{gate}\n{step}\n"),
        &on_top
    ));
    // Only a line with a numeric jump may move above irlume's line: a
    // keyring consumer the recipe keeps below it (it reads the password
    // irlume's line releases) refuses the refill.
    let consumer = "auth optional pam_gnome_keyring.so";
    assert!(!overrides::recipe_lines_above_stay_above(
        &format!("{consumer}\n{VERIFY_STANZA}\n{step}\n"),
        &format!("{VERIFY_STANZA}\n{consumer}\n{step}\n"),
    ));
    // irlume's own tagged keyring consumer is ordered the same way: it
    // must stay below the keyring unseal line the recipe puts above it.
    let tagged =
        format!("auth       optional                     pam_gnome_keyring.so {KEYRING_TAG}");
    assert!(is_irlume_line(&tagged), "{tagged}");
    assert!(!overrides::recipe_lines_above_stay_above(
        &format!("{tagged}\n{KEYRING_UNSEAL}\n{step}\n"),
        &format!("{KEYRING_UNSEAL}\n{tagged}\n{step}\n"),
    ));
    // Only lines of irlume's line's own phase are ordered: a session line
    // moved across an auth line is not, in either direction, while an
    // `@include common-auth` is an auth line.
    let session = "session optional pam_umask.so";
    assert!(overrides::recipe_lines_above_stay_above(
        &format!("{session}\n{VERIFY_STANZA}\n{gate}\n{step}\n"),
        &format!("{VERIFY_STANZA}\n{gate}\n{session}\n{step}\n"),
    ));
    assert!(overrides::recipe_lines_above_stay_above(
        &format!("{VERIFY_STANZA}\n{gate}\n{step}\n{session}\n"),
        &format!("{session}\n{VERIFY_STANZA}\n{gate}\n{step}\n"),
    ));
    assert!(!overrides::recipe_lines_above_stay_above(
        &format!("{VERIFY_STANZA}\n@include common-auth\n"),
        &format!("@include common-auth\n{VERIFY_STANZA}\n"),
    ));
    // An `@include` brings in every phase of its file, whatever its
    // name: one the recipe puts above irlume's session line stays above.
    assert!(!overrides::recipe_lines_above_stay_above(
        &format!("{RESEAL_SESSION}\n@include system-auth\n"),
        &format!("@include system-auth\n{RESEAL_SESSION}\n"),
    ));
    // Comments and blank lines do not order anything.
    assert!(overrides::recipe_lines_above_stay_above(
        &format!("{VERIFY_STANZA}\n# moved by hand\n\n{gate}\n{step}\n"),
        &format!("# moved by hand\n{VERIFY_STANZA}\n{gate}\n{step}\n"),
    ));
}

/// A place a disable held stops being the verify line's place once the
/// password step moves across it: an administrator who moves
/// `pam_unix.so` above the inactive line, while the jump still counts it,
/// would otherwise get irlume's line back below the password step, where
/// the recipe never puts it. The enable refuses and leaves the stack.
#[test]
fn an_in_place_refill_keeps_the_verify_line_above_the_password_step() {
    let etc = "/etc/pam.d/sudo";
    for (stanza, wire) in [
        (
            VERIFY_STANZA,
            wire_verify_service as fn(&str) -> (String, bool),
        ),
        (POLKIT_VERIFY_STANZA, wire_polkit_service),
    ] {
        let held = overrides::neutralize(&counted_verify_stack(stanza));
        let lines: Vec<&str> = held.lines().collect();
        assert!(lines[1].contains(INERT_TAG) && lines[2].contains("pam_unix.so"));
        let moved = format!(
            "{}\n{}\n{}\n{}\n",
            lines[0],
            lines[2],
            lines[1],
            lines[3..].join("\n")
        );
        let (wired, changed) = wire(&unwire_lines(&moved).0);
        assert!(changed, "{moved}");
        assert!(
            matches!(
                keep_places(etc, &moved, &wired),
                Some(KeptPlaces::Refused(_))
            ),
            "{moved}"
        );
        // Only auth lines are held to the step's side: a session line on
        // either side of it does not matter.
        let step = "auth required pam_unix.so";
        assert!(overrides::same_side_of_the_password_step(
            &format!("{stanza}\n{RESEAL_SESSION}\n{step}\n"),
            &format!("{stanza}\n{step}\n{RESEAL_SESSION}\n"),
        ));
        // The unmoved stack is still refilled in its place.
        let (wired, _) = wire(&unwire_lines(&held).0);
        assert!(
            matches!(keep_places(etc, &held, &wired), Some(KeptPlaces::Filled(_))),
            "{held}"
        );
    }
}

#[test]
fn an_in_place_enable_refills_only_places_a_jump_counts() {
    let etc = "/etc/pam.d/sudo";
    let decide = |current: &str, wire: fn(&str) -> (String, bool)| {
        let (wired, changed) = wire(&unwire_lines(current).0);
        assert!(changed, "{current}");
        keep_places(etc, current, &wired)
    };
    for (stanza, wire) in [
        (
            VERIFY_STANZA,
            wire_verify_service as fn(&str) -> (String, bool),
        ),
        (POLKIT_VERIFY_STANZA, wire_polkit_service),
    ] {
        let counted = counted_verify_stack(stanza);
        let held = overrides::neutralize(&counted);
        assert!(held.contains(INERT_TAG), "{held}");
        assert_eq!(
            decide(&held, wire),
            Some(KeptPlaces::Filled(counted.clone()))
        );
        // Already the recipe's line in the place the jump counts. With
        // CRLF endings the bytes differ, so it is not `Unchanged`;
        // `wire_service` keeps such a file before this, since PAM reads
        // each carriage return as part of its line.
        assert_eq!(decide(&counted, wire), Some(KeptPlaces::Unchanged));
        assert_eq!(decide(&counted.replace('\n', "\r\n"), wire), None);
        // Inactive lines no jump counts: wired as the recipe has it.
        let unjumped = held.replacen("[success=2 default=ignore]", "requisite", 1);
        assert_eq!(decide(&unjumped, wire), None);
        // Stacks without inactive lines are the recipe's to wire.
        let gated = "auth requisite pam_succeed_if.so user ingroup wheel\n\
                     auth include system-auth\n";
        let on_top = format!("{stanza}\n{gated}");
        for stack in [gated, on_top.as_str(), "auth include system-auth\n"] {
            assert_eq!(decide(stack, wire), None, "{stack}");
        }
    }
    // A sudo stanza held by a disable is refilled with polkit's, since both
    // are the plain verify job; an inactive line for another job does not
    // fit, and the stack is left as it is rather than the jump moved.
    let held = overrides::neutralize(&counted_verify_stack(VERIFY_STANZA));
    assert_eq!(
        decide(&held, wire_polkit_service),
        Some(KeptPlaces::Filled(counted_verify_stack(
            POLKIT_VERIFY_STANZA
        )))
    );
    let odd = held.replacen(INERT_TAG, &format!("{INERT_TAG} unseal"), 1);
    match decide(&odd, wire_verify_service) {
        Some(KeptPlaces::Refused(message)) => {
            assert!(
                message.starts_with("⚠ /etc/pam.d/sudo: not wired"),
                "{message}"
            );
            // The jump's line and its landing by their numbers.
            assert!(
                message.contains("the jump on line 1 would then land on line 5"),
                "{message}"
            );
            assert!(!message.contains("ingroup fast"), "{message}");
        }
        other => panic!("expected a refusal: {other:?}"),
    }
}

/// A numeric jump in a stack an `include` above irlume's lines names
/// that lands past it counts those lines (#934), so an enable of a
/// stack irlume edits in place keeps them where they are: inactive
/// lines a disable left are refilled in their places, and a stack whose
/// places do not fit is left as it is. An include below irlume's lines
/// of the phase it feeds holds nothing.
#[test]
fn an_in_place_enable_holds_the_places_an_included_jump_counts() {
    let dir = TestDir::new("inplace-included-jump");
    let etc = dir.0.join("sudo");
    std::fs::write(
        dir.0.join("leap-auth"),
        "auth [success=3 default=die] pam_foo.so\n",
    )
    .unwrap();
    let stock = format!(
        "auth       include       leap-auth\n{VERIFY_STANZA}\n             auth       required      pam_unix.so\nauth       required      pam_deny.so\n"
    );
    let decide = |current: &str| {
        with_stack_reader(stack_reader(&etc.display().to_string()), || {
            let (wired, changed) = wire_verify_service(&unwire_lines(current).0);
            assert!(changed, "{current}");
            keep_places("/etc/pam.d/sudo", current, &wired)
        })
    };
    let held = overrides::neutralize(&stock);
    assert!(held.contains(INERT_TAG), "{held}");
    // The recipe puts the verify line before this include, so an inactive
    // place after it cannot be refilled without moving that line.
    match decide(&held) {
        Some(KeptPlaces::Refused(message)) => {
            assert!(message.contains("the include on line 1"), "{message}");
        }
        other => panic!("expected a refusal: {other:?}"),
    }
    // Moving the inactive place does not make the recipe's line fit.
    let lines: Vec<&str> = held.lines().collect();
    let moved = format!(
        "{}\n{}\n{}\n{}\n",
        lines[0],
        lines[2],
        lines[1],
        lines[3..].join("\n")
    );
    match decide(&moved) {
        Some(KeptPlaces::Refused(message)) => {
            assert!(message.contains("the include on line 1"), "{message}");
            assert!(!message.contains("leap-auth"), "{message}");
        }
        other => panic!("expected a refusal: {other:?}"),
    }
    // An include below irlume's lines of the phase it feeds: the
    // recipe's own write.
    let below = format!(
        "{VERIFY_STANZA}\nauth       include       leap-auth\n             auth       required      pam_unix.so\nauth       required      pam_deny.so\n"
    );
    let held_below = overrides::neutralize(&below);
    assert_eq!(decide(&held_below), None);
}

/// The second include expands in the parent chain too. Counting it as
/// one line would miss a jump from the first include that reaches past
/// those expanded lines and counts irlume's line.
#[test]
fn an_included_jump_counts_past_a_second_include() {
    let dir = TestDir::new("nested-included-jump");
    let etc = dir.0.join("sudo");
    std::fs::write(
        dir.0.join("leap-auth"),
        "auth [success=4 default=die] pam_foo.so\n",
    )
    .unwrap();
    std::fs::write(
        dir.0.join("middle"),
        "auth optional pam_one.so\nauth optional pam_two.so\nauth optional pam_three.so\n",
    )
    .unwrap();
    let current = format!(
        "auth include leap-auth\nauth include middle\n{VERIFY_STANZA}\nauth required pam_unix.so\n"
    );
    let stripped = unwire_lines(&current).0;
    let shifts = with_stack_reader(stack_reader(&etc.display().to_string()), || {
        overrides::jump_shifts(&current, &stripped)
    });
    assert!(!shifts.is_empty(), "the included jump should move");
    assert!(
        overrides::shift_reason(&shifts, &[overrides::Names::whole(&current)])
            .contains("the include on line 1"),
        "the first include should be named"
    );
    std::fs::write(
        dir.0.join("short-leap"),
        "auth [success=1 default=die] pam_foo.so\n",
    )
    .unwrap();
    let within_middle = current.replace("leap-auth", "short-leap");
    let stripped = unwire_lines(&within_middle).0;
    let shifts = with_stack_reader(stack_reader(&etc.display().to_string()), || {
        overrides::jump_shifts(&within_middle, &stripped)
    });
    assert!(
        shifts.is_empty(),
        "a jump landing inside the second include should stay there"
    );
}

/// A later include with no auth modules contributes no jump-counted
/// line. Treating its directive as one line hides a moved landing.
#[test]
fn an_empty_intervening_include_does_not_hide_a_moved_jump() {
    let dir = TestDir::new("empty-intervening-include");
    let etc = dir.0.join("sudo");
    std::fs::write(
        dir.0.join("leap-auth"),
        "auth [success=1 default=die] pam_foo.so\n",
    )
    .unwrap();
    std::fs::write(dir.0.join("empty-auth"), "account required pam_unix.so\n").unwrap();
    let before = "auth include leap-auth\nauth include empty-auth\nauth required pam_unix.so\n";
    let after = format!("{before}{VERIFY_STANZA}\n");
    let shifts = with_stack_reader(stack_reader(&etc.display().to_string()), || {
        overrides::jump_shifts(before, &after)
    });
    assert!(!shifts.is_empty(), "the included jump should move");
}

/// A vendor change can move the bare target even when the old and new
/// wired files still land on the same irlume role.
#[test]
fn a_vendor_change_rechecks_an_included_jumps_bare_landing() {
    let dir = TestDir::new("included-vendor-change");
    let etc = dir.0.join("sudo");
    std::fs::write(
        dir.0.join("leap-auth"),
        "auth [success=1 default=die] pam_foo.so\n",
    )
    .unwrap();
    let before = format!(
        "auth include leap-auth\nauth required pam_gate.so\n{VERIFY_STANZA}\nauth required pam_old.so\n"
    );
    let after = before.replace("pam_old.so", "pam_new.so");
    let shifts = with_stack_reader(stack_reader(&etc.display().to_string()), || {
        overrides::jumps_moved_by_irlume(&before, &after)
    });
    assert!(!shifts.is_empty(), "the changed vendor landing should hold");
}

/// First-time in-place wiring has no inactive or active irlume line to
/// refill, but an included jump can still count the new face block.
#[test]
fn a_first_in_place_enable_refuses_to_move_an_included_jump() {
    let dir = TestDir::new("first-inplace-included-jump");
    ship_fedora_stacks(&dir.0);
    let etc = dir.0.join("kde");
    std::fs::write(
        dir.0.join("leap-auth"),
        "auth [success=1 default=die] pam_foo.so\n",
    )
    .unwrap();
    let before = "auth include leap-auth\nauth substack password-auth\nauth required pam_deny.so\n";
    std::fs::write(&etc, before).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let planned = wire_service(&svc, true, false, &wire_lock).unwrap();
    assert_eq!(
        planned.change,
        PlannedChange::KeepEditedOverride,
        "{planned}"
    );
    assert!(planned.unmet, "{planned}");
    assert!(
        planned.message.contains("the include on line 1"),
        "{planned}"
    );
    let applied = wire_service(&svc, true, true, &wire_lock).unwrap();
    assert_eq!(
        applied.change,
        PlannedChange::KeepEditedOverride,
        "{applied}"
    );
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), before);
    // Landing on the first parent line moves as well when the face line
    // is inserted between this include and the password substack.
    std::fs::write(
        dir.0.join("leap-auth"),
        "auth [success=1 default=die] pam_foo.so\nauth required pam_bar.so\n",
    )
    .unwrap();
    let planned = wire_service(&svc, true, false, &wire_lock).unwrap();
    assert_eq!(
        planned.change,
        PlannedChange::KeepEditedOverride,
        "{planned}"
    );
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), before);
    // The same included jump below the changed block does not count any
    // new line; first-time wiring still proceeds there.
    let safe = "auth substack password-auth\nauth include leap-auth\nauth required pam_deny.so\nauth required pam_unix.so\n";
    std::fs::write(&etc, safe).unwrap();
    let applied = wire_service(&svc, true, true, &wire_lock).unwrap();
    assert_eq!(applied.change, PlannedChange::Wire, "{applied}");
}

/// A refusal on an enable writes nothing and fails the run: a greeter a
/// disable left with inactive lines where a jump counts them, and whose
/// configuration now wants a face line those lines have no place for.
#[test]
fn an_in_place_enable_that_would_move_a_jump_leaves_the_stack() {
    let dir = TestDir::new("refill-refused");
    ship_fedora_stacks(&dir.0);
    let etc = dir.0.join("gdm-password");
    let base = "auth       required     pam_env.so\n\
                auth       [success=2 default=ignore] pam_succeed_if.so user ingroup kiosk\n\
                auth       substack     password-auth\n\
                auth       optional     pam_gnome_keyring.so\n\
                session    substack     password-auth\n";
    let reseal_only = |c: &str| wire_greeter_impl(c, false, false, false);
    let with_face = |c: &str| wire_greeter_impl(c, true, false, false);
    let (wired, _) = reseal_only(base);
    std::fs::write(&etc, &wired).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let off = wire_service(&svc, false, true, &reseal_only).unwrap();
    assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
    let held = std::fs::read_to_string(&etc).unwrap();
    assert!(held.contains(INERT_TAG), "{held}");
    let on = wire_service(&svc, true, true, &with_face).unwrap();
    assert_eq!(on.change, PlannedChange::KeepEditedOverride, "{on}");
    assert!(on.unmet, "{on}");
    assert!(on.message.contains("do not fit"), "{on}");
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), held);
    assert!(!dir.0.join(format!("gdm-password{BACKUP}")).exists());
}

/// Greeters and lock screens irlume edits in place take the same path:
/// with face login turned off between a disable and an enable, the face
/// line's place stays held by an inactive line, so the jump that counts
/// it lands where it did, and turning face login on again fills it.
#[test]
fn an_in_place_greeter_keeps_an_unused_place_held() {
    let dir = TestDir::new("refill-greeter");
    ship_fedora_stacks(&dir.0);
    let etc = dir.0.join("gdm-password");
    let base = "auth       required     pam_env.so\n\
                auth       [success=4 default=ignore] pam_succeed_if.so user ingroup kiosk\n\
                auth       substack     password-auth\n\
                auth       optional     pam_gnome_keyring.so\n\
                session    substack     password-auth\n";
    let with_face = |c: &str| wire_greeter_impl(c, true, false, false);
    let reseal_only = |c: &str| wire_greeter_impl(c, false, false, false);
    let (wired, _) = with_face(base);
    std::fs::write(&etc, &wired).unwrap();
    let svc = Svc {
        etc: leak(&etc),
        vendor: None,
    };
    let off = wire_service(&svc, false, true, &with_face).unwrap();
    assert_eq!(off.change, PlannedChange::StripInPlace, "{off}");
    let held = std::fs::read_to_string(&etc).unwrap();
    let on = wire_service(&svc, true, true, &reseal_only).unwrap();
    assert_eq!(on.change, PlannedChange::Wire, "{on}");
    assert!(on.message.contains("still holds the place"), "{on}");
    let partial = std::fs::read_to_string(&etc).unwrap();
    assert!(
        overrides::jump_shifts(&held, &partial).is_empty(),
        "{partial}"
    );
    assert!(!content_has_module(&held), "{held}");
    assert!(
        partial.lines().any(|l| l == RESEAL_AUTH)
            && partial
                .lines()
                .any(|l| l.contains(&format!("{INERT_TAG} unseal"))),
        "{partial}"
    );
    let face = wire_service(&svc, true, true, &with_face).unwrap();
    assert!(!face.unmet, "{face}");
    assert_eq!(
        std::fs::read_to_string(&etc).unwrap(),
        scope_attempt_markers(&wired, service_name(svc.etc))
    );
}

#[test]
fn verify_service_skips_a_file_with_no_auth_phase() {
    // With no auth anchor the stanza would become the ONLY auth module, and
    // a failed face (IGNORE) would then fail the prompt outright instead of
    // cascading to the password. Must skip, not append.
    let stock = "#%PAM-1.0\nsession    include      system-auth\n";
    let (out, changed) = wire_verify_service(stock);
    assert!(!changed);
    assert_eq!(out, stock);
}

#[test]
fn polkit_service_inserts_the_abort_die_stanza() {
    // A shake must be able to CLOSE the polkit dialog, which needs the control
    // to `die` on PAM_ABORT; a plain `sufficient` `default=ignore`s it (pam.conf
    // (5)). So the polkit stanza carries `abort=die`, unlike sudo's `sufficient`.
    for stock in [
        "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n",
        "#%PAM-1.0\n@include common-auth\n@include common-account\n",
    ] {
        let (wired, changed) = wire_polkit_service(stock);
        assert!(changed, "{stock:?}");
        let face = wired
            .lines()
            .find(|l| l.contains(MODULE))
            .expect("stanza present");
        assert!(
            face.contains("abort=die"),
            "polkit line must die on abort: {face}"
        );
        assert!(!face.contains("unseal"), "polkit is verify-only: {face}");
        // Above the first non-irlume auth anchor, like the sudo verify stanza.
        let face_i = wired.lines().position(|l| l.contains(MODULE)).unwrap();
        let anchor_i = wired
            .lines()
            .position(|l| {
                !l.contains(MODULE) && (l.starts_with("auth") || l.starts_with("@include"))
            })
            .unwrap();
        assert!(face_i < anchor_i, "{wired}");
        // Idempotent and fully reversible.
        assert!(
            !wire_polkit_service(&wired).1,
            "second wire is a no-op: {wired}"
        );
        let (back, undone) = unwire_lines(&wired);
        assert!(undone && !content_has_module(&back));
    }
}

#[test]
fn migrating_an_old_polkit_line_yields_the_abort_die_control() {
    // An older irlume wired polkit-1 with a plain `sufficient` line, under which
    // a shake's PAM_ABORT is `default=ignore`d and the dialog never closes.
    // `login reconcile`/`enable` must migrate it to the abort=die control. In
    // production that happens in `wire_service`, which strips every irlume line
    // with `unwire_lines` and THEN calls `wire_polkit_service` on the clean base.
    // Test that exact composition (not `wire_polkit_service` alone, which by
    // design refuses a file that still has the module), so the migration the doc
    // promises is the migration a real re-wire performs.
    let old = format!(
        "#%PAM-1.0\nauth       sufficient                   {MODULE}\n\
         auth       include      system-auth\naccount    include      system-auth\n"
    );
    let (base, stripped) = unwire_lines(&old);
    assert!(stripped, "the old irlume line must be stripped first");
    assert!(
        !content_has_module(&base),
        "no irlume line survives the strip: {base}"
    );
    let (wired, changed) = wire_polkit_service(&base);
    assert!(
        changed && wired.contains("abort=die"),
        "migrated line must die on abort: {wired}"
    );
    // Exactly ONE irlume line, and no plain-`sufficient` control survives.
    assert_eq!(
        wired.lines().filter(|l| l.contains(MODULE)).count(),
        1,
        "migration must not duplicate the irlume line: {wired}"
    );
    assert!(
        !wired
            .lines()
            .any(|l| l.contains(MODULE) && l.contains(" sufficient ")),
        "the plain sufficient control must be gone: {wired}"
    );
}

#[test]
fn polkit_service_carries_the_fedora_vendor_path() {
    // Fedora ships polkit-1 only in /usr/lib/pam.d; without the vendor
    // path, wire_service would skip it there instead of materializing the
    // /etc override.
    assert_eq!(POLKIT.etc, "/etc/pam.d/polkit-1");
    assert_eq!(POLKIT.vendor, Some("/usr/lib/pam.d/polkit-1"));
}

// Regression: 7ec33fa. Arch/Plasma ships the locker service only in
// /usr/lib/pam.d, and LOCKSCREEN had vendor: None, so the lock screen was
// skipped entirely on the Arch layout. The vendor path is what lets
// wire_service materialize an /etc override from the vendor copy.
#[test]
fn kde_lock_service_carries_the_arch_vendor_path() {
    assert_eq!(LOCKSCREEN.etc, "/etc/pam.d/kde");
    assert_eq!(LOCKSCREEN.vendor, Some("/usr/lib/pam.d/kde"));
}

/// The 2026-08-30 distro-PAM survey's one real gap: openSUSE ships its DM
/// PAM services ONLY under /usr/lib/pam.d (verified on Tumbleweed:
/// /etc/pam.d holds just the pam-config-generated common/postlogin set),
/// so sddm/gdm-password/lightdm read NotInstalled there and the wiring
/// skipped the whole distro. The vendor paths make wire_service
/// materialize /etc overrides exactly as it already does for plasmalogin
/// and kde on other layouts; on families that ship /etc/pam.d directly
/// the vendor path is never consulted. Fedora 45 moved greetd there too
/// (and GDM 51 moved gdm-password); openSUSE Tumbleweed also ships sudo
/// only there.
#[test]
fn the_dm_greeters_carry_vendor_paths_for_the_suse_layout() {
    for (etc, vendor) in [
        ("/etc/pam.d/sddm", "/usr/lib/pam.d/sddm"),
        ("/etc/pam.d/gdm-password", "/usr/lib/pam.d/gdm-password"),
        ("/etc/pam.d/lightdm", "/usr/lib/pam.d/lightdm"),
        ("/etc/pam.d/cosmic-greeter", "/usr/lib/pam.d/cosmic-greeter"),
        ("/etc/pam.d/greetd", "/usr/lib/pam.d/greetd"),
    ] {
        let svc = GREETERS
            .iter()
            .find(|s| s.etc == etc)
            .unwrap_or_else(|| panic!("{etc} missing"));
        assert_eq!(svc.vendor, Some(vendor), "{etc}");
    }
    assert_eq!(SUDO.vendor, Some("/usr/lib/pam.d/sudo"));
    // No accidental over-reach: a greeter without a verified vendor-only
    // layout keeps vendor: None (ly ships only /etc/pam.d/ly).
    let ly = GREETERS
        .iter()
        .find(|s| s.etc == "/etc/pam.d/ly")
        .expect("ly missing");
    assert_eq!(ly.vendor, None);
}

/// End to end on the survey's openSUSE fixture: a vendor-only sddm (the
/// exact bytes Tumbleweed ships in /usr/lib/pam.d) materializes an /etc
/// override carrying the face line, through the same wire_service path a
/// real `login enable --apply` runs.
#[test]
fn a_suse_vendor_only_sddm_materializes_and_wires() {
    let dir = TestDir::new("suse-sddm");
    ship_opensuse_stacks(&dir.0);
    let vendor = dir.0.join("sddm.vendor");
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pam/opensuse/sddm");
    std::fs::write(
        &vendor,
        std::fs::read_to_string(&fixture).expect("the openSUSE sddm fixture"),
    )
    .unwrap();
    let svc = Svc {
        etc: leak(&dir.0.join("sddm")),
        vendor: Some(leak(&vendor)),
    };
    let wire = |c: &str| wire_greeter_impl(c, true, true, false);
    let msg = wire_service(&svc, true, true, &wire).expect("materialize + wire");
    assert!(msg.message.contains("materialized override from"), "{msg}");
    let materialized = std::fs::read_to_string(dir.0.join("sddm")).unwrap();
    assert!(materialized.contains("pam_irlume.so"));
    assert!(
        materialized.contains("substack       common-auth"),
        "the vendor stack's carrier line survives: {materialized}"
    );
}

#[test]
fn fedora_cosmic_vendor_service_materializes_and_removes_only_its_override() {
    let dir = TestDir::new("fedora-cosmic-vendor");
    ship_fedora_stacks(&dir.0.join("usr/lib/pam.d"));
    let declared = GREETERS
        .iter()
        .find(|service| service.etc == "/etc/pam.d/cosmic-greeter")
        .unwrap();
    let etc = dir.0.join(declared.etc.trim_start_matches('/'));
    let vendor = dir.0.join("usr/lib/pam.d/cosmic-greeter");
    std::fs::create_dir_all(etc.parent().unwrap()).unwrap();
    std::fs::create_dir_all(vendor.parent().unwrap()).unwrap();
    // Exact vendor file from cosmic-greeter-1.8.0-1.fc44.x86_64.
    let fixture = include_str!("../../../tests/fixtures/pam/fedora/cosmic-greeter");
    std::fs::write(&vendor, fixture).unwrap();
    let service = Svc {
        etc: leak(&etc),
        vendor: declared
            .vendor
            .map(|path| leak(&dir.0.join(path.trim_start_matches('/')))),
    };
    let profile = dm_profile(declared.etc, None);
    let wire = |content: &str| wire_greeter_impl(content, true, true, profile.ondemand);
    wire_service(&service, true, true, &wire).unwrap();
    let first = std::fs::read_to_string(&etc).expect("vendor-only COSMIC must be wired");
    assert!(first.contains("pam_irlume.so unseal ondemand"));
    assert!(
        first.contains("pam_oo7.so"),
        "keep the vendor's wallet module"
    );
    wire_service(&service, true, true, &wire).unwrap();
    assert_eq!(std::fs::read_to_string(&etc).unwrap(), first);
    wire_service(&service, false, true, &wire).unwrap();
    assert!(
        !etc.exists(),
        "disable must expose the original vendor stack"
    );
    assert_eq!(std::fs::read_to_string(&vendor).unwrap(), fixture);
}

#[test]
fn pam_module_installed_in_checks_regular_files_across_security_dirs() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let (root, _guard) = scratch("pam-module-installed");
    let mkdir_755 = |rel: &str| {
        let mut cur = root.clone();
        for part in Path::new(rel).components() {
            cur.push(part);
            std::fs::create_dir_all(&cur).unwrap();
            std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        cur
    };
    let native_elf = || -> Vec<u8> {
        let mut hdr = vec![0u8; 64];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = if cfg!(target_pointer_width = "64") {
            2
        } else {
            1
        };
        hdr[5] = 1; // little-endian
        let machine: u16 = if cfg!(target_arch = "x86_64") {
            62
        } else if cfg!(target_arch = "aarch64") {
            183
        } else if cfg!(target_arch = "x86") {
            3
        } else if cfg!(target_arch = "riscv64") {
            243
        } else {
            62
        };
        hdr[18..20].copy_from_slice(&machine.to_le_bytes());
        hdr
    };

    assert!(!pam_module_installed_in(&root));

    // A directory or broken symlink named pam_irlume.so does not count.
    let sec = mkdir_755("usr/lib/security");
    std::fs::create_dir_all(sec.join(MODULE)).unwrap();
    assert!(!pam_module_installed_in(&root));
    std::fs::remove_dir(sec.join(MODULE)).unwrap();
    std::os::unix::fs::symlink(root.join("missing.so"), sec.join(MODULE)).unwrap();
    assert!(!pam_module_installed_in(&root));
    std::fs::remove_file(sec.join(MODULE)).unwrap();

    // Empty (0-byte), group-writable (0664), or world-writable (0666) files do not count.
    let mod_file = sec.join(MODULE);
    std::fs::write(&mod_file, b"").unwrap();
    assert!(!pam_module_installed_in(&root));
    std::fs::write(&mod_file, b"\x7fELF").unwrap();
    std::fs::set_permissions(&mod_file, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(
        !pam_module_installed_in(&root),
        "group-writable module must be rejected"
    );
    std::fs::set_permissions(&mod_file, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        !pam_module_installed_in(&root),
        "world-writable module must be rejected"
    );
    std::fs::set_permissions(&mod_file, std::fs::Permissions::from_mode(0o644)).unwrap();

    // Group-writable or world-writable ancestor directory must be rejected.
    std::fs::set_permissions(&sec, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(
        !pam_module_installed_in(&root),
        "group-writable security dir must be rejected"
    );
    std::fs::set_permissions(&sec, std::fs::Permissions::from_mode(0o755)).unwrap();
    let my_uid = std::fs::metadata(&mod_file).unwrap().uid();
    assert!(pam_module_installed_in_for_uid(&root, Some(my_uid)));
    assert!(!pam_module_installed_in_for_uid(
        &root,
        Some(my_uid.wrapping_add(1))
    ));
    std::fs::remove_file(&mod_file).unwrap();

    // `/usr/local/lib/security` and arbitrary `usr/lib/<other>/security` must be rejected.
    for bad_rel in [
        "usr/local/lib/security",
        "usr/local/lib64/security",
        "usr/lib/unrelated/security",
    ] {
        let bad_dir = mkdir_755(bad_rel);
        let bad_mod = bad_dir.join(MODULE);
        std::fs::write(&bad_mod, b"\x7fELF").unwrap();
        std::fs::set_permissions(&bad_mod, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            !pam_module_installed_in(&root),
            "{bad_rel} must not satisfy pam_module_installed"
        );
        std::fs::remove_file(&bad_mod).unwrap();
    }

    // Wrong-architecture directory must be rejected.
    #[cfg(target_arch = "x86_64")]
    {
        let wrong_arch = mkdir_755("usr/lib/aarch64-linux-gnu/security");
        let wa_mod = wrong_arch.join(MODULE);
        std::fs::write(&wa_mod, b"\x7fELF").unwrap();
        std::fs::set_permissions(&wa_mod, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!pam_module_installed_in(&root));
        std::fs::remove_file(&wa_mod).unwrap();
    }

    // Active Linux-PAM module directory binding: when native-arch `pam_unix.so`
    // lives in `usr/lib64/security`, a copy of `pam_irlume.so` in `usr/lib/security`
    // must NOT satisfy preflight.
    let lib64_sec = mkdir_755("usr/lib64/security");
    let core_mod = lib64_sec.join("pam_unix.so");
    std::fs::write(&core_mod, native_elf()).unwrap();
    std::fs::set_permissions(&core_mod, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&mod_file, b"\x7fELF").unwrap();
    std::fs::set_permissions(&mod_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        !pam_module_installed_in(&root),
        "module in inactive /usr/lib/security must be rejected when active libpam is /usr/lib64/security"
    );
    let active_mod = lib64_sec.join(MODULE);
    std::fs::write(&active_mod, b"\x7fELF").unwrap();
    std::fs::set_permissions(&active_mod, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(pam_module_installed_in(&root));
    std::fs::remove_file(&active_mod).unwrap();
    std::fs::remove_file(&core_mod).unwrap();
    std::fs::remove_file(&mod_file).unwrap();

    // NixOS `/run/current-system/sw/lib/security` symlink into sticky 1775 `/nix/store`.
    let nix_dir = mkdir_755("nix");
    let nix_store = nix_dir.join("store");
    std::fs::create_dir_all(&nix_store).unwrap();
    std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1775)).unwrap();
    let drv_sec = mkdir_755("nix/store/0123456789-irlume/lib/security");
    std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1775)).unwrap();
    let store_mod = drv_sec.join(MODULE);
    std::fs::write(&store_mod, b"\x7fELF").unwrap();
    std::fs::set_permissions(&store_mod, std::fs::Permissions::from_mode(0o444)).unwrap();
    let nix_run = mkdir_755("run/current-system/sw/lib/security");
    std::os::unix::fs::symlink(&store_mod, nix_run.join(MODULE)).unwrap();
    assert!(
        pam_module_installed_in_for_uid(&root, Some(my_uid)),
        "NixOS /nix/store symlink must remain supported"
    );
}

#[test]
fn wire_service_disable_reports_not_installed_when_etc_and_vendor_absent() {
    let (root, _guard) = scratch("disable-not-installed");
    let etc = root.join("etc/pam.d/gdm-fingerprint");
    let vendor = root.join("usr/lib/pam.d/gdm-fingerprint");
    let etc_str = etc.to_string_lossy();
    let vendor_str = vendor.to_string_lossy();
    let wire = |c: &str| wire_greeter_impl(c, true, true, true);

    for v in [None, Some(vendor_str.as_ref())] {
        let out = wire_service_paths(etc_str.as_ref(), v, false, false, &wire).unwrap();
        assert_eq!(
            out.change,
            PlannedChange::NotInstalled,
            "absent service must be NotInstalled on disable, never NotWired: {out}"
        );
    }
}

#[test]
fn parse_login_args_validates_flags_and_rejects_contradictions() {
    let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
    assert!(parse_login_args(Some("enable"), &s(&["login", "enable"])).is_ok());
    assert!(parse_login_args(Some("enable"), &s(&["login", "enable", "--apply"])).is_ok());
    assert!(parse_login_args(
        Some("enable"),
        &s(&["login", "enable", "--apply", "--dry-run"])
    )
    .is_err());
    assert!(parse_login_args(Some("enable"), &s(&["login", "enable", "--dry-run"])).is_err());
    assert!(parse_login_args(
        Some("disable"),
        &s(&["login", "disable", "--apply", "--dry-run"])
    )
    .is_err());
    assert!(parse_login_args(Some("enable"), &s(&["login", "enable", "--unknown"])).is_err());
    assert!(parse_login_args(Some("status"), &s(&["login", "status", "--apply"])).is_err());
    assert!(parse_login_args(Some("reconcile"), &s(&["login", "reconcile", "--apply"])).is_err());
}

#[test]
fn restore_login_recipes_at_preserves_independent_newer_entries() {
    use crate::logintx::LoginRecipesBefore;
    let (root, _guard) = scratch("recipes-drift-unit");
    let path = root.join("etc/irlume/login-recipes.json");
    let sddm = recipe::RecordedRecipe {
        service: "sddm".into(),
        face: true,
        keyring: false,
        ondemand: true,
    };
    let plasma = recipe::RecordedRecipe {
        service: "plasmalogin".into(),
        face: true,
        keyring: true,
        ondemand: true,
    };
    // Current file holds both tx1's sddm and an independent newer plasmalogin.
    recipe::restore_recipes(&path, Some(&[sddm.clone(), plasma.clone()])).unwrap();

    restore_login_recipes_at(
        &path,
        &LoginRecipesBefore::Absent,
        Some(&LoginRecipesBefore::Present {
            entries: vec![sddm],
        }),
        false,
        &["sddm"],
    )
    .unwrap();

    assert_eq!(
        recipe::snapshot_recipes_state(&path),
        LoginRecipesBefore::Present {
            entries: vec![plasma.clone()],
        }
    );

    // When `before` was Invalid and `touched_surfaces` is empty, valid current
    // entries must be preserved untouched (both drifted and non-drifted paths).
    for expected_after in [
        Some(LoginRecipesBefore::Absent),
        Some(LoginRecipesBefore::Present {
            entries: vec![plasma.clone()],
        }),
    ] {
        restore_login_recipes_at(
            &path,
            &LoginRecipesBefore::Invalid,
            expected_after.as_ref(),
            false,
            &[],
        )
        .unwrap();
        assert_eq!(
            recipe::snapshot_recipes_state(&path),
            LoginRecipesBefore::Present {
                entries: vec![plasma.clone()],
            }
        );
    }
}

#[test]
fn selinux_module_state_for_distinguishes_non_selinux_from_needs_root() {
    assert_eq!(
        selinux_module_state_for(false, false, None),
        SelinuxModuleState::NotPresent
    );
    assert_eq!(
        selinux_module_state_for(false, true, None),
        SelinuxModuleState::NotPresent
    );
    assert_eq!(
        selinux_module_state_for(true, false, None),
        SelinuxModuleState::NeedsRoot
    );
    assert_eq!(
        selinux_module_state_for(true, true, None),
        SelinuxModuleState::Unknown
    );
    assert_eq!(
        selinux_module_state_for(true, true, Some(true)),
        SelinuxModuleState::Loaded
    );
    assert_eq!(
        selinux_module_state_for(true, true, Some(false)),
        SelinuxModuleState::NotLoaded
    );
}

#[test]
fn wired_host_pam_paths_catches_custom_stacks_includes_kde_fingerprint_and_pam_conf() {
    use std::os::unix::ffi::OsStrExt as _;
    let (root, _guard) = scratch("host-pam-scan");
    let etc_pam = root.join("etc/pam.d");
    let usr_pam = root.join("usr/lib/pam.d");
    std::fs::create_dir_all(&etc_pam).unwrap();
    std::fs::create_dir_all(&usr_pam).unwrap();
    // Simulate merged-usr: /lib/pam.d -> ../usr/lib/pam.d.
    std::fs::create_dir_all(root.join("lib")).unwrap();
    std::os::unix::fs::symlink(root.join("usr/lib/pam.d"), root.join("lib/pam.d")).unwrap();

    // Clean stacks and pam_irlume_view.so sibling must NOT trigger.
    std::fs::write(etc_pam.join("clean"), "auth required pam_unix.so\n").unwrap();
    std::fs::write(
        usr_pam.join("lightdm-view"),
        "auth optional pam_irlume_view.so\nauth required pam_unix.so\n",
    )
    .unwrap();
    std::fs::write(
        root.join("etc/pam.conf"),
        "login auth optional pam_irlume_view.so\nlogin auth required pam_unix.so\n",
    )
    .unwrap();
    // Subdirectories inside pam.d are ignored.
    std::fs::create_dir(etc_pam.join("subdir")).unwrap();
    assert!(!any_host_pam_stack_wired_in(&root));
    assert!(wired_host_pam_paths_in(&root).is_empty());

    // Custom stack, include target, kde-fingerprint, vendor stack, and /etc/pam.conf
    // must all be caught, with merged-usr /lib/pam.d deduplicated.
    std::fs::write(
        etc_pam.join("irlume-r3-test"),
        "auth required pam_irlume.so\n",
    )
    .unwrap();
    std::fs::write(
        etc_pam.join("r3-common-auth"),
        "auth sufficient /usr/lib/security/pam_irlume.so unseal\n",
    )
    .unwrap();
    std::fs::write(
        etc_pam.join("kde-fingerprint"),
        "auth sufficient pam_irlume.so wait\n",
    )
    .unwrap();
    std::fs::write(
        usr_pam.join("vendor-custom"),
        "auth sufficient pam_irlume.so\n",
    )
    .unwrap();
    std::fs::write(
        root.join("etc/pam.conf"),
        "custom-svc auth required pam_irlume.so\n",
    )
    .unwrap();
    // FIFO and dangling symlink fail closed without blocking.
    let fifo = etc_pam.join("fifo-stack");
    let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_fifo` is a valid NUL-terminated path that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    let dangling = etc_pam.join("dangling-stack");
    std::os::unix::fs::symlink(root.join("no-such-file"), &dangling).unwrap();

    assert!(any_host_pam_stack_wired_in(&root));
    let wired = wired_host_pam_paths_in(&root);
    for expected in [
        etc_pam.join("irlume-r3-test"),
        etc_pam.join("r3-common-auth"),
        etc_pam.join("kde-fingerprint"),
        etc_pam.join("fifo-stack"),
        etc_pam.join("dangling-stack"),
        usr_pam.join("vendor-custom"),
        root.join("etc/pam.conf"),
    ] {
        assert!(
            wired.contains(&expected),
            "expected {} in {wired:?}",
            expected.display()
        );
    }
    assert!(
        !wired.contains(&root.join("lib/pam.d/vendor-custom")),
        "merged-usr duplicate should not be reported twice: {wired:?}"
    );
    assert!(!wired.contains(&etc_pam.join("clean")));
    assert!(!wired.contains(&usr_pam.join("lightdm-view")));
}

#[test]
fn wired_host_pam_paths_recurses_subdirs_and_follows_includes() {
    let (root, _guard) = scratch("host-pam-recurse-includes");
    let etc_pam = root.join("etc/pam.d");
    let local_sub = etc_pam.join("local");
    let custom_dir = root.join("etc/custom-pam");
    let suse_dir = root.join("usr/etc/pam.d");
    std::fs::create_dir_all(&local_sub).unwrap();
    std::fs::create_dir_all(&custom_dir).unwrap();
    std::fs::create_dir_all(&suse_dir).unwrap();

    // 1. Subdirectory stack under /etc/pam.d/local/face-auth (recursively found).
    std::fs::write(
        local_sub.join("face-auth"),
        "auth sufficient pam_irlume.so\n",
    )
    .unwrap();

    // 2. Absolute `include`, `@include`, and `substack` targets outside HOST_PAM_DIRS.
    std::fs::write(
        etc_pam.join("app-include"),
        "auth include /etc/custom-pam/irlume\nauth substack /etc/custom-pam/sub-irlume\n",
    )
    .unwrap();
    std::fs::write(
        etc_pam.join("app-at-include"),
        "@include /etc/custom-pam/at-irlume\n",
    )
    .unwrap();
    std::fs::write(custom_dir.join("irlume"), "auth sufficient pam_irlume.so\n").unwrap();
    std::fs::write(
        custom_dir.join("sub-irlume"),
        "auth required /usr/lib/security/pam_irlume.so\n",
    )
    .unwrap();
    std::fs::write(
        custom_dir.join("at-irlume"),
        "auth sufficient pam_irlume.so unseal\n",
    )
    .unwrap();
    // Clean included file (and pam_irlume_view.so) must not false-positive.
    std::fs::write(
        etc_pam.join("app-clean-inc"),
        "auth include /etc/custom-pam/clean-inc\n",
    )
    .unwrap();
    std::fs::write(
        custom_dir.join("clean-inc"),
        "auth optional pam_irlume_view.so\nauth required pam_unix.so\n",
    )
    .unwrap();

    // 3. Include cycle must terminate without hanging.
    std::fs::write(etc_pam.join("cycle-a"), "auth include cycle-b\n").unwrap();
    std::fs::write(etc_pam.join("cycle-b"), "@include cycle-a\n").unwrap();

    // 4. SUSE /usr/etc/pam.d stack.
    std::fs::write(
        suse_dir.join("suse-login"),
        "auth sufficient pam_irlume.so\n",
    )
    .unwrap();

    // 5. /etc/pam.conf `include` and `@include` directives.
    std::fs::write(
        root.join("etc/pam.conf"),
        "login auth include /etc/custom-pam/conf-inc\n@include /etc/custom-pam/conf-at\n",
    )
    .unwrap();
    std::fs::write(custom_dir.join("conf-inc"), "auth required pam_irlume.so\n").unwrap();
    std::fs::write(
        custom_dir.join("conf-at"),
        "auth sufficient pam_irlume.so\n",
    )
    .unwrap();

    // 6. Symlinked subdirectory inside /etc/pam.d must fail closed rather than recurse.
    let link_dir = etc_pam.join("linked-subdir");
    std::os::unix::fs::symlink(&custom_dir, &link_dir).unwrap();

    let wired = wired_host_pam_paths_in(&root);
    for expected in [
        local_sub.join("face-auth"),
        custom_dir.join("irlume"),
        custom_dir.join("sub-irlume"),
        custom_dir.join("at-irlume"),
        suse_dir.join("suse-login"),
        custom_dir.join("conf-inc"),
        custom_dir.join("conf-at"),
        link_dir,
    ] {
        assert!(
            wired.contains(&expected),
            "expected {} in {wired:?}",
            expected.display()
        );
    }
    assert!(!wired.contains(&custom_dir.join("clean-inc")));
    assert!(!wired.contains(&etc_pam.join("cycle-a")));
    assert!(!wired.contains(&etc_pam.join("cycle-b")));
}

#[test]
fn checked_pam_writes_and_backup_restore_refuse_symlinks_and_concurrent_edits() {
    use std::os::unix::fs::MetadataExt as _;
    let (dir, _guard) = scratch("checked-restore");
    let live = dir.join("sudo");
    let bak = dir.join(format!("sudo{BACKUP}"));
    let outside = dir.join("outside");
    file_at(&outside, "original stack\n", 0o644);
    file_at(&live, "wired stack\n", 0o600);

    // Ordinary checked write must refuse stale bytes even when inode & mode match.
    let err = write_atomic_checked(&live, "new stack\n", Some("stale stack\n"))
        .expect_err("stale observed bytes must be refused");
    assert!(err.message.contains("changed"), "{}", err.message);
    assert_eq!(std::fs::read_to_string(&live).unwrap(), "wired stack\n");

    // Symlinked backup must be refused by both read_checked_backup and restore_checked_backup.
    std::os::unix::fs::symlink(&outside, &bak).unwrap();
    let err = files::read_checked_backup(&bak).expect_err("symlinked backup must be refused");
    assert!(err.contains("symlink"), "{err}");
    let err = files::restore_checked_backup(&bak, &live, "wired stack\n", "original stack\n")
        .expect_err("symlinked backup must not be promoted into live PAM path");
    assert!(err.message.contains("symlink"), "{}", err.message);
    assert!(
        !std::fs::symlink_metadata(&live)
            .unwrap()
            .file_type()
            .is_symlink(),
        "live path must remain a regular file"
    );
    std::fs::remove_file(&bak).unwrap();

    // Hardlinked backup must also be refused.
    std::fs::hard_link(&outside, &bak).unwrap();
    assert!(files::read_checked_backup(&bak).is_err());
    assert!(
        files::restore_checked_backup(&bak, &live, "wired stack\n", "original stack\n").is_err()
    );
    std::fs::remove_file(&bak).unwrap();

    // Regular single-link backup refuses drifted live file, then succeeds on match
    // preserving backup mode and removing the backup.
    file_at(&bak, "original stack\n", 0o640);
    assert_eq!(
        files::read_checked_backup(&bak).unwrap().as_deref(),
        Some("original stack\n")
    );
    assert!(
        files::restore_checked_backup(&bak, &live, "wrong live\n", "original stack\n").is_err()
    );
    assert!(bak.exists(), "failed restore must leave backup intact");
    files::restore_checked_backup(&bak, &live, "wired stack\n", "original stack\n").unwrap();
    assert_eq!(std::fs::read_to_string(&live).unwrap(), "original stack\n");
    assert_eq!(
        std::fs::symlink_metadata(&live).unwrap().mode() & 0o777,
        0o640
    );
    assert!(!bak.exists(), "consumed backup must be removed");

    // Recipe recording must preserve an unreadable/directory path instead of wiping it.
    let recipe_dir = dir.join("login-recipes.json");
    std::fs::create_dir(&recipe_dir).unwrap();
    let write_err =
        recipe::record_recipes(&recipe_dir, &[("plasmalogin", Some((true, false, false)))])
            .expect_err("unreadable recipe record must refuse write");
    assert!(write_err.contains("could not write"), "{write_err}");
    assert!(recipe_dir.is_dir());
    let remove_err = recipe::record_recipes(&recipe_dir, &[("plasmalogin", None)])
        .expect_err("unreadable recipe record must refuse removal");
    assert!(remove_err.contains("could not remove"), "{remove_err}");
    assert!(recipe_dir.is_dir());
}

#[test]
fn checked_backup_owner_allows_non_root_plan_against_root_pam_dir() {
    assert_eq!(files::expected_backup_owner_uid_for(0, 0), Ok(0));
    assert_eq!(files::expected_backup_owner_uid_for(0, 1000), Ok(0));
    assert_eq!(files::expected_backup_owner_uid_for(1000, 0), Ok(0));
    assert_eq!(files::expected_backup_owner_uid_for(1000, 1000), Ok(1000));
    assert!(files::expected_backup_owner_uid_for(1000, 2000).is_err());

    let (dir, _guard) = scratch("checked-backup-owner");
    let bak = dir.join(format!("sudo{BACKUP}"));
    file_at(&bak, "original stack\n", 0o644);
    let my_uid = effective_uid();

    assert_eq!(
        files::read_checked_backup_with_euid(&bak, my_uid)
            .unwrap()
            .as_deref(),
        Some("original stack\n")
    );
    if my_uid != 0 {
        let root_err = files::read_checked_backup_with_euid(&bak, 0)
            .expect_err("root caller must refuse non-root backup even in non-root dir");
        assert!(root_err.contains("not uid 0"), "{root_err}");
        let foreign_uid = if my_uid == u32::MAX { 1 } else { my_uid + 1 };
        let foreign_err = files::read_checked_backup_with_euid(&bak, foreign_uid)
            .expect_err("non-root caller must refuse backup in another non-root user's dir");
        assert!(
            foreign_err.contains("parent directory is owned by uid"),
            "{foreign_err}"
        );
    } else {
        assert_eq!(
            files::read_checked_backup_with_euid(&bak, 1000)
                .unwrap()
                .as_deref(),
            Some("original stack\n")
        );
    }
}

#[test]
fn enable_permitted_refuses_when_daemon_caps_not_established() {
    let err =
        enable_permitted(true, false).expect_err("unestablished daemon caps must refuse enable");
    assert!(err.contains("could not be established"), "{err}");
    assert!(enable_permitted(true, true).is_ok());
    assert!(enable_permitted(false, false).is_ok());
    assert!(enable_permitted(false, true).is_ok());
}

#[test]
fn greeter_has_no_anchor_in_detects_arch_ly_without_probing_daemon() {
    let (root, _guard) = scratch("ly-no-anchor");
    let etc_pam = root.join("etc/pam.d");
    std::fs::create_dir_all(&etc_pam).unwrap();
    // Arch's stock `/etc/pam.d/ly` delegates to `login`, whose auth stack
    // starts with `pam_nologin.so` before `system-local-login`, so automatic
    // greeter wiring refuses with `NoAnchor`.
    std::fs::write(
        etc_pam.join("ly"),
        "#%PAM-1.0\nauth include login\naccount include login\npassword include login\nsession include login\n",
    )
    .unwrap();
    std::fs::write(
        etc_pam.join("login"),
        "#%PAM-1.0\nauth requisite pam_nologin.so\nauth include system-local-login\naccount include system-local-login\nsession include system-local-login\n",
    )
    .unwrap();
    std::fs::write(
        etc_pam.join("system-local-login"),
        "#%PAM-1.0\nauth include system-login\n",
    )
    .unwrap();
    std::fs::write(
        etc_pam.join("system-login"),
        "#%PAM-1.0\nauth include system-auth\n",
    )
    .unwrap();
    std::fs::write(
        etc_pam.join("system-auth"),
        "#%PAM-1.0\nauth required pam_unix.so\n",
    )
    .unwrap();
    assert!(greeter_has_no_anchor_in(&root, "ly"));

    // A direct `system-login` ly stack has a safe anchor and is not NoAnchor.
    std::fs::write(
        etc_pam.join("ly"),
        "#%PAM-1.0\nauth include system-login\naccount include system-login\nsession include system-login\n",
    )
    .unwrap();
    assert!(!greeter_has_no_anchor_in(&root, "ly"));

    // Missing service or unknown service is not NoAnchor.
    std::fs::remove_file(etc_pam.join("ly")).unwrap();
    assert!(!greeter_has_no_anchor_in(&root, "ly"));
    assert!(!greeter_has_no_anchor_in(&root, "unknown-dm"));
}

#[test]
fn wired_host_pam_paths_follows_case_insensitive_at_include_bracketed_controls_and_usr_etc_kde_fp()
{
    let (root, _guard) = scratch("host-pam-include-variants");
    let etc_pam = root.join("etc/pam.d");
    let sec_dir = root.join("etc/security");
    let usr_etc_pam = root.join("usr/etc/pam.d");
    std::fs::create_dir_all(&etc_pam).unwrap();
    std::fs::create_dir_all(&sec_dir).unwrap();
    std::fs::create_dir_all(&usr_etc_pam).unwrap();

    // Direct unit checks on `scan_pam_bytes` / `extract_pam_include` for all new spellings.
    for (line, is_pam_conf) in [
        ("@INCLUDE /etc/security/face-auth\n", false),
        ("-@include /etc/security/face-auth\n", false),
        ("-@INCLUDE /etc/security/face-auth\n", false),
        ("auth [include] /etc/security/face-auth\n", false),
        ("auth [substack] /etc/security/face-auth\n", false),
        ("[-auth] [INCLUDE] /etc/security/face-auth\n", false),
        ("login auth [substack] /etc/security/face-auth\n", true),
        ("-@INCLUDE /etc/security/face-auth\n", true),
    ] {
        let scan = files::scan_pam_bytes(line.as_bytes(), is_pam_conf);
        assert!(!scan.malformed_include, "{line:?}");
        assert_eq!(
            scan.includes,
            vec![PathBuf::from("/etc/security/face-auth")],
            "{line:?}"
        );
    }

    // End-to-end uninstall scan (`wired_host_pam_paths_in`) must follow all of them.
    std::fs::write(
        etc_pam.join("svc-variants"),
        "@INCLUDE /etc/security/face-upper\n\
         -@include /etc/security/face-opt\n\
         auth [include] /etc/security/face-br-inc\n\
         auth [substack] /etc/security/face-br-sub\n\
         @INCLUDE /etc/security/clean-upper\n",
    )
    .unwrap();
    for name in ["face-upper", "face-opt", "face-br-inc", "face-br-sub"] {
        std::fs::write(sec_dir.join(name), "auth sufficient pam_irlume.so\n").unwrap();
    }
    std::fs::write(sec_dir.join("clean-upper"), "auth required pam_unix.so\n").unwrap();

    std::fs::write(
        root.join("etc/pam.conf"),
        "-@INCLUDE /etc/security/conf-opt-upper\n\
         login auth [include] /etc/security/conf-br-inc\n",
    )
    .unwrap();
    std::fs::write(
        sec_dir.join("conf-opt-upper"),
        "auth sufficient pam_irlume.so\n",
    )
    .unwrap();
    std::fs::write(sec_dir.join("conf-br-inc"), "auth required pam_irlume.so\n").unwrap();

    // Hermetic `/usr/etc/pam.d/kde-fingerprint` seed.
    std::fs::write(
        usr_etc_pam.join("kde-fingerprint"),
        "auth sufficient pam_irlume.so wait\n",
    )
    .unwrap();

    let wired = wired_host_pam_paths_in(&root);
    for expected in [
        sec_dir.join("face-upper"),
        sec_dir.join("face-opt"),
        sec_dir.join("face-br-inc"),
        sec_dir.join("face-br-sub"),
        sec_dir.join("conf-opt-upper"),
        sec_dir.join("conf-br-inc"),
        usr_etc_pam.join("kde-fingerprint"),
    ] {
        assert!(
            wired.contains(&expected),
            "expected {} in {wired:?}",
            expected.display()
        );
    }
    assert!(!wired.contains(&sec_dir.join("clean-upper")));
}

#[test]
fn login_service_recipe_stale_flags_ly_facefirst_and_clears_after_ondemand_migration() {
    let (root, _guard) = scratch("ly-facefirst-stale");
    let etc_pam = root.join("etc/pam.d");
    std::fs::create_dir_all(&etc_pam).unwrap();
    std::fs::write(
        etc_pam.join("system-auth"),
        "auth required pam_unix.so\naccount required pam_permit.so\nsession optional pam_permit.so\n",
    )
    .unwrap();

    for (tag, stock) in [
        (
            "include",
            "#%PAM-1.0\nauth include system-auth\naccount include system-auth\nsession include system-auth\n",
        ),
        (
            "substack",
            "#%PAM-1.0\nauth substack system-auth\naccount include system-auth\nsession include system-auth\n",
        ),
    ] {
        let ly_path = etc_pam.join("ly");
        let svc = Svc {
            etc: leak(&ly_path),
            vendor: None,
        };
        // Pre-PR `ly` wiring: current begin/reseal/defer_wallet lines, but
        // `facefirst` trigger from the old fallback `dm_profile`.
        let (old_wired, changed) = wire_greeter_impl(stock, true, false, false);
        assert!(changed, "{tag}");
        let old_wired = scope_attempt_markers(&old_wired, "ly");
        assert!(old_wired.contains("facefirst"), "{tag}: {old_wired}");
        assert!(old_wired.contains("defer_wallet"), "{tag}: {old_wired}");
        assert!(old_wired.contains("service=ly"), "{tag}: {old_wired}");
        std::fs::write(&ly_path, &old_wired).unwrap();

        assert!(
            login_service_recipe_stale(&svc),
            "{tag}: pre-ondemand ly stack must be detected as stale"
        );

        // Migrating with current `dm_profile("/etc/pam.d/ly", None)` (`ondemand: true`)
        // replaces `facefirst` with `ondemand`, and stale detection clears.
        let ondemand = dm_profile(svc.etc, None).ondemand;
        assert!(ondemand);
        let wire = |c: &str| wire_greeter_impl(c, true, false, ondemand);
        let outcome = wire_service(&svc, true, true, &wire).unwrap();
        assert_eq!(outcome.change, PlannedChange::Wire, "{tag}: {outcome}");
        let migrated = std::fs::read_to_string(&ly_path).unwrap();
        assert!(
            migrated.contains("ondemand") && !migrated.contains("facefirst"),
            "{tag}: {migrated}"
        );
        assert!(
            !login_service_recipe_stale(&svc),
            "{tag}: already-migrated ondemand ly stack must not read as stale"
        );

        // An administrator-customized `ly` rule (e.g. extra `wait` flag) must
        // not be marked stale or clobbered by reconcile.
        let custom = old_wired.replacen("defer_wallet", "defer_wallet wait", 1);
        std::fs::write(&ly_path, &custom).unwrap();
        assert!(
            !login_service_recipe_stale(&svc),
            "{tag}: custom admin arg must not trigger stale migration"
        );
    }

    // Non-`ly` greeters legitimately on `facefirst` (e.g. older GNOME GDM) must
    // remain unaffected.
    let gdm_path = etc_pam.join("gdm-password");
    let gdm_svc = Svc {
        etc: leak(&gdm_path),
        vendor: None,
    };
    let (gdm_wired, changed) = wire_greeter_impl(
        "#%PAM-1.0\nauth substack system-auth\naccount include system-auth\nsession include system-auth\n",
        true,
        false,
        false,
    );
    assert!(changed);
    std::fs::write(&gdm_path, scope_attempt_markers(&gdm_wired, "gdm-password")).unwrap();
    assert!(!login_service_recipe_stale(&gdm_svc));
}

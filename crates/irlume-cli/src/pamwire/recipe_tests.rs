// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The recipe check, its digest and LightDM's private-view walk, on temp
//! roots laid out as the distributions ship them.

use super::super::tests::{fixture, greeter, ship_vendor_only, under_root, UPSTREAM_ARCH};
use super::super::{dm_profile, greeter_recipe_for, wire_service, Svc, Wants, GREETERS};
use super::*;
use crate::backend_systemd::pam::{stack_digest, RecipeCheck, StackFile};
use irlume_common::backend::Shipped;
use irlume_core::policy::Method;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// The production path a temp-root path stands for.
fn production(root: &Path, path: &Path) -> PathBuf {
    match path.strip_prefix(root) {
        Ok(below) => Path::new("/").join(below),
        Err(_) => path.to_owned(),
    }
}

/// The temp-root path for a production path, or the path itself when it is
/// already under the root.
fn in_root(root: &Path, path: &Path) -> PathBuf {
    if path.starts_with(root) {
        path.to_owned()
    } else {
        root.join(path.strip_prefix("/").unwrap_or(path))
    }
}

/// A reader over the temp root with no ownership check. It refuses a
/// symlink and a file group or others can write, as `trusted_open` does,
/// and reports what it read under its production path.
fn plain_read(root: &Path) -> impl Fn(&Path) -> io::Result<StackFile> + '_ {
    move |path| {
        let at = in_root(root, path);
        let meta = std::fs::symlink_metadata(&at)?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a regular file only its owner can write",
            ));
        }
        Ok(StackFile {
            text: std::fs::read_to_string(&at)?,
            path: path.to_owned(),
            uid: meta.uid(),
            mode: meta.mode() & 0o7777,
        })
    }
}

/// Write a test fixture file with explicit mode 0644 so tests are independent
/// of the process umask (e.g. `umask 0002`) while keeping `plain_read`'s real
/// `mode & 0o022 == 0` check intact.
fn write_0644(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) {
    let path = path.as_ref();
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// The package database a test stands in: each shipped file's SHA-256 as
/// written, by production path.
#[derive(Default)]
struct Records(RefCell<BTreeMap<PathBuf, Shipped>>);

impl Records {
    fn ship(&self, root: &Path, path: &str) {
        use sha2::Digest as _;
        let bytes = std::fs::read(in_root(root, Path::new(path))).unwrap();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&sha2::Sha256::digest(&bytes));
        self.0
            .borrow_mut()
            .insert(PathBuf::from(path), Shipped::Sha256(digest));
    }

    fn forget(&self, path: &str) {
        self.0.borrow_mut().remove(Path::new(path));
    }

    fn reader<'a>(&'a self, root: &'a Path) -> impl Fn(&Path) -> io::Result<Option<Shipped>> + 'a {
        move |path| Ok(self.0.borrow().get(&production(root, path)).copied())
    }
}

/// A temp root laid out as Arch ships Plasma Login: upstream's
/// `plasmalogin` in the vendor directory and pambase's `system-login` and
/// `system-auth`, every shipped file in the record.
fn arch_root(label: &str) -> (PathBuf, crate::testenv::Scratch, Records) {
    let (root, guard) = crate::testenv::scratch(label);
    ship_vendor_only(&root, "plasmalogin", UPSTREAM_ARCH);
    for name in ["system-login", "system-auth"] {
        write_0644(root.join("etc/pam.d").join(name), fixture("arch", name));
    }
    std::fs::create_dir_all(root.join("etc/irlume")).unwrap();
    let records = Records::default();
    for path in [
        "/usr/lib/pam.d/plasmalogin",
        "/etc/pam.d/system-login",
        "/etc/pam.d/system-auth",
    ] {
        records.ship(&root, path);
    }
    (root, guard, records)
}

fn arch_svc(root: &Path) -> Svc {
    under_root(root, greeter("/etc/pam.d/plasmalogin"))
}

/// Wire the Arch override as `login enable --apply` does, with the face
/// line and `keyring`, and record that recipe.
fn wire_arch(root: &Path, keyring: bool) -> Svc {
    let svc = arch_svc(root);
    let wire = |c: &str| super::super::wire_greeter_impl(c, true, keyring, true);
    wire_service(&svc, true, true, &wire).unwrap();
    // Newly created overrides take `0o666 & !umask`; normalize fixture mode to
    // 0644 so `plain_read` (`mode & 0o022 == 0`) is independent of `umask 0002`.
    std::fs::set_permissions(svc.etc, std::fs::Permissions::from_mode(0o644)).unwrap();
    record_recipe(root, keyring);
    svc
}

fn record_recipe(root: &Path, keyring: bool) {
    write_0644(
        root.join("etc/irlume/login-recipes.json"),
        format!(r#"[{{"service":"plasmalogin","face":true,"keyring":{keyring},"ondemand":true}}]"#),
    );
}

fn not_recipe(file: &Path, check: &'static str) -> RecipeCheck {
    RecipeCheck::NotRecipe {
        file: file.to_owned(),
        check,
    }
}

#[test]
fn a_freshly_wired_arch_plasmalogin_override_is_the_recipe() {
    let (root, _guard, records) = arch_root("recipe-fresh");
    let svc = wire_arch(&root, false);
    let read = plain_read(&root);
    let record = records.reader(&root);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        RecipeCheck::Recipe
    );
    let expected = expected_greeter_stack(&svc, true, false, true, &read, &record)
        .unwrap()
        .expect("the recipe lands on Arch's include layout");
    assert!(expected.contains("pam_irlume.so"), "{expected}");
}

#[test]
fn a_hand_edited_control_is_not_the_recipe() {
    let (root, _guard, records) = arch_root("recipe-control");
    let svc = wire_arch(&root, false);
    let wired = std::fs::read_to_string(svc.etc).unwrap();
    let face = wired
        .lines()
        .find(|line| line.contains("pam_irlume.so") && line.contains("sufficient"))
        .unwrap_or_else(|| panic!("a sufficient face line: {wired}"));
    let edited = wired.replacen(face, &face.replacen("sufficient", "required", 1), 1);
    assert_ne!(edited, wired);
    write_0644(svc.etc, &edited);
    let read = plain_read(&root);
    let record = records.reader(&root);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        not_recipe(Path::new(svc.etc), "irlume's lines")
    );
    // The write planner keeps a file that holds irlume's module as it is,
    // so it cannot tell this file from the recipe.
    let (planned, changed) = super::super::wire_greeter_impl(&edited, true, false, true);
    assert_eq!(planned, edited);
    assert!(!changed);
}

#[test]
fn an_unwired_stack_is_not_the_recipe() {
    let (root, _guard, records) = arch_root("recipe-unwired");
    let svc = arch_svc(&root);
    let read = plain_read(&root);
    let record = records.reader(&root);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        not_recipe(Path::new(svc.etc), "irlume's lines")
    );
}

#[test]
fn a_wired_override_whose_vendor_copy_moved_on_is_not_the_recipe() {
    let (root, _guard, records) = arch_root("recipe-vendor-moved");
    let svc = wire_arch(&root, false);
    let vendor = svc.vendor.unwrap();
    let mut text = std::fs::read_to_string(vendor).unwrap();
    text.push_str("session    optional    pam_example.so\n");
    write_0644(vendor, text);
    let read = plain_read(&root);
    let record = records.reader(&root);
    // The package's record still names the old bytes.
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        not_recipe(Path::new(vendor), "package record")
    );
    // A package upgrade: the record names the new bytes, which the override
    // was not made from.
    records.ship(&root, "/usr/lib/pam.d/plasmalogin");
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        not_recipe(Path::new(svc.etc), "irlume's lines")
    );
}

#[test]
fn a_non_irlume_line_appended_after_wiring_is_not_the_recipe() {
    let appended = "auth optional pam_example.so\n";
    {
        let (root, _guard, records) = arch_root("recipe-appended-override");
        let svc = wire_arch(&root, false);
        let mut text = std::fs::read_to_string(svc.etc).unwrap();
        text.push_str(appended);
        write_0644(svc.etc, text);
        let read = plain_read(&root);
        let record = records.reader(&root);
        assert_eq!(
            recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
            not_recipe(Path::new(svc.etc), "irlume's lines")
        );
        let expected = expected_greeter_stack(&svc, true, false, true, &read, &record)
            .unwrap()
            .unwrap();
        assert!(!expected.contains("pam_example.so"), "{expected}");
    }
    let (root, _guard, records) = arch_root("recipe-appended-include");
    let svc = wire_arch(&root, false);
    let login = root.join("etc/pam.d/system-login");
    let mut text = std::fs::read_to_string(&login).unwrap();
    text.push_str(appended);
    write_0644(&login, text);
    let read = plain_read(&root);
    let record = records.reader(&root);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        not_recipe(&login, "package record")
    );
    let expected = expected_greeter_stack(&svc, true, false, true, &read, &record)
        .unwrap()
        .unwrap();
    assert!(!expected.contains("pam_example.so"), "{expected}");
}

#[test]
fn a_file_no_package_owns_is_not_the_recipe() {
    let (root, _guard, records) = arch_root("recipe-unowned");
    let svc = wire_arch(&root, false);
    records.forget("/etc/pam.d/system-login");
    let read = plain_read(&root);
    let record = records.reader(&root);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        not_recipe(&root.join("etc/pam.d/system-login"), "no package record")
    );
}

/// Pure: the flags `login enable` wires a shared-stack row's greeter with,
/// for a host whose capabilities give the face line, are the ones the
/// wiring records, and admission accepts exactly that recorded set. No
/// capability probe runs: the wants are given.
#[test]
fn walk_surfaces_and_the_admission_recipe_agree() {
    let rows: Vec<&str> = irlume_common::backend_platform::FAMILIES
        .iter()
        .flat_map(|family| family.display_managers)
        .filter_map(|row| match row.pam {
            irlume_common::backend_platform::PamWiring::SharedStack { service } => Some(service),
            irlume_common::backend_platform::PamWiring::LightDmPrivateView => None,
        })
        .collect();
    assert!(!rows.is_empty());
    for service in rows {
        let svc = GREETERS
            .iter()
            .find(|s| s.etc.rsplit('/').next() == Some(service))
            .expect("a greeter for every shared-stack row");
        for (method, fp_keyring) in [
            (Method::Auto, false),
            (Method::Auto, true),
            (Method::Face, false),
            (Method::Both, true),
        ] {
            let wants = Wants {
                face_login: true,
                face_lock: true,
                fp_keyring,
            };
            let flags = greeter_recipe_for(svc, wants, None, false);
            let recorded = recorded_entry(service, flags);
            assert_eq!(
                admission_recipe(service, method, &recorded).unwrap(),
                flags,
                "{service} {method:?}"
            );
            assert_eq!(flags.2, dm_profile(svc.etc, None).ondemand);
        }
    }
}

#[test]
fn only_the_recorded_keyring_variant_is_the_recipe() {
    let (root, _guard, records) = arch_root("recipe-keyring");
    let svc = wire_arch(&root, true);
    let read = plain_read(&root);
    let record = records.reader(&root);
    let current = |read: &dyn Fn(&Path) -> io::Result<StackFile>| {
        greeter_recipe_current("plasmalogin", read, &record)
    };
    assert_eq!(current(&read).unwrap(), RecipeCheck::Recipe);

    // The recorded variant without the keyring line, the stack keeping it.
    record_recipe(&root, false);
    assert_eq!(
        current(&read).unwrap(),
        not_recipe(Path::new("/etc/pam.d/plasmalogin"), "irlume's lines")
    );

    // Only irlume's keyring line taken out, the record naming it.
    record_recipe(&root, true);
    let wired = std::fs::read_to_string(svc.etc).unwrap();
    let without_keyring = super::super::wire_greeter_impl(
        &std::fs::read_to_string(svc.vendor.unwrap()).unwrap(),
        true,
        false,
        true,
    )
    .0;
    let keyring_only: Vec<&str> = wired
        .lines()
        .filter(|line| line.contains("pam_irlume.so") && !without_keyring.contains(line))
        .collect();
    assert!(!keyring_only.is_empty(), "{wired}");
    let stripped: String = wired
        .split_inclusive('\n')
        .filter(|line| !keyring_only.contains(&line.trim_end_matches('\n')))
        .collect();
    write_0644(svc.etc, stripped);
    assert_eq!(
        current(&read).unwrap(),
        not_recipe(Path::new("/etc/pam.d/plasmalogin"), "irlume's lines")
    );

    // No record, no entry, or a record others can write.
    let recipes = root.join("etc/irlume/login-recipes.json");
    std::fs::remove_file(&recipes).unwrap();
    let error = current(&read).unwrap_err();
    assert_eq!(error.file, Path::new(LOGIN_RECIPES));
    assert!(
        error.detail.contains("no recorded recipe for plasmalogin")
            && error.detail.contains("sudo irlume login enable --apply"),
        "{error:?}"
    );
    write_0644(
        &recipes,
        r#"[{"service":"sddm","face":true,"keyring":false,"ondemand":true}]"#,
    );
    let error = current(&read).unwrap_err();
    assert!(
        error.detail.contains("no recorded recipe for plasmalogin"),
        "{error:?}"
    );
    record_recipe(&root, true);
    std::fs::set_permissions(&recipes, std::fs::Permissions::from_mode(0o664)).unwrap();
    let error = current(&read).unwrap_err();
    assert_eq!(error.file, Path::new(LOGIN_RECIPES));
    assert_eq!(error.kind, io::ErrorKind::InvalidData);
}

#[test]
fn the_recipe_check_ignores_remote_seat_state() {
    let (root, _guard, records) = arch_root("recipe-remote-seats");
    wire_arch(&root, false);
    let read = plain_read(&root);
    let record = records.reader(&root);
    let before = greeter_stack_evidence("plasmalogin", &read, &record).unwrap();
    // LightDM serves remote login screens on this root.
    let conf = root.join("etc/lightdm/lightdm.conf");
    std::fs::create_dir_all(conf.parent().unwrap()).unwrap();
    write_0644(&conf, "[XDMCPServer]\nenabled=true\n");
    let servers = super::super::remote_seats::lightdm_remote_servers_in(&root).unwrap();
    assert!(!servers.is_empty());
    assert!(super::super::remote_seats::reason_with(
        "lightdm",
        || super::super::remote_seats::lightdm_remote_servers_in(&root),
        || Ok(false),
    )
    .is_some());
    let after = greeter_stack_evidence("plasmalogin", &read, &record).unwrap();
    assert_eq!(before.check, RecipeCheck::Recipe);
    assert_eq!(after.check, RecipeCheck::Recipe);
    assert_eq!(stack_digest(&before), stack_digest(&after));
    // The admission path never asks for that state.
    for body in admission_bodies() {
        assert!(
            !body.contains("remote_seats") && !body.contains("face_blocked"),
            "{body}"
        );
    }
}

/// Sets an environment variable for its lifetime and then puts back what
/// was there, removing it only when it was unset, also when the test fails.
/// Hold `ENV_LOCK` while one lives.
struct RestoreVar {
    key: &'static str,
    prior: Option<std::ffi::OsString>,
}

impl RestoreVar {
    fn set(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
        let prior = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, prior }
    }
}

impl Drop for RestoreVar {
    fn drop(&mut self) {
        match self.prior.take() {
            Some(prior) => std::env::set_var(self.key, prior),
            None => std::env::remove_var(self.key),
        }
    }
}

#[test]
fn the_method_variable_is_restored_as_it_was() {
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let outer = RestoreVar::set("IRLUME_METHOD_CONF", "/outer");
    {
        let _inner = RestoreVar::set("IRLUME_METHOD_CONF", "/inner");
        assert_eq!(
            std::env::var_os("IRLUME_METHOD_CONF").as_deref(),
            Some(std::ffi::OsStr::new("/inner"))
        );
    }
    assert_eq!(
        std::env::var_os("IRLUME_METHOD_CONF").as_deref(),
        Some(std::ffi::OsStr::new("/outer"))
    );
    drop(outer);
}

#[test]
fn admission_uses_the_installed_method_file() {
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (root, _guard) = crate::testenv::scratch("recipe-method");
    std::fs::create_dir_all(root.join("etc/irlume")).unwrap();
    let method = root.join("etc/irlume/method");
    let elsewhere = root.join("elsewhere");
    write_0644(&method, "face\n");
    write_0644(&elsewhere, "both\n");
    let read = plain_read(&root);
    let found = {
        let _restore = RestoreVar::set("IRLUME_METHOD_CONF", &elsewhere);
        installed_method_in(&root, &read)
    };
    assert_eq!(found.unwrap(), Method::Face);
    let keyring = RecordedRecipe {
        service: "plasmalogin".to_owned(),
        face: true,
        keyring: true,
        ondemand: true,
    };
    assert!(admission_recipe("plasmalogin", Method::Face, &keyring).is_err());

    write_0644(&method, "facial\n");
    assert!(installed_method_in(&root, &read).is_err());
    write_0644(&method, "face\n");
    std::fs::set_permissions(&method, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(installed_method_in(&root, &read).is_err());
    std::fs::remove_file(&method).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &method).unwrap();
    assert!(installed_method_in(&root, &read).is_err());
    std::fs::remove_file(&method).unwrap();
    assert_eq!(installed_method_in(&root, &read).unwrap(), Method::Auto);
}

#[test]
fn installed_method_in_keeps_permission_denied() {
    let (root, _guard) = crate::testenv::scratch("recipe-method-denied");
    let denied = |path: &Path| -> io::Result<StackFile> {
        assert_eq!(path, root.join("etc/irlume/method"));
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    };
    let error = installed_method_in(&root, &denied).unwrap_err();
    assert_eq!(error.kind, io::ErrorKind::PermissionDenied);
    assert_eq!(error.file, root.join("etc/irlume/method"));
}

/// The function bodies on the admission path, from the source.
fn admission_bodies() -> Vec<String> {
    let sources = [
        include_str!("recipe.rs"),
        include_str!("lightdm_view.rs"),
        include_str!("../pamwire.rs"),
    ];
    let mut bodies = Vec::new();
    for name in [
        "fn admission_recipe",
        "fn greeter_stack_evidence",
        "fn recipe_current_in",
        "fn expected_greeter_stack",
        "fn installed_method_in",
        "fn greeter_recipe_current",
        "fn host_view_walk",
        "fn recorded_recipe_in",
        "fn collect",
        "fn check_collected",
        "fn expected_from",
        "fn follow",
        "fn resolve",
        "fn package_check",
        "impl ViewWalk",
    ] {
        let source = sources
            .iter()
            .find(|source| {
                source.contains(&format!("{name}(")) || source.contains(&format!("{name}<"))
            })
            .unwrap_or_else(|| panic!("{name} is not in the sources"));
        let start = source
            .find(&format!("{name}("))
            .or_else(|| source.find(&format!("{name}<")))
            .unwrap();
        // The body ends at the first line that closes an item at column 0.
        let end = source[start..]
            .find("\n}\n")
            .map_or(source.len(), |at| start + at);
        bodies.push(source[start..end].to_owned());
    }
    bodies
}

#[test]
fn recipe_validation_neither_connects_nor_opens_a_camera() {
    let _env = crate::testenv::ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (root, _guard, records) = arch_root("recipe-no-probe");
    wire_arch(&root, false);
    let socket = root.join("irlume.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let saved: Vec<(&str, Option<std::ffi::OsString>)> =
        ["IRLUME_SOCKET", "IRLUME_RGB_DEVICE", "IRLUME_IR_DEVICE"]
            .into_iter()
            .map(|key| (key, std::env::var_os(key)))
            .collect();
    std::env::set_var("IRLUME_SOCKET", &socket);
    std::env::set_var("IRLUME_RGB_DEVICE", root.join("no-rgb"));
    std::env::set_var("IRLUME_IR_DEVICE", root.join("no-ir"));
    let read = plain_read(&root);
    let record = records.reader(&root);
    let method = installed_method_in(&root, &read);
    let evidence = greeter_stack_evidence("plasmalogin", &read, &record);
    for (key, value) in saved {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }
    assert_eq!(method.unwrap(), Method::Auto);
    assert_eq!(evidence.unwrap().check, RecipeCheck::Recipe);
    let mut accepted = 0;
    while listener.accept().is_ok() {
        accepted += 1;
    }
    assert_eq!(accepted, 0);
    // `caps()` and `wants()` cache in a `OnceLock`, so a zero count could be
    // an earlier test's cache: the admission path must not name them.
    for body in admission_bodies() {
        for probe in [
            "wants(",
            "caps(",
            "caps_reading",
            "capabilities(",
            "request_poll",
            "request(",
            "irlume_fingerprint::",
        ] {
            assert!(!body.contains(probe), "{probe} in {body}");
        }
    }
}

/// A reader over an in-memory map that records every path it is asked for.
struct Recording {
    files: BTreeMap<PathBuf, String>,
    asked: RefCell<Vec<PathBuf>>,
}

impl Recording {
    fn read(&self, path: &Path) -> io::Result<StackFile> {
        self.asked.borrow_mut().push(path.to_owned());
        let text = self
            .files
            .get(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        Ok(StackFile {
            text: text.clone(),
            path: path.to_owned(),
            uid: 0,
            mode: 0o644,
        })
    }
}

#[test]
fn every_stack_the_recipe_reads_goes_through_the_reader() {
    let (root, _guard, records) = arch_root("recipe-reader");
    let svc = wire_arch(&root, false);
    let mut files = BTreeMap::new();
    for path in [
        svc.etc.to_owned(),
        svc.vendor.unwrap().to_owned(),
        root.join("etc/pam.d/system-login").display().to_string(),
        root.join("etc/pam.d/system-auth").display().to_string(),
    ] {
        files.insert(
            PathBuf::from(&path),
            std::fs::read_to_string(&path).unwrap(),
        );
        std::fs::remove_file(&path).unwrap();
    }
    let recording = Recording {
        files,
        asked: RefCell::new(Vec::new()),
    };
    // The record is keyed by path, as the package database is; the bytes
    // it names are the ones the reader serves.
    let record = records.reader(&root);
    let read = |path: &Path| recording.read(path);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        RecipeCheck::Recipe
    );
    let asked: BTreeSet<PathBuf> = recording.asked.borrow().iter().cloned().collect();
    for path in [
        PathBuf::from(svc.etc),
        PathBuf::from(svc.vendor.unwrap()),
        root.join("etc/pam.d/system-login"),
        root.join("etc/pam.d/system-auth"),
    ] {
        assert!(
            asked.contains(&path),
            "{} was not read: {asked:?}",
            path.display()
        );
    }
}

#[test]
fn the_recipe_digest_names_the_exact_stack() {
    let (root, _guard, records) = arch_root("recipe-digest");
    let svc = wire_arch(&root, false);
    let read = plain_read(&root);
    let record = records.reader(&root);
    let digest = || greeter_recipe_digest("plasmalogin", &read, &record).unwrap();
    let first = digest().expect("the recipe has an identity");
    assert_eq!(first.len(), 64);
    assert!(first
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(digest().as_deref(), Some(first.as_str()));

    // A vendor update, rewired: another recipe, another identity.
    let vendor = svc.vendor.unwrap();
    let mut text = std::fs::read_to_string(vendor).unwrap();
    text.push_str("session    optional    pam_example.so\n");
    write_0644(vendor, text);
    records.ship(&root, "/usr/lib/pam.d/plasmalogin");
    let wire = |c: &str| super::super::wire_greeter_impl(c, true, false, true);
    wire_service(&svc, true, true, &wire).unwrap();
    let second = digest().expect("rewired is the recipe");
    assert_ne!(second, first);

    // A hand-edited control has none.
    let wired = std::fs::read_to_string(svc.etc).unwrap();
    write_0644(svc.etc, wired.replacen("sufficient", "required", 1));
    assert_eq!(digest(), None);
}

#[test]
fn a_whitespace_only_edit_keeps_the_recipe_but_changes_the_digest() {
    let (root, _guard, records) = arch_root("recipe-whitespace");
    let svc = wire_arch(&root, false);
    let read = plain_read(&root);
    let record = records.reader(&root);
    let before = greeter_recipe_digest("plasmalogin", &read, &record)
        .unwrap()
        .unwrap();
    let wired = std::fs::read_to_string(svc.etc).unwrap();
    let line = wired
        .lines()
        .find(|line| line.contains("system-login"))
        .unwrap();
    let edited = wired.replacen(line, &format!("\n{line} "), 1);
    write_0644(svc.etc, edited);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        RecipeCheck::Recipe
    );
    let after = greeter_recipe_digest("plasmalogin", &read, &record)
        .unwrap()
        .unwrap();
    assert_ne!(after, before);
    let tier = irlume_common::backend_platform::tier_from_records(
        &qualification("arch-plasmalogin", &before),
        "arch-plasmalogin",
        &"1".repeat(64),
        &"2".repeat(64),
        &"3".repeat(64),
        Some(&after),
    );
    assert_eq!(tier, irlume_common::backend_platform::Tier::Admitted);
}

fn qualification(row: &str, stack: &str) -> Vec<u8> {
    format!(
        r#"{{"version":1,"records":[{{"row":"{row}","date":"2026-12-02","daemon_sha256":"{}","receipt_sha256":"{}","payload_sha256sums_sha256":"{}","pam_stack_sha256":"{stack}"}}]}}"#,
        "1".repeat(64),
        "2".repeat(64),
        "3".repeat(64)
    )
    .into_bytes()
}

#[test]
fn a_changed_included_stack_changes_the_digest_and_the_tier() {
    use irlume_common::backend_platform::{tier_from_records, Tier};
    let (root, _guard, records) = arch_root("recipe-included");
    let svc = wire_arch(&root, false);
    let read = plain_read(&root);
    let record = records.reader(&root);
    let digest = |read: &dyn Fn(&Path) -> io::Result<StackFile>| {
        greeter_recipe_digest("plasmalogin", read, &record)
            .unwrap()
            .unwrap()
    };
    let d1 = digest(&read);
    let service_before = std::fs::read(svc.etc).unwrap();
    let vendor_before = std::fs::read(svc.vendor.unwrap()).unwrap();
    let login = root.join("etc/pam.d/system-login");
    let mut text = std::fs::read_to_string(&login).unwrap();
    text.push_str("auth       optional   pam_example.so\n");
    write_0644(&login, text);
    records.ship(&root, "/etc/pam.d/system-login");
    assert_eq!(std::fs::read(svc.etc).unwrap(), service_before);
    assert_eq!(std::fs::read(svc.vendor.unwrap()).unwrap(), vendor_before);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        RecipeCheck::Recipe
    );
    let d2 = digest(&read);
    assert_ne!(d1, d2);
    let tier = |stack: &str| {
        tier_from_records(
            &qualification("arch-plasmalogin", &d1),
            "arch-plasmalogin",
            &"1".repeat(64),
            &"2".repeat(64),
            &"3".repeat(64),
            Some(stack),
        )
    };
    assert_eq!(tier(&d1), Tier::Qualified);
    assert_eq!(tier(&d2), Tier::Admitted);

    // The mode or the owner the reader reports for an included stack is
    // part of the identity too.
    for (uid, mode) in [(0, 0o600), (1000, 0o644)] {
        let shifted = |path: &Path| {
            let mut file = read(path)?;
            if path.ends_with("system-login") {
                file.uid = uid;
                file.mode = mode;
            }
            Ok(file)
        };
        let reported = |path: &Path| {
            let mut file = read(path)?;
            if path.ends_with("system-login") {
                file.uid = 0;
                file.mode = 0o644;
            }
            Ok(file)
        };
        assert_ne!(digest(&shifted), digest(&reported), "{uid} {mode:o}");
    }
}

#[test]
fn the_digest_and_the_recipe_check_share_one_read() {
    let (root, _guard, records) = arch_root("recipe-one-read");
    wire_arch(&root, false);
    let plain = plain_read(&root);
    let counts: RefCell<BTreeMap<PathBuf, usize>> = RefCell::new(BTreeMap::new());
    let read = |path: &Path| {
        *counts.borrow_mut().entry(path.to_owned()).or_default() += 1;
        plain(path)
    };
    let record = records.reader(&root);
    let evidence = greeter_stack_evidence("plasmalogin", &read, &record).unwrap();
    assert_eq!(evidence.check, RecipeCheck::Recipe);
    let after_evidence = counts.borrow().clone();
    assert!(
        after_evidence.values().all(|count| *count == 1),
        "{after_evidence:?}"
    );
    assert!(after_evidence.len() >= 4, "{after_evidence:?}");
    let digest = stack_digest(&evidence);
    assert!(digest.is_some());
    assert_eq!(*counts.borrow(), after_evidence);
    // The digest function reads nothing more than the evidence it is given:
    // the full path reads again once, for its own evidence, and agrees.
    let again = greeter_recipe_digest("plasmalogin", &plain, &record).unwrap();
    assert_eq!(again, digest);
}

#[test]
fn an_unverifiable_nested_stack_is_an_error() {
    let (root, _guard, records) = arch_root("recipe-nested-error");
    let svc = wire_arch(&root, false);
    let login = root.join("etc/pam.d/system-login");
    std::fs::set_permissions(&login, std::fs::Permissions::from_mode(0o664)).unwrap();
    let read = plain_read(&root);
    let record = records.reader(&root);
    let error = recipe_current_in(&svc, true, false, true, &read, &record).unwrap_err();
    assert_eq!(error.file, login);
    assert_eq!(error.kind, io::ErrorKind::InvalidData);
}

/// Arch: a stack file whose owning package's mtree is absent or unusable is
/// a package record that cannot be read, an error of the check naming the
/// file and its record, never "no package record".
#[test]
fn an_arch_owner_without_a_usable_mtree_is_a_package_record_error() {
    let (root, _guard, records) = arch_root("recipe-mtree");
    let svc = wire_arch(&root, false);
    let db = root.join("var/lib/pacman");
    let package = db.join("local/pambase-20260616-1");
    std::fs::create_dir_all(&package).unwrap();
    write_0644(
        package.join("files"),
        "%FILES%\netc/\netc/pam.d/\netc/pam.d/system-login\n\n",
    );
    let read = plain_read(&root);
    let shipped = records.reader(&root);
    let record = |path: &Path| {
        let production = production(&root, path);
        if production == Path::new("/etc/pam.d/system-login") {
            irlume_common::backend::pacman_shipped_with(&db, &production, &|file| {
                std::fs::File::open(file)
            })
        } else {
            shipped(path)
        }
    };
    let login = root.join("etc/pam.d/system-login");
    for (case, mtree, kind) in [
        ("absent", None, io::ErrorKind::NotFound),
        (
            "not gzip",
            Some(&b"#mtree\n"[..]),
            io::ErrorKind::InvalidData,
        ),
    ] {
        if let Some(bytes) = mtree {
            write_0644(package.join("mtree"), bytes);
        }
        let error = recipe_current_in(&svc, true, false, true, &read, &record).unwrap_err();
        assert_eq!((&error.file, error.kind), (&login, kind), "{case}");
        assert!(
            error.detail.contains("package record"),
            "{case}: {}",
            error.detail
        );
    }
}

// ---- LightDM's private view -------------------------------------------------

/// The packaged module's bytes, as a test stands them in.
const MODULE: &[u8] = b"\x7fELF pam_irlume_view.so stand-in";

fn sha256_hex(bytes: &[u8]) -> String {
    crate::logintx::sha256_hex(bytes)
}

/// A view laid out as `publish` writes it, under `root`. `blocked` writes
/// generation copies; otherwise the host names are mirrored as symlinks.
struct View {
    root: PathBuf,
    module: String,
    packaged: &'static str,
    records: Records,
    denied: RefCell<BTreeSet<PathBuf>>,
}

impl View {
    fn new(root: &Path, blocked: bool, packaged: &'static str) -> Self {
        let run = root.join("run/irlume-lightdm");
        let view = run.join("pam.d");
        std::fs::create_dir_all(&view).unwrap();
        std::fs::create_dir_all(root.join("etc/pam.d")).unwrap();
        std::fs::create_dir_all(root.join("usr/lib/pam.d")).unwrap();
        let packaged_at = root.join(packaged.trim_start_matches('/'));
        std::fs::create_dir_all(packaged_at.parent().unwrap()).unwrap();
        write_0644(&packaged_at, MODULE);
        let module = format!("/run/irlume-lightdm/session-{}.so", sha256_hex(MODULE));
        write_0644(root.join(module.trim_start_matches('/')), MODULE);
        let services = ["lightdm", "lightdm-autologin", "lightdm-greeter"];
        write_0644(
            run.join("policy.json"),
            format!(
                r#"{{"version":1,"blocked":{blocked},"services":["lightdm","lightdm-autologin","lightdm-greeter"],"permit":"pam_permit.so","unit":"lightdm.service","session_module":"{module}"}}"#
            ),
        );
        // Host stacks: common-auth in /etc, other-auth only in the vendor
        // directory.
        write_0644(
            root.join("etc/pam.d/common-auth"),
            "auth required pam_unix.so\nauth include other-auth\n",
        );
        write_0644(
            root.join("usr/lib/pam.d/other-auth"),
            "auth optional pam_permit.so\n",
        );
        for (index, service) in services.iter().enumerate() {
            let include = if blocked {
                let copy = format!("irlume-lightdm-copy-{}-{index}", "a".repeat(64));
                write_0644(view.join(&copy), "auth required pam_unix.so\n");
                copy
            } else {
                "common-auth".to_owned()
            };
            write_0644(
                view.join(service),
                format!("session [success=ignore default=die] {module}\nauth include {include}\n"),
            );
        }
        if !blocked {
            std::os::unix::fs::symlink(
                "/run/irlume-lightdm-source/etc/common-auth",
                view.join("common-auth"),
            )
            .unwrap();
        }
        let records = Records::default();
        records.ship(root, packaged);
        Self {
            root: root.to_owned(),
            module,
            packaged,
            records,
            denied: RefCell::new(BTreeSet::new()),
        }
    }

    fn walk(&self) -> Result<Vec<PathBuf>, (PathBuf, io::Error)> {
        let opened = RefCell::new(Vec::new());
        let read = |path: &Path| -> io::Result<Vec<u8>> {
            opened.borrow_mut().push(path.to_owned());
            if self.denied.borrow().contains(path) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            let meta = std::fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_file() || meta.mode() & 0o022 != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "untrusted"));
            }
            std::fs::read(path)
        };
        let record = self.records.reader(&self.root);
        super::super::lightdm_view::host_view_walk(
            &self.root,
            &read,
            &record,
            Path::new(self.packaged),
        )?;
        Ok(opened.into_inner())
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

const ARCH_MODULE: &str = "/usr/lib/security/pam_irlume_view.so";
const DEBIAN_MODULE: &str = "/usr/lib/x86_64-linux-gnu/security/pam_irlume_view.so";

#[test]
fn the_view_walk_covers_every_generated_file() {
    for blocked in [true, false] {
        let (root, _guard) = crate::testenv::scratch("view-covers");
        let view = View::new(&root, blocked, ARCH_MODULE);
        let opened = view.walk().unwrap();
        for service in ["lightdm", "lightdm-autologin", "lightdm-greeter"] {
            let file = view.at(&format!("/run/irlume-lightdm/pam.d/{service}"));
            assert!(opened.contains(&file), "{blocked}: {}", file.display());
        }
        if blocked {
            for index in 0..3 {
                let copy = view.at(&format!(
                    "/run/irlume-lightdm/pam.d/irlume-lightdm-copy-{}-{index}",
                    "a".repeat(64)
                ));
                assert!(opened.contains(&copy), "{}", copy.display());
            }
        } else {
            assert!(opened.contains(&view.at("/etc/pam.d/common-auth")));
            assert!(opened.contains(&view.at("/usr/lib/pam.d/other-auth")));
        }
    }

    // A root file removed.
    let (root, _guard) = crate::testenv::scratch("view-missing-root");
    let view = View::new(&root, false, ARCH_MODULE);
    let gone = view.at("/run/irlume-lightdm/pam.d/lightdm-autologin");
    std::fs::remove_file(&gone).unwrap();
    let (file, error) = view.walk().unwrap_err();
    assert_eq!((file, error.kind()), (gone, io::ErrorKind::NotFound));

    // A generation copy others can write.
    let (root, _guard) = crate::testenv::scratch("view-writable-copy");
    let view = View::new(&root, true, ARCH_MODULE);
    let copy = view.at(&format!(
        "/run/irlume-lightdm/pam.d/irlume-lightdm-copy-{}-1",
        "a".repeat(64)
    ));
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(view.walk().unwrap_err().0, copy);

    // A symlink to another target.
    let (root, _guard) = crate::testenv::scratch("view-foreign-link");
    let view = View::new(&root, false, ARCH_MODULE);
    let link = view.at("/run/irlume-lightdm/pam.d/common-auth");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("/tmp/common-auth", &link).unwrap();
    assert_eq!(view.walk().unwrap_err().0, link);

    // A policy that cannot be read.
    let (root, _guard) = crate::testenv::scratch("view-policy");
    let view = View::new(&root, false, ARCH_MODULE);
    let policy = view.at("/run/irlume-lightdm/policy.json");
    view.denied.borrow_mut().insert(policy.clone());
    let (file, error) = view.walk().unwrap_err();
    assert_eq!(
        (file, error.kind()),
        (policy, io::ErrorKind::PermissionDenied)
    );
}

/// The walk takes from a view entry's own metadata only which file libpam
/// would read for it; every byte comes through the reader. A mirrored
/// symlink's host file the reader refuses fails the walk under that file's
/// name, and the view symlink itself is never handed to the reader.
#[test]
fn a_view_symlink_s_host_file_is_read_only_through_the_reader() {
    let (root, _guard) = crate::testenv::scratch("view-link-reader");
    let view = View::new(&root, false, ARCH_MODULE);
    let opened = view.walk().unwrap();
    let link = view.at("/run/irlume-lightdm/pam.d/common-auth");
    let host = view.at("/etc/pam.d/common-auth");
    assert!(opened.contains(&host), "{opened:?}");
    assert!(!opened.contains(&link), "{opened:?}");
    view.denied.borrow_mut().insert(host.clone());
    let (file, error) = view.walk().unwrap_err();
    assert_eq!(
        (file, error.kind()),
        (host, io::ErrorKind::PermissionDenied)
    );
}

/// The walk tells admission which `NotFound` it met at the packaged module:
/// a module that is not there, or a package record that could not be read,
/// which it marks as the record's.
#[test]
fn the_view_walk_marks_a_record_it_could_not_read() {
    use crate::backend_systemd::pam::is_record_error;
    let (root, _guard) = crate::testenv::scratch("view-record-unread");
    let view = View::new(&root, false, ARCH_MODULE);
    let read = |path: &Path| std::fs::read(path);
    let unread = |_: &Path| -> io::Result<Option<Shipped>> {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "package record: pacman's database directory was not read",
        ))
    };
    let walk = |record: &dyn Fn(&Path) -> io::Result<Option<Shipped>>| {
        super::super::lightdm_view::host_view_walk(&root, &read, record, Path::new(ARCH_MODULE))
            .unwrap_err()
    };
    let packaged = view.at(ARCH_MODULE);
    let (file, error) = walk(&unread);
    assert_eq!((&file, error.kind()), (&packaged, io::ErrorKind::NotFound));
    assert!(is_record_error(&error), "{error}");
    assert!(error.to_string().contains("package record"), "{error}");

    std::fs::remove_file(&packaged).unwrap();
    let recorded = view.records.reader(&root);
    let (file, error) = walk(&recorded);
    assert_eq!((&file, error.kind()), (&packaged, io::ErrorKind::NotFound));
    assert!(!is_record_error(&error), "{error}");
}

#[test]
fn the_view_walk_checks_the_detach_module() {
    let (root, _guard) = crate::testenv::scratch("view-module");
    let view = View::new(&root, false, ARCH_MODULE);
    view.walk().unwrap();
    let retained = view.at(&view.module);

    // Removed.
    std::fs::remove_file(&retained).unwrap();
    assert_eq!(view.walk().unwrap_err().0, retained);

    // One byte changed: its hash is no longer its name.
    let mut changed = MODULE.to_vec();
    changed[1] ^= 1;
    write_0644(&retained, &changed);
    assert_eq!(view.walk().unwrap_err().0, retained);

    // Group-writable.
    write_0644(&retained, MODULE);
    std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(view.walk().unwrap_err().0, retained);
    std::fs::set_permissions(&retained, std::fs::Permissions::from_mode(0o600)).unwrap();
    view.walk().unwrap();

    // A root file naming a module outside the run directory.
    let greeter = view.at("/run/irlume-lightdm/pam.d/lightdm-greeter");
    let text = std::fs::read_to_string(&greeter).unwrap();
    write_0644(
        &greeter,
        text.replacen(&view.module, "/tmp/session-x.so", 1),
    );
    assert_eq!(view.walk().unwrap_err().0, greeter);
    write_0644(&greeter, text);

    // A retained module that matches no packaged module: consistent with
    // its own name, but not the packaged bytes.
    let (root, _guard) = crate::testenv::scratch("view-module-foreign");
    let view = View::new(&root, false, ARCH_MODULE);
    let other = b"\x7fELF another module".to_vec();
    let name = format!("/run/irlume-lightdm/session-{}.so", sha256_hex(&other));
    write_0644(view.at(&name), &other);
    for service in ["lightdm", "lightdm-autologin", "lightdm-greeter"] {
        let file = view.at(&format!("/run/irlume-lightdm/pam.d/{service}"));
        let text = std::fs::read_to_string(&file).unwrap();
        write_0644(&file, text.replacen(&view.module, &name, 1));
    }
    let policy = view.at("/run/irlume-lightdm/policy.json");
    let text = std::fs::read_to_string(&policy).unwrap();
    write_0644(&policy, text.replacen(&view.module, &name, 1));
    assert_eq!(view.walk().unwrap_err().0, view.at(&name));
}

#[test]
fn a_debian_private_view_passes_on_its_md5sums_record() {
    use std::os::unix::process::ExitStatusExt as _;
    let (root, _guard) = crate::testenv::scratch("view-debian");
    let view = View::new(&root, false, DEBIAN_MODULE);
    // The record of an honest package: the MD5 of the shipped bytes.
    let digest = irlume_common_md5_hex(MODULE);
    let line = |text: String| {
        move |args: &[&str]| -> io::Result<std::process::Output> {
            let answer = |stdout: String| std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            };
            Ok(match args {
                ["-S", path] => answer(format!("irlume: {path}\n")),
                ["--control-show", "irlume", "md5sums"] => answer(text.clone()),
                other => panic!("{other:?}"),
            })
        }
    };
    let walk = |md5sums: String| {
        let query = line(md5sums);
        let record =
            |path: &Path| irlume_common::backend::dpkg_shipped(path, &mut |args| query(args));
        let record = RefCell::new(record);
        let read = |path: &Path| -> io::Result<Vec<u8>> { std::fs::read(path) };
        super::super::lightdm_view::host_view_walk(
            &root,
            &read,
            &|path| (record.borrow_mut())(path),
            Path::new(DEBIAN_MODULE),
        )
    };
    let path = DEBIAN_MODULE.trim_start_matches('/');
    walk(format!("{digest}  {path}\n")).unwrap();
    walk(format!("{}  {path}\n", digest.to_uppercase())).unwrap();
    for refused in [
        format!("{}  {path}\n", "0".repeat(32)),
        "d41d8cd98f00b204e9800998ecf8427e  usr/bin/irlume\n".to_owned(),
        format!("{digest} {path}\n"),
        format!("{digest}  {path} \n"),
    ] {
        let (file, error) = walk(refused.clone()).unwrap_err();
        assert_eq!(file, view.at(DEBIAN_MODULE), "{refused:?}");
        assert!(
            error.to_string().contains("package record"),
            "{refused:?}: {error}"
        );
    }
}

/// The MD5 of `bytes` in lowercase hex, through the same reader the
/// package check uses.
fn irlume_common_md5_hex(bytes: &[u8]) -> String {
    let shipped = irlume_common::backend::Shipped::md5_of(bytes);
    match shipped {
        Shipped::Md5(digest) => digest.iter().map(|b| format!("{b:02x}")).collect(),
        Shipped::Sha256(_) => unreachable!(),
    }
}

/// `login enable --apply` records the variant each greeter was wired with,
/// keeps the others, drops one it unwired, writes mode 0644, and removes
/// the file once it records nothing.
#[test]
fn the_recipe_record_follows_what_was_wired() {
    let (root, _guard) = crate::testenv::scratch("recipe-record");
    let path = root.join("etc/irlume/login-recipes.json");
    record_recipes(&path, &[("plasmalogin", Some((true, false, true)))]).unwrap();
    record_recipes(&path, &[("sddm", Some((true, true, true)))]).unwrap();
    let entries = parse_recipes(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        entries,
        [
            recorded_entry("plasmalogin", (true, false, true)),
            recorded_entry("sddm", (true, true, true)),
        ]
    );
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o644);
    record_recipes(&path, &[("plasmalogin", Some((true, true, true)))]).unwrap();
    let entries = parse_recipes(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        entries[0],
        recorded_entry("plasmalogin", (true, true, true))
    );
    record_recipes(&path, &[("plasmalogin", None), ("sddm", None)]).unwrap();
    assert!(!path.exists());
    // A duplicated service is not a record.
    assert!(parse_recipes(
        r#"[{"service":"sddm","face":true,"keyring":false,"ondemand":true},{"service":"sddm","face":true,"keyring":false,"ondemand":true}]"#
    )
    .is_none());
}

/// A recipe record with the right bytes but a mode admission refuses, or a
/// symlink in its place, is replaced by a regular 0644 file of the writer's;
/// one that is already that is left alone.
#[test]
fn an_identical_recipe_record_with_unsafe_metadata_is_replaced() {
    let (root, _guard) = crate::testenv::scratch("recipe-record-metadata");
    let path = root.join("etc/irlume/login-recipes.json");
    let flags = [("plasmalogin", Some((true, false, true)))];
    record_recipes(&path, &flags).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
    record_recipes(&path, &flags).unwrap();
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o7777, 0o644);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

    let elsewhere = root.join("elsewhere.json");
    write_0644(&elsewhere, &text);
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    record_recipes(&path, &flags).unwrap();
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file() && !meta.file_type().is_symlink());
    assert_eq!(meta.mode() & 0o7777, 0o644);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), text);

    // Already right: not rewritten, so its inode stays.
    let inode = meta.ino();
    record_recipes(&path, &flags).unwrap();
    assert_eq!(std::fs::symlink_metadata(&path).unwrap().ino(), inode);
}

/// The uninstall backstop reports a record it could not remove, naming the
/// file; one that is not there is already removed.
#[test]
fn removing_the_recipe_record_reports_a_failure() {
    let (root, _guard) = crate::testenv::scratch("recipe-record-remove");
    let path = root.join("login-recipes.json");
    remove_login_recipes_at(&path).unwrap();
    write_0644(&path, "[]\n");
    remove_login_recipes_at(&path).unwrap();
    assert!(!path.exists());
    // A directory in its place cannot be removed as a file.
    std::fs::create_dir(&path).unwrap();
    let error = remove_login_recipes_at(&path).unwrap_err();
    assert!(error.contains(&path.display().to_string()), "{error}");
}

fn outcome(change: super::super::PlannedChange, unmet: bool) -> super::super::WireOutcome {
    super::super::WireOutcome {
        change,
        message: String::new(),
        detail: None,
        unmet,
        adjustable: false,
    }
}

/// What a `login enable`/`disable` run does to a greeter's recorded recipe:
/// it records the flags only when the requested recipe landed in a file
/// that holds irlume's module, drops the entry only when the file is
/// confirmed to hold none, and otherwise (a failed write, or a stack kept
/// with its earlier lines) leaves the entry as it was.
#[test]
fn a_greeter_s_recipe_entry_changes_only_on_a_confirmed_outcome() {
    use super::super::PlannedChange as C;
    let flags = (true, true, true);
    // A failed or refused write: the entry stays, whatever the write left,
    // and admission compares the stack with it again.
    assert_eq!(recipe_update(true, None, || Some(true), flags), None);
    assert_eq!(recipe_update(true, None, || Some(false), flags), None);
    assert_eq!(recipe_update(false, None, || Some(true), flags), None);
    // The requested recipe landed, or was already there.
    for change in [
        C::Wire,
        C::AlreadyCorrect,
        C::MaterializeOverride,
        C::RewireOverride,
    ] {
        assert_eq!(
            recipe_update(true, Some(&outcome(change, false)), || Some(true), flags),
            Some(Some(flags)),
            "{change:?}"
        );
    }
    // Kept with its earlier lines: the requested flags do not describe it.
    assert_eq!(
        recipe_update(
            true,
            Some(&outcome(C::KeepEditedOverride, true)),
            || Some(true),
            flags
        ),
        None
    );
    assert_eq!(
        recipe_update(
            true,
            Some(&outcome(C::AlreadyCorrect, true)),
            || Some(true),
            flags
        ),
        None
    );
    // Confirmed without irlume's module: unwired, absent or no anchor.
    for (want, change) in [
        (false, C::RemoveOverride),
        (false, C::StripInPlace),
        (false, C::NotWired),
        (true, C::NotInstalled),
        (true, C::NoAnchor),
    ] {
        assert_eq!(
            recipe_update(want, Some(&outcome(change, false)), || Some(false), flags),
            Some(None),
            "{change:?}"
        );
    }
    // A run that did not want the lines but left the module in place (kept)
    // does not claim to know which variant the file holds.
    assert_eq!(
        recipe_update(
            false,
            Some(&outcome(C::KeepEditedOverride, true)),
            || Some(true),
            flags
        ),
        None
    );
    // The file could not be read after a write that reported success: its
    // state is unknown, so the entry stays and admission re-verifies it.
    for (want, change) in [
        (true, C::Wire),
        (false, C::RemoveOverride),
        (false, C::StripInPlace),
    ] {
        assert_eq!(
            recipe_update(want, Some(&outcome(change, false)), || None, flags),
            None,
            "{change:?}"
        );
    }
}

/// A shared stack reached first directly and again through a longer chain
/// is held to the same include-depth limit whichever way the stack orders
/// its includes; a shared stack every path to which fits is accepted.
#[test]
fn the_recipe_walk_applies_the_depth_limit_to_a_shared_stack() {
    for (chain, refused) in [(MAX_DEPTH - 1, true), (MAX_DEPTH - 2, false)] {
        for leaf_first in [true, false] {
            let (root, _guard) = crate::testenv::scratch("recipe-depth");
            let svc = arch_svc(&root);
            let pam = root.join("etc/pam.d");
            std::fs::create_dir_all(&pam).unwrap();
            write_0644(pam.join("leaf"), "auth required pam_unix.so\n");
            for at in 1..=chain {
                let next = if at == chain {
                    "leaf".to_owned()
                } else {
                    format!("chain{}", at + 1)
                };
                write_0644(
                    pam.join(format!("chain{at}")),
                    format!("auth include {next}\n"),
                );
            }
            let includes = if leaf_first {
                "auth include leaf\nauth include chain1\n"
            } else {
                "auth include chain1\nauth include leaf\n"
            };
            write_0644(pam.join("plasmalogin"), includes);
            let read = plain_read(&root);
            let records = Records::default();
            let record = records.reader(&root);
            let result = recipe_current_in(&svc, true, false, true, &read, &record);
            match result {
                Err(error) => assert!(
                    refused && error.detail.contains("more stacks than irlume follows"),
                    "{chain} {leaf_first}: {}",
                    error.detail
                ),
                Ok(_) => assert!(!refused, "{chain} {leaf_first}: accepted"),
            }
        }
    }
}

/// The view walk holds a shared stack to the same depth limit whichever
/// way a root orders its includes.
#[test]
fn the_view_walk_applies_the_depth_limit_to_a_shared_stack() {
    // The walk counts the root itself: a stack reached through `chain`
    // intermediates sits at depth `chain + 2`, and 32 is the deepest it
    // follows.
    for (chain, refused) in [(31, true), (30, false)] {
        for leaf_first in [true, false] {
            let (root, _guard) = crate::testenv::scratch("view-depth");
            let view = View::new(&root, false, ARCH_MODULE);
            let vendor = view.at("/usr/lib/pam.d");
            write_0644(vendor.join("leaf"), "auth required pam_unix.so\n");
            for at in 1..=chain {
                let next = if at == chain {
                    "leaf".to_owned()
                } else {
                    format!("chain{}", at + 1)
                };
                write_0644(
                    vendor.join(format!("chain{at}")),
                    format!("auth include {next}\n"),
                );
            }
            let includes = if leaf_first {
                "auth include leaf\nauth include chain1\n"
            } else {
                "auth include chain1\nauth include leaf\n"
            };
            let lightdm = view.at("/run/irlume-lightdm/pam.d/lightdm");
            write_0644(
                &lightdm,
                format!(
                    "session [success=ignore default=die] {}\n{includes}",
                    view.module
                ),
            );
            match view.walk() {
                Err((_, error)) => assert!(
                    refused
                        && error
                            .to_string()
                            .contains("more stacks than irlume follows"),
                    "{chain} {leaf_first}: {error}"
                ),
                Ok(_) => assert!(!refused, "{chain} {leaf_first}: accepted"),
            }
        }
    }
}

/// A view mirror whose host file is gone: libpam inside LightDM's namespace
/// fails to open `/etc/pam.d/<name>` through it and reads
/// `/usr/lib/pam.d/<name>` (linux-pam 1.5.2 and 1.7.x
/// `_pam_open_config_file`), so the walk reads the vendor file too. Only the
/// exact validated mirror falls back, and only on a host file that is not
/// there.
#[test]
fn a_mirror_whose_host_stack_moved_to_the_vendor_directory_reads_the_vendor_stack() {
    let (root, _guard) = crate::testenv::scratch("view-stale-mirror");
    let view = View::new(&root, false, ARCH_MODULE);
    let host = view.at("/etc/pam.d/common-auth");
    let vendor = view.at("/usr/lib/pam.d/common-auth");
    std::fs::rename(&host, &vendor).unwrap();
    let opened = view.walk().unwrap();
    assert!(opened.contains(&host), "{opened:?}");
    assert!(opened.contains(&vendor), "{opened:?}");

    // Gone from both: the vendor file's absence is the error.
    std::fs::remove_file(&vendor).unwrap();
    let (file, error) = view.walk().unwrap_err();
    assert_eq!(
        (file, error.kind()),
        (vendor.clone(), io::ErrorKind::NotFound)
    );

    // Any other failure reading the host file does not fall back.
    write_0644(&vendor, "auth optional pam_permit.so\n");
    write_0644(&host, "auth required pam_unix.so\n");
    view.denied.borrow_mut().insert(host.clone());
    let (file, error) = view.walk().unwrap_err();
    assert_eq!(
        (file, error.kind()),
        (host.clone(), io::ErrorKind::PermissionDenied)
    );
    view.denied.borrow_mut().clear();
    std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(view.walk().unwrap_err().0, host);
    std::fs::remove_file(&host).unwrap();

    // A symlink to another target never falls back, even with the host
    // file gone.
    let link = view.at("/run/irlume-lightdm/pam.d/common-auth");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("/run/irlume-lightdm-source/etc/other-auth", &link).unwrap();
    assert_eq!(view.walk().unwrap_err().0, link);
}

#[test]
fn hermetic_usr_etc_pam_d_is_collected_and_verified() {
    let (root, _guard) = crate::testenv::scratch("recipe-usr-etc");
    let etc_pam = root.join("etc/pam.d");
    let usr_etc_pam = root.join("usr/etc/pam.d");
    std::fs::create_dir_all(&etc_pam).unwrap();
    std::fs::create_dir_all(&usr_etc_pam).unwrap();
    std::fs::create_dir_all(root.join("etc/irlume")).unwrap();

    write_0644(usr_etc_pam.join("plasmalogin"), UPSTREAM_ARCH);
    for name in ["system-login", "system-auth"] {
        write_0644(usr_etc_pam.join(name), fixture("arch", name));
    }

    let records = Records::default();
    for path in [
        "/usr/etc/pam.d/plasmalogin",
        "/usr/etc/pam.d/system-login",
        "/usr/etc/pam.d/system-auth",
    ] {
        records.ship(&root, path);
    }

    // Wire override via fallback to `/usr/etc/pam.d/plasmalogin`.
    let svc = arch_svc(&root);
    let wire = |c: &str| super::super::wire_greeter_impl(c, true, false, true);
    let outcome = wire_service(&svc, true, true, &wire).unwrap();
    assert_eq!(
        outcome.change,
        super::super::PlannedChange::MaterializeOverride,
        "{outcome}"
    );
    std::fs::set_permissions(svc.etc, std::fs::Permissions::from_mode(0o644)).unwrap();

    let read = plain_read(&root);
    let record = records.reader(&root);
    assert_eq!(
        recipe_current_in(&svc, true, false, true, &read, &record).unwrap(),
        RecipeCheck::Recipe
    );

    // `/usr/lib/pam.d` takes precedence over `/usr/etc/pam.d` when present,
    // and an untrusted `/usr/lib/pam.d` vendor file must fail rather than
    // silently falling back to `/usr/etc/pam.d`.
    let usr_lib_pam = root.join("usr/lib/pam.d");
    std::fs::create_dir_all(&usr_lib_pam).unwrap();
    let bad_primary = usr_lib_pam.join("plasmalogin");
    std::fs::write(&bad_primary, UPSTREAM_ARCH).unwrap();
    std::fs::set_permissions(&bad_primary, std::fs::Permissions::from_mode(0o664)).unwrap();
    let err = recipe_current_in(&svc, true, false, true, &read, &record).unwrap_err();
    assert_eq!(err.kind, io::ErrorKind::InvalidData);
    assert_eq!(err.file, bad_primary);
}

#[test]
fn admission_recipe_accepts_gnome_46_to_51_ondemand_gdm_password() {
    let declared = greeter("/etc/pam.d/gdm-password");
    let wants = Wants {
        face_login: true,
        face_lock: true,
        fp_keyring: false,
    };

    // GNOME 50 wires gdm-password with `ondemand: true`.
    let flags_ondemand = greeter_recipe_for(declared, wants, Some(50), false);
    assert!(flags_ondemand.2, "GNOME 50 gdm-password uses ondemand=true");
    let recorded_ondemand = recorded_entry("gdm-password", flags_ondemand);
    assert_eq!(
        admission_recipe("gdm-password", Method::Auto, &recorded_ondemand).unwrap(),
        flags_ondemand
    );

    // Older / undetected GNOME wires gdm-password with `ondemand: false`.
    let flags_facefirst = greeter_recipe_for(declared, wants, None, false);
    assert!(!flags_facefirst.2);
    let recorded_facefirst = recorded_entry("gdm-password", flags_facefirst);
    assert_eq!(
        admission_recipe("gdm-password", Method::Auto, &recorded_facefirst).unwrap(),
        flags_facefirst
    );

    // Non-GDM greeters still enforce their fixed `ondemand` profile.
    let bad_plasma = RecordedRecipe {
        service: "plasmalogin".to_owned(),
        face: true,
        keyring: false,
        ondemand: false,
    };
    assert!(admission_recipe("plasmalogin", Method::Auto, &bad_plasma).is_err());

    // End-to-end: on-disk GNOME 50 `ondemand: true` gdm-password stack passes
    // when recorded with `ondemand: true`, and fails when recorded with
    // `ondemand: false`.
    let (root, _guard) = crate::testenv::scratch("recipe-gdm-ondemand");
    let etc_pam = root.join("etc/pam.d");
    let usr_lib_pam = root.join("usr/lib/pam.d");
    std::fs::create_dir_all(&etc_pam).unwrap();
    std::fs::create_dir_all(&usr_lib_pam).unwrap();
    std::fs::create_dir_all(root.join("etc/irlume")).unwrap();

    let stock_gdm = fixture("fedora-45", "gdm-password");
    write_0644(usr_lib_pam.join("gdm-password"), &stock_gdm);
    write_0644(
        usr_lib_pam.join("gdm-password-auth-substack"),
        "auth required pam_unix.so\naccount required pam_unix.so\nsession required pam_unix.so\n",
    );
    write_0644(
        usr_lib_pam.join("password-auth"),
        "auth required pam_unix.so\naccount required pam_unix.so\npassword required pam_unix.so\nsession required pam_unix.so\n",
    );
    write_0644(
        usr_lib_pam.join("postlogin"),
        "session optional pam_umask.so\n",
    );
    let records = Records::default();
    for path in [
        "/usr/lib/pam.d/gdm-password",
        "/usr/lib/pam.d/gdm-password-auth-substack",
        "/usr/lib/pam.d/password-auth",
        "/usr/lib/pam.d/postlogin",
    ] {
        records.ship(&root, path);
    }

    let svc = under_root(&root, declared);
    let wire = |c: &str| {
        super::super::wire_greeter_impl(c, flags_ondemand.0, flags_ondemand.1, flags_ondemand.2)
    };
    wire_service(&svc, true, true, &wire).unwrap();
    std::fs::set_permissions(svc.etc, std::fs::Permissions::from_mode(0o644)).unwrap();

    let recipes = root.join("etc/irlume/login-recipes.json");
    write_0644(
        &recipes,
        r#"[{"service":"gdm-password","face":true,"keyring":false,"ondemand":true}]"#,
    );
    let read = plain_read(&root);
    let record = records.reader(&root);
    assert_eq!(
        greeter_recipe_current("gdm-password", &read, &record).unwrap(),
        RecipeCheck::Recipe
    );

    // Flipping recorded `ondemand` to `false` must disagree with the on-disk
    // `ondemand` line in `check_collected`.
    write_0644(
        &recipes,
        r#"[{"service":"gdm-password","face":true,"keyring":false,"ondemand":false}]"#,
    );
    assert_eq!(
        greeter_recipe_current("gdm-password", &read, &record).unwrap(),
        not_recipe(Path::new("/etc/pam.d/gdm-password"), "irlume's lines")
    );
}

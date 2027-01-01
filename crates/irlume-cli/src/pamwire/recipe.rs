// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Whether a shared login stack is exactly the one irlume writes, for LiteRT
//! admission.
//!
//! The write planner is not this check: it keeps a stack that already holds
//! irlume's module as it is, whatever else changed. Here the recipe is
//! computed from what the package shipped (the vendor copy of an override,
//! or a package-owned file with irlume's lines taken out, each only after
//! its bytes match the package manager's record) and compared with the
//! service file line for line. Every stack the service file includes must
//! be what its package shipped too.
//!
//! Nothing here asks the daemon, a camera or fprintd: the flags come from
//! the row and from what `login enable --apply` recorded in
//! [`LOGIN_RECIPES`], and the installed method from its file alone.

use super::grammar::{has_line_continuation, unreadable_line, with_stack_reader, StackReader};
use super::lightdm_view::include_target;
use super::stanzas::CREATED_PREFIX;
use super::transform::{
    holds_irlume_line, scope_attempt_markers, wire_greeter_impl, without_irlume_lines,
};
use super::{dm_profile, service_name, Svc, GREETERS};
#[cfg(test)]
use crate::backend_systemd::pam::stack_digest;
pub(crate) use crate::backend_systemd::pam::{
    CheckError, RecipeCheck, ShippedRecord, StackEvidence, StackFile, StackRead,
};
use irlume_core::policy::Method;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

/// The recipe each greeter `login enable --apply` wired was wired with.
pub(crate) const LOGIN_RECIPES: &str = "/etc/irlume/login-recipes.json";
/// The installed authentication method (`irlume_core::policy`).
const METHOD_FILE: &str = "/etc/irlume/method";
/// Largest method file read.
const MAX_METHOD: usize = 64;
/// Deepest include chain followed.
const MAX_DEPTH: usize = 32;
/// Most stack files one service traverses.
const MAX_FILES: usize = 128;

/// A greeter's recipe flags: `(face_line, keyring_line, ondemand)`.
pub(super) type Flags = (bool, bool, bool);

/// One greeter's recorded recipe: the flags `login enable --apply` wired it
/// with.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordedRecipe {
    pub service: String,
    pub face: bool,
    pub keyring: bool,
    pub ondemand: bool,
}

/// The entry `login enable --apply` records for `service` wired with
/// `(face_line, keyring_line, ondemand)`.
pub(super) fn recorded_entry(service: &str, flags: Flags) -> RecordedRecipe {
    let (face, keyring, ondemand) = flags;
    RecordedRecipe {
        service: service.to_owned(),
        face,
        keyring,
        ondemand,
    }
}

fn read_existing_recipes(path: &Path, verb: &str) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(format!(
            "could not {verb} {} (existing record unreadable: {e})",
            path.display()
        )),
    }
}

fn write_recipes_file(
    path: &Path,
    before: Option<&str>,
    entries: &[RecordedRecipe],
) -> Result<(), String> {
    let mut text = serde_json::to_string(entries).map_err(|e| e.to_string())?;
    text.push('\n');
    // Admission reads the record only as a regular 0644 file of root's
    // (`trusted_open`), so the same bytes in any other shape are rewritten.
    if before == Some(text.as_str()) && written_as_recorded(path) {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    // A fresh file of this process's, created 0644 before the rename
    // publishes it; the mode the old file had is not carried over.
    irlume_common::write_atomic_mode(path, text.as_bytes(), 0o644)
        .and_then(|()| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
        })
        .map_err(|e| format!("could not write {}: {e}", path.display()))
}

/// Record, in the recipe file at `path`, the variant each greeter of
/// `updates` was wired with (`Some`), or that it is not wired (`None`), and
/// keep every other entry. The file is root's, mode 0644, written
/// atomically, and removed once it records nothing. An existing file that
/// does not parse is replaced.
///
/// # Errors
/// The file could not be written or removed.
pub(super) fn record_recipes(path: &Path, updates: &[(&str, Option<Flags>)]) -> Result<(), String> {
    let verb = if updates.iter().any(|(_, flags)| flags.is_some()) {
        "write"
    } else {
        "remove"
    };
    let before = read_existing_recipes(path, verb)?;
    let mut entries = before
        .as_deref()
        .and_then(parse_recipes)
        .unwrap_or_default();
    for (service, flags) in updates {
        entries.retain(|entry| entry.service != *service);
        if let Some(flags) = flags {
            entries.push(recorded_entry(service, *flags));
        }
    }
    entries.sort_by(|a, b| a.service.cmp(&b.service));
    if entries.is_empty() {
        return remove_login_recipes_at(path);
    }
    write_recipes_file(path, before.as_deref(), &entries)
}

/// Whether the record at `path` is what [`record_recipes`] writes: a
/// regular file with one name, this process's (root's in production), mode
/// 0644. A symlink is not followed.
fn written_as_recorded(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == super::effective_uid()
            && meta.mode() & 0o7777 == 0o644
    })
}

/// Snapshot the currently recorded recipes at `path`, distinguishing absent,
/// valid, malformed JSON / non-UTF-8 (`Invalid`), and unreadable I/O states.
pub(super) fn snapshot_recipes_state(path: &Path) -> crate::logintx::LoginRecipesBefore {
    match std::fs::read_to_string(path) {
        Ok(text) => match parse_recipes(&text) {
            Some(entries) if !entries.is_empty() => {
                crate::logintx::LoginRecipesBefore::Present { entries }
            }
            Some(_) => crate::logintx::LoginRecipesBefore::Absent,
            None => crate::logintx::LoginRecipesBefore::Invalid,
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => crate::logintx::LoginRecipesBefore::Absent,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            crate::logintx::LoginRecipesBefore::Invalid
        }
        Err(_) => crate::logintx::LoginRecipesBefore::Unreadable,
    }
}

/// Restore `path` to an earlier recipe snapshot (`None` or empty removes the
/// file; `Some(entries)` writes them atomically at mode `0644`).
///
/// # Errors
/// The file could not be written or removed.
pub(super) fn restore_recipes(
    path: &Path,
    entries: Option<&[RecordedRecipe]>,
) -> Result<(), String> {
    let Some(entries) = entries.filter(|e| !e.is_empty()) else {
        return remove_login_recipes_at(path);
    };
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.service.cmp(&b.service));
    let before = read_existing_recipes(path, "write")?;
    write_recipes_file(path, before.as_deref(), &sorted)
}

/// Remove the recipe record, as `irlume uninstall` removes irlume's
/// configuration once no stack is wired.
///
/// # Errors
/// The record is there and could not be removed.
pub(crate) fn remove_login_recipes() -> Result<(), String> {
    remove_login_recipes_at(Path::new(LOGIN_RECIPES))
}

/// [`remove_login_recipes`] for the record at `path`: one that is not there
/// is already removed. Synchronizes the parent directory after unlinking and
/// propagates durability failures.
pub(super) fn remove_login_recipes_at(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => super::files::sync_after_change(path).map_err(String::from),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not remove {}: {e}", path.display())),
    }
}

/// What one greeter's `login enable`/`disable` run does to its recorded
/// recipe: `Some(Some(flags))` records `flags`, `Some(None)` drops the
/// entry, `None` leaves it as it was.
///
/// `enable_want` is whether the run wanted irlume's lines in the stack,
/// `outcome` the write's outcome (`None` when it failed or was refused),
/// and `has_module` whether the file holds irlume's module afterwards:
/// `Some(false)` for one that is absent or holds none, `None` for one that
/// could not be read. Only a requested recipe that landed records `flags`,
/// and only a file confirmed without the module drops the entry. Anything
/// else keeps the previous entry: a failed write (which may have changed
/// the stack), a stack kept with its earlier lines (`unmet`), or one whose
/// state is unknown. A kept entry claims nothing on its own; admission
/// compares the stack with it and refuses until they agree.
pub(super) fn recipe_update(
    enable_want: bool,
    outcome: Option<&super::WireOutcome>,
    has_module: impl FnOnce() -> Option<bool>,
    flags: Flags,
) -> Option<Option<Flags>> {
    let outcome = outcome?;
    match has_module() {
        None => return None,
        Some(false) => return Some(None),
        Some(true) => {}
    }
    (enable_want && super::recipe_lands(outcome)).then_some(Some(flags))
}

/// `path` under `root`.
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// The installed method, from `<root>/etc/irlume/method` alone, read through
/// `read`: no environment variable is consulted. The spellings are the ones
/// `Method::parse` names, and `auto`. A file that does not exist is the
/// installed default, `Auto`.
///
/// # Errors
/// A file that cannot be read or trusted, is oversized, or names no method:
/// never `Auto`.
pub(crate) fn installed_method_in(root: &Path, read: StackRead<'_>) -> Result<Method, CheckError> {
    let path = under(root, METHOD_FILE);
    let file = match read(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Method::Auto),
        Err(error) => return Err(CheckError::read(&path, &error)),
    };
    if file.text.len() > MAX_METHOD {
        return Err(CheckError::invalid(&path, "larger than a method name"));
    }
    match file.text.trim().to_lowercase().as_str() {
        "fingerprint" | "finger" | "fp" => Ok(Method::Fingerprint),
        "face" => Ok(Method::Face),
        "both" | "face+fingerprint" | "face+fp" => Ok(Method::Both),
        "auto" => Ok(Method::Auto),
        _ => Err(CheckError::invalid(&path, "not a method irlume knows")),
    }
}

/// The recorded recipe for `service`, from `<root>/etc/irlume/login-recipes.json`
/// read through `read`.
///
/// # Errors
/// No file, no entry, or a file that cannot be read, trusted or parsed.
fn recorded_recipe_in(
    root: &Path,
    read: StackRead<'_>,
    service: &str,
) -> Result<RecordedRecipe, CheckError> {
    let path = under(root, LOGIN_RECIPES);
    let missing = || CheckError {
        kind: io::ErrorKind::NotFound,
        file: path.clone(),
        detail: format!("no recorded recipe for {service}: run sudo irlume login enable --apply"),
    };
    let file = match read(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(missing()),
        Err(error) => return Err(CheckError::read(&path, &error)),
    };
    let entries = parse_recipes(&file.text)
        .ok_or_else(|| CheckError::invalid(&path, "not a list of recorded recipes"))?;
    entries
        .into_iter()
        .find(|entry| entry.service == service)
        .ok_or_else(missing)
}

/// The entries of a recipe file: a list, each service once.
pub(super) fn parse_recipes(text: &str) -> Option<Vec<RecordedRecipe>> {
    let entries: Vec<RecordedRecipe> = serde_json::from_str(text).ok()?;
    let mut seen = BTreeSet::new();
    entries
        .iter()
        .all(|entry| seen.insert(entry.service.clone()))
        .then_some(entries)
}

/// The one flag set `(face_line, keyring_line, ondemand)` admission accepts
/// for a shared-stack row's `service`: the recorded variant, after it is
/// checked against the row. The face line is required, `ondemand` is the
/// display manager's profile (either trigger for `gdm-password`, which gates
/// `ondemand` on the GNOME Shell major version and is verified against the
/// on-disk stack in [`check_collected`]), and the keyring line is absent when
/// the installed method is `Face`.
///
/// # Errors
/// A recorded variant the row or the installed method does not allow.
pub(crate) fn admission_recipe(
    service: &str,
    method: Method,
    recorded: &RecordedRecipe,
) -> Result<Flags, CheckError> {
    let refuse = |why: &str| {
        Err(CheckError::invalid(
            Path::new(LOGIN_RECIPES),
            format!(
                "the recipe recorded for {service} {why}: run sudo irlume login enable --apply"
            ),
        ))
    };
    if recorded.service != service {
        return refuse("names another service");
    }
    if !recorded.face {
        return refuse("has no face line, which LiteRT admission requires");
    }
    if method == Method::Fingerprint {
        return refuse("has a face line while the installed method is fingerprint");
    }
    if service != "gdm-password" && recorded.ondemand != dm_profile(service, None).ondemand {
        return refuse("does not use this login screen's trigger");
    }
    if recorded.keyring && method == Method::Face {
        return refuse("has the keyring line while the installed method is face");
    }
    Ok((true, recorded.keyring, recorded.ondemand))
}

/// The greeter whose service is `service`.
fn greeter(service: &str) -> Option<&'static Svc> {
    GREETERS.iter().find(|s| service_name(s.etc) == service)
}

/// One trusted read of every file `service`'s stack traverses, checked
/// against the one recorded flag set; the recipe check and the digest share
/// it.
///
/// # Errors
/// A file that could not be read or trusted, nested ones included, a
/// method or recipe record that refuses, or a service irlume does not wire.
pub(crate) fn greeter_stack_evidence(
    service: &str,
    read: StackRead<'_>,
    record: ShippedRecord<'_>,
) -> Result<StackEvidence, CheckError> {
    let svc = greeter(service).ok_or_else(|| {
        CheckError::invalid(
            Path::new(&format!("/etc/pam.d/{service}")),
            "not a login screen irlume wires",
        )
    })?;
    let root = Path::new("/");
    let method = installed_method_in(root, read)?;
    let recorded = recorded_recipe_in(root, read, service)?;
    let (face, keyring, ondemand) = admission_recipe(service, method, &recorded)?;
    let collected = collect(svc, read)?;
    let check = check_collected(svc, &collected, face, keyring, ondemand, record)?;
    Ok(StackEvidence {
        files: collected.files,
        check,
    })
}

/// [`greeter_stack_evidence`]'s check.
///
/// # Errors
/// As [`greeter_stack_evidence`].
#[cfg(test)]
pub(crate) fn greeter_recipe_current(
    service: &str,
    read: StackRead<'_>,
    record: ShippedRecord<'_>,
) -> Result<RecipeCheck, CheckError> {
    greeter_stack_evidence(service, read, record).map(|evidence| evidence.check)
}

/// The identity of `service`'s stack: `Some` only when it is the recipe.
///
/// # Errors
/// As [`greeter_stack_evidence`].
#[cfg(test)]
pub(crate) fn greeter_recipe_digest(
    service: &str,
    read: StackRead<'_>,
    record: ShippedRecord<'_>,
) -> Result<Option<String>, CheckError> {
    Ok(stack_digest(&greeter_stack_evidence(
        service, read, record,
    )?))
}

/// The recipe for `s` with these flags, from content its package shipped:
/// `None` when no shipped base can be verified or the recipe finds no
/// anchor.
///
/// # Errors
/// A file that could not be read or trusted.
#[cfg(test)]
pub(super) fn expected_greeter_stack(
    s: &Svc,
    face: bool,
    keyring: bool,
    ondemand: bool,
    read: StackRead<'_>,
    record: ShippedRecord<'_>,
) -> Result<Option<String>, CheckError> {
    let collected = collect(s, read)?;
    Ok(expected_from(s, &collected, face, keyring, ondemand, record)?.ok())
}

/// Whether `s` is the recipe with these flags.
///
/// # Errors
/// A file that could not be read or trusted, nested ones included.
#[cfg(test)]
pub(super) fn recipe_current_in(
    s: &Svc,
    face: bool,
    keyring: bool,
    ondemand: bool,
    read: StackRead<'_>,
    record: ShippedRecord<'_>,
) -> Result<RecipeCheck, CheckError> {
    let collected = collect(s, read)?;
    check_collected(s, &collected, face, keyring, ondemand, record)
}

/// Every file one service's stack traverses, read once each.
struct Collected {
    /// In the order libpam reaches them: the service file, the vendor copy
    /// of an override, then each stack an include names, depth first, each
    /// at its first visit.
    files: Vec<StackFile>,
    /// The service file is irlume's override of a vendor copy.
    is_override: bool,
    /// Index of the first included stack in `files`.
    nested: usize,
    /// Where libpam looks for an included name, in order.
    dirs: Vec<PathBuf>,
}

/// Where libpam finds a stack an include in `etc` names: `etc/pam.d`, then
/// `usr/lib/pam.d`, then `usr/etc/pam.d` (openSUSE hermetic-`/usr` fallback),
/// under the root the service file sits in.
fn stack_dirs(etc: &str) -> Vec<PathBuf> {
    let dir = Path::new(etc).parent().unwrap_or_else(|| Path::new("/"));
    let root = dir.ancestors().nth(2).unwrap_or_else(|| Path::new("/"));
    vec![
        root.join("etc/pam.d"),
        root.join("usr/lib/pam.d"),
        root.join("usr/etc/pam.d"),
    ]
}

/// Read `s`'s service file, its vendor copy when it is irlume's override
/// (following Linux-PAM / openSUSE vendor search order: `/usr/lib/pam.d` first,
/// falling back to `/usr/etc/pam.d` only when primary is `NotFound`), and
/// every stack an `include`, `@include` or `substack` names, at any depth,
/// through `read`. A service file that does not exist leaves the list empty.
fn collect(s: &Svc, read: StackRead<'_>) -> Result<Collected, CheckError> {
    let etc = Path::new(s.etc);
    let dirs = stack_dirs(s.etc);
    let mut files = Vec::new();
    let top = match read(etc) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Collected {
                files,
                is_override: false,
                nested: 0,
                dirs,
            })
        }
        Err(error) => return Err(CheckError::read(etc, &error)),
    };
    let is_override = s.vendor.is_some() && top.text.starts_with(CREATED_PREFIX);
    let text = top.text.clone();
    files.push(top);
    if let (true, Some(vendor)) = (is_override, s.vendor) {
        let primary = Path::new(vendor);
        let vendor_file = match read(primary) {
            Ok(file) => file,
            Err(primary_err) if primary_err.kind() == io::ErrorKind::NotFound => {
                if let Some(fallback) = super::vendor_fallback_path(vendor) {
                    let fallback_path = Path::new(&fallback);
                    match read(fallback_path) {
                        Ok(file) => file,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            return Err(CheckError::read(primary, &primary_err));
                        }
                        Err(err) => return Err(CheckError::read(fallback_path, &err)),
                    }
                } else {
                    return Err(CheckError::read(primary, &primary_err));
                }
            }
            Err(primary_err) => return Err(CheckError::read(primary, &primary_err)),
        };
        files.push(vendor_file);
    }
    let nested = files.len();
    let mut visited = BTreeMap::new();
    let mut active = vec![service_name(s.etc).to_owned()];
    follow(
        &text,
        etc,
        &dirs,
        read,
        &mut files,
        &mut visited,
        &mut active,
    )?;
    Ok(Collected {
        files,
        is_override,
        nested,
        dirs,
    })
}

/// Read each stack `text` (the file at `from`) names, and the stacks those
/// name, depth first. `visited` holds each stack already followed with the
/// height of its include tree (1 for one that includes nothing), so a stack
/// reached again by a longer path is held to [`MAX_DEPTH`] as well. Returns
/// the greatest height of a stack `text` names, 0 when it names none.
fn follow(
    text: &str,
    from: &Path,
    dirs: &[PathBuf],
    read: StackRead<'_>,
    files: &mut Vec<StackFile>,
    visited: &mut BTreeMap<String, usize>,
    active: &mut Vec<String>,
) -> Result<usize, CheckError> {
    let too_deep = || CheckError::invalid(from, "more stacks than irlume follows");
    let mut tallest = 0;
    if has_line_continuation(text) || unreadable_line(text).is_some() {
        return Err(CheckError::invalid(
            from,
            "a line irlume does not read as libpam does",
        ));
    }
    for line in text.lines() {
        let Some(name) = include_target(line) else {
            continue;
        };
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(CheckError::invalid(
                from,
                format!("an include names {name:?}, not a stack in the PAM directories"),
            ));
        }
        if active.iter().any(|open| open == name) {
            return Err(CheckError::invalid(from, format!("{name} includes itself")));
        }
        if let Some(&height) = visited.get(name) {
            if active.len() + height > MAX_DEPTH {
                return Err(too_deep());
            }
            tallest = tallest.max(height);
            continue;
        }
        if active.len() >= MAX_DEPTH || files.len() >= MAX_FILES {
            return Err(too_deep());
        }
        let file = resolve(dirs, name, read)?;
        let nested_text = file.text.clone();
        let path = file.path.clone();
        files.push(file);
        active.push(name.to_owned());
        let height = 1 + follow(&nested_text, &path, dirs, read, files, visited, active)?;
        active.pop();
        visited.insert(name.to_owned(), height);
        tallest = tallest.max(height);
    }
    Ok(tallest)
}

/// The stack `name`, where libpam finds it first.
fn resolve(dirs: &[PathBuf], name: &str, read: StackRead<'_>) -> Result<StackFile, CheckError> {
    for dir in dirs {
        let path = dir.join(name);
        match read(&path) {
            Ok(file) => return Ok(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(CheckError::read(&path, &error)),
        }
    }
    Err(CheckError {
        kind: io::ErrorKind::NotFound,
        file: dirs[0].join(name),
        detail: format!("{name} is not in any PAM directory"),
    })
}

/// Whether `file`'s bytes are its package's: `None` when they are, or the
/// check that fails.
fn package_check(
    file: &Path,
    bytes: &str,
    record: ShippedRecord<'_>,
) -> Result<Option<&'static str>, CheckError> {
    match record(file).map_err(|error| CheckError::read(file, &error))? {
        None => Ok(Some("no package record")),
        Some(shipped) if !shipped.matches(bytes.as_bytes()) => Ok(Some("package record")),
        Some(_) => Ok(None),
    }
}

/// The recipe for the collected service, or the check that stands in its
/// way.
fn expected_from(
    s: &Svc,
    collected: &Collected,
    face: bool,
    keyring: bool,
    ondemand: bool,
    record: ShippedRecord<'_>,
) -> Result<Result<String, RecipeCheck>, CheckError> {
    let Some(top) = collected.files.first() else {
        return Ok(Err(RecipeCheck::NotRecipe {
            file: PathBuf::from(s.etc),
            check: "irlume's lines",
        }));
    };
    // The shipped base: the vendor copy of an override, or the package's own
    // file with irlume's lines taken out, every other byte kept.
    let (base_file, base) = if collected.is_override {
        let vendor = &collected.files[1];
        (&vendor.path, vendor.text.clone())
    } else {
        (&top.path, without_irlume_lines(&top.text))
    };
    if let Some(check) = package_check(base_file, &base, record)? {
        return Ok(Err(RecipeCheck::NotRecipe {
            file: base_file.clone(),
            check,
        }));
    }
    let stacks: BTreeMap<PathBuf, String> = collected.files[collected.nested..]
        .iter()
        .map(|file| (file.path.clone(), file.text.clone()))
        .collect();
    let dirs = collected.dirs.clone();
    let reader: StackReader = std::rc::Rc::new(move |name: &str| {
        dirs.iter()
            .find_map(|dir| stacks.get(&dir.join(name)).cloned())
    });
    let (wired, landed) =
        with_stack_reader(reader, || wire_greeter_impl(&base, face, keyring, ondemand));
    if !landed {
        return Ok(Err(RecipeCheck::NotRecipe {
            file: top.path.clone(),
            check: "irlume's lines",
        }));
    }
    Ok(Ok(scope_attempt_markers(&wired, service_name(s.etc))))
}

/// The recipe check over one collected read.
fn check_collected(
    s: &Svc,
    collected: &Collected,
    face: bool,
    keyring: bool,
    ondemand: bool,
    record: ShippedRecord<'_>,
) -> Result<RecipeCheck, CheckError> {
    let not_recipe = |file: &Path, check| RecipeCheck::NotRecipe {
        file: file.to_owned(),
        check,
    };
    let Some(top) = collected.files.first() else {
        return Ok(not_recipe(Path::new(s.etc), "irlume's lines"));
    };
    if !face {
        return Ok(not_recipe(&top.path, "irlume's lines"));
    }
    let expected = match expected_from(s, collected, face, keyring, ondemand, record)? {
        Ok(expected) => expected,
        Err(check) => return Ok(check),
    };
    if normalized(&top.text) != normalized(&expected) {
        return Ok(not_recipe(&top.path, "irlume's lines"));
    }
    for file in &collected.files[collected.nested..] {
        if holds_irlume_line(&file.text) {
            return Ok(not_recipe(&file.path, "irlume's lines"));
        }
        if let Some(check) = package_check(&file.path, &file.text, record)? {
            return Ok(not_recipe(&file.path, check));
        }
    }
    Ok(RecipeCheck::Recipe)
}

/// A stack as the recipe comparison reads it: comment and blank lines
/// dropped, each other line split into whitespace-separated tokens with a
/// bracketed control kept as one token, nothing else changed.
fn normalized(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(tokens)
        .collect()
}

fn tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return out;
        }
        let end = if rest.starts_with('[') {
            rest.find(']').map_or(rest.len(), |at| at + 1)
        } else {
            rest.find(char::is_whitespace).unwrap_or(rest.len())
        };
        out.push(rest[..end].to_owned());
        rest = &rest[end..];
    }
}

#[cfg(test)]
#[path = "recipe_tests.rs"]
mod tests;

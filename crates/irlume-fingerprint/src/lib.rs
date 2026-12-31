// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Fingerprint modality, backed by **fprintd** (the standard Linux fingerprint
//! service). irlume does not talk to the sensor directly; it drives fprintd,
//! which owns libfprint and the device. Verification is performed by
//! `pam_fprintd` in the PAM stack (wired by `irlume fingerprint enable`), so
//! irlume never claims the device and coexists with the desktop greeter's native
//! fingerprint prompt.
//!
//! No async D-Bus stack: we use fprintd's shipped tooling with **absolute paths**
//! (so `$PATH` can't be hijacked for an auth-critical helper):
//!   * `busctl tree net.reactivated.Fprint`            - is a reader present?
//!   * `busctl get-property … Device/0 name`           - friendly device name
//!   * `fprintd-list <user>` / `fprintd-enroll`        - enrolled fingers / enroll
//!
//! Ported from linhello (archledger/linhello, the predecessor project).

use std::collections::VecDeque;
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const FPRINT_BUS: &str = "net.reactivated.Fprint";
const DEVICE0: &str = "/net/reactivated/Fprint/Device/0";

/// Ceiling for one enrollment run. Synaptics-class sensors need 8-12 placements
/// at a few seconds each; a driver that stops consuming finger events otherwise
/// hangs the caller forever (libfprint#795 is exactly that).
const ENROLL_DEADLINE: Duration = Duration::from_secs(120);
/// Ceiling for one verify run (fprintd-verify allows up to 3 placements).
const VERIFY_DEADLINE: Duration = Duration::from_secs(60);

/// Test-only tool-directory override, so the enroll/verify/delete wrappers can
/// run end to end against fake fprintd scripts. `cfg(test)` compiles only into
/// this crate's own test binary: production builds (and every downstream crate)
/// keep the absolute-paths-only resolution with no override surface.
#[cfg(test)]
static TOOL_DIR_OVERRIDE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Fixed system prefixes searched for fprintd and busctl executables.
/// Includes NixOS `/run/current-system/sw/bin` alongside standard FHS paths.
const TRUSTED_TOOL_PREFIXES: [&str; 4] = [
    "usr/bin",
    "bin",
    "usr/local/bin",
    "run/current-system/sw/bin",
];

/// Maximum total symlink hops followed inside
/// [`resolve_trusted_executable_in`] (covers NixOS system-profile symlinks and
/// merged-`/usr` while rejecting loops).
const MAX_SYMLINK_HOPS: usize = 16;

/// Upper bound on queued path steps during symlink expansion to guard against
/// pathological symlink fanout.
const MAX_PENDING_STEPS: usize = 256;

enum PathStep {
    Parent,
    Normal(OsString),
}

fn valid_tool_basename(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

/// Strict directory check: real directory (caller must pass `symlink_metadata`),
/// owned by `trusted_uid`, and neither group- nor world-writable
/// (`(mode & 0o022) == 0`). Required on the direct parent of every symlink hop
/// and of the final executable.
fn dir_mode_strict(meta: &std::fs::Metadata, trusted_uid: u32) -> bool {
    meta.file_type().is_dir() && meta.uid() == trusted_uid && (meta.mode() & 0o022) == 0
}

/// Whether `uid` is unmapped in `/proc/self/uid_map` (kernel `overflowuid`
/// inside an unprivileged user namespace, such as bubblewrap `--ro-bind / /`).
///
/// On a normal Linux host (`0 0 4294967295`), every UID including `65534`
/// (`nobody`) is mapped, so this always returns `false`. Fails closed (`false`)
/// if `uid_map` is unreadable or malformed.
fn uid_is_unmapped_in_uid_map(uid: u32, uid_map: &str) -> bool {
    let mut saw_entry = false;
    for line in uid_map.lines() {
        let mut fields = line.split_whitespace();
        let (Some(inside), Some(outside), Some(length), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return false;
        };
        let (Ok(start), Ok(outside_start), Ok(len)) = (
            inside.parse::<u64>(),
            outside.parse::<u64>(),
            length.parse::<u64>(),
        ) else {
            return false;
        };
        saw_entry = true;
        // If host root (outside UID 0) is already mapped into this namespace,
        // an unmapped overflowuid cannot represent a host-root ancestor.
        if outside_start == 0 && len > 0 {
            return false;
        }
        let uid_u64 = u64::from(uid);
        if uid_u64 >= start && uid_u64 < start.saturating_add(len) {
            return false;
        }
    }
    saw_entry
}

fn is_unmapped_userns_root_ancestor(root: &Path, uid: u32, trusted_uid: u32) -> bool {
    if root != Path::new("/") || trusted_uid != 0 {
        return false;
    }
    let Ok(uid_map) = std::fs::read_to_string("/proc/self/uid_map") else {
        return false;
    };
    uid_is_unmapped_in_uid_map(uid, &uid_map)
}

/// Intermediate ancestor directory check (strictly above the direct parent of
/// any symlink hop or the final executable): real directory owned by
/// `trusted_uid` (or unmapped host-root read-only ancestor in an unprivileged
/// user namespace when `root == "/"` and `trusted_uid == 0`), never
/// world-writable (`(mode & 0o002) == 0`), and either non-group-writable or
/// protected by the sticky bit (`(mode & 0o020) == 0 || (mode & 0o1000) != 0`).
///
/// Allows NixOS `/nix/store` (`1775 root:nixbld`) as a strictly-higher
/// intermediate ancestor while rejecting non-sticky group-writable directories
/// such as Debian `/usr/local` (`2775 root:staff`).
fn dir_mode_ancestor_in_root(root: &Path, meta: &std::fs::Metadata, trusted_uid: u32) -> bool {
    let mode = meta.mode();
    let owner_ok = meta.uid() == trusted_uid
        || is_unmapped_userns_root_ancestor(root, meta.uid(), trusted_uid);
    meta.file_type().is_dir()
        && owner_ok
        && (mode & 0o002) == 0
        && ((mode & 0o020) == 0 || (mode & 0o1000) != 0)
}

fn parse_relative_steps(path: &Path) -> Option<Vec<PathStep>> {
    let mut steps = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => steps.push(PathStep::Parent),
            Component::Normal(part) => steps.push(PathStep::Normal(part.to_os_string())),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(steps)
}

fn join_confined(root: &Path, rel_parts: &[OsString], leaf: Option<&OsString>) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in rel_parts {
        out.push(part);
    }
    if let Some(leaf) = leaf {
        out.push(leaf);
    }
    out
}

/// Root-confined, component-by-component trusted executable resolver.
///
/// Walks `rel_path` starting from `root` using `symlink_metadata` (`lstat`) on
/// every directory, symlink, and final regular file:
/// - Confines absolute symlink targets (via `strip_prefix(root)`) and `..`
///   components to `root`.
/// - Enforces [`dir_mode_ancestor_in_root`] on strictly-higher intermediate
///   ancestor directories and strict [`dir_mode_strict`] on the direct parent
///   of every symlink hop and of the final executable.
/// - Requires every symlink hop to be owned by `trusted_uid` within
///   [`MAX_SYMLINK_HOPS`] total hops.
/// - Requires the final target to be a regular file owned by `trusted_uid`
///   with `(mode & 0o022) == 0` and `(mode & 0o111) != 0`.
/// - Returns the canonical, symlink-free `PathBuf` under `root`.
fn resolve_trusted_executable_in(
    root: &Path,
    rel_path: &Path,
    trusted_uid: u32,
) -> Option<PathBuf> {
    let root_meta = std::fs::symlink_metadata(root).ok()?;
    if !dir_mode_ancestor_in_root(root, &root_meta, trusted_uid) {
        return None;
    }

    let initial_steps = parse_relative_steps(rel_path)?;
    if initial_steps.is_empty() {
        return None;
    }

    let mut pending: VecDeque<PathStep> = VecDeque::from(initial_steps);
    let mut rel_parts: Vec<OsString> = Vec::new();
    let mut dir_metas: Vec<std::fs::Metadata> = vec![root_meta];
    let mut hops: usize = 0;

    while let Some(step) = pending.pop_front() {
        match step {
            PathStep::Parent => {
                if rel_parts.is_empty() {
                    return None;
                }
                rel_parts.pop();
                dir_metas.pop();
            }
            PathStep::Normal(part) => {
                let candidate = join_confined(root, &rel_parts, Some(&part));
                let meta = std::fs::symlink_metadata(&candidate).ok()?;
                let parent_meta = dir_metas.last()?;
                let ft = meta.file_type();

                if ft.is_symlink() {
                    if !dir_mode_strict(parent_meta, trusted_uid) {
                        return None;
                    }
                    if meta.uid() != trusted_uid {
                        return None;
                    }
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return None;
                    }
                    let target = std::fs::read_link(&candidate).ok()?;
                    if target.as_os_str().is_empty() {
                        return None;
                    }
                    let target_steps = if target.is_absolute() {
                        let stripped = target.strip_prefix(root).ok()?;
                        rel_parts.clear();
                        dir_metas.truncate(1);
                        parse_relative_steps(stripped)?
                    } else {
                        parse_relative_steps(&target)?
                    };
                    if pending.len().saturating_add(target_steps.len()) > MAX_PENDING_STEPS {
                        return None;
                    }
                    for target_step in target_steps.into_iter().rev() {
                        pending.push_front(target_step);
                    }
                } else if ft.is_dir() {
                    if pending.is_empty() {
                        return None;
                    }
                    if !dir_mode_ancestor_in_root(root, &meta, trusted_uid) {
                        return None;
                    }
                    rel_parts.push(part);
                    dir_metas.push(meta);
                } else if ft.is_file() {
                    if !pending.is_empty() {
                        return None;
                    }
                    if !dir_mode_strict(parent_meta, trusted_uid) {
                        return None;
                    }
                    let mode = meta.mode();
                    if meta.uid() != trusted_uid || (mode & 0o022) != 0 || (mode & 0o111) == 0 {
                        return None;
                    }
                    return Some(candidate);
                } else {
                    return None;
                }
            }
        }
    }

    None
}

fn resolve_tool_in(root: &Path, name: &str, trusted_uid: u32) -> Option<PathBuf> {
    if !valid_tool_basename(name) {
        return None;
    }
    TRUSTED_TOOL_PREFIXES.iter().find_map(|prefix| {
        let rel = Path::new(prefix).join(name);
        resolve_trusted_executable_in(root, &rel, trusted_uid)
    })
}

/// Reject usernames that are empty, start with `-` (option-injection risk on
/// utilities without `G_OPTION_REMAINING`), or contain an interior NUL byte.
fn validate_username(user: &str) -> Result<(), &'static str> {
    if user.is_empty() || user.starts_with('-') || user.contains('\0') {
        return Err("invalid username");
    }
    Ok(())
}

/// Reject finger slot names that are empty, start with `-`, or contain NUL.
fn validate_finger(finger: &str) -> Result<(), &'static str> {
    if finger.is_empty() || finger.starts_with('-') || finger.contains('\0') {
        return Err("invalid finger name");
    }
    Ok(())
}

/// Resolve a tool to a verified canonical absolute path under the fixed system
/// prefixes, or `None`. Absolute paths only; never trust `$PATH` for an
/// auth-critical helper.
fn tool(name: &str) -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(dir) = TOOL_DIR_OVERRIDE.lock().unwrap().clone() {
        if !valid_tool_basename(name) {
            return None;
        }
        let expected_uid = std::fs::symlink_metadata(&dir).ok()?.uid();
        return resolve_trusted_executable_in(&dir, Path::new(name), expected_uid);
    }
    resolve_tool_in(Path::new("/"), name, 0)
}

/// Command builder for the fprintd/busctl helpers. `LC_ALL=C` pins the output
/// to the untranslated strings this module parses; fprintd's CLI tools are
/// gettext-localized, so on a non-English locale every phrase match below would
/// silently stop working without it.
fn helper(path: PathBuf) -> Command {
    let mut c = Command::new(path);
    c.env("LC_ALL", "C").env("LANG", "C");
    c
}

fn busctl() -> Option<PathBuf> {
    tool("busctl")
}

/// True when fprintd's user tooling is installed (so we can enroll/list).
pub fn fprintd_present() -> bool {
    tool("fprintd-verify").is_some() && tool("fprintd-list").is_some()
}

/// True when a fingerprint reader is registered with fprintd right now.
pub fn reader_present() -> bool {
    !device_paths().is_empty()
}

/// The D-Bus object paths of every registered reader (`.../Device/N`).
fn device_paths() -> Vec<String> {
    let Some(busctl) = busctl() else {
        return Vec::new();
    };
    let Ok(out) = helper(busctl)
        .args(["--system", "tree", FPRINT_BUS])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut paths: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(i) = line.find("/net/reactivated/Fprint/Device/") {
            let p = line[i..].trim().to_string();
            if p != "/net/reactivated/Fprint/Device" && !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    paths
}

/// Friendly name of the reader at `path` (e.g. "Synaptics Sensors").
fn device_name_at(path: &str) -> Option<String> {
    let busctl = busctl()?;
    let out = helper(busctl)
        .args([
            "--system",
            "get-property",
            FPRINT_BUS,
            path,
            "net.reactivated.Fprint.Device",
            "name",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    // Output looks like: `s "Synaptics Sensors"`
    let s = String::from_utf8_lossy(&out.stdout);
    let start = s.find('"')? + 1;
    let end = s[start..].find('"')? + start;
    Some(s[start..end].to_string())
}

/// Friendly device name of the first reader, if one is present.
pub fn device_name() -> Option<String> {
    // Prefer the enumerated paths; fall back to the fixed Device/0 the old code
    // used, for daemons that answer get-property but not tree introspection.
    device_paths()
        .first()
        .and_then(|p| device_name_at(p))
        .or_else(|| device_name_at(DEVICE0))
}

/// Friendly names of ALL registered readers (multi-reader docks exist; naming
/// only Device/0 mislabels the second sensor).
pub fn device_names() -> Vec<String> {
    device_paths()
        .iter()
        .filter_map(|p| device_name_at(p))
        .collect()
}

/// The systemd unit owning the fprintd bus name right now, or `None` when the
/// name has no owner (service not running). Anything other than
/// `fprintd.service` means a vendor driver stack (open-fprintd/python-validity)
/// is answering, with its own failure modes; worth surfacing in diagnostics.
pub fn bus_owner_unit() -> Option<String> {
    let busctl = busctl()?;
    let out = helper(busctl)
        .args(["--system", "status", FPRINT_BUS])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Unit=").map(|u| u.trim().to_string()))
}

/// Usable for auth at all: tooling installed AND a reader present. (Per-user
/// enrollment is checked via [`has_enrollment`].)
pub fn available() -> bool {
    fprintd_present() && reader_present()
}

/// Observe tooling and reader availability within a shared deadline.
///
/// `None` means the reader could not be observed (missing `busctl`, timeout,
/// execution failure, invalid output or D-Bus error); it must not be treated
/// as confirmed absence.
pub fn available_until(deadline: std::time::Instant) -> Option<bool> {
    if std::time::Instant::now() >= deadline {
        return None;
    }
    if !fprintd_present() {
        return Some(false);
    }
    let busctl = busctl()?;
    let output = irlume_common::process::output_until(
        helper(busctl).args(["--system", "tree", FPRINT_BUS]),
        deadline,
    )
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    Some(
        text.lines()
            .any(|line| line.contains("/net/reactivated/Fprint/Device/")),
    )
}

/// What `fprintd-list` actually said, beyond "a list of fingers". `fprintd-list`
/// exits 0 even with no reader ("No devices available"), and a claim or polkit
/// failure otherwise reads as "no fingers enrolled", and the wrong advice follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListOutcome {
    Fingers(Vec<String>),
    /// fprintd answered but has no reader ("No devices available").
    NoDevice,
    /// The listing itself failed (stale claim, polkit refusal, daemon error).
    Error(String),
}

/// List the fingers `user` has enrolled with fprintd, distinguishing "none
/// enrolled" from "the listing failed".
pub fn list_fingers(user: &str) -> ListOutcome {
    if let Err(msg) = validate_username(user) {
        return ListOutcome::Error(msg.into());
    }
    let Some(list) = tool("fprintd-list") else {
        return ListOutcome::Error("fprintd-list not installed".into());
    };
    // Upstream fprintd `utils/list.c` does not use `GOptionContext`; it loops
    // over `argv[1..]` directly as literal usernames. Passing `"--"` would make
    // it query a user literally named `"--"` and fail; `validate_username`
    // above already rejects empty, NUL, and `-`-prefixed names.
    let out = match helper(list).arg(user).output() {
        Ok(o) => o,
        Err(e) => return ListOutcome::Error(format!("could not run fprintd-list: {e}")),
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    classify_list(out.status.success(), &stdout, &stderr)
}

fn classify_list(exit_ok: bool, stdout: &str, stderr: &str) -> ListOutcome {
    let all = format!("{stdout}{stderr}");
    if all.contains("No devices available") {
        return ListOutcome::NoDevice;
    }
    if claim_error(&all) {
        return ListOutcome::Error(
            "the reader is claimed by another/stale fprintd session; \
             fix: sudo systemctl restart fprintd"
                .into(),
        );
    }
    if all.contains("PermissionDenied") || all.contains("Not Authorized") {
        return ListOutcome::Error(
            "fprintd refused the listing (polkit); run from a desktop session or with sudo".into(),
        );
    }
    if !exit_ok {
        let last = stderr.lines().last().unwrap_or("unknown error").trim();
        return ListOutcome::Error(format!("fprintd-list failed: {last}"));
    }
    ListOutcome::Fingers(parse_enrolled_lines(stdout))
}

/// Why enrollment listing could not establish the current finger set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListError {
    /// fprintd answered but has no reader ("No devices available").
    NoDevice,
    /// The listing itself failed (stale claim, polkit refusal, daemon error).
    Error(String),
}

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDevice => f.write_str("fprintd reports no reader"),
            Self::Error(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ListError {}

/// List the fingers `user` has enrolled with fprintd (lossy convenience helper:
/// collapses listing failures to empty; use [`list_fingers`], [`has_enrollment`]
/// or [`free_finger`] when acting on enrollment state).
pub fn enrolled_fingers(user: &str) -> Vec<String> {
    match list_fingers(user) {
        ListOutcome::Fingers(v) => v,
        _ => Vec::new(),
    }
}

/// A claim-shaped failure, in any of the forms fprintd emits: the untranslated
/// phrases (`LC_ALL=C`) and the D-Bus error names, which are never translated.
fn claim_error(text: &str) -> bool {
    text.contains("already open")
        || text.contains("failed to claim")
        || text.contains("Device was already claimed")
        || text.contains("Error.AlreadyInUse")
        || text.contains("Error.ClaimDevice")
}

/// True when the reader is CLAIMED by a stale fprintd session (a crashed or
/// aborted enrollment holds the device open; `pam_fprintd` then fails silently
/// and the finger prompt never appears; observed live 2026-07-01). The cure is
/// restarting fprintd, which releases the claim. This is also the field's
/// single biggest post-suspend failure (fprintd#192/#216: the device stays
/// claimed across suspend/resume until the daemon restarts).
pub fn reader_stuck(user: &str) -> bool {
    if validate_username(user).is_err() {
        return false;
    }
    let Some(list) = tool("fprintd-list") else {
        return false;
    };
    // See `list_fingers`: `fprintd-list` iterates `argv[1..]` without
    // `GOptionContext`, and `validate_username` rejects `-`-prefixed names.
    let Ok(out) = helper(list).arg(user).output() else {
        return false;
    };
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    claim_error(&all)
}

/// Parse the ` - #N: <finger>` enrolled lines from `fprintd-list`, de-duplicated
/// (fprintd may list the same reader under Device/0 and Device/1).
fn parse_enrolled_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(slot) = l
            .strip_prefix('-')
            .map(str::trim)
            .filter(|r| r.starts_with('#'))
            .and_then(|r| r.split(':').nth(1))
            .map(|name| name.trim().to_string())
        {
            if !out.contains(&slot) {
                out.push(slot);
            }
        }
    }
    out
}

/// Whether `user` has at least one enrolled finger, preserving listing failures
/// instead of collapsing them to `false`.
///
/// # Errors
/// Returns [`ListError::NoDevice`] when fprintd reports no reader, or
/// [`ListError::Error`] when `fprintd-list` fails or cannot run.
pub fn has_enrollment(user: &str) -> Result<bool, ListError> {
    has_enrollment_from(&list_fingers(user))
}

/// Pure enrollment check over an already-obtained [`ListOutcome`].
///
/// # Errors
/// Returns [`ListError::NoDevice`] or [`ListError::Error`] when `outcome` is
/// not [`ListOutcome::Fingers`].
pub fn has_enrollment_from(outcome: &ListOutcome) -> Result<bool, ListError> {
    match outcome {
        ListOutcome::Fingers(v) => Ok(!v.is_empty()),
        ListOutcome::NoDevice => Err(ListError::NoDevice),
        ListOutcome::Error(msg) => Err(ListError::Error(msg.clone())),
    }
}

/// The ten fprintd finger slots, in offer order.
pub const FINGERS: [&str; 10] = [
    "right-index-finger",
    "left-index-finger",
    "right-thumb",
    "left-thumb",
    "right-middle-finger",
    "left-middle-finger",
    "right-ring-finger",
    "left-ring-finger",
    "right-little-finger",
    "left-little-finger",
];

/// The first finger slot `user` has NOT enrolled, or `Ok(None)` when all ten
/// are taken.
///
/// Preserves [`ListOutcome`] failures so an unavailable reader or failed
/// listing never falls back to `right-index-finger` and enrolls over an
/// occupied slot.
///
/// # Errors
/// Returns [`ListError::NoDevice`] when fprintd reports no reader, or
/// [`ListError::Error`] when `fprintd-list` fails or cannot run.
pub fn free_finger(user: &str) -> Result<Option<&'static str>, ListError> {
    free_finger_from(&list_fingers(user))
}

/// Pure free-slot selection over an already-obtained [`ListOutcome`].
///
/// # Errors
/// Returns [`ListError::NoDevice`] or [`ListError::Error`] when `outcome` is
/// not [`ListOutcome::Fingers`].
pub fn free_finger_from(outcome: &ListOutcome) -> Result<Option<&'static str>, ListError> {
    match outcome {
        ListOutcome::Fingers(taken) => Ok(first_free(taken)),
        ListOutcome::NoDevice => Err(ListError::NoDevice),
        ListOutcome::Error(msg) => Err(ListError::Error(msg.clone())),
    }
}

fn first_free(taken: &[String]) -> Option<&'static str> {
    FINGERS
        .iter()
        .copied()
        .find(|f| !taken.iter().any(|t| t == f))
}

/// Outcome of an enrollment attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollOutcome {
    Enrolled,
    /// fprintd refused: this finger is already enrolled (`enroll-duplicate`).
    Duplicate,
    Failed(String),
}

/// Result of a streamed child run: combined output, and the exit status
/// (`None` = deadline hit, child killed).
struct StreamedRun {
    output: String,
    status: Option<std::process::ExitStatus>,
    /// True when either stdout or stderr had not reached EOF before the
    /// deadline (for example because a descendant inherited the output pipe).
    output_incomplete: bool,
}

/// Cap on retained output from a single streamed helper run so a misbehaving
/// helper cannot exhaust memory while still preserving normal enroll/verify logs.
const MAX_STREAMED_OUTPUT: usize = 256 * 1024;

/// How long [`spawn_retrying_etxtbsy`] keeps trying. ETXTBSY clears as soon as
/// the writer closes its descriptor, so this only has to outlast a fork that has
/// not reached its `execve` yet, or a package manager finishing a file it is
/// replacing. Long enough to cover both, short enough that a genuinely stuck
/// writer still surfaces as an error rather than a hang.
const ETXTBSY_RETRY_BUDGET: Duration = Duration::from_millis(500);

/// Spawn a child, retrying while the executable reports `ETXTBSY`.
///
/// `execve` fails with `ETXTBSY` when ANY process holds the binary open for
/// writing, and the condition is transient in both situations irlume meets it:
///
/// - a package manager replacing `fprintd-enroll` while we run it, and
/// - a sibling thread that forked while some file was open for writing. The
///   child inherits that descriptor until its own `execve` clears it (Rust marks
///   files `CLOEXEC`), so an unrelated spawn can briefly make an unrelated
///   binary unexecutable.
///
/// The second one is what broke `enroll_runs_end_to_end_against_fake_fprintd`
/// under AddressSanitizer: instrumentation widens the fork-to-exec window enough
/// to collide with the test writing its fake tool. Failing the whole operation
/// on a condition that clears itself in microseconds is the wrong answer, so
/// retry within a budget and report the error only if it persists.
fn spawn_retrying_etxtbsy(
    cmd: &mut Command,
    budget: Duration,
) -> std::io::Result<std::process::Child> {
    const ETXTBSY: i32 = 26;
    let deadline = std::time::Instant::now() + budget;
    loop {
        match cmd.spawn() {
            Err(e) if e.raw_os_error() == Some(ETXTBSY) && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

fn enqueue_background_reap(mut child: std::process::Child) {
    use std::sync::{Arc, Condvar, Mutex};

    #[derive(Default)]
    struct Reaper {
        pending: Mutex<Vec<std::process::Child>>,
        wake: Condvar,
    }

    static REAPER: Mutex<Option<Arc<Reaper>>> = Mutex::new(None);
    let reaper = {
        let mut slot = REAPER.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = slot.as_ref() {
            Some(Arc::clone(existing))
        } else {
            let candidate = Arc::new(Reaper::default());
            let worker = Arc::clone(&candidate);
            match std::thread::Builder::new()
                .name("irlume-fprint-reaper".into())
                .spawn(move || {
                    let mut pending = worker.pending.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        while pending.is_empty() {
                            pending = worker.wake.wait(pending).unwrap_or_else(|e| e.into_inner());
                        }
                        // Retain only still-running children (`Ok(None)`). Both
                        // reaped children (`Ok(Some(_))`) and unwaitable errors
                        // (such as `ECHILD`) are dropped so the worker never spins.
                        pending.retain_mut(|child| matches!(child.try_wait(), Ok(None)));
                        if pending.is_empty() {
                            continue;
                        }
                        pending = worker
                            .wake
                            .wait_timeout(pending, Duration::from_millis(10))
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                }) {
                Ok(_) => {
                    *slot = Some(Arc::clone(&candidate));
                    Some(candidate)
                }
                Err(_) => None,
            }
        }
    };
    if let Some(reaper) = reaper {
        reaper
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(child);
        reaper.wake.notify_one();
    } else {
        // Thread spawn failed transiently; do not cache a worker-less reaper,
        // and attempt one final bounded non-blocking reap before returning.
        let _ = child.try_wait();
    }
}

/// Kill the direct child and reap it within a short bounded window, falling
/// back to a shared non-blocking reaper thread if the kernel has not finished
/// exiting it yet.
fn reap_after_kill(mut child: std::process::Child) {
    let _ = child.kill();
    let reap_deadline = std::time::Instant::now() + Duration::from_millis(100);
    loop {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        if std::time::Instant::now() >= reap_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    enqueue_background_reap(child);
}

const MAX_LIVE_FORWARD_QUEUE: usize = 64;
const MAX_LIVE_FORWARD_BYTES: usize = MAX_STREAMED_OUTPUT;
const LIVE_FORWARD_FLUSH_WAIT: Duration = Duration::from_millis(50);

struct ForwardEntry {
    run_id: u64,
    line: String,
    seq: u64,
}

struct ForwardState {
    queue: VecDeque<ForwardEntry>,
    queued_bytes: usize,
    enqueued_seq: u64,
    completed_seq: u64,
    closed: bool,
}

/// Bounded, non-blocking live line forwarder backed by a dedicated writer
/// thread so a stalled stdout/stderr pipe consumer can never block helper
/// deadline supervision, kill, or reaping.
struct StreamForwarder {
    state: std::sync::Mutex<ForwardState>,
    wake: std::sync::Condvar,
    done: std::sync::Condvar,
    #[cfg(test)]
    join: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl StreamForwarder {
    fn spawn<F>(thread_name: &str, mut sink: F) -> Option<std::sync::Arc<Self>>
    where
        F: FnMut(&str) + Send + 'static,
    {
        struct MarkClosedOnExit {
            forwarder: std::sync::Arc<StreamForwarder>,
        }
        impl Drop for MarkClosedOnExit {
            fn drop(&mut self) {
                let mut state = self
                    .forwarder
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                state.closed = true;
                self.forwarder.done.notify_all();
            }
        }

        let forwarder = std::sync::Arc::new(Self {
            state: std::sync::Mutex::new(ForwardState {
                queue: VecDeque::new(),
                queued_bytes: 0,
                enqueued_seq: 0,
                completed_seq: 0,
                closed: false,
            }),
            wake: std::sync::Condvar::new(),
            done: std::sync::Condvar::new(),
            #[cfg(test)]
            join: std::sync::Mutex::new(None),
        });
        let worker = std::sync::Arc::clone(&forwarder);
        let handle = std::thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || {
                let _exit_guard = MarkClosedOnExit {
                    forwarder: std::sync::Arc::clone(&worker),
                };
                loop {
                    let entry = {
                        let mut state = worker.state.lock().unwrap_or_else(|e| e.into_inner());
                        while state.queue.is_empty() && !state.closed {
                            state = worker.wake.wait(state).unwrap_or_else(|e| e.into_inner());
                        }
                        let Some(entry) = state.queue.pop_front() else {
                            break;
                        };
                        state.queued_bytes = state.queued_bytes.saturating_sub(entry.line.len());
                        entry
                    };
                    sink(&entry.line);
                    let mut state = worker.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.completed_seq = entry.seq;
                    worker.done.notify_all();
                }
            })
            .ok()?;
        #[cfg(test)]
        {
            *forwarder.join.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        }
        #[cfg(not(test))]
        drop(handle);
        Some(forwarder)
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    fn try_enqueue(&self, run_id: u64, line: &str) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return None;
        }
        let next_bytes = state.queued_bytes.saturating_add(line.len());
        if state.queue.len() >= MAX_LIVE_FORWARD_QUEUE || next_bytes > MAX_LIVE_FORWARD_BYTES {
            return None;
        }
        let seq = state.enqueued_seq.saturating_add(1);
        state.enqueued_seq = seq;
        state.queued_bytes = next_bytes;
        state.queue.push_back(ForwardEntry {
            run_id,
            line: line.to_owned(),
            seq,
        });
        self.wake.notify_one();
        Some(seq)
    }

    fn flush_until(&self, target_seq: u64, deadline: std::time::Instant) {
        if target_seq == 0 {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while state.completed_seq < target_seq && !state.closed {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (next_state, wait_res) = self
                .done
                .wait_timeout(state, remaining)
                .unwrap_or_else(|e| e.into_inner());
            state = next_state;
            if wait_res.timed_out() {
                break;
            }
        }
    }

    fn discard_pending(&self, run_id: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed_bytes = 0usize;
        state.queue.retain(|entry| {
            if entry.run_id == run_id {
                removed_bytes = removed_bytes.saturating_add(entry.line.len());
                false
            } else {
                true
            }
        });
        state.queued_bytes = state.queued_bytes.saturating_sub(removed_bytes);
    }

    #[cfg(test)]
    fn shutdown(&self) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            self.wake.notify_all();
        }
        if let Some(handle) = self.join.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

fn next_forward_run_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_RUN_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_RUN_ID.fetch_add(1, Ordering::Relaxed)
}

fn shared_live_forwarder(to_stderr: bool) -> Option<std::sync::Arc<StreamForwarder>> {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    static STDOUT_FORWARDER: Mutex<Option<Arc<StreamForwarder>>> = Mutex::new(None);
    static STDERR_FORWARDER: Mutex<Option<Arc<StreamForwarder>>> = Mutex::new(None);

    let (slot_lock, thread_name) = if to_stderr {
        (&STDERR_FORWARDER, "irlume-fprint-stderr")
    } else {
        (&STDOUT_FORWARDER, "irlume-fprint-stdout")
    };
    let mut slot = slot_lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = slot.as_ref() {
        if !existing.is_closed() {
            return Some(Arc::clone(existing));
        }
    }
    let forwarder = StreamForwarder::spawn(thread_name, move |line| {
        if to_stderr {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "{line}");
        } else {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}");
        }
    })?;
    *slot = Some(Arc::clone(&forwarder));
    Some(forwarder)
}

struct LiveSink<'a> {
    forwarder: Option<&'a StreamForwarder>,
    run_id: u64,
    last_seq: u64,
}

impl<'a> LiveSink<'a> {
    fn new(forwarder: Option<&'a StreamForwarder>, run_id: u64) -> Self {
        Self {
            forwarder,
            run_id,
            last_seq: 0,
        }
    }

    fn forward(&mut self, line: &str) {
        if let Some(forwarder) = self.forwarder {
            if let Some(seq) = forwarder.try_enqueue(self.run_id, line) {
                self.last_seq = seq;
            }
        }
    }

    fn flush_until(&self, deadline: std::time::Instant) {
        if let Some(forwarder) = self.forwarder {
            forwarder.flush_until(self.last_seq, deadline);
        }
    }
}

impl Drop for LiveSink<'_> {
    fn drop(&mut self) {
        if let Some(forwarder) = self.forwarder {
            forwarder.discard_pending(self.run_id);
        }
    }
}

fn emit_and_record_line(line: &str, sink: &mut LiveSink<'_>, captured: &mut String) {
    sink.forward(line);
    if captured.len() < MAX_STREAMED_OUTPUT {
        let remaining = MAX_STREAMED_OUTPUT.saturating_sub(captured.len());
        if line.len() < remaining {
            captured.push_str(line);
            captured.push('\n');
        } else if remaining > 0 {
            let mut end = remaining.min(line.len());
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            captured.push_str(&line[..end]);
        }
    }
}

const MAX_CHUNKS_PER_DRAIN: usize = 16;

fn drain_nonblocking_stream(
    stream: &mut std::os::unix::net::UnixStream,
    pending: &mut Vec<u8>,
    eof: &mut bool,
    sink: &mut LiveSink<'_>,
    captured: &mut String,
    deadline_at: Option<std::time::Instant>,
    max_chunks: usize,
) -> Result<bool, String> {
    use std::io::Read;

    let mut chunk = [0u8; 4096];
    let mut progressed = false;
    let mut chunks_read = 0usize;
    while chunks_read < max_chunks {
        if deadline_at.is_some_and(|d| std::time::Instant::now() >= d) {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                *eof = true;
                break;
            }
            Ok(n) => {
                progressed = true;
                chunks_read += 1;
                pending.extend_from_slice(&chunk[..n]);
                while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                    let mut raw = pending.drain(..=pos).collect::<Vec<u8>>();
                    raw.pop(); // drop '\n'
                    if raw.last() == Some(&b'\r') {
                        raw.pop();
                    }
                    let line = String::from_utf8_lossy(&raw);
                    emit_and_record_line(&line, sink, captured);
                }
                // Avoid unbounded memory if a helper emits huge lines with no newline.
                if pending.len() > MAX_STREAMED_OUTPUT {
                    let raw = std::mem::take(pending);
                    let line = String::from_utf8_lossy(&raw);
                    emit_and_record_line(&line, sink, captured);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if deadline_at.is_some_and(|d| std::time::Instant::now() >= d) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => {
                *eof = true;
                return Err(format!("read: {e}"));
            }
        }
    }
    Ok(progressed)
}

fn flush_stream_remainder(pending: &mut Vec<u8>, sink: &mut LiveSink<'_>, captured: &mut String) {
    if pending.is_empty() {
        return;
    }
    if pending.last() == Some(&b'\r') {
        pending.pop();
    }
    let line = String::from_utf8_lossy(pending);
    emit_and_record_line(&line, sink, captured);
    pending.clear();
}

/// Spawn `cmd`, stream its stdout/stderr live (stdout to ours, stderr to ours)
/// while capturing both, and enforce one shared `deadline` across both child
/// completion and pipe draining: a child that stops making progress is killed
/// and reaped, a descendant that inherits stdout or stderr cannot hold the
/// caller past `deadline`, and a stalled stdout/stderr consumer cannot block
/// deadline supervision.
fn run_streamed(cmd: Command, deadline: Duration) -> Result<StreamedRun, String> {
    let out_forwarder = shared_live_forwarder(false);
    let err_forwarder = shared_live_forwarder(true);
    run_streamed_with_forwarders(
        cmd,
        deadline,
        out_forwarder.as_deref(),
        err_forwarder.as_deref(),
    )
}

fn run_streamed_with_forwarders(
    mut cmd: Command,
    deadline: Duration,
    out_forwarder: Option<&StreamForwarder>,
    err_forwarder: Option<&StreamForwarder>,
) -> Result<StreamedRun, String> {
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    let (mut out_read, out_write) =
        UnixStream::pair().map_err(|e| format!("stdout stream: {e}"))?;
    let (mut err_read, err_write) =
        UnixStream::pair().map_err(|e| format!("stderr stream: {e}"))?;
    let _ = out_read.shutdown(Shutdown::Write);
    let _ = err_read.shutdown(Shutdown::Write);
    out_read
        .set_nonblocking(true)
        .map_err(|e| format!("stdout nonblocking: {e}"))?;
    err_read
        .set_nonblocking(true)
        .map_err(|e| format!("stderr nonblocking: {e}"))?;

    let mut child = spawn_retrying_etxtbsy(
        cmd.stdout(Stdio::from(OwnedFd::from(out_write)))
            .stderr(Stdio::from(OwnedFd::from(err_write))),
        ETXTBSY_RETRY_BUDGET,
    )
    .map_err(|e| format!("spawn: {e}"))?;
    // Drop `cmd` right after spawn so the parent closes its copies of the write
    // ends and EOF fires as soon as the child (and any writers it spawned) exits.
    drop(cmd);

    let deadline_at = std::time::Instant::now() + deadline;
    let run_id = next_forward_run_id();
    let mut captured = String::new();
    let mut out_sink = LiveSink::new(out_forwarder, run_id);
    let mut err_sink = LiveSink::new(err_forwarder, run_id);
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let mut status = None;

    loop {
        let mut progress = false;
        if !out_eof {
            match drain_nonblocking_stream(
                &mut out_read,
                &mut out_buf,
                &mut out_eof,
                &mut out_sink,
                &mut captured,
                Some(deadline_at),
                MAX_CHUNKS_PER_DRAIN,
            ) {
                Ok(did_read) => progress |= did_read,
                Err(e) => {
                    if status.is_none() {
                        reap_after_kill(child);
                    }
                    return Err(e);
                }
            }
        }
        if !err_eof {
            match drain_nonblocking_stream(
                &mut err_read,
                &mut err_buf,
                &mut err_eof,
                &mut err_sink,
                &mut captured,
                Some(deadline_at),
                MAX_CHUNKS_PER_DRAIN,
            ) {
                Ok(did_read) => progress |= did_read,
                Err(e) => {
                    if status.is_none() {
                        reap_after_kill(child);
                    }
                    return Err(e);
                }
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(s)) => {
                    status = Some(s);
                    progress = true;
                }
                Ok(None) => {}
                Err(e) => {
                    reap_after_kill(child);
                    return Err(format!("wait: {e}"));
                }
            }
        }
        if status.is_some() && out_eof && err_eof {
            break;
        }
        let remaining = deadline_at.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            if status.is_none() {
                reap_after_kill(child);
            }
            if !out_eof {
                let _ = drain_nonblocking_stream(
                    &mut out_read,
                    &mut out_buf,
                    &mut out_eof,
                    &mut out_sink,
                    &mut captured,
                    None,
                    MAX_CHUNKS_PER_DRAIN,
                );
            }
            if !err_eof {
                let _ = drain_nonblocking_stream(
                    &mut err_read,
                    &mut err_buf,
                    &mut err_eof,
                    &mut err_sink,
                    &mut captured,
                    None,
                    MAX_CHUNKS_PER_DRAIN,
                );
            }
            break;
        }
        if !progress {
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }

    flush_stream_remainder(&mut out_buf, &mut out_sink, &mut captured);
    flush_stream_remainder(&mut err_buf, &mut err_sink, &mut captured);
    // Give healthy forwarder threads a brief bounded window inside the shared
    // deadline to finish writing queued lines before returning, without ever
    // blocking past the deadline or hanging on a stalled pipe consumer.
    let per_stream_cap = LIVE_FORWARD_FLUSH_WAIT / 2;
    let out_remaining = deadline_at
        .saturating_duration_since(std::time::Instant::now())
        .min(per_stream_cap);
    if !out_remaining.is_zero() {
        out_sink.flush_until(std::time::Instant::now() + out_remaining);
    }
    let err_remaining = deadline_at
        .saturating_duration_since(std::time::Instant::now())
        .min(per_stream_cap);
    if !err_remaining.is_zero() {
        err_sink.flush_until(std::time::Instant::now() + err_remaining);
    }
    Ok(StreamedRun {
        output: captured,
        status,
        output_incomplete: !(out_eof && err_eof),
    })
}

/// Run `fprintd-enroll -f <finger>` for `user`, streaming progress lines live so
/// the user sees each "place / lift finger" step, while capturing stdout AND
/// stderr to classify the result (the D-Bus errors land on stderr; dropping it
/// turned every distinct failure into "enrollment did not complete").
pub fn enroll_finger(user: &str, finger: &str) -> EnrollOutcome {
    if let Err(msg) = validate_username(user) {
        return EnrollOutcome::Failed(msg.into());
    }
    if let Err(msg) = validate_finger(finger) {
        return EnrollOutcome::Failed(msg.into());
    }
    let Some(enroll) = tool("fprintd-enroll") else {
        return EnrollOutcome::Failed("fprintd-enroll not installed".into());
    };
    let mut cmd = helper(enroll);
    // Upstream fprintd `utils/enroll.c` parses arguments with GLib
    // `GOptionContext` + `G_OPTION_REMAINING`, which honors `--` as end of
    // options before the positional username.
    cmd.args(["-f", finger, "--", user]);
    let run = match run_streamed(cmd, ENROLL_DEADLINE) {
        Ok(r) => r,
        Err(e) => return EnrollOutcome::Failed(format!("fprintd-enroll: {e}")),
    };
    classify_enroll(&run)
}

/// Map an enroll run to an outcome with an actionable message per failure
/// class. Status vocabulary and error names verified against fprintd 1.94
/// (`Enroll result: %s`, `EnrollStart failed: %s`, `net.reactivated.Fprint.Error.*`).
fn classify_enroll(run: &StreamedRun) -> EnrollOutcome {
    let out = &run.output;
    if out.contains("enroll-duplicate") {
        return EnrollOutcome::Duplicate;
    }
    match run.status {
        None => EnrollOutcome::Failed(format!(
            "no completion from the reader within {}s; the sensor or its claim may be \
             wedged; try: sudo systemctl restart fprintd, then re-run",
            ENROLL_DEADLINE.as_secs()
        )),
        Some(_) if run.output_incomplete => EnrollOutcome::Failed(format!(
            "fprintd-enroll output did not finish within {}s (an inherited process kept \
             stdout or stderr open); check enrolled prints and retry",
            ENROLL_DEADLINE.as_secs()
        )),
        Some(s) if s.success() => EnrollOutcome::Enrolled,
        Some(_) if claim_error(out) => EnrollOutcome::Failed(
            "the reader is claimed by another session (a greeter prompt, GNOME Settings, \
             or a stale claim); close it or run: sudo systemctl restart fprintd"
                .into(),
        ),
        Some(_) if out.contains("enroll-data-full") => EnrollOutcome::Failed(
            "the reader's print storage is full; clear this user's prints \
             (irlume fingerprint reset) and retry"
                .into(),
        ),
        Some(_) if out.contains("enroll-disconnected") => EnrollOutcome::Failed(
            "the reader disconnected mid-enrollment (USB reset or driver fault); re-run, \
             and if it repeats: sudo systemctl restart fprintd"
                .into(),
        ),
        Some(_) if out.contains("PermissionDenied") || out.contains("Not Authorized") => {
            EnrollOutcome::Failed(
                "fprintd refused (polkit); run from a desktop session with a polkit agent, \
                 or with sudo"
                    .into(),
            )
        }
        Some(_) if out.contains("No devices available") || out.contains("NoSuchDevice") => {
            EnrollOutcome::Failed("no fingerprint reader is available to fprintd".into())
        }
        Some(_) => {
            let last = out
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("unknown error")
                .trim();
            EnrollOutcome::Failed(format!("enrollment did not complete: {last}"))
        }
    }
}

/// Outcome of a one-shot verification round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Match,
    NoMatch,
    Error(String),
}

/// Run one interactive `fprintd-verify` round for `user` (up to fprintd's three
/// placements). Used right after enrollment: "enroll succeeds, verify never
/// matches" is a top field complaint (libfprint#401), and catching it here
/// beats discovering it at the greeter.
pub fn verify_once(user: &str) -> VerifyOutcome {
    if let Err(msg) = validate_username(user) {
        return VerifyOutcome::Error(msg.into());
    }
    let Some(verify) = tool("fprintd-verify") else {
        return VerifyOutcome::Error("fprintd-verify not installed".into());
    };
    let mut cmd = helper(verify);
    // Upstream fprintd `utils/verify.c` parses arguments with GLib
    // `GOptionContext` + `G_OPTION_REMAINING`, which honors `--` as end of
    // options before the positional username.
    cmd.args(["--", user]);
    let run = match run_streamed(cmd, VERIFY_DEADLINE) {
        Ok(r) => r,
        Err(e) => return VerifyOutcome::Error(format!("fprintd-verify: {e}")),
    };
    classify_verify(&run)
}

fn classify_verify(run: &StreamedRun) -> VerifyOutcome {
    match run.status {
        None => VerifyOutcome::Error(format!(
            "no verify result within {}s; try: sudo systemctl restart fprintd",
            VERIFY_DEADLINE.as_secs()
        )),
        Some(_) if run.output_incomplete => VerifyOutcome::Error(format!(
            "fprintd-verify output did not finish within {}s (an inherited process kept \
             stdout or stderr open); try: sudo systemctl restart fprintd",
            VERIFY_DEADLINE.as_secs()
        )),
        Some(_) if run.output.contains("verify-match") => VerifyOutcome::Match,
        Some(_) if run.output.contains("verify-no-match") => VerifyOutcome::NoMatch,
        Some(_) if claim_error(&run.output) => VerifyOutcome::Error(
            "the reader is claimed by another session; close it or run: \
             sudo systemctl restart fprintd"
                .into(),
        ),
        Some(s) if s.success() => VerifyOutcome::Match,
        Some(_) => {
            let last = run
                .output
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("unknown error")
                .trim()
                .to_string();
            VerifyOutcome::Error(last)
        }
    }
}

/// Delete ALL of `user`'s enrolled prints (`fprintd-delete <user>`): the remedy
/// for chip/host template desync, where the sensor's on-chip storage holds
/// prints the host database no longer matches (dual-boot Windows enrollment,
/// OS reinstall, BIOS "clear fingerprints"; libfprint#301, fprintd#126).
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn delete_all(user: &str) -> Result<(), String> {
    if let Err(msg) = validate_username(user) {
        return Err(msg.into());
    }
    let Some(del) = tool("fprintd-delete") else {
        return Err("fprintd-delete not installed".into());
    };
    // Upstream fprintd `utils/delete.c` uses `GOptionContext` without
    // `G_OPTION_REMAINING` (so GLib leaves `--` in `argv` when followed by a
    // `-`-prefixed argument), and older fprintd releases pass `argv[1..]`
    // straight to D-Bus without `GOptionContext`. `validate_username` above
    // rejects empty, NUL, and `-`-prefixed names so `user` is never parsed
    // as an option on any fprintd version.
    let out = helper(del)
        .arg(user)
        .output()
        .map_err(|e| format!("could not run fprintd-delete: {e}"))?;
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() && !all.contains("PrintsNotDeleted") {
        Ok(())
    } else if all.contains("PermissionDenied") || all.contains("Not Authorized") {
        Err("fprintd refused (polkit); re-run with sudo".into())
    } else {
        let last = all
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("unknown error")
            .trim()
            .to_string();
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrolled_line_parser() {
        let sample = "Fingerprints for user x on Synaptics (press):\n - #0: right-index-finger\n - #1: left-index-finger\n";
        assert_eq!(
            parse_enrolled_lines(sample),
            vec!["right-index-finger", "left-index-finger"]
        );
        assert!(parse_enrolled_lines("User x has no fingers enrolled for Synaptics.").is_empty());
    }

    #[test]
    fn enrolled_dedups_across_duplicate_device_sections() {
        let sample = "Using device /net/reactivated/Fprint/Device/1\n - #0: left-index-finger\n - #1: right-index-finger\n\
            Using device /net/reactivated/Fprint/Device/0\n - #0: left-index-finger\n - #1: right-index-finger\n";
        assert_eq!(
            parse_enrolled_lines(sample),
            vec!["left-index-finger", "right-index-finger"]
        );
    }

    fn status_from(code: i32) -> Option<std::process::ExitStatus> {
        use std::os::unix::process::ExitStatusExt;
        // from_raw takes a wait(2) status word: exit code lives in the high byte.
        Some(std::process::ExitStatus::from_raw(code << 8))
    }

    #[test]
    fn claim_errors_match_phrases_and_dbus_names() {
        for s in [
            "failed to claim device: GDBus.Error:net.reactivated.Fprint.Error.AlreadyInUse: x",
            "Device was already claimed",
            "device already open",
            "GDBus.Error:net.reactivated.Fprint.Error.ClaimDevice: could not claim",
        ] {
            assert!(claim_error(s), "should classify as claim error: {s}");
        }
        assert!(!claim_error("Enroll result: enroll-completed"));
    }

    #[test]
    fn list_classification_separates_empty_from_broken() {
        // fprintd-list exits 0 with "No devices available" on a readerless box;
        // that must never read as "no fingers enrolled".
        assert_eq!(
            classify_list(true, "No devices available\n", ""),
            ListOutcome::NoDevice
        );
        assert!(matches!(
            classify_list(
                true,
                "",
                "failed to claim device: net.reactivated.Fprint.Error.AlreadyInUse"
            ),
            ListOutcome::Error(_)
        ));
        assert!(matches!(
            classify_list(false, "", "Not Authorized"),
            ListOutcome::Error(_)
        ));
        assert_eq!(
            classify_list(true, "User x has no fingers enrolled for Synaptics.", ""),
            ListOutcome::Fingers(vec![])
        );
        assert_eq!(
            classify_list(true, " - #0: right-index-finger\n", ""),
            ListOutcome::Fingers(vec!["right-index-finger".into()])
        );
    }

    #[test]
    fn enroll_classification_covers_the_field_failure_classes() {
        let run = |output: &str, status| StreamedRun {
            output: output.into(),
            status,
            output_incomplete: false,
        };
        // Duplicate wins regardless of exit code.
        assert_eq!(
            classify_enroll(&run("Enroll result: enroll-duplicate", status_from(1))),
            EnrollOutcome::Duplicate
        );
        assert_eq!(
            classify_enroll(&run("Enroll result: enroll-completed", status_from(0))),
            EnrollOutcome::Enrolled
        );
        // Incomplete output after a zero exit must be classified explicitly as
        // failed rather than silently trusted as enrolled or matched.
        let incomplete_enroll = StreamedRun {
            output: "Enroll result: enroll-completed\n".into(),
            status: status_from(0),
            output_incomplete: true,
        };
        let EnrollOutcome::Failed(msg) = classify_enroll(&incomplete_enroll) else {
            panic!("incomplete enroll output must be classified as failure");
        };
        assert!(msg.contains("output did not finish"), "{msg}");
        let incomplete_verify = StreamedRun {
            output: "Verify result: verify-match\n".into(),
            status: status_from(0),
            output_incomplete: true,
        };
        let VerifyOutcome::Error(msg) = classify_verify(&incomplete_verify) else {
            panic!("incomplete verify output must be classified as error");
        };
        assert!(msg.contains("output did not finish"), "{msg}");
        // Deadline hit → wedged-sensor message naming the fprintd restart.
        let EnrollOutcome::Failed(msg) =
            classify_enroll(&run("Enrolling right-index-finger", None))
        else {
            panic!("timeout must be a failure")
        };
        assert!(msg.contains("systemctl restart fprintd"), "{msg}");
        // Distinct messages per class, not one generic string.
        for (out, needle) in [
            ("EnrollStart failed: Error.AlreadyInUse", "claimed"),
            ("Enroll result: enroll-data-full", "storage is full"),
            ("Enroll result: enroll-disconnected", "disconnected"),
            ("Not Authorized", "polkit"),
            ("No devices available", "no fingerprint reader"),
        ] {
            let EnrollOutcome::Failed(msg) = classify_enroll(&run(out, status_from(1))) else {
                panic!("must fail: {out}")
            };
            assert!(msg.contains(needle), "{out} → {msg}");
        }
    }

    #[test]
    fn run_streamed_kills_a_child_that_outlives_the_deadline() {
        let mut cmd = Command::new("/usr/bin/sleep");
        cmd.arg("30");
        let t0 = std::time::Instant::now();
        let run = run_streamed(cmd, Duration::from_millis(200)).unwrap();
        assert!(run.status.is_none(), "deadline must report as timed out");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "must not wait for the child: {:?}",
            t0.elapsed()
        );

        // Descendant inherits both pipes while the shell waits on it: the shared
        // deadline kills and reaps the direct child without hanging on the sleeper.
        let mut waiting_shell = Command::new("/bin/sh");
        waiting_shell.args(["-c", "echo live-wait; sleep 3 & wait"]);
        let t1 = std::time::Instant::now();
        let run = run_streamed(waiting_shell, Duration::from_millis(200)).unwrap();
        assert!(run.status.is_none(), "timed-out shell must report None");
        assert!(
            run.output_incomplete,
            "inherited sleeper kept pipes open past deadline"
        );
        assert!(
            run.output.contains("live-wait"),
            "live progress before timeout must be preserved: {:?}",
            run.output
        );
        assert!(
            t1.elapsed() < Duration::from_millis(1200),
            "must not wait for inherited sleeper: {:?}",
            t1.elapsed()
        );

        // Direct child exits early with status 0 while a descendant still holds
        // both stdout and stderr open: returns at the shared deadline and marks
        // output_incomplete instead of blocking until the sleeper finishes.
        let mut early_exit = Command::new("/bin/sh");
        early_exit.args(["-c", "echo parent-done; sleep 3 & exit 0"]);
        let t2 = std::time::Instant::now();
        let run = run_streamed(early_exit, Duration::from_millis(200)).unwrap();
        assert!(
            run.status.is_some_and(|s| s.success()),
            "direct child exited cleanly: {:?}",
            run.status
        );
        assert!(
            run.output_incomplete,
            "inherited pipes kept open after parent exit must mark output incomplete"
        );
        assert!(run.output.contains("parent-done"), "{:?}", run.output);
        assert!(
            matches!(classify_enroll(&run), EnrollOutcome::Failed(_)),
            "incomplete output must fail enroll classification"
        );
        assert!(
            matches!(classify_verify(&run), VerifyOutcome::Error(_)),
            "incomplete output must fail verify classification"
        );
        assert!(
            t2.elapsed() < Duration::from_millis(1200),
            "must not block past deadline on inherited pipes: {:?}",
            t2.elapsed()
        );

        // Stderr-only hold: stdout closes cleanly when parent exits, while only
        // stderr stays inherited by a background sleeper.
        let mut stderr_hold = Command::new("/bin/sh");
        stderr_hold.args(["-c", "echo stdout-closed; sleep 3 >/dev/null & exit 0"]);
        let t3 = std::time::Instant::now();
        let run = run_streamed(stderr_hold, Duration::from_millis(200)).unwrap();
        assert!(run.status.is_some_and(|s| s.success()));
        assert!(
            run.output_incomplete,
            "stderr-only inherited writer must still mark output incomplete"
        );
        assert!(run.output.contains("stdout-closed"), "{:?}", run.output);
        assert!(
            t3.elapsed() < Duration::from_millis(1200),
            "must not block past deadline on stderr-only hold: {:?}",
            t3.elapsed()
        );

        // Continuous output spam from a direct child must still terminate
        // promptly at the shared deadline rather than staying trapped inside
        // the drain loop.
        let forwarded_spam = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let forwarded_spam_worker = std::sync::Arc::clone(&forwarded_spam);
        let spam_fwd = StreamForwarder::spawn("test-spam-fwd", move |_line| {
            forwarded_spam_worker.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
        .expect("spawn counting forwarder");
        let mut spam_child = Command::new("/bin/sh");
        spam_child.args(["-c", "while :; do echo spam; done"]);
        let t4 = std::time::Instant::now();
        let run = run_streamed_with_forwarders(
            spam_child,
            Duration::from_millis(200),
            Some(&spam_fwd),
            None,
        )
        .unwrap();
        assert!(run.status.is_none(), "spamming child must time out");
        assert!(run.output.contains("spam"), "{:?}", run.output);
        assert!(
            t4.elapsed() < Duration::from_millis(1200),
            "continuous stdout spam must not bypass deadline: {:?}",
            t4.elapsed()
        );

        // Continuous output spam from an inherited descendant after the direct
        // child exits must also stay bounded by the shared deadline and the
        // post-deadline drain chunk cap.
        let mut bg_spam = Command::new("/bin/sh");
        bg_spam.args(["-c", "(while :; do echo bg-spam; done) & exit 0"]);
        let t5 = std::time::Instant::now();
        let run = run_streamed_with_forwarders(
            bg_spam,
            Duration::from_millis(200),
            Some(&spam_fwd),
            None,
        )
        .unwrap();
        assert!(run.status.is_some_and(|s| s.success()));
        assert!(
            run.output_incomplete,
            "spamming descendant kept output open past deadline"
        );
        assert!(
            t5.elapsed() < Duration::from_millis(1200),
            "continuous descendant spam must not bypass deadline: {:?}",
            t5.elapsed()
        );
        spam_fwd.shutdown();
        assert!(
            forwarded_spam.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "live forwarder should have delivered spam lines"
        );
    }

    #[test]
    fn run_streamed_enforces_deadline_and_reaps_helper_when_output_consumer_stalls() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Condvar, Mutex};

        fn parse_pid(output: &str) -> u32 {
            output
                .lines()
                .find_map(|line| line.strip_prefix("pid="))
                .and_then(|raw| raw.trim().parse::<u32>().ok())
                .unwrap_or_else(|| panic!("missing pid= line in output: {output:?}"))
        }

        fn assert_pid_reaped(pid: u32) {
            let proc_path = PathBuf::from(format!("/proc/{pid}"));
            let wait_until = std::time::Instant::now() + Duration::from_millis(500);
            while proc_path.exists() && std::time::Instant::now() < wait_until {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                !proc_path.exists(),
                "helper pid {pid} remained alive or zombie after deadline"
            );
        }

        // 1. Deterministic stalled stdout consumer (blocked inside sink on a
        //    condvar): supervision must still enforce the deadline, kill and
        //    reap the helper, capture output, and keep forwarding healthy
        //    stderr lines independently.
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_worker = Arc::clone(&gate);
        let entered_worker = Arc::clone(&entered);
        let stalled_out = StreamForwarder::spawn("test-stalled-out", move |_line| {
            {
                let mut seen = entered_worker.0.lock().unwrap();
                *seen = true;
                entered_worker.1.notify_all();
            }
            let mut released = gate_worker.0.lock().unwrap();
            while !*released {
                released = gate_worker.1.wait(released).unwrap();
            }
        })
        .expect("spawn stalled stdout forwarder");

        let err_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let err_lines_worker = Arc::clone(&err_lines);
        let healthy_err = StreamForwarder::spawn("test-healthy-err", move |line| {
            err_lines_worker.lock().unwrap().push(line.to_owned());
        })
        .expect("spawn healthy stderr forwarder");

        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "echo pid=$$; echo err-live >&2; while :; do echo live-spam; done",
        ]);
        let t0 = std::time::Instant::now();
        let run = run_streamed_with_forwarders(
            cmd,
            Duration::from_millis(200),
            Some(&stalled_out),
            Some(&healthy_err),
        )
        .unwrap();
        let elapsed = t0.elapsed();
        assert!(
            run.status.is_none(),
            "deadline must time out and kill helper"
        );
        assert!(
            elapsed < Duration::from_millis(1500),
            "stalled stdout sink must not block deadline supervision: {elapsed:?}"
        );
        assert!(
            run.output.contains("live-spam"),
            "captured output must still be preserved: {:?}",
            run.output
        );
        assert!(
            run.output.contains("err-live"),
            "stderr must still be captured: {:?}",
            run.output
        );
        assert_pid_reaped(parse_pid(&run.output));

        // Verify the stdout forwarder really hit the stalled sink, and stderr
        // still delivered its live line while stdout was wedged.
        {
            let seen = entered.0.lock().unwrap();
            assert!(*seen, "stdout forwarder should have blocked on first line");
        }
        healthy_err.shutdown();
        assert!(
            err_lines.lock().unwrap().iter().any(|l| l == "err-live"),
            "healthy stderr forwarder must remain independent of stalled stdout: {:?}",
            *err_lines.lock().unwrap()
        );

        // 2. Fast-exiting helper while the stdout consumer is still blocked:
        //    must return promptly within the bounded flush cap rather than
        //    hanging or waiting out a multi-second deadline.
        let mut fast_cmd = Command::new("/bin/sh");
        fast_cmd.args(["-c", "echo done-early; exit 0"]);
        let t1 = std::time::Instant::now();
        let fast_run = run_streamed_with_forwarders(
            fast_cmd,
            Duration::from_secs(5),
            Some(&stalled_out),
            None,
        )
        .unwrap();
        let fast_elapsed = t1.elapsed();
        assert!(
            fast_run.status.is_some_and(|s| s.success()),
            "fast child should exit cleanly: {:?}",
            fast_run.status
        );
        assert!(!fast_run.output_incomplete);
        assert!(
            fast_run.output.contains("done-early"),
            "{:?}",
            fast_run.output
        );
        assert!(
            fast_elapsed < Duration::from_millis(1000),
            "stalled sink must not hang final flush: {fast_elapsed:?}"
        );

        {
            let mut released = gate.0.lock().unwrap();
            *released = true;
            gate.1.notify_all();
        }
        stalled_out.shutdown();

        // 3. Real kernel backpressure: a blocking UnixStream whose read end is
        //    never drained fills its kernel socket buffer and blocks `writeln!`.
        let (unread_peer, mut blocking_writer) = UnixStream::pair().unwrap();
        let pipe_out = StreamForwarder::spawn("test-full-os-stream", move |line| {
            let _ = writeln!(blocking_writer, "{line}");
        })
        .expect("spawn pipe forwarder");

        let mut fill_cmd = Command::new("/bin/sh");
        fill_cmd.args([
            "-c",
            "echo pid=$$; while :; do echo pipe-fill-0123456789abcdef0123456789abcdef0123456789abcdef; done",
        ]);
        let t2 = std::time::Instant::now();
        let fill_run = run_streamed_with_forwarders(
            fill_cmd,
            Duration::from_millis(250),
            Some(&pipe_out),
            None,
        )
        .unwrap();
        let fill_elapsed = t2.elapsed();
        assert!(
            fill_run.status.is_none(),
            "deadline must fire on full stream"
        );
        assert!(
            fill_elapsed < Duration::from_millis(1500),
            "filled OS stream must not stall deadline supervision: {fill_elapsed:?}"
        );
        assert!(
            fill_run.output.contains("pipe-fill-"),
            "{:?}",
            fill_run.output
        );
        assert_pid_reaped(parse_pid(&fill_run.output));

        // Drop the unread peer so the blocked writer unblocks with EPIPE and exits.
        drop(unread_peer);
        pipe_out.shutdown();
    }

    #[test]
    fn spawn_retries_while_the_binary_is_held_open_for_writing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("irlume-etxtbsy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("held.sh");
        std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();

        // An open write descriptor is exactly what makes execve return ETXTBSY.
        let writer = std::fs::OpenOptions::new().write(true).open(&p).unwrap();

        // With no budget the condition is reported, not masked: a writer that
        // never lets go must still surface as an error.
        let err = spawn_retrying_etxtbsy(&mut Command::new(&p), Duration::ZERO)
            .expect_err("a held-open binary must not spawn");
        assert_eq!(err.raw_os_error(), Some(26), "expected ETXTBSY, got {err}");

        // Released mid-flight, which is how the real races resolve.
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(writer);
        });
        let mut child = spawn_retrying_etxtbsy(&mut Command::new(&p), Duration::from_secs(10))
            .expect("retry must outlast a writer that closes");
        assert!(child.wait().unwrap().success());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_streamed_captures_stdout_and_stderr() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo out-line; echo err-line >&2"]);
        let run = run_streamed(cmd, Duration::from_secs(10)).unwrap();
        assert!(run.status.is_some_and(|s| s.success()));
        assert!(run.output.contains("out-line"));
        assert!(run.output.contains("err-line"));
    }

    /// Serializes the fake-tool tests (the override is process-global) and
    /// installs executable fake fprintd/busctl scripts in a temp dir.
    struct FakeTools {
        dir: std::path::PathBuf,
        _guard: std::sync::MutexGuard<'static, ()>,
    }
    static FAKE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    impl FakeTools {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let guard = FAKE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let dir =
                std::env::temp_dir().join(format!("irlume-fpfake-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            *TOOL_DIR_OVERRIDE.lock().unwrap() = Some(dir.clone());
            Self { dir, _guard: guard }
        }
        fn script(&self, name: &str, body: &str) {
            use std::os::unix::fs::PermissionsExt;
            let p = self.dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    impl Drop for FakeTools {
        fn drop(&mut self) {
            *TOOL_DIR_OVERRIDE.lock().unwrap() = None;
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Regression for the ASan failure on 41ddf2e: a sibling thread forking
    /// while the fake tool was being written leaked a write descriptor into its
    /// child, and the enroll spawn landed in that window with ETXTBSY. Here the
    /// writer is explicit instead of raced for, so the path is pinned rather
    /// than left to timing. Without the retry this returns
    /// `Failed("fprintd-enroll: spawn: Text file busy (os error 26)")`.
    #[test]
    fn enroll_survives_a_writer_briefly_holding_the_tool_open() {
        let ft = FakeTools::new("etxtbsy-enroll");
        ft.script("fprintd-enroll", "echo 'Enroll result: enroll-completed'");
        let held = std::fs::OpenOptions::new()
            .write(true)
            .open(ft.dir.join("fprintd-enroll"))
            .unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(held);
        });
        assert_eq!(
            enroll_finger("tester", "right-index-finger"),
            EnrollOutcome::Enrolled
        );
    }

    #[test]
    fn enroll_runs_end_to_end_against_fake_fprintd() {
        let ft = FakeTools::new("enroll");
        // Success: placement prompts stream through, completed status wins.
        ft.script(
            "fprintd-enroll",
            "echo Enrolling right-index-finger\necho 'Enroll result: enroll-completed'",
        );
        assert_eq!(
            enroll_finger("tester", "right-index-finger"),
            EnrollOutcome::Enrolled
        );
        // Duplicate print reported by the sensor.
        ft.script(
            "fprintd-enroll",
            "echo 'Enroll result: enroll-duplicate'\nexit 1",
        );
        assert_eq!(
            enroll_finger("tester", "right-index-finger"),
            EnrollOutcome::Duplicate
        );
        // Claim conflict lands on stderr and maps to the actionable message.
        ft.script(
            "fprintd-enroll",
            "echo 'EnrollStart failed: GDBus.Error:net.reactivated.Fprint.Error.AlreadyInUse: busy' >&2\nexit 1",
        );
        let EnrollOutcome::Failed(msg) = enroll_finger("tester", "right-index-finger") else {
            panic!("claim conflict must fail")
        };
        assert!(msg.contains("claimed"), "{msg}");
        // Missing tool entirely.
        let _ = std::fs::remove_file(ft.dir.join("fprintd-enroll"));
        assert!(matches!(
            enroll_finger("tester", "x"),
            EnrollOutcome::Failed(_)
        ));
    }

    #[test]
    fn verify_and_delete_run_end_to_end_against_fakes() {
        let ft = FakeTools::new("verify");
        ft.script(
            "fprintd-verify",
            "echo 'Verify result: verify-match (done)'",
        );
        assert_eq!(verify_once("tester"), VerifyOutcome::Match);
        ft.script(
            "fprintd-verify",
            "echo 'Verify result: verify-no-match'\nexit 1",
        );
        assert_eq!(verify_once("tester"), VerifyOutcome::NoMatch);
        ft.script(
            "fprintd-verify",
            "echo 'failed to claim device: busy' >&2\nexit 1",
        );
        assert!(matches!(verify_once("tester"), VerifyOutcome::Error(_)));

        ft.script("fprintd-delete", "echo 'Fingerprints deleted'");
        assert!(delete_all("tester").is_ok());
        ft.script("fprintd-delete", "echo 'Not Authorized' >&2\nexit 1");
        let err = delete_all("tester").unwrap_err();
        assert!(err.contains("polkit"), "{err}");
    }

    #[test]
    fn bounded_availability_distinguishes_failure_from_absence() {
        let ft = FakeTools::new("bounded-availability");
        ft.script("fprintd-list", "exit 0");
        ft.script("fprintd-verify", "exit 0");
        ft.script("busctl", "exec sleep 20");
        let start = std::time::Instant::now();
        assert_eq!(available_until(start + Duration::from_millis(100)), None);
        assert!(start.elapsed() < Duration::from_secs(1));
        ft.script("busctl", "echo '/net/reactivated/Fprint/Device/0'");
        assert_eq!(
            available_until(std::time::Instant::now() + Duration::from_secs(1)),
            Some(true)
        );
        ft.script("busctl", "exit 0");
        assert_eq!(
            available_until(std::time::Instant::now() + Duration::from_secs(1)),
            Some(false)
        );
        // When fprintd tooling exists but busctl is missing, reader presence
        // cannot be observed and must return None rather than confirmed absence.
        std::fs::remove_file(ft.dir.join("busctl")).unwrap();
        assert_eq!(
            available_until(std::time::Instant::now() + Duration::from_secs(1)),
            None
        );
        // Without fprintd tooling itself, availability is confirmed absent.
        std::fs::remove_file(ft.dir.join("fprintd-list")).unwrap();
        assert_eq!(
            available_until(std::time::Instant::now() + Duration::from_secs(1)),
            Some(false)
        );
    }

    #[test]
    fn listing_and_discovery_run_end_to_end_against_fakes() {
        let ft = FakeTools::new("list");
        ft.script(
            "fprintd-list",
            "echo 'Fingerprints for user tester:'\necho ' - #0: right-index-finger'",
        );
        assert_eq!(
            list_fingers("tester"),
            ListOutcome::Fingers(vec!["right-index-finger".into()])
        );
        assert_eq!(has_enrollment("tester"), Ok(true));
        assert_eq!(free_finger("tester"), Ok(Some("left-index-finger")));
        ft.script("fprintd-list", "echo 'No devices available'");
        assert_eq!(list_fingers("tester"), ListOutcome::NoDevice);
        assert_eq!(has_enrollment("tester"), Err(ListError::NoDevice));
        assert_eq!(free_finger("tester"), Err(ListError::NoDevice));
        ft.script(
            "fprintd-list",
            "echo 'failed to claim device: Error.AlreadyInUse' >&2",
        );
        assert!(reader_stuck("tester"));
        assert!(matches!(has_enrollment("tester"), Err(ListError::Error(_))));
        assert!(matches!(free_finger("tester"), Err(ListError::Error(_))));

        // busctl fakes: device tree, per-device name, bus owner unit.
        ft.script(
            "busctl",
            r#"case "$*" in
  *tree*) echo '  /net/reactivated/Fprint/Device/0'; echo '  /net/reactivated/Fprint/Device/1';;
  *get-property*) echo 's "Fake Sensors"';;
  *status*) echo 'PID=42'; echo 'Unit=fprintd.service';;
esac"#,
        );
        assert!(reader_present());
        assert_eq!(device_name().as_deref(), Some("Fake Sensors"));
        assert_eq!(device_names().len(), 2);
        assert_eq!(bus_owner_unit().as_deref(), Some("fprintd.service"));

        // fprintd tooling presence check through the same seam.
        ft.script("fprintd-verify", "exit 0");
        assert!(fprintd_present());
    }

    #[test]
    fn listing_failures_never_select_a_slot_or_invoke_enroll() {
        let ft = FakeTools::new("list-fail-no-enroll");
        let sentinel = ft.dir.join("enroll-called");
        ft.script(
            "fprintd-enroll",
            &format!(
                "echo \"$*\" > '{}'\necho 'Enroll result: enroll-completed'",
                sentinel.display()
            ),
        );

        let try_enroll = |user: &str| -> Result<Option<EnrollOutcome>, ListError> {
            let Some(slot) = free_finger(user)? else {
                return Ok(None);
            };
            Ok(Some(enroll_finger(user, slot)))
        };

        // Unavailable reader must return NoDevice without invoking fprintd-enroll.
        ft.script("fprintd-list", "echo 'No devices available'");
        assert_eq!(try_enroll("tester"), Err(ListError::NoDevice));
        assert!(!sentinel.exists(), "enroll must not run when no reader");

        // Claim conflict must return Error without invoking fprintd-enroll.
        ft.script(
            "fprintd-list",
            "echo 'failed to claim device: Error.AlreadyInUse' >&2\nexit 1",
        );
        assert!(matches!(
            try_enroll("tester"),
            Err(ListError::Error(ref msg)) if msg.contains("claimed")
        ));
        assert!(!sentinel.exists(), "enroll must not run on claim error");

        // Non-zero exit from fprintd-list must return Error without invoking fprintd-enroll.
        ft.script("fprintd-list", "echo 'daemon fault' >&2\nexit 1");
        assert!(matches!(
            try_enroll("tester"),
            Err(ListError::Error(ref msg)) if msg.contains("daemon fault")
        ));
        assert!(!sentinel.exists(), "enroll must not run on list error");

        // Successful listing with one occupied slot enrolls the next free slot.
        ft.script(
            "fprintd-list",
            "echo 'Fingerprints for user tester:'\necho ' - #0: right-index-finger'",
        );
        assert_eq!(try_enroll("tester"), Ok(Some(EnrollOutcome::Enrolled)));
        let args = std::fs::read_to_string(&sentinel).expect("enroll invoked");
        assert!(
            args.contains("-f left-index-finger -- tester"),
            "must skip occupied slot and separate username with --: {args}"
        );
    }

    #[test]
    fn first_free_picks_next_unused_slot() {
        assert_eq!(first_free(&[]), Some("right-index-finger"));
        assert_eq!(
            first_free(&["right-index-finger".to_string()]),
            Some("left-index-finger")
        );
        let all: Vec<String> = FINGERS.iter().map(|s| s.to_string()).collect();
        assert_eq!(first_free(&all), None);
    }

    #[test]
    fn fprintd_calls_separate_or_validate_dynamic_usernames() {
        let ft = FakeTools::new("arg-hardening");
        let log_dir = ft.dir.join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        let enroll_log = log_dir.join("enroll.args");
        let verify_log = log_dir.join("verify.args");
        let list_log = log_dir.join("list.args");
        let delete_log = log_dir.join("delete.args");

        ft.script(
            "fprintd-enroll",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\necho 'Enroll result: enroll-completed'",
                enroll_log.display()
            ),
        );
        ft.script(
            "fprintd-verify",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\necho 'Verify result: verify-match (done)'",
                verify_log.display()
            ),
        );
        ft.script(
            "fprintd-list",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\necho 'User tester has no fingers enrolled for Fake.'",
                list_log.display()
            ),
        );
        ft.script(
            "fprintd-delete",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\necho 'Fingerprints deleted'",
                delete_log.display()
            ),
        );

        // Normal user: enroll/verify place `--` before the positional username;
        // list/delete pass the validated username directly without `--` so real
        // fprintd `utils/list.c` and `utils/delete.c` never treat `--` as a user.
        assert_eq!(
            enroll_finger("tester", "right-index-finger"),
            EnrollOutcome::Enrolled
        );
        assert_eq!(
            std::fs::read_to_string(&enroll_log).unwrap(),
            "-f\nright-index-finger\n--\ntester\n"
        );
        assert_eq!(verify_once("tester"), VerifyOutcome::Match);
        assert_eq!(
            std::fs::read_to_string(&verify_log).unwrap(),
            "--\ntester\n"
        );
        assert_eq!(list_fingers("tester"), ListOutcome::Fingers(vec![]));
        assert_eq!(std::fs::read_to_string(&list_log).unwrap(), "tester\n");
        assert!(delete_all("tester").is_ok());
        assert_eq!(std::fs::read_to_string(&delete_log).unwrap(), "tester\n");

        // Remove logs so we can prove option-like/invalid usernames never spawn
        // any helper binary at all.
        for log in [&enroll_log, &verify_log, &list_log, &delete_log] {
            let _ = std::fs::remove_file(log);
        }
        for bad_user in ["", "--help", "-f", "--", "alice\0bob"] {
            assert!(
                matches!(list_fingers(bad_user), ListOutcome::Error(_)),
                "list_fingers must reject {bad_user:?}"
            );
            assert!(
                !reader_stuck(bad_user),
                "reader_stuck must reject {bad_user:?}"
            );
            assert!(
                matches!(
                    enroll_finger(bad_user, "right-index-finger"),
                    EnrollOutcome::Failed(_)
                ),
                "enroll_finger must reject {bad_user:?}"
            );
            assert!(
                matches!(verify_once(bad_user), VerifyOutcome::Error(_)),
                "verify_once must reject {bad_user:?}"
            );
            assert!(
                delete_all(bad_user).is_err(),
                "delete_all must reject {bad_user:?}"
            );
        }
        assert!(matches!(
            enroll_finger("tester", "--help"),
            EnrollOutcome::Failed(_)
        ));
        assert!(matches!(
            enroll_finger("tester", ""),
            EnrollOutcome::Failed(_)
        ));
        for log in [&enroll_log, &verify_log, &list_log, &delete_log] {
            assert!(
                !log.exists(),
                "invalid argument must fail before spawning {}",
                log.display()
            );
        }
    }

    fn create_dir_chain_with_mode(root: &Path, rel: &str, leaf_mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(root).unwrap();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cur = root.to_path_buf();
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        for (idx, part) in parts.iter().enumerate() {
            cur.push(part);
            if !cur.exists() {
                std::fs::create_dir(&cur).unwrap();
            }
            let mode = if idx + 1 == parts.len() {
                leaf_mode
            } else {
                0o755
            };
            std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        cur
    }

    fn write_exec_file(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn resolve_tool_in_enforces_trusted_prefixes_permissions_owner_and_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root =
            std::env::temp_dir().join(format!("irlume-fp-resolve-tool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        let usr_bin = create_dir_chain_with_mode(&root, "usr/bin", 0o755);
        let nix_sw_bin = create_dir_chain_with_mode(&root, "run/current-system/sw/bin", 0o755);
        let nix_store_bin = create_dir_chain_with_mode(&root, "nix/store/test-fprintd/bin", 0o755);
        let trusted_uid = std::fs::symlink_metadata(&usr_bin).unwrap().uid();

        // 1. Valid executable in /usr/bin resolves cleanly; wrong owner fails.
        let good = usr_bin.join("fprintd-list");
        write_exec_file(&good, 0o755);
        assert_eq!(
            resolve_tool_in(&root, "fprintd-list", trusted_uid),
            Some(good.clone())
        );
        assert_eq!(
            resolve_tool_in(&root, "fprintd-list", trusted_uid.wrapping_add(1)),
            None
        );

        // 2. Rejects traversal or multi-component names.
        for bad_name in [
            "",
            "../bin/fprintd-list",
            "/usr/bin/fprintd-list",
            "a/b",
            "x\0y",
        ] {
            assert_eq!(resolve_tool_in(&root, bad_name, trusted_uid), None);
        }

        // 3. Rejects non-executable, group-writable, world-writable, and
        //    directory entries, falling through to a trusted NixOS symlink in
        //    /run/current-system/sw/bin.
        let nix_target = nix_store_bin.join("fprintd-verify");
        write_exec_file(&nix_target, 0o555);
        let writable_target = nix_store_bin.join("fprintd-enroll-writable");
        write_exec_file(&writable_target, 0o775);
        std::fs::set_permissions(&nix_store_bin, std::fs::Permissions::from_mode(0o555)).unwrap();
        let nix_link = nix_sw_bin.join("fprintd-verify");
        symlink(&nix_target, &nix_link).unwrap();

        let bad_usr = usr_bin.join("fprintd-verify");
        for bad_mode in [0o644, 0o775, 0o777] {
            write_exec_file(&bad_usr, bad_mode);
            assert_eq!(
                resolve_tool_in(&root, "fprintd-verify", trusted_uid),
                Some(nix_target.clone()),
                "mode {bad_mode:o} in /usr/bin must be skipped in favor of trusted NixOS target"
            );
        }
        std::fs::remove_file(&bad_usr).unwrap();
        std::fs::create_dir(&bad_usr).unwrap();
        std::fs::set_permissions(&bad_usr, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            resolve_tool_in(&root, "fprintd-verify", trusted_uid),
            Some(nix_target.clone())
        );

        // 4. Symlink to untrusted (group/world-writable or writable-parent)
        //    target, dangling symlink, and symlink loop are all rejected.
        let untrusted_dir = create_dir_chain_with_mode(&root, "untrusted", 0o777);
        let untrusted_target = untrusted_dir.join("fprintd-delete");
        write_exec_file(&untrusted_target, 0o755);
        symlink(&untrusted_target, usr_bin.join("fprintd-delete")).unwrap();
        assert_eq!(resolve_tool_in(&root, "fprintd-delete", trusted_uid), None);

        symlink(&writable_target, usr_bin.join("fprintd-enroll")).unwrap();
        assert_eq!(resolve_tool_in(&root, "fprintd-enroll", trusted_uid), None);

        symlink(root.join("missing"), usr_bin.join("dangling")).unwrap();
        assert_eq!(resolve_tool_in(&root, "dangling", trusted_uid), None);

        let loop_a = usr_bin.join("loop-a");
        let loop_b = usr_bin.join("loop-b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        assert_eq!(resolve_tool_in(&root, "loop-a", trusted_uid), None);

        // 5. Writable prefix directory itself is rejected.
        let local_bin = create_dir_chain_with_mode(&root, "usr/local/bin", 0o775);
        write_exec_file(&local_bin.join("busctl"), 0o755);
        assert_eq!(resolve_tool_in(&root, "busctl", trusted_uid), None);

        std::fs::set_permissions(&nix_store_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_tool_in_checks_ancestors_sticky_bits_relative_links_and_root_confinement() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "irlume-fp-resolve-ancestors-{}",
            std::process::id()
        ));
        let outside =
            std::env::temp_dir().join(format!("irlume-fp-resolve-outside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);

        let usr_bin = create_dir_chain_with_mode(&root, "usr/bin", 0o755);
        let usr_lib = create_dir_chain_with_mode(&root, "usr/lib/fprintd", 0o755);
        let trusted_uid = std::fs::symlink_metadata(&usr_bin).unwrap().uid();

        // 1. Relative symlink targets (`./real-tool`, `../lib/fprintd/real`) and
        //    merged-`/usr` (`/bin -> usr/bin`) resolve to canonical symlink-free
        //    paths.
        let real_local = usr_bin.join("real-tool");
        write_exec_file(&real_local, 0o755);
        symlink("./real-tool", usr_bin.join("dot-rel")).unwrap();
        assert_eq!(
            resolve_tool_in(&root, "dot-rel", trusted_uid),
            Some(real_local.clone())
        );

        let real_lib = usr_lib.join("parent-target");
        write_exec_file(&real_lib, 0o755);
        symlink("../lib/fprintd/parent-target", usr_bin.join("parent-rel")).unwrap();
        assert_eq!(
            resolve_tool_in(&root, "parent-rel", trusted_uid),
            Some(real_lib)
        );

        // Merged-`/usr`: `/bin -> usr/bin` returns canonical symlink-free path.
        symlink("usr/bin", root.join("bin")).unwrap();
        assert_eq!(
            resolve_trusted_executable_in(&root, Path::new("bin/real-tool"), trusted_uid),
            Some(real_local.clone())
        );

        // Symlinked prefix dir pointing to a trusted dir (`usr/local/bin -> ../bin`)
        // is accepted when the symlink and its parent are trusted, and rejected
        // when its parent is writable or owner mismatches.
        let usr_local = create_dir_chain_with_mode(&root, "usr/local", 0o755);
        symlink("../bin", usr_local.join("bin")).unwrap();
        assert_eq!(
            resolve_trusted_executable_in(&root, Path::new("usr/local/bin/real-tool"), trusted_uid),
            Some(real_local.clone())
        );
        assert_eq!(
            resolve_trusted_executable_in(
                &root,
                Path::new("usr/local/bin/real-tool"),
                trusted_uid.wrapping_add(1)
            ),
            None
        );
        std::fs::set_permissions(&usr_local, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            resolve_trusted_executable_in(&root, Path::new("usr/local/bin/real-tool"), trusted_uid),
            None
        );
        std::fs::set_permissions(&usr_local, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 2. Multi-hop symlink chain with an untrusted intermediate directory
        //    must be rejected, even when the final target is in trusted /usr/bin.
        let bad_hop_dir = create_dir_chain_with_mode(&root, "opt/hop-bad", 0o775);
        symlink(&real_local, bad_hop_dir.join("hop2")).unwrap();
        symlink(bad_hop_dir.join("hop2"), usr_bin.join("multi-hop-bad")).unwrap();
        assert_eq!(resolve_tool_in(&root, "multi-hop-bad", trusted_uid), None);

        // Same multi-hop chain with a sticky-bit 1775 intermediate directory
        // hosting a symlink directly inside it must ALSO be rejected (direct
        // parent of every symlink hop requires strict (mode & 0o022) == 0).
        let sticky_hop_dir = create_dir_chain_with_mode(&root, "opt/hop-sticky", 0o1775);
        symlink(&real_local, sticky_hop_dir.join("hop2")).unwrap();
        symlink(
            sticky_hop_dir.join("hop2"),
            usr_bin.join("multi-hop-sticky-parent"),
        )
        .unwrap();
        assert_eq!(
            resolve_tool_in(&root, "multi-hop-sticky-parent", trusted_uid),
            None
        );

        // 3. Non-sticky group-writable ancestor (`0o775` / `0o2775`, e.g. Debian
        //    `/usr/local`) above a strict `0o755` child and `0o755` binary must
        //    be rejected.
        let non_sticky_bin = create_dir_chain_with_mode(&root, "nonsticky/parent/bin", 0o755);
        write_exec_file(&non_sticky_bin.join("tool"), 0o755);
        for bad_ancestor_mode in [0o775, 0o2775] {
            std::fs::set_permissions(
                root.join("nonsticky/parent"),
                std::fs::Permissions::from_mode(bad_ancestor_mode),
            )
            .unwrap();
            assert_eq!(
                resolve_trusted_executable_in(
                    &root,
                    Path::new("nonsticky/parent/bin/tool"),
                    trusted_uid
                ),
                None,
                "non-sticky ancestor mode {bad_ancestor_mode:o} must be rejected"
            );
        }

        // 4. Sticky-bit group-writable ancestor (`0o1775`, e.g. NixOS
        //    `/nix/store`) -> `0o555` pkg/bin -> `0o555` binary is ACCEPTED,
        //    while a binary directly inside `0o1775` is REJECTED.
        let nix_store = create_dir_chain_with_mode(&root, "nix/store", 0o755);
        let nix_pkg = nix_store.join("abc-fprintd");
        let nix_pkg_bin = nix_pkg.join("bin");
        std::fs::create_dir_all(&nix_pkg_bin).unwrap();
        let nix_bin_file = nix_pkg_bin.join("fprintd-list");
        write_exec_file(&nix_bin_file, 0o555);
        let direct_in_sticky = nix_store.join("direct-tool");
        write_exec_file(&direct_in_sticky, 0o555);
        std::fs::set_permissions(&nix_pkg_bin, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&nix_pkg, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1775)).unwrap();

        let sw_bin = create_dir_chain_with_mode(&root, "run/current-system/sw/bin", 0o755);
        symlink(&nix_bin_file, sw_bin.join("nix-sticky-ok")).unwrap();
        assert_eq!(
            resolve_tool_in(&root, "nix-sticky-ok", trusted_uid),
            Some(nix_bin_file.clone())
        );

        symlink(&direct_in_sticky, sw_bin.join("nix-sticky-direct")).unwrap();
        assert_eq!(
            resolve_tool_in(&root, "nix-sticky-direct", trusted_uid),
            None
        );

        // 5. Absolute & `..` relative symlinks attempting to escape a non-`/`
        //    `root` must be rejected.
        create_dir_chain_with_mode(&outside, "bin", 0o755);
        let outside_tool = outside.join("bin/escaped");
        write_exec_file(&outside_tool, 0o755);
        symlink(&outside_tool, usr_bin.join("escape-abs")).unwrap();
        assert_eq!(resolve_tool_in(&root, "escape-abs", trusted_uid), None);

        let rel_escape = format!(
            "../../../{}/bin/escaped",
            outside.file_name().unwrap().to_str().unwrap()
        );
        symlink(&rel_escape, usr_bin.join("escape-rel")).unwrap();
        assert_eq!(resolve_tool_in(&root, "escape-rel", trusted_uid), None);

        // 6. uid_map parser treats host full mapping as mapped (never relaxes
        //    `nobody`), recognizes unmapped overflowuid in single-UID userns,
        //    and fails closed on empty/malformed maps.
        assert!(!uid_is_unmapped_in_uid_map(
            65534,
            "         0          0 4294967295\n"
        ));
        assert!(uid_is_unmapped_in_uid_map(
            65534,
            "         0       1000          1\n"
        ));
        assert!(!uid_is_unmapped_in_uid_map(
            0,
            "         0       1000          1\n"
        ));
        assert!(!uid_is_unmapped_in_uid_map(
            65534,
            "         0          0          1\n"
        ));
        assert!(!uid_is_unmapped_in_uid_map(65534, ""));
        assert!(!uid_is_unmapped_in_uid_map(65534, "garbage\n"));

        // Restore writable permissions on read-only Nix fixture dirs before cleanup.
        std::fs::set_permissions(&nix_pkg, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&nix_pkg_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }
}

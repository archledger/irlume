// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Tiny `key=value` config files under the config dir (`/etc/irlume`, override
//! `IRLUME_CONFIG_DIR`), e.g. `cameras.conf`, `settings.conf`. Blank lines and
//! `#` comments are ignored. These hold operator-tunable knobs the setup flow
//! writes and the daemon reads; secrets never live here (those are sealed
//! envelopes elsewhere). Writers refuse a key or value that would not read
//! back as the same single line, and never rebuild a file they could not read.

use std::path::PathBuf;

/// Default config root.
pub const CONFIG_ROOT: &str = "/etc/irlume";

/// The machine-wide policy and tuning config file (`/etc/irlume/settings.conf`).
pub const SETTINGS_CONF: &str = "settings.conf";

pub use crate::settings::{
    ParallelStreamStart, ProfileRgbBlc, ProfileRgbFormat, RgbBlcPolicy, RgbBlcPolicySource,
    SettingApplyMode, SettingCategory, SettingDef, SettingKey, SettingObservation, SettingSafety,
    SettingSection, SettingSource, SettingValueKind, SettingValueKindWire, SettingsFileState,
    SettingsSnapshot, ALL_SETTINGS, MAX_GRACE_MS, SETTINGS_SNAPSHOT_SCHEMA,
};

/// The config file that pins the camera pair (`rgb`, `ir`, `rgb_id`, `ir_id`).
/// It may also hold legacy `capture_mode.*` lines, which no production path
/// reads any more (capture qualification lives in the state directory), and
/// `mode`, reserved for ADR-0029: [`observe_camera_conf`] parses it, nothing
/// acts on it yet. Named in one place so the reader
/// ([`read_camera_pin`]) and the writer ([`write_camera_pin`]) cannot disagree
/// on which file holds the pin.
pub const CAMERAS_CONF: &str = "cameras.conf";

/// Machine-wide sensor selection, independent of two-camera scheduling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FaceSensorPolicy {
    Dual,
    IrOnlyExperimental,
}

/// One observed policy snapshot. Errors never imply permission to use RGB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaceSensorPolicyObservation {
    DefaultDual,
    Explicit(FaceSensorPolicy),
    Invalid,
    Unreadable,
}

impl FaceSensorPolicyObservation {
    /// Resolve the single observation without defaulting on malformed policy.
    ///
    /// # Errors
    /// Invalid or unreadable policy requires password fallback.
    pub fn resolve(self) -> crate::Result<FaceSensorPolicy> {
        match self {
            Self::DefaultDual => Ok(FaceSensorPolicy::Dual),
            Self::Explicit(policy) => Ok(policy),
            Self::Invalid | Self::Unreadable => Err(crate::Error::Policy(
                "face sensor policy is invalid or unreadable; use your password".into(),
            )),
        }
    }
}

/// Read the sensor setting once without probing cameras or loading enrollment.
/// Empty, duplicate and malformed settings are invalid, not the dual default.
pub fn observe_face_sensor_policy() -> FaceSensorPolicyObservation {
    use FaceSensorPolicyObservation::{DefaultDual, Explicit, Invalid, Unreadable};
    let path = config_path(SETTINGS_CONF);
    let text = match read_config_file(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return if no_dangling_link_on(&path) {
                DefaultDual
            } else {
                Unreadable
            };
        }
        Err(_) => return Unreadable,
    };
    let mut selected = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        // Recognize malformed attempts to set this exact key too. Otherwise
        // a missing '=' or a ':' separator silently restores the dual default.
        // Distinct keys sharing the prefix remain unrelated settings.
        let is_policy = line.strip_prefix("face_sensor_policy").is_some_and(|tail| {
            tail.is_empty() || tail.starts_with(|c: char| c.is_whitespace() || c == '=' || c == ':')
        });
        if !is_policy {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Invalid;
        };
        if key.trim() != "face_sensor_policy" {
            return Invalid;
        }
        if selected.is_some() {
            return Invalid;
        }
        selected = Some(match value.trim() {
            "dual" => FaceSensorPolicy::Dual,
            "ir-only-experimental" => FaceSensorPolicy::IrOnlyExperimental,
            _ => return Invalid,
        });
    }
    selected.map_or(DefaultDual, Explicit)
}

/// The settings.conf key of the experimental split camera pair opt-in
/// (ADR-0032, amendment 2026-10-13).
pub const SPLIT_CAMERA_PAIRS_KEY: &str = "split_camera_pairs";

/// The settings.conf key that lets a split pair use external cameras.
pub const ALLOW_EXTERNAL_SPLIT_CAMERAS_KEY: &str = "allow_external_split_cameras";

/// One reading of the machine owner's split camera pair opt-in. Only
/// `Experimental` opens split enrollment and authentication; every other
/// reading keeps them closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitCameraPairsObservation {
    /// No `split_camera_pairs` line: closed, the default.
    Default,
    /// `split_camera_pairs=off`: closed, as the owner last chose.
    Off,
    /// `split_camera_pairs=experimental`: the owner's opt-in.
    Experimental,
    /// A malformed, empty, repeated or unknown setting: closed.
    Invalid,
    /// settings.conf exists but cannot be read: closed.
    Unreadable,
}

impl SplitCameraPairsObservation {
    /// Whether this reading opts in.
    #[must_use]
    pub fn enabled(self) -> bool {
        self == Self::Experimental
    }
}

/// The value of `key` in one settings.conf snapshot under the strict grammar
/// security keys use: `Ok(None)` when no line names the key,
/// `Ok(Some(value))` for exactly one well-formed `key=value` line, and
/// `Err(())` for a malformed or repeated attempt to set it, so a typo cannot
/// silently read as the default.
pub(crate) fn strict_setting<'a>(text: &'a str, key: &str) -> Result<Option<&'a str>, ()> {
    let mut found = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let names_key = line.strip_prefix(key).is_some_and(|tail| {
            tail.is_empty() || tail.starts_with(|c: char| c.is_whitespace() || c == '=' || c == ':')
        });
        if !names_key {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(());
        };
        if name.trim() != key || found.is_some() {
            return Err(());
        }
        found = Some(value.trim());
    }
    Ok(found)
}

/// Read the split camera pair opt-in once, without probing cameras. irlumed
/// latches this reading at startup; a change applies at its next start.
pub fn observe_split_camera_pairs() -> SplitCameraPairsObservation {
    use SplitCameraPairsObservation::{Default, Experimental, Invalid, Off, Unreadable};
    let path = config_path(SETTINGS_CONF);
    let text = match read_config_file(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return if no_dangling_link_on(&path) {
                Default
            } else {
                Unreadable
            };
        }
        Err(_) => return Unreadable,
    };
    match strict_setting(&text, SPLIT_CAMERA_PAIRS_KEY) {
        Ok(None) => Default,
        Ok(Some("experimental")) => Experimental,
        Ok(Some("off")) => Off,
        Ok(Some(_)) | Err(()) => Invalid,
    }
}

/// Observed state of `allow_external_split_cameras` in `settings.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowExternalSplitCamerasObservation {
    /// File or key absent: built-in fixed-camera rule applies.
    Default,
    /// Single well-formed truthy line (`1`/`true`/`yes`/`on`).
    Enabled,
    /// Single well-formed falsy line (`0`/`false`/`no`/`off`).
    Disabled,
    /// Malformed, unrecognized, empty, or duplicated key line.
    Invalid,
    /// `settings.conf` exists (or traverses a dangling symlink) and cannot be read.
    Unreadable,
}

/// Inspect `allow_external_split_cameras` in `settings.conf` under the strict
/// single-line rules used by [`allow_external_split_cameras`].
#[must_use]
pub fn observe_allow_external_split_cameras() -> AllowExternalSplitCamerasObservation {
    use AllowExternalSplitCamerasObservation::{Default, Disabled, Enabled, Invalid, Unreadable};
    let path = config_path(SETTINGS_CONF);
    let text = match read_config_file(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return if no_dangling_link_on(&path) {
                Default
            } else {
                Unreadable
            };
        }
        Err(_) => return Unreadable,
    };
    match strict_setting(&text, ALLOW_EXTERNAL_SPLIT_CAMERAS_KEY) {
        Ok(None) => Default,
        Ok(Some(v)) if truthy(v) => Enabled,
        Ok(Some(v)) if falsy(v) => Disabled,
        Ok(Some(_)) | Err(()) => Invalid,
    }
}

/// Whether a split pair may use cameras the kernel does not report as
/// `removable: fixed` (ADR-0032, amendment 2026-10-13, section 3).
///
/// Only one well-formed `allow_external_split_cameras` line with an on
/// spelling ([`truthy`]) allows it. Absence, any other value, a malformed or
/// repeated line and an unreadable settings.conf keep the built-in rule.
/// Read live, like `forbid_external_cameras`, which still refuses every
/// external camera when it is on.
#[must_use]
pub fn allow_external_split_cameras() -> bool {
    observe_allow_external_split_cameras() == AllowExternalSplitCamerasObservation::Enabled
}

fn config_root() -> PathBuf {
    crate::client::secure_env("IRLUME_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(CONFIG_ROOT))
}

/// Absolute path to a config file under the config root.
pub fn config_path(file: &str) -> PathBuf {
    config_root().join(file)
}

/// An exclusive advisory lock over one config file's check-then-write
/// sequences. Dropping the guard releases it.
pub struct ConfigLock {
    /// Held only for its flock; closing the fd releases the lock.
    _file: std::fs::File,
}

fn open_lock_file(file: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = config_path(&format!("{file}.lock"));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
}

/// Take the writer lock for `file` (blocking until free).
///
/// Guards a read-decide-write window against other PROCESSES: `write_kv`'s
/// atomic rename keeps every individual write whole, but a caller that first
/// READS a key and then writes based on what it saw (the enrollment
/// capture-mode probe, whose check and write are separated by a minute of
/// measuring) can otherwise overwrite a value another process landed in
/// between. The lock is a sidecar `<file>.lock` under the config root, taken
/// with flock, so plain readers are never blocked and see whole files either
/// way; only check-then-write callers need to take it.
#[expect(clippy::missing_errors_doc, reason = "doc backlog")]
pub fn lock_exclusive(file: &str) -> std::io::Result<ConfigLock> {
    use std::os::fd::AsRawFd;
    let f = open_lock_file(file)?;
    // SAFETY: flock on an owned, open fd; no memory is handed to the kernel.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(ConfigLock { _file: f })
}

/// Try to take the writer lock for `file` without blocking.
///
/// Returns `Ok(None)` immediately when another writer holds the lock. Useful
/// on startup or best-effort maintenance paths that must not stall waiting on
/// a contended config lock.
///
/// # Errors
/// When the config directory or sidecar lock file cannot be created or opened,
/// or when `flock(2)` fails with an error other than `WouldBlock`.
pub fn try_lock_exclusive(file: &str) -> std::io::Result<Option<ConfigLock>> {
    use std::os::fd::AsRawFd;
    let f = open_lock_file(file)?;
    // SAFETY: flock on an owned, open fd; no memory is handed to the kernel.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(err);
    }
    Ok(Some(ConfigLock { _file: f }))
}

/// What one read of a config key established. `Absent` and `Unknown` are
/// different facts: a missing file or key was OBSERVED to hold nothing, while
/// an unreadable file established nothing at all, and a caller that reports
/// state to others must not present the second as the first.
pub enum KvObservation {
    /// The key is present with this (trimmed, non-empty) value.
    Value(String),
    /// The file, the key, or a non-empty value is genuinely not there.
    Absent,
    /// The file could not be read, so nothing was established.
    Unknown(std::io::Error),
}

/// Read a single key from a `key=value` file, classifying the outcome.
///
/// Does not log; [`read_kv`] wraps this with the warning policy most callers
/// want.
pub fn observe_kv(file: &str, key: &str) -> KvObservation {
    let path = config_path(file);
    let text = match read_config_file(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return if no_dangling_link_on(&path) {
                KvObservation::Absent
            } else {
                KvObservation::Unknown(e)
            };
        }
        Err(e) => return KvObservation::Unknown(e),
    };
    match scan_kv(&text, key) {
        KvLine::Value(v) => KvObservation::Value(v.to_string()),
        KvLine::Empty | KvLine::Absent => KvObservation::Absent,
    }
}

/// How `key` appears in one snapshot of a `key=value` file.
pub(crate) enum KvLine<'a> {
    /// The first line naming the key with a non-empty value has this one.
    Value(&'a str),
    /// Lines name the key, all with an empty value (`key=`).
    Empty,
    /// No line names the key.
    Absent,
}

/// The one line grammar [`observe_kv`] reads: blank and `#` lines skipped, the
/// first non-empty value of `key` wins.
pub(crate) fn scan_kv<'a>(text: &'a str, key: &str) -> KvLine<'a> {
    let mut named = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                let v = v.trim();
                if !v.is_empty() {
                    return KvLine::Value(v);
                }
                named = true;
            }
        }
    }
    if named {
        KvLine::Empty
    } else {
        KvLine::Absent
    }
}

/// Read a single key from a `key=value` file. Returns the trimmed value, or
/// `None` if the file is missing, the key is absent, or the value is empty.
///
/// `None` collapses "absent" and "unreadable"; a caller for whom that
/// difference matters (anything that REPORTS the state rather than just
/// falling back on a default) must use [`observe_kv`].
pub fn read_kv(file: &str, key: &str) -> Option<String> {
    match observe_kv(file, key) {
        KvObservation::Value(v) => Some(v),
        KvObservation::Absent => None,
        KvObservation::Unknown(e) => {
            warn_unreadable(file, &format!("key '{key}'"), &e);
            None
        }
    }
}

/// Warn (or stay quiet) when a config file exists but could not be read.
///
/// A present-but-unreadable config (classically a wrong SELinux label) must NOT
/// be ignored silently for the *daemon*: that sends it to auto-detect and it
/// can bind the wrong device. Make it loud (daemon stderr ⇒ journald). But these
/// files are deliberately root-only (0600), so an *unprivileged* CLI caller
/// hitting Permission denied is expected, not a fault; the root daemon reads
/// them fine. Warning there just alarms new users into needlessly loosening
/// permissions. So: stay loud for root and for non-permission errors; stay quiet
/// for the expected EACCES an ordinary user gets. `ignored` names what the caller
/// gave up on, e.g. `key 'rgb'` or `keys rgb, ir`. Factored out of [`read_kv`] so
/// the single-key and multi-key readers cannot drift on that policy.
fn warn_unreadable(file: &str, ignored: &str, e: &std::io::Error) {
    // SAFETY: `geteuid` takes no arguments, reads only the calling process's own
    // credentials, and is specified as always succeeding, so it has no
    // preconditions for the caller to uphold.
    let unprivileged_eacces =
        e.kind() == std::io::ErrorKind::PermissionDenied && unsafe { libc::geteuid() } != 0;
    if unprivileged_eacces {
        return;
    }
    let p = config_path(file);
    eprintln!(
        "irlume: WARNING: config {p} exists but is unreadable ({e}); {ignored} ignored; \
         check permissions / SELinux label (try: restorecon -v {p})",
        p = p.display(),
    );
}

/// Read several keys from a `key=value` file in ONE read, returning one slot per
/// requested key in order (each `Some(trimmed)` for a present non-empty value,
/// `None` for absent/empty), matching [`observe_kv`]'s per-key rules.
///
/// The point is the single read. A caller that wants a group of keys as one
/// value must NOT open the file once per key: a writer that replaces the file
/// (an atomic rename) between two of those opens hands the caller a value from
/// the old version and a value from the new one, a pair that was never written
/// as a unit. `rename(2)` guarantees each *open* sees a whole file, not that N
/// separate opens see the same one. Reading every key from a single snapshot is
/// what makes the group whole. See [`read_camera_pin`].
pub fn read_kvs(file: &str, keys: &[&str]) -> Vec<Option<String>> {
    let mut out = vec![None; keys.len()];
    let path = config_path(file);
    let text = match read_config_file(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !no_dangling_link_on(&path) {
                warn_unreadable(file, &format!("keys {}", keys.join(", ")), &e);
            }
            return out;
        }
        Err(e) => {
            warn_unreadable(file, &format!("keys {}", keys.join(", ")), &e);
            return out;
        }
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        // First non-empty occurrence wins, like `observe_kv`; a later duplicate
        // of the same key does not override it. Populate every requested slot
        // matching this key so repeated keys in `keys` receive the same value.
        let key = k.trim();
        for (idx, want) in keys.iter().enumerate() {
            if *want == key && out[idx].is_none() {
                out[idx] = Some(v.to_string());
            }
        }
    }
    out
}

/// Collapse duplicate keys in an update slice while keeping first-seen key
/// order and the last value for each key, so pure line rewriters never emit
/// duplicate keys even if called directly.
fn dedup_kv_updates<'a>(updates: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut deduped: Vec<(&'a str, &'a str)> = Vec::with_capacity(updates.len());
    for &(k, v) in updates {
        if let Some(slot) = deduped.iter_mut().find(|(dk, _)| *dk == k) {
            slot.1 = v;
        } else {
            deduped.push((k, v));
        }
    }
    deduped
}

/// Apply `updates` (`(key, value)` pairs) to the lines of `existing`: replace
/// the first line for each key in place, drop any later duplicates of those
/// keys, keep every other line and comment untouched, and append any key not
/// already present, in the order given. Pure (no I/O), so [`write_kv`] and
/// [`write_kvs`] share exactly one parse and cannot drift on it.
fn apply_kv_updates(existing: &str, updates: &[(&str, &str)]) -> String {
    let updates = dedup_kv_updates(updates);
    let mut out = String::new();
    let mut written = vec![false; updates.len()];
    for line in existing.lines() {
        let trimmed = line.trim();
        // A comment is never a target. Otherwise, if this line sets one of the
        // keys we are updating, `target` is which one.
        let target = if trimmed.starts_with('#') {
            None
        } else if let Some((k, _)) = trimmed.split_once('=') {
            updates.iter().position(|(uk, _)| *uk == k.trim())
        } else {
            None
        };
        if let Some(idx) = target {
            if !written[idx] {
                out.push_str(&format!("{}={}\n", updates[idx].0, updates[idx].1));
                written[idx] = true;
            }
            continue; // drop duplicates and superseded lines
        }
        out.push_str(line);
        out.push('\n');
    }
    for (idx, (k, v)) in updates.iter().enumerate() {
        if !written[idx] {
            out.push_str(&format!("{k}={v}\n"));
        }
    }
    out
}

/// Maximum size of a `key=value` config file accepted by [`read_regular_file`],
/// in bytes (64 KiB). Matches `split_schema::MAX_FILE_BYTES`.
pub(crate) const MAX_CONFIG_FILE_BYTES: usize = 64 * 1024;

fn read_open_regular_file(file: std::fs::File, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let meta = file.metadata()?;
    if meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            "it is a directory",
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("config file exceeds {max_bytes} bytes"),
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_u64.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("config file exceeds {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

/// Read `path` as raw bytes only when it is a regular file (never following a
/// symlink at the leaf) of at most `max_bytes`.
///
/// Opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` so a FIFO without a writer
/// answers at once instead of blocking and a symbolic link at `path` is refused
/// instead of followed; a directory keeps `IsADirectory`, any other non-regular
/// file or live symlink is refused with `InvalidInput`, a dangling symlink
/// preserves `NotFound` for callers that pair it with [`no_dangling_link_on`],
/// and a file larger than `max_bytes` is refused with `InvalidData` without
/// allocating past `max_bytes + 1`.
pub(crate) fn read_regular_file_bytes(
    path: &std::path::Path,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                if let Err(meta_err) = std::fs::metadata(path) {
                    if meta_err.kind() == std::io::ErrorKind::NotFound {
                        return meta_err;
                    }
                }
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "a symbolic link, not followed",
                )
            } else {
                e
            }
        })?;
    read_open_regular_file(file, max_bytes)
}

/// Read `path` as UTF-8 text only when it is a regular file of at most
/// [`MAX_CONFIG_FILE_BYTES`] bytes. Never follows symlinks (used by imperative
/// writers so declarative symlinks are never rewritten).
pub(crate) fn read_regular_file(path: &std::path::Path) -> std::io::Result<String> {
    let bytes = read_regular_file_bytes(path, MAX_CONFIG_FILE_BYTES)?;
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Read a configuration file as raw bytes, rejecting arbitrary symlinks while
/// permitting verified NixOS declarative symlinks (root-owned chain resolving
/// strictly into `/etc/static/` or `/nix/store/`).
pub(crate) fn read_config_file_bytes(
    path: &std::path::Path,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    read_config_file_bytes_in(std::path::Path::new("/"), path, max_bytes, 0)
}

/// Read a configuration file as UTF-8 text, permitting verified NixOS
/// declarative symlinks while refusing arbitrary symlinks.
pub(crate) fn read_config_file(path: &std::path::Path) -> std::io::Result<String> {
    let bytes = read_config_file_bytes(path, MAX_CONFIG_FILE_BYTES)?;
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn read_config_file_bytes_in(
    root: &std::path::Path,
    path: &std::path::Path,
    max_bytes: usize,
    expected_uid: u32,
) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => read_open_regular_file(file, max_bytes),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            if let Err(meta_err) = std::fs::metadata(path) {
                if meta_err.kind() == std::io::ErrorKind::NotFound {
                    return Err(meta_err);
                }
            }
            let file = open_verified_nixos_declarative_symlink(root, path, expected_uid)?;
            read_open_regular_file(file, max_bytes)
        }
        Err(e) => Err(e),
    }
}

/// Resolve a live symlink chain for a declarative NixOS configuration file
/// (`environment.etc."irlume/settings.conf"`) using fd-anchored `openat` +
/// `O_NOFOLLOW`.
///
/// Refuses every symlink whose resolved path does not live strictly beneath
/// `<root>/etc/static/` or `<root>/nix/store/`, or where any ancestor
/// directory, symlink hop, or final regular file is not owned by `expected_uid`
/// or is writable by group/other (allowing sticky `1775` strictly on
/// `<root>/nix/store`).
fn open_verified_nixos_declarative_symlink(
    root: &std::path::Path,
    path: &std::path::Path,
    expected_uid: u32,
) -> std::io::Result<std::fs::File> {
    use std::collections::VecDeque;
    use std::ffi::{CString, OsStr, OsString};
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Component, Path};

    const MAX_SYMLINK_HOPS: usize = 40;

    enum Step {
        Root,
        Parent,
        Normal(OsString),
    }

    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a symbolic link, not followed",
        )
    };

    fn trusted_strict(meta: &std::fs::Metadata, expected_uid: u32) -> bool {
        meta.uid() == expected_uid && (meta.mode() & 0o022) == 0
    }

    fn trusted_dir(meta: &std::fs::Metadata, rel: &[OsString], expected_uid: u32) -> bool {
        if meta.uid() != expected_uid || (meta.mode() & 0o002) != 0 {
            return false;
        }
        if (meta.mode() & 0o020) == 0 {
            return true;
        }
        // NixOS `/nix/store` is `root:nixbld` mode `1775` (sticky + group-writable).
        rel.len() == 2 && rel[0] == "nix" && rel[1] == "store" && (meta.mode() & 0o1000) != 0
    }

    fn is_nixos_declarative_path(rel: &[OsString]) -> bool {
        rel.len() >= 3
            && ((rel[0] == "nix" && rel[1] == "store") || (rel[0] == "etc" && rel[1] == "static"))
    }

    fn is_allowed_chained_symlink(rel: &[OsString]) -> bool {
        is_nixos_declarative_path(rel) || (rel.len() == 2 && rel[0] == "etc" && rel[1] == "static")
    }

    fn open_dir_opath(path: &Path) -> std::io::Result<std::fs::File> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
        // SAFETY: `c_path` is NUL-terminated and no `O_CREAT` flag is set.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created descriptor returned by `open`.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    fn openat_fd(
        dir: &std::fs::File,
        name: &OsStr,
        flags: libc::c_int,
    ) -> std::io::Result<std::fs::File> {
        let c_name = CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid name"))?;
        // SAFETY: `dir` is open, `c_name` is NUL-terminated, and no `O_CREAT` flag is set.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), c_name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created descriptor returned by `openat`.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    fn readlink_pinned(link_fd: &std::fs::File) -> std::io::Result<OsString> {
        const MAX_LINK_BYTES: usize = 65_536;
        let mut cap = 256usize;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `link_fd` is an open `O_PATH | O_NOFOLLOW` symlink fd,
            // `c""` is NUL-terminated, and `buf` has `buf.len()` writable bytes.
            let n = unsafe {
                libc::readlinkat(
                    link_fd.as_raw_fd(),
                    c"".as_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let len = usize::try_from(n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid symlink length")
            })?;
            if len < buf.len() {
                buf.truncate(len);
                return Ok(OsString::from_vec(buf));
            }
            if cap >= MAX_LINK_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "symlink target too long",
                ));
            }
            cap = cap.saturating_mul(2).min(MAX_LINK_BYTES);
        }
    }

    fn push_front_target(queue: &mut VecDeque<Step>, target: &Path, root: &Path) -> bool {
        let mut steps = Vec::new();
        if target.is_absolute() {
            let Ok(stripped) = target.strip_prefix(root) else {
                return false;
            };
            steps.push(Step::Root);
            for comp in stripped.components() {
                match comp {
                    Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                    Component::ParentDir => steps.push(Step::Parent),
                    Component::Normal(name) => steps.push(Step::Normal(name.to_os_string())),
                }
            }
        } else {
            for comp in target.components() {
                match comp {
                    Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                    Component::ParentDir => steps.push(Step::Parent),
                    Component::Normal(name) => steps.push(Step::Normal(name.to_os_string())),
                }
            }
        }
        if steps.is_empty() {
            return false;
        }
        for step in steps.into_iter().rev() {
            queue.push_front(step);
        }
        true
    }

    let Ok(initial_rel) = path.strip_prefix(root) else {
        return Err(invalid());
    };
    let root_fd = open_dir_opath(root).map_err(|_| invalid())?;
    let root_meta = root_fd.metadata().map_err(|_| invalid())?;
    if !root_meta.is_dir() || !trusted_strict(&root_meta, expected_uid) {
        return Err(invalid());
    }

    let mut queue = VecDeque::new();
    for comp in initial_rel.components() {
        match comp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => queue.push_back(Step::Parent),
            Component::Normal(name) => queue.push_back(Step::Normal(name.to_os_string())),
        }
    }
    if queue.is_empty() {
        return Err(invalid());
    }

    let mut current = root_fd;
    let mut current_rel: Vec<OsString> = Vec::new();
    let mut hops = 0usize;

    while let Some(step) = queue.pop_front() {
        match step {
            Step::Root => {
                let next = open_dir_opath(root).map_err(|_| invalid())?;
                let meta = next.metadata().map_err(|_| invalid())?;
                if !meta.is_dir() || !trusted_strict(&meta, expected_uid) {
                    return Err(invalid());
                }
                current = next;
                current_rel.clear();
            }
            Step::Parent => {
                if current_rel.pop().is_none() {
                    return Err(invalid());
                }
                let next = openat_fd(
                    &current,
                    OsStr::new(".."),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
                .map_err(|_| invalid())?;
                let meta = next.metadata().map_err(|_| invalid())?;
                if !meta.is_dir() || !trusted_dir(&meta, &current_rel, expected_uid) {
                    return Err(invalid());
                }
                current = next;
            }
            Step::Normal(name) => {
                let mut candidate_rel = current_rel.clone();
                candidate_rel.push(name.clone());

                if queue.is_empty() {
                    // Open the leaf atomically without following symlinks so there
                    // is no TOCTOU gap between metadata validation and reading.
                    match openat_fd(
                        &current,
                        &name,
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    ) {
                        Ok(file) => {
                            let meta = file.metadata()?;
                            if meta.is_dir() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::IsADirectory,
                                    "it is a directory",
                                ));
                            }
                            if hops == 0
                                || !meta.is_file()
                                || !trusted_strict(&meta, expected_uid)
                                || !is_nixos_declarative_path(&candidate_rel)
                            {
                                return Err(invalid());
                            }
                            return Ok(file);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
                        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {}
                        Err(e) => return Err(e),
                    }
                }

                let next = match openat_fd(
                    &current,
                    &name,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ) {
                    Ok(fd) => fd,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
                    Err(_) => return Err(invalid()),
                };
                let meta = next.metadata().map_err(|_| invalid())?;
                if meta.file_type().is_symlink() {
                    if meta.uid() != expected_uid {
                        return Err(invalid());
                    }
                    if hops > 0 && !is_allowed_chained_symlink(&candidate_rel) {
                        return Err(invalid());
                    }
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(invalid());
                    }
                    let target = readlink_pinned(&next).map_err(|_| invalid())?;
                    if target.is_empty() || !push_front_target(&mut queue, Path::new(&target), root)
                    {
                        return Err(invalid());
                    }
                } else if meta.is_dir() {
                    if !trusted_dir(&meta, &candidate_rel, expected_uid) {
                        return Err(invalid());
                    }
                    current = next;
                    current_rel = candidate_rel;
                } else {
                    return Err(invalid());
                }
            }
        }
    }
    Err(invalid())
}

/// Longest key a config writer accepts, in bytes.
const MAX_CONFIG_KEY_BYTES: usize = 1024;
/// Longest value a config writer accepts, in bytes.
pub const MAX_CONFIG_VALUE_BYTES: usize = 4096;

/// A character after which a line-based reader could see a different line:
/// every `char::is_control` (C0, DEL and C1, NEL U+0085 included) plus the
/// Unicode line and paragraph separators, which are not control characters.
fn breaks_a_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Whether `key` reads back as itself: the readers trim each line, skip one
/// that starts with `#`, and split at the first `=`.
fn config_key_is_serializable(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_CONFIG_KEY_BYTES
        && key.trim() == key
        && !key.starts_with('#')
        && !key.contains('=')
        && !key.chars().any(breaks_a_line)
}

/// Whether `value` reads back as itself after `key=` on one line. Empty is
/// allowed: it clears the key, which every reader then sees as absent.
#[must_use]
pub fn config_value_is_serializable(value: &str) -> bool {
    value.len() <= MAX_CONFIG_VALUE_BYTES
        && value.trim() == value
        && !value.chars().any(breaks_a_line)
}

/// Refuse, before any I/O, an update that would not read back as the same
/// single line or repeats a key in the same batch. Neither message echoes the
/// key or the value: a key can embed a device serial, and the text is what
/// failed the check.
fn check_updates(path: &std::path::Path, updates: &[(&str, &str)]) -> std::io::Result<()> {
    let mut seen = std::collections::HashSet::with_capacity(updates.len());
    for (key, value) in updates {
        if !config_key_is_serializable(key) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write {}: a key must be non-empty, at most \
                     {MAX_CONFIG_KEY_BYTES} bytes, without line breaks, control characters, \
                     '=' or surrounding whitespace, and must not start with '#'",
                    path.display()
                ),
            ));
        }
        if !config_value_is_serializable(value) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write {}: a value must be at most \
                     {MAX_CONFIG_VALUE_BYTES} bytes, without line breaks, control characters \
                     or surrounding whitespace",
                    path.display()
                ),
            ));
        }
        if !seen.insert(*key) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write {}: duplicate key in update batch",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

fn check_remove_keys(path: &std::path::Path, keys: &[&str]) -> std::io::Result<()> {
    for key in keys {
        if !config_key_is_serializable(key) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write {}: a key must be non-empty, at most \
                     {MAX_CONFIG_KEY_BYTES} bytes, without line breaks, control characters, \
                     '=' or surrounding whitespace, and must not start with '#'",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Insert or update `key=value`, preserving every other line (including
/// comments) and dropping duplicate keys. Creates the file at 0600 if absent.
///
/// # Errors
/// As [`write_kvs`].
pub fn write_kv(file: &str, key: &str, val: &str) -> std::io::Result<()> {
    write_kvs(file, &[(key, val)])
}

/// Apply `set` and `remove` to the lines of `existing` in one pass: removals
/// drop every line with that key, sets replace the first line and drop later
/// duplicates, everything else is kept. Pure (no I/O).
fn apply_kv_changes(existing: &str, set: &[(&str, &str)], remove: &[&str]) -> String {
    let set: Vec<(&str, &str)> = dedup_kv_updates(set)
        .into_iter()
        .filter(|(k, _)| !remove.contains(k))
        .collect();
    let mut out = String::new();
    let mut written = vec![false; set.len()];
    for line in existing.lines() {
        let trimmed = line.trim();
        let key = if trimmed.starts_with('#') {
            None
        } else {
            trimmed.split_once('=').map(|(k, _)| k.trim())
        };
        if let Some(key) = key {
            if remove.contains(&key) {
                continue;
            }
            if let Some(idx) = set.iter().position(|(k, _)| *k == key) {
                if !written[idx] {
                    out.push_str(&format!("{}={}\n", set[idx].0, set[idx].1));
                    written[idx] = true;
                }
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    for (idx, (k, v)) in set.iter().enumerate() {
        if !written[idx] {
            out.push_str(&format!("{k}={v}\n"));
        }
    }
    out
}

/// Whether `existing` contains at least one non-comment `key=...` line matching
/// any key in `remove`.
fn has_any_kv_key(existing: &str, remove: &[&str]) -> bool {
    existing.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            return false;
        }
        trimmed
            .split_once('=')
            .is_some_and(|(k, _)| remove.contains(&k.trim()))
    })
}

/// Publish `bytes` to config file `path` at mode 0600, refusing any output
/// larger than [`MAX_CONFIG_FILE_BYTES`] and distinguishing a rename whose
/// directory sync failed ([`crate::AtomicWrite::VisibleNotDurable`]) from a
/// pre-rename failure.
fn write_config_atomic_reporting(
    path: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<crate::AtomicWrite> {
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("config file would exceed {MAX_CONFIG_FILE_BYTES} bytes"),
        ));
    }
    crate::write_0600_atomic_reporting(path, bytes)
}

/// Publish `bytes` to config file `path` at mode 0600, refusing any output
/// larger than [`MAX_CONFIG_FILE_BYTES`] so writers can never publish a file
/// that [`read_regular_file`] and subsequent CLI edits would reject.
fn write_config_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    match write_config_atomic_reporting(path, bytes)? {
        crate::AtomicWrite::Durable => Ok(()),
        crate::AtomicWrite::VisibleNotDurable(e) => Err(e),
    }
}

/// Set and remove config keys in ONE atomic publish, preserving the
/// distinction between a confirmed durable publish and a publish whose
/// `rename(2)` succeeded before its parent-directory `fsync(2)` failed.
///
/// # Errors
/// As [`write_kvs_reporting`], plus `InvalidInput` if any key appears in both
/// `set` and `remove`.
pub fn publish_kv_changes_reporting(
    file: &str,
    set: &[(&str, &str)],
    remove: &[&str],
) -> std::io::Result<crate::AtomicWrite> {
    let path = config_path(file);
    check_updates(&path, set)?;
    check_remove_keys(&path, remove)?;
    if set.iter().any(|(k, _)| remove.contains(k)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to write {}: a key cannot be both set and removed in the same update",
                path.display()
            ),
        ));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let existing = match read_regular_file(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !no_dangling_link_on(&path) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "{} is a symbolic link to a file that does not exist; refusing to replace \
                     the link",
                    path.display()
                ),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "{} exists but cannot be read ({e}); refusing to rewrite it, which would \
                     drop its other lines",
                    path.display()
                ),
            ))
        }
    };
    let out = apply_kv_changes(&existing, set, remove);
    write_config_atomic_reporting(&path, out.as_bytes())
}

/// Set and remove config keys in ONE atomic publish: removals delete every
/// line carrying the key (an empty value only reads back as absent and would
/// leave the key present), sets behave as [`write_kvs`]. Creates the file at
/// 0600 if absent.
///
/// # Errors
/// As [`write_kvs`], plus `InvalidInput` if any key appears in both `set` and
/// `remove`.
pub fn publish_kv_changes(
    file: &str,
    set: &[(&str, &str)],
    remove: &[&str],
) -> std::io::Result<()> {
    match publish_kv_changes_reporting(file, set, remove)? {
        crate::AtomicWrite::Durable => Ok(()),
        crate::AtomicWrite::VisibleNotDurable(e) => Err(e),
    }
}

/// Remove one or more keys from `file` while already holding its [`ConfigLock`],
/// preserving comments and every unrelated line.
///
/// Refuses unreadable files, non-regular files, and dangling symbolic links
/// without modifying them. If `file` is genuinely absent (not a dangling link)
/// or none of `keys` appear in it, succeeds without creating or rewriting the
/// file.
///
/// # Errors
/// `InvalidInput` before any I/O when any key is not serializable; the read
/// error kind when the file exists but cannot be read (including a dangling
/// symlink on the file or an ancestor directory); or any I/O error from the
/// atomic write.
pub fn remove_kvs_locked(file: &str, keys: &[&str], _lock: &ConfigLock) -> std::io::Result<()> {
    let path = config_path(file);
    check_remove_keys(&path, keys)?;
    if keys.is_empty() {
        return Ok(());
    }
    let existing = match read_regular_file(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !no_dangling_link_on(&path) {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "{} is a symbolic link to a file that does not exist; refusing to replace \
                         the link",
                        path.display()
                    ),
                ));
            }
            return Ok(());
        }
        Err(e) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "{} exists but cannot be read ({e}); refusing to rewrite it, which would \
                     drop its other lines",
                    path.display()
                ),
            ))
        }
    };
    if !has_any_kv_key(&existing, keys) {
        return Ok(());
    }
    let out = apply_kv_changes(&existing, &[], keys);
    write_config_atomic(&path, out.as_bytes())
}

/// Remove one or more keys from `file` in one atomic publish under
/// [`lock_exclusive`], preserving comments and every unrelated line.
///
/// Not nested: do not call while already holding [`lock_exclusive`] for the
/// same file (use [`remove_kvs_locked`] instead).
///
/// # Errors
/// `InvalidInput` before taking the lock when any key is not serializable;
/// `NotFound` when the file or an ancestor is a dangling symbolic link; or any
/// lock, read, or atomic-write error.
pub fn remove_kvs(file: &str, keys: &[&str]) -> std::io::Result<()> {
    let path = config_path(file);
    check_remove_keys(&path, keys)?;
    if keys.is_empty() {
        return Ok(());
    }
    if !no_dangling_link_on(&path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "{} is or traverses a symbolic link to a path that does not exist; refusing to \
                 replace the link",
                path.display()
            ),
        ));
    }
    let guard = lock_exclusive(file)?;
    remove_kvs_locked(file, keys, &guard)
}

/// Remove a single key from `file` in one atomic publish under
/// [`lock_exclusive`], preserving comments and every unrelated line.
///
/// Not nested: do not call while already holding [`lock_exclusive`] for the
/// same file.
///
/// # Errors
/// As [`remove_kvs`].
pub fn remove_kv(file: &str, key: &str) -> std::io::Result<()> {
    remove_kvs(file, &[key])
}

/// Insert or update several keys in ONE atomic publish, preserving every other
/// line (including comments) and dropping duplicate keys. Creates the file at
/// 0600 if absent.
///
/// Like [`write_kvs`], but reports [`crate::AtomicWrite::VisibleNotDurable`]
/// when the rename published the replacement file and only the subsequent
/// directory sync failed.
///
/// # Errors
/// `InvalidInput`, before any I/O, when a key or value would not read back as
/// the same single line (see [`config_value_is_serializable`]), when `updates`
/// repeats a key, or when the updated file would exceed the 64 KiB config file
/// limit. The read error's kind when the file exists but cannot be read, a
/// symbolic link to a missing file included: it is never rebuilt from empty,
/// which would drop its other lines, or the link. Otherwise a failure to create
/// the directory or to publish the file before rename.
pub fn write_kvs_reporting(
    file: &str,
    updates: &[(&str, &str)],
) -> std::io::Result<crate::AtomicWrite> {
    let path = config_path(file);
    check_updates(&path, updates)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Only a missing file reads as empty; any other failure established
    // nothing about the other lines, so rewriting from empty would drop them.
    let existing = match read_regular_file(&path) {
        Ok(text) => text,
        // A dangling symbolic link reads as NotFound too, but the name exists:
        // publishing would replace the link, for example one to a volume not
        // mounted yet, with a file holding only these keys.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !no_dangling_link_on(&path) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "{} is a symbolic link to a file that does not exist; refusing to replace \
                     the link",
                    path.display()
                ),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "{} exists but cannot be read ({e}); refusing to rewrite it, which would \
                     drop its other lines",
                    path.display()
                ),
            ))
        }
    };
    let out = apply_kv_updates(&existing, updates);

    // Published atomically, not truncated in place. Truncate-then-write means a
    // full disk or a power loss mid-write leaves a partial file, and these hold
    // the camera binding (and, pre-ADR-0015, the third-party model selection):
    // on a full tmpfs
    // this left cameras.conf as 4096 bytes of half a config. `write_0600_atomic`
    // creates the temp at the final mode, fsyncs it, renames, then fsyncs the
    // directory, so a reader sees either the whole old file or the whole new
    // one, and the same helper already protects the envelopes and template keys.
    write_config_atomic_reporting(&path, out.as_bytes())
}

/// Insert or update several keys in ONE atomic publish, preserving every other
/// line (including comments) and dropping duplicate keys. Creates the file at
/// 0600 if absent.
///
/// The whole point over calling [`write_kv`] in a loop is that the group lands
/// as a unit. Each `write_kv` reads the file, rewrites it, and renames a new
/// version over the old, so four `write_kv` calls publish four times: a reader
/// (or a partial failure, say a full disk on the third call) can land between
/// them and leave keys that belong together split across two versions of the
/// file. Building the whole updated text once and publishing it in a single
/// [`crate::write_0600_atomic`] rename means a reader sees either the complete
/// old file or the complete new one, and a failure rolls the whole group back
/// because nothing was renamed. See [`write_camera_pin`].
///
/// # Errors
/// As [`write_kvs_reporting`], and also returns the durability `io::Error` when
/// the rename succeeded but directory sync failed.
pub fn write_kvs(file: &str, updates: &[(&str, &str)]) -> std::io::Result<()> {
    match write_kvs_reporting(file, updates)? {
        crate::AtomicWrite::Durable => Ok(()),
        crate::AtomicWrite::VisibleNotDurable(e) => Err(e),
    }
}

/// The camera pin read as one value: the RGB and IR node paths and their
/// optional device identities (`vid:pid:serial`). Each field is `Some(trimmed)`
/// for a present non-empty key and `None` otherwise, matching [`read_kv`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CameraPin {
    /// The pinned RGB node path.
    pub rgb: Option<String>,
    /// The pinned IR node path.
    pub ir: Option<String>,
    /// The RGB node's stable device identity, when it was recorded.
    pub rgb_id: Option<String>,
    /// The IR node's stable device identity, when it was recorded.
    pub ir_id: Option<String>,
}

/// Read the camera pin from a SINGLE snapshot of `cameras.conf`.
///
/// The four keys are the anti-injection binding: the point of pinning
/// `vid:pid:serial` next to each path is that the RGB and IR nodes are known to
/// belong to one physical camera. Reading them with four separate opens lets a
/// repin landing between two of the opens combine an RGB path from the old pin
/// with an IR path or identity from the new one, so a caller would evaluate a
/// pair that was never written. `flock` does not help: it is advisory, so it
/// only constrains other lock takers, and the readers do not (and should not
/// have to) take it. One read of the whole file is what keeps the pin whole.
pub fn read_camera_pin() -> CameraPin {
    // One read of the file. `read_kvs` returns one slot per key, in the order
    // asked for, so the four values come back rgb, ir, rgb_id, ir_id.
    let mut vals = read_kvs(CAMERAS_CONF, &["rgb", "ir", "rgb_id", "ir_id"]).into_iter();
    CameraPin {
        rgb: vals.next().flatten(),
        ir: vals.next().flatten(),
        rgb_id: vals.next().flatten(),
        ir_id: vals.next().flatten(),
    }
}

/// Publish the camera pin (all four keys) in ONE atomic rename, under the
/// file's own lock, reporting [`crate::AtomicWrite::VisibleNotDurable`] when
/// the rename landed but the subsequent directory sync failed.
///
/// # Errors
/// `InvalidInput` for a value that would not read back as one line, before
/// the lock is taken; then a failure to take the lock, and any pre-rename write
/// failure, including the refusal to rewrite a `cameras.conf` that cannot be
/// read.
pub fn write_camera_pin_reporting(
    rgb: &str,
    ir: &str,
    rgb_id: &str,
    ir_id: &str,
) -> std::io::Result<crate::AtomicWrite> {
    let updates = [
        ("rgb", rgb),
        ("ir", ir),
        ("rgb_id", rgb_id),
        ("ir_id", ir_id),
    ];
    // Checked before the lock too, so a refused value creates neither the
    // config directory nor the lock sidecar; `write_kvs_reporting` checks again.
    check_updates(&config_path(CAMERAS_CONF), &updates)?;
    let _guard = lock_exclusive(CAMERAS_CONF)?;
    write_kvs_reporting(CAMERAS_CONF, &updates)
}

/// Publish the camera pin (all four keys) in ONE atomic rename, under the
/// file's own lock.
///
/// Replaces four chained [`write_kv`] calls, which published the pin four times
/// and could leave `cameras.conf` holding one camera's RGB path with another's
/// IR path if a reader raced the sequence or a later write failed. An empty
/// `rgb_id`/`ir_id` clears a stale identity, exactly as the per-key writes did.
/// The `capture_mode` keys in the same file are untouched: the write rewrites
/// only the keys it is given.
///
/// The lock and the single rename fix DIFFERENT halves and both are needed
/// (#365 and #374). `write_kv` rewrites the whole file from a snapshot it read,
/// so an unlocked writer racing `store_capture_mode_if_absent`, which does take
/// this lock, erased keys that writer had just written; the lock stops that.
/// But `flock` is advisory and the readers in irlume-camera do not take it, so
/// only publishing once, by rename, stops a reader observing a torn pair. A
/// lock alone cannot make four renames one event, and one rename alone does not
/// exclude the other locked writer.
///
/// Not nested: `write_kvs` takes no lock of its own, so this is the only
/// acquisition on the path.
///
/// # Errors
/// `InvalidInput` for a value that would not read back as one line, before
/// the lock is taken; then a failure to take the lock, and the failed write,
/// including the refusal to rewrite a `cameras.conf` that cannot be read or
/// whose directory sync failed.
pub fn write_camera_pin(rgb: &str, ir: &str, rgb_id: &str, ir_id: &str) -> std::io::Result<()> {
    match write_camera_pin_reporting(rgb, ir, rgb_id, ir_id)? {
        crate::AtomicWrite::Durable => Ok(()),
        crate::AtomicWrite::VisibleNotDurable(e) => Err(e),
    }
}

#[cfg(test)]
mod camera_pin_tests {
    use super::{read_kv, write_camera_pin};

    /// The pin's keys all land, and the write goes through the file's lock.
    ///
    /// Scoped deliberately: this checks that all four keys are published and
    /// that the lock sidecar was opened, which is what distinguishes this from
    /// four loose writes, since `store_capture_mode_if_absent` takes the same
    /// lock and exclusion needs BOTH sides to take it.
    ///
    /// It does NOT prove mutual exclusion, one publication, or reader
    /// coherence. The sidecar existing shows `OpenOptions::open` ran, not that
    /// `flock` succeeded, and observing a concurrent reader seeing only the
    /// complete old or complete new tuple needs a harness this repo does not
    /// have (#365 review).
    #[test]
    fn the_camera_pin_lands_whole_and_takes_the_lock() {
        let _g = crate::testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        write_camera_pin("/dev/video0", "/dev/video2", "rgbid", "irid").expect("pin writes");

        let got = |k: &str| read_kv("cameras.conf", k);
        assert_eq!(got("rgb").as_deref(), Some("/dev/video0"));
        assert_eq!(got("ir").as_deref(), Some("/dev/video2"));
        assert_eq!(got("rgb_id").as_deref(), Some("rgbid"));
        assert_eq!(got("ir_id").as_deref(), Some("irid"));
        assert!(
            dir.join("cameras.conf.lock").exists(),
            "the write must go through the same lock store_capture_mode_if_absent takes"
        );

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A complete saved camera pair: both node paths non-blank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedPair {
    /// The saved RGB node path.
    pub rgb: String,
    /// The saved IR node path.
    pub ir: String,
    /// The RGB node's device identity; `None` when blank or absent.
    pub rgb_id: Option<String>,
    /// The IR node's device identity; `None` when blank or absent.
    pub ir_id: Option<String>,
}

/// Why a readable `cameras.conf` breaks the strict grammar of its camera
/// selection keys (ADR-0029 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraConfProblem {
    /// The key is on more than one line; blank values count.
    DuplicateKey(&'static str),
    /// The key's value would not read back as one line.
    UnsafeValue(&'static str),
    /// `mode` holds something other than `automatic` or `pinned`.
    InvalidMode,
    /// `mode=pinned` without a complete pair.
    PinnedWithoutPair,
    /// The split-selection keys are missing a half, misplaced or malformed.
    InvalidSplitKeys,
}

impl std::fmt::Display for CameraConfProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateKey(key) => write!(f, "'{key}' is set on more than one line"),
            Self::UnsafeValue(key) => write!(
                f,
                "the value of '{key}' has a line break or control character, or is over \
                 {MAX_CONFIG_VALUE_BYTES} bytes"
            ),
            Self::InvalidMode => f.write_str("'mode' is neither 'automatic' nor 'pinned'"),
            Self::PinnedWithoutPair => f.write_str("'mode=pinned' needs both 'rgb' and 'ir'"),
            Self::InvalidSplitKeys => f.write_str(
                "the split-selection keys need 'split_generation' and 'split_digest' \
                 together, with 'split_pair' only beside them, and canonical values",
            ),
        }
    }
}

/// What one strict read of `cameras.conf` establishes about camera selection
/// (ADR-0029 §4). `Unreadable` and `Malformed` are never `Fresh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CameraSelectionObservation {
    /// No file, or a readable one with no complete pair and no `mode` line.
    Fresh,
    /// A complete pair; `explicit` when a `mode=pinned` line was present.
    Pinned { pair: PinnedPair, explicit: bool },
    /// `mode=automatic`; `retained` is the complete pair kept beside it.
    Automatic { retained: Option<PinnedPair> },
    /// The file exists but could not be read. `detail` is the I/O error's
    /// text (the OS message; never file content).
    Unreadable {
        kind: std::io::ErrorKind,
        detail: String,
    },
    /// The file was read but breaks the grammar; `line` is 1-based.
    Malformed {
        line: usize,
        problem: CameraConfProblem,
    },
}

/// Why the grammar skipped a line. Skipped lines are reported, never an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoredLineReason {
    /// A non-blank, non-comment line without `=`.
    NoSeparator,
    /// A key that is neither a selection key nor a legacy `capture_mode.*` key.
    UnknownKey,
}

impl std::fmt::Display for IgnoredLineReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoSeparator => "it has no '='",
            Self::UnknownKey => "its key is not one irlume recognizes",
        })
    }
}

/// One skipped line of `cameras.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IgnoredLine {
    /// The 1-based line number.
    pub line: usize,
    /// Why the grammar skipped it.
    pub reason: IgnoredLineReason,
}

/// What the split-selection keys establish (ADR-0029 §6 as amended by
/// ADR-0032 §4.1). `split_generation` and `split_digest` come together and
/// name the authorization generation in use; `split_pair` is optional and
/// valid only alongside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitConfObservation {
    /// No split key is present.
    None,
    /// A generation is referenced; `pair` is the selection, if any.
    Reference {
        /// The referenced generation number.
        generation: u64,
        /// The `sha256:` digest of that generation's bytes.
        digest: String,
        /// The selected pair's canonical key text, when selected.
        pair: Option<String>,
    },
    /// Split keys are present but break the rule; the operation refuses.
    Malformed,
    /// Only the pair text is invalid. Retain the reference for diagnostics;
    /// this is still malformed configuration and cannot authorize a mutation.
    MalformedSelection {
        /// Independently validated generation number.
        generation: u64,
        /// Independently validated digest text.
        digest: String,
    },
}

/// One strict read of `cameras.conf`: the selection state and every skipped
/// line, in file order (always empty for `Fresh` from a missing file and for
/// `Unreadable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraConfObservation {
    /// What the file establishes about camera selection.
    pub selection: CameraSelectionObservation,
    /// What the split-selection keys establish.
    pub split: SplitConfObservation,
    /// Every skipped line, in file order.
    pub ignored: Vec<IgnoredLine>,
}

/// The keys the strict grammar governs, in the order [`parse_camera_conf`]
/// records their first occurrence.
const CAMERA_SELECTION_KEYS: [&str; 8] = [
    "rgb",
    "ir",
    "rgb_id",
    "ir_id",
    "mode",
    "split_generation",
    "split_digest",
    "split_pair",
];

/// The legacy per-camera capture-mode keys. Besides the pin they are the only
/// keys irlume has written to `cameras.conf`, so they are known and silent.
fn is_legacy_capture_mode_key(key: &str) -> bool {
    key.starts_with("capture_mode.") || key.starts_with("capture_mode_origin.")
}

/// A generation number as the schema writes it: decimal `u64` >= 1 without
/// leading zeros (ADR-0032 §4.1.2).
fn is_canonical_generation(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && !(text.len() > 1 && text.starts_with('0'))
        && text.parse::<u64>().is_ok_and(|n| n >= 1)
}

/// `sha256:` plus 64 lowercase hex digits (ADR-0029 §6 as amended).
fn is_canonical_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Classify `cameras.conf` text under the strict grammar. Pure; never
/// returns `Unreadable`.
///
/// Lines are trimmed and split at the first `=` exactly as [`read_kvs`] does.
/// A repeated selection key, an unsafe value and an invalid `mode` are
/// checked in that order on each line, and the first problem in file order is
/// the result; `mode=pinned` without a complete pair is judged only once the
/// whole file had no line problem. Scanning always runs to the end, so
/// `ignored` lists every skipped line.
#[must_use]
pub fn parse_camera_conf(text: &str) -> CameraConfObservation {
    use CameraSelectionObservation::{Automatic, Fresh, Malformed, Pinned};
    // First occurrence of each selection key, indexed like
    // CAMERA_SELECTION_KEYS, recorded whether or not its line had a problem.
    let mut seen: [Option<(usize, &str)>; 8] = [None; 8];
    let mut problem: Option<(usize, CameraConfProblem)> = None;
    let mut ignored = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            ignored.push(IgnoredLine {
                line: number,
                reason: IgnoredLineReason::NoSeparator,
            });
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if is_legacy_capture_mode_key(key) {
            continue;
        }
        let Some(slot) = CAMERA_SELECTION_KEYS.iter().position(|k| *k == key) else {
            ignored.push(IgnoredLine {
                line: number,
                reason: IgnoredLineReason::UnknownKey,
            });
            continue;
        };
        let name = CAMERA_SELECTION_KEYS[slot];
        // The value as written: `trim` also strips U+2028, U+2029 and NEL,
        // which would let a separator at either end of the value pass. Spaces
        // and tabs around it are a hand edit's layout, not a line break.
        let written = raw.split_once('=').map_or("", |(_, v)| v);
        let found = if seen[slot].is_some() {
            Some(CameraConfProblem::DuplicateKey(name))
        } else if !config_value_is_serializable(value)
            || written.chars().any(|c| c != '\t' && breaks_a_line(c))
        {
            Some(CameraConfProblem::UnsafeValue(name))
        } else if name == "mode" && !matches!(value, "automatic" | "pinned") {
            Some(CameraConfProblem::InvalidMode)
        } else {
            None
        };
        if seen[slot].is_none() {
            seen[slot] = Some((number, value));
        }
        if problem.is_none() {
            problem = found.map(|p| (number, p));
        }
    }
    if let Some((line, problem)) = problem {
        // A malformed file that still carries split keys must never read as
        // Absent: that would fall back to pre-ADR behavior where the ADR
        // requires a refusal (ADR-0032 §4).
        let split_keys_present = seen[5..].iter().any(|slot| slot.is_some());
        return CameraConfObservation {
            selection: Malformed { line, problem },
            split: if split_keys_present {
                SplitConfObservation::Malformed
            } else {
                SplitConfObservation::None
            },
            ignored,
        };
    }
    // Split-selection keys (ADR-0029 §6 as amended by ADR-0032 §4.1):
    // `split_generation` and `split_digest` come together and name the
    // authorization generation; `split_pair` is optional and valid only
    // beside them. A missing half, a misplaced pair or a malformed value
    // refuses the operation and never falls back to the ordinary pin.
    let mut split = SplitConfObservation::None;
    // A split key present with an empty value is malformed, not absent:
    // Absent means no split key at all (ADR-0032 §4.1.3). Removal deletes
    // the key lines physically (`publish_kv_changes`), so no writer of ours
    // leaves an empty split key behind.
    let split_inputs = (seen[5], seen[6], seen[7]);
    if split_inputs != (None, None, None) {
        let valid_generation = split_inputs
            .0
            .is_some_and(|(_, v)| is_canonical_generation(v));
        let valid_digest = split_inputs.1.is_some_and(|(_, v)| is_canonical_digest(v));
        let valid_pair = split_inputs
            .2
            .is_none_or(|(_, v)| crate::split_key::SplitPairKey::parse_canonical(v).is_ok());
        if valid_generation && valid_digest && valid_pair {
            split = SplitConfObservation::Reference {
                generation: split_inputs
                    .0
                    .and_then(|(_, v)| v.parse().ok())
                    .unwrap_or_default(),
                digest: split_inputs
                    .1
                    .map(|(_, v)| v.to_owned())
                    .unwrap_or_default(),
                pair: split_inputs.2.map(|(_, v)| v.to_owned()),
            };
        } else {
            let line = [split_inputs.0, split_inputs.1, split_inputs.2]
                .into_iter()
                .flatten()
                .map(|(line, _)| line)
                .min()
                .unwrap_or(1);
            return CameraConfObservation {
                selection: Malformed {
                    line,
                    problem: CameraConfProblem::InvalidSplitKeys,
                },
                split: if valid_generation && valid_digest {
                    SplitConfObservation::MalformedSelection {
                        generation: split_inputs
                            .0
                            .and_then(|(_, v)| v.parse().ok())
                            .unwrap_or_default(),
                        digest: split_inputs
                            .1
                            .map(|(_, v)| v.to_owned())
                            .unwrap_or_default(),
                    }
                } else {
                    SplitConfObservation::Malformed
                },
                ignored,
            };
        }
    }
    let value = |slot: usize| seen[slot].map(|(_, v)| v).filter(|v| !v.is_empty());
    let pair = match (value(0), value(1)) {
        (Some(rgb), Some(ir)) => Some(PinnedPair {
            rgb: rgb.to_owned(),
            ir: ir.to_owned(),
            rgb_id: value(2).map(str::to_owned),
            ir_id: value(3).map(str::to_owned),
        }),
        _ => None,
    };
    let selection = match (seen[4], pair) {
        (None, Some(pair)) => Pinned {
            pair,
            explicit: false,
        },
        (None, None) => Fresh,
        (Some((_, "automatic")), retained) => Automatic { retained },
        // Any other value was already an InvalidMode problem, so this is
        // `pinned`.
        (Some(_), Some(pair)) => Pinned {
            pair,
            explicit: true,
        },
        (Some((line, _)), None) => Malformed {
            line,
            problem: CameraConfProblem::PinnedWithoutPair,
        },
    };
    CameraConfObservation {
        selection,
        split,
        ignored,
    }
}

/// One read of `cameras.conf`, classified. Does not log. The file is 0600, so
/// a caller without read access sees `Unreadable`; only the daemon's
/// observation is authoritative.
#[must_use]
pub fn observe_camera_conf() -> CameraConfObservation {
    let path = config_path(CAMERAS_CONF);
    let unreadable = |e: &std::io::Error| CameraConfObservation {
        selection: CameraSelectionObservation::Unreadable {
            kind: e.kind(),
            detail: e.to_string(),
        },
        split: SplitConfObservation::None,
        ignored: Vec::new(),
    };
    match read_config_file(&path) {
        Ok(text) => parse_camera_conf(&text),
        // The name itself exists and only its target is missing: a dangling
        // symlink, for example to a volume not mounted yet. A pinned host must
        // not read as fresh because of that (ADR-0029 §4).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !no_dangling_link_on(&path) => {
            unreadable(&e)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => CameraConfObservation {
            selection: CameraSelectionObservation::Fresh,
            split: SplitConfObservation::None,
            ignored: Vec::new(),
        },
        Err(e) => unreadable(&e),
    }
}

/// The spellings that turn a boolean settings.conf key off.
pub fn falsy(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

/// The spellings that turn a boolean settings.conf key ON. Not the complement of
/// [`falsy`]: an unrecognized value is neither, and a default-off key reads it as
/// off. The single set both the value read and its `_visible` display use, so
/// they cannot disagree on what `yes` means.
pub fn truthy(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Whether Phase 2 Track 2.2 deny-only near-field NIR photometry (and its
/// bounded in-memory strobe burst retention in `irlume-camera`) is enabled
/// (ADR-0050).
///
/// Default ON; disabled only when `IRLUME_PHASE2_PHOTOMETRY` is explicitly
/// falsy (`0`, `false`, `no`, `off`). Read through [`crate::client::secure_env`]
/// so setuid/PAM callers cannot spoof policy, and non-UTF-8, empty, or
/// unrecognized values keep the protection enabled (fail-safe toward
/// protection).
#[must_use]
pub fn phase2_photometry_enabled() -> bool {
    crate::client::secure_env("IRLUME_PHASE2_PHOTOMETRY")
        .and_then(|v| v.into_string().ok())
        .map(|v| !falsy(&v))
        .unwrap_or(true)
}

/// Whether Phase 3 exact algebraic 3-of-5 RGB ViT early-spoof short-circuiting
/// is enabled (ADR-0051).
///
/// Default ON; disabled only when `IRLUME_PHASE3_PAD` is explicitly falsy
/// (`0`, `false`, `no`, `off`). Read through [`crate::client::secure_env`] so
/// setuid/PAM callers cannot spoof policy, and non-UTF-8, empty, or
/// unrecognized values keep the protection enabled (fail-safe toward
/// protection).
#[must_use]
pub fn phase3_pad_enabled() -> bool {
    crate::client::secure_env("IRLUME_PHASE3_PAD")
        .and_then(|v| v.into_string().ok())
        .map(|v| !falsy(&v))
        .unwrap_or(true)
}

/// Whether Phase 4 bounded diagnostic guards (tightened emitter-OFF diagnostic
/// verdict) are enabled (ADR-0052).
///
/// Default ON; disabled only when `IRLUME_PHASE4_GUARDS` is explicitly falsy
/// (`0`, `false`, `no`, `off`). Read through [`crate::client::secure_env`] so
/// setuid/PAM callers cannot spoof policy, and non-UTF-8, empty, or
/// unrecognized values keep the guard enabled (fail-safe toward protection).
#[must_use]
pub fn phase4_guards_enabled() -> bool {
    crate::client::secure_env("IRLUME_PHASE4_GUARDS")
        .and_then(|v| v.into_string().ok())
        .map(|v| !falsy(&v))
        .unwrap_or(true)
}

/// Whether Phase 4 shadow telemetry (and its paired IR burst retention in
/// `irlume-camera`) is enabled (ADR-0052).
///
/// Default OFF; enabled only when `IRLUME_PHASE4_SHADOW_TELEMETRY` is
/// explicitly truthy (`1`, `true`, `yes`, `on`). Read through
/// [`crate::client::secure_env`] so setuid/PAM callers cannot spoof policy, and
/// non-UTF-8, empty, or unrecognized values keep telemetry disabled (fail closed
/// to off).
#[must_use]
pub fn phase4_shadow_telemetry_enabled() -> bool {
    crate::client::secure_env("IRLUME_PHASE4_SHADOW_TELEMETRY")
        .and_then(|v| v.into_string().ok())
        .map(|v| truthy(&v))
        .unwrap_or(false)
}

/// Whether Phase 5 Tier-2 active optical challenges (`C_LR`, `SpecDiff`,
/// opportunistic PLR) are explicitly opted in (ADR-0053).
///
/// Default OFF per WCAG 2.2 SC 2.3.1 photosensitive safety; enabled only when
/// `IRLUME_PHASE5_TIER2` is explicitly [`truthy`] (`1`, `true`, `yes`, `on`,
/// ASCII case-insensitive). Read through [`crate::client::secure_env`] so
/// setuid/PAM callers cannot spoof policy, and unset, empty, unrecognized, or
/// non-UTF-8 values fail closed to `false`.
#[cfg(feature = "ablation-research")]
#[must_use]
pub fn tier2_challenge_enabled() -> bool {
    crate::client::secure_env("IRLUME_PHASE5_TIER2")
        .and_then(|v| v.into_string().ok())
        .map(|v| truthy(&v))
        .unwrap_or(false)
}

/// Observed state of a strict boolean security-policy key in `settings.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrictBoolFile {
    /// File or key genuinely absent.
    Absent,
    /// Single well-formed boolean line (`truthy` -> `true`, `falsy` -> `false`).
    Valid(bool),
    /// Malformed, empty, unrecognized, or duplicated line naming the key.
    Invalid,
    /// `settings.conf` exists (or traverses a dangling symlink) and cannot be read.
    Unreadable,
}

/// Parse one strict boolean security-policy key from a single `settings.conf`
/// snapshot, rejecting malformed, empty, unrecognized, and duplicate lines.
pub(crate) fn parse_strict_bool_setting(text: &str, key: &str) -> StrictBoolFile {
    match strict_setting(text, key) {
        Ok(None) => StrictBoolFile::Absent,
        Ok(Some(v)) if truthy(v) => StrictBoolFile::Valid(true),
        Ok(Some(v)) if falsy(v) => StrictBoolFile::Valid(false),
        Ok(Some(_)) | Err(()) => StrictBoolFile::Invalid,
    }
}

fn observe_strict_bool_setting(key: &str) -> StrictBoolFile {
    let path = config_path(SETTINGS_CONF);
    let text = match read_config_file(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return if no_dangling_link_on(&path) {
                StrictBoolFile::Absent
            } else {
                StrictBoolFile::Unreadable
            };
        }
        Err(_) => return StrictBoolFile::Unreadable,
    };
    parse_strict_bool_setting(&text, key)
}

/// Parsed state of a hardening boolean environment override
/// (`IRLUME_ENFORCE_BIOPOLICY` or `IRLUME_FORBID_EXTERNAL_CAMERAS`).
///
/// Unset and empty/whitespace-only UTF-8 values are ignored so they fall
/// through to `settings.conf` instead of silently disabling saved hardening.
/// Any other set value is active: explicit [`falsy`] disables, explicit
/// [`truthy`] enables, and any non-UTF-8 or unrecognized token fails closed
/// (`true`) so typos or corrupted environment values cannot weaken hardening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HardeningBoolEnv {
    Unset,
    Valid(bool),
    InvalidFailClosed,
}

pub(crate) fn parse_hardening_bool_env(raw: Option<std::ffi::OsString>) -> HardeningBoolEnv {
    let Some(raw) = raw else {
        return HardeningBoolEnv::Unset;
    };
    let Some(text) = raw.to_str() else {
        return HardeningBoolEnv::InvalidFailClosed;
    };
    if text.trim().is_empty() {
        return HardeningBoolEnv::Unset;
    }
    if falsy(text) {
        HardeningBoolEnv::Valid(false)
    } else if truthy(text) {
        HardeningBoolEnv::Valid(true)
    } else {
        HardeningBoolEnv::InvalidFailClosed
    }
}

/// Whether the operation-class gate (`enforce_biopolicy`) is on, or `None` when
/// settings.conf exists and this process may not read it.
///
/// Same reasoning as [`observe_kv`]: the file is 0600
/// root-only, so an unprivileged `irlume status` cannot tell "key absent" (off,
/// the default) from "key set to on". Printing "off (default)" in that case
/// reports a guessed security state as a fact, which is what this returns None
/// to prevent. Malformed, empty, unrecognized, or duplicated lines in
/// `settings.conf` and non-UTF-8 or unrecognized non-empty environment values
/// fail closed (`Some(true)`); empty/whitespace UTF-8 environment values fall
/// through to `settings.conf` instead of downgrading saved hardening.
pub fn enforce_biopolicy_visible() -> Option<bool> {
    // Must agree with `settings::enforce_biopolicy_enabled()` and `SettingsSnapshot`:
    // read through `secure_env` so setuid callers cannot spoof policy, ignore
    // empty/whitespace UTF-8 values so they fall through to `settings.conf`,
    // and fail closed on non-UTF-8/unrecognized env tokens or malformed/duplicate
    // file lines.
    match parse_hardening_bool_env(crate::client::secure_env("IRLUME_ENFORCE_BIOPOLICY")) {
        HardeningBoolEnv::Valid(v) => return Some(v),
        HardeningBoolEnv::InvalidFailClosed => return Some(true),
        HardeningBoolEnv::Unset => {}
    }
    match observe_strict_bool_setting("enforce_biopolicy") {
        StrictBoolFile::Valid(v) => Some(v),
        // No file, or no key in it, is unambiguous: the default is off.
        StrictBoolFile::Absent => Some(false),
        // Malformed, empty, unrecognized, or duplicated lines fail closed.
        StrictBoolFile::Invalid => Some(true),
        StrictBoolFile::Unreadable => None,
    }
}

/// Whether the external-camera prohibition (`forbid_external_cameras`) is on,
/// or `None` when settings.conf exists and this process may not read it.
///
/// The policy twin of Windows' `ShouldForbidExternalCameras` (hardened after
/// CVE-2021-34466): with the key set, only cameras the kernel reports as
/// `removable: fixed` may authenticate. Honours the legacy
/// `IRLUME_CAMERA_REQUIRE_FIXED=1` gate first (returning `Some(true)` even
/// when `settings.conf` is unreadable or `IRLUME_FORBID_EXTERNAL_CAMERAS=0`),
/// then mirrors [`enforce_biopolicy_visible`]: read through `secure_env`,
/// empty/whitespace UTF-8 env values fall through to `settings.conf`,
/// non-UTF-8 or unrecognized env tokens and malformed/duplicated lines fail
/// closed (`Some(true)`), and Absent means the default (off, external Hello
/// cameras work).
pub fn forbid_external_cameras_visible() -> Option<bool> {
    if crate::settings::legacy_camera_require_fixed_env() {
        return Some(true);
    }
    match parse_hardening_bool_env(crate::client::secure_env("IRLUME_FORBID_EXTERNAL_CAMERAS")) {
        HardeningBoolEnv::Valid(v) => return Some(v),
        HardeningBoolEnv::InvalidFailClosed => return Some(true),
        HardeningBoolEnv::Unset => {}
    }
    match observe_strict_bool_setting("forbid_external_cameras") {
        StrictBoolFile::Valid(v) => Some(v),
        StrictBoolFile::Absent => Some(false),
        StrictBoolFile::Invalid => Some(true),
        StrictBoolFile::Unreadable => None,
    }
}

/// Whether privileged services must collect the literal `yes` before a face
/// attempt (`privileged_face_consent`), or `None` when settings.conf exists and
/// this process may not read it.
///
/// The odd one out among these keys: it defaults **on**, so an absent file or an
/// absent key means the confirmation is required, and the key exists to turn a
/// protection off rather than on. That asymmetry is deliberate. No surface
/// irlume wires runs hands-free by default, and this key does not make one: it
/// puts privileged prompts on a standing-consent footing as the machine owner's
/// own choice, distinct from every default surface, without moving that line
/// for anyone who does not ask (ADR-0018).
///
/// Read by both sides. The PAM module skips the prompt, and the daemon consults
/// it again before honouring [`crate::IntentAttestation::PolicyWaived`], so a client
/// cannot waive a confirmation the machine's own policy still requires.
pub fn privileged_face_consent_visible() -> Option<bool> {
    // Waiving confirmation requires an explicit opt-out. Read through
    // `secure_env` so setuid callers cannot spoof it; a typo, empty or
    // non-Unicode environment value cannot silently remove the intent gate.
    if let Some(v) = crate::client::secure_env("IRLUME_PRIVILEGED_FACE_CONSENT") {
        return Some(!v.to_str().is_some_and(falsy));
    }
    match observe_strict_bool_setting("privileged_face_consent") {
        StrictBoolFile::Valid(v) => Some(v),
        // Absent is unambiguous here too, but the default is ON.
        StrictBoolFile::Absent => Some(true),
        // Malformed, empty, unrecognized, or duplicated lines keep confirmation.
        StrictBoolFile::Invalid => Some(true),
        StrictBoolFile::Unreadable => None,
    }
}

/// [`privileged_face_consent_visible`] resolved for a decision: unreadable
/// settings keep the confirmation, because a policy this process cannot read is
/// not a policy that waived anything.
#[must_use]
pub fn privileged_face_consent_required() -> bool {
    privileged_face_consent_visible().unwrap_or(true)
}

/// Whether privileged services (`sudo`/`su`/`doas` and polkit app prompts) may
/// run the bounded PAD collections the greeter and lock screen already use
/// (`privileged_grouped_pad_evidence`): grouped sequential on a measured
/// sequential pair, managed concurrent (ADR-0020) on a qualified concurrent one.
///
/// Defaults **on**: an absent key or file lets privileged prompts use them.
/// Only a pair with a conclusive stored qualification reaches either.
/// `privileged_grouped_pad_evidence=0` turns it off; so does a value that is not
/// one of the [`truthy`] spellings and a settings.conf this process cannot read,
/// both of which keep the narrower pre-0.15 scope rather than guess.
///
/// An ordinary authentication attempt scores exactly one RGB frame, so it casts
/// one ViT vote, and the retry loop needs `VIT_PAD_VOTE_N` observed-cost
/// attempts to fill the vote ring, each re-opening the cameras. That fits a
/// budget large enough for them, but not the privileged default on a pair whose
/// attempt costs seconds: the request settles as `RgbPadPending` with the ring
/// part filled. The greeter and lock screen avoid the arithmetic because both
/// collectors gather the whole vote window inside one transaction, at one
/// attempt's cost; this key lets `sudo` and polkit use them rather than pay for
/// five.
///
/// Turning it on changes WHICH SERVICES may collect the evidence, never how much
/// evidence a grant needs: the full vote window still has to close, and every
/// liveness and PAD threshold is untouched.
#[must_use]
pub fn privileged_grouped_pad_evidence_enabled() -> bool {
    // On unless something says otherwise, but a set value must be an explicit
    // affirmative: a typo, an empty or a non-Unicode value keeps the narrower
    // scope, as does a settings.conf this process cannot read.
    if let Some(v) = crate::client::secure_env("IRLUME_PRIVILEGED_GROUPED_PAD") {
        return v.to_str().is_some_and(truthy);
    }
    // One read decides, so a settings.conf replaced meanwhile cannot mix two
    // versions. Unlike `observe_kv`, `key=` is a set value that is not an
    // affirmative, and a name that exists without resolving is a policy that
    // cannot be read.
    let path = config_path(SETTINGS_CONF);
    match read_config_file(&path) {
        Ok(text) => match scan_kv(&text, "privileged_grouped_pad_evidence") {
            KvLine::Value(v) => truthy(v),
            KvLine::Empty => false,
            KvLine::Absent => true,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => no_dangling_link_on(&path),
        Err(_) => false,
    }
}

/// Whether a `NotFound` for `path` is a plain absence: no component of it,
/// from the file up through the configuration directory, is a name that exists
/// without resolving. A dangling symlink at `settings.conf` or at
/// `/etc/irlume` itself (for example to a volume not mounted yet) is
/// configuration that cannot be read, as [`observe_camera_conf`] treats it.
#[must_use]
pub fn no_dangling_link_on(path: &std::path::Path) -> bool {
    path.ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .all(|p| match std::fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
            Ok(_) => std::fs::metadata(p).is_ok(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testenv;

    /// ADR-0039 section 3: the NPU settings a nightly build wrote are unknown
    /// lines now, and the settings around them still read.
    #[test]
    fn retired_npu_settings_leave_other_settings_alone() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-retired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
        std::fs::write(
            dir.join("settings.conf"),
            "recognizer_device=npu\nnpu=on\nnpu_library=/opt/x\nprivileged_face_consent=0\n",
        )
        .unwrap();
        assert_eq!(privileged_face_consent_visible(), Some(false));
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The privileged-consent key reads env-over-settings like its neighbours,
    /// but Absent means ON: it exists to switch a protection off, so anything
    /// that fails to say otherwise has to leave it standing.
    #[test]
    fn privileged_face_consent_defaults_on_and_env_wins_over_settings() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-consent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");

        // Absent key: required, and unambiguously so.
        assert_eq!(privileged_face_consent_visible(), Some(true));
        assert!(privileged_face_consent_required());

        // Settings file turns it off.
        write_kv("settings.conf", "privileged_face_consent", "0").unwrap();
        assert_eq!(privileged_face_consent_visible(), Some(false));
        assert!(!privileged_face_consent_required());

        // The env override wins over the file, in both directions.
        std::env::set_var("IRLUME_PRIVILEGED_FACE_CONSENT", "1");
        assert_eq!(privileged_face_consent_visible(), Some(true));
        std::env::set_var("IRLUME_PRIVILEGED_FACE_CONSENT", "no");
        assert_eq!(privileged_face_consent_visible(), Some(false));

        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The grouped-PAD scope key defaults on, but a value that is set must be
    /// an explicit affirmative: `0`, a typo and an unreadable file all keep the
    /// narrower scope.
    #[test]
    fn privileged_grouped_pad_defaults_on_and_env_wins_over_settings() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-grouped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_PRIVILEGED_GROUPED_PAD");

        // Absent file, then a file without the key: on.
        assert!(privileged_grouped_pad_evidence_enabled());
        write_kv("settings.conf", "face_sensor_policy", "dual").unwrap();
        assert!(privileged_grouped_pad_evidence_enabled());

        // The owner's opt-out.
        write_kv("settings.conf", "privileged_grouped_pad_evidence", "0").unwrap();
        assert!(!privileged_grouped_pad_evidence_enabled());

        // An unrecognized value is not an affirmative.
        write_kv("settings.conf", "privileged_grouped_pad_evidence", "maybe").unwrap();
        assert!(!privileged_grouped_pad_evidence_enabled());

        // Neither is an empty one, which the plain reader calls absent.
        std::fs::write(
            dir.join("settings.conf"),
            "face_sensor_policy=dual\nprivileged_grouped_pad_evidence=\n",
        )
        .unwrap();
        assert!(!privileged_grouped_pad_evidence_enabled());
        std::fs::write(
            dir.join("settings.conf"),
            "# privileged_grouped_pad_evidence=\nface_sensor_policy=dual\n",
        )
        .unwrap();
        assert!(
            privileged_grouped_pad_evidence_enabled(),
            "a commented-out key is absent"
        );

        // A settings.conf that names a missing target cannot be read, so it
        // is not an absent file.
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::os::unix::fs::symlink(dir.join("not-mounted"), dir.join("settings.conf")).unwrap();
        assert!(!privileged_grouped_pad_evidence_enabled());
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        assert!(
            privileged_grouped_pad_evidence_enabled(),
            "a missing name is absent"
        );

        // A settings.conf this process cannot read (a directory at its path;
        // mode 000 does not stop root) keeps the narrower scope.
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        assert!(!privileged_grouped_pad_evidence_enabled());
        std::fs::remove_dir(dir.join("settings.conf")).unwrap();

        // So does a configuration directory that is itself a dangling symlink;
        // one that is simply missing is absent.
        let linked = dir.join("linked-config");
        std::os::unix::fs::symlink(dir.join("not-mounted"), &linked).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &linked);
        assert!(!privileged_grouped_pad_evidence_enabled());
        std::env::set_var("IRLUME_CONFIG_DIR", dir.join("never-created"));
        assert!(privileged_grouped_pad_evidence_enabled());
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        write_kv("settings.conf", "privileged_grouped_pad_evidence", "1").unwrap();
        assert!(privileged_grouped_pad_evidence_enabled());

        // The env override wins over the file, in both directions.
        std::env::set_var("IRLUME_PRIVILEGED_GROUPED_PAD", "0");
        assert!(!privileged_grouped_pad_evidence_enabled());
        std::env::set_var("IRLUME_PRIVILEGED_GROUPED_PAD", "on");
        assert!(privileged_grouped_pad_evidence_enabled());

        std::env::remove_var("IRLUME_PRIVILEGED_GROUPED_PAD");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn privileged_consent_requires_an_explicit_opt_out() {
        let _g = testenv::lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-consent-invalid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
        for (value, required) in [
            ("0", false),
            (" OFF ", false),
            ("false", false),
            ("no", false),
            ("yes", true),
            ("1", true),
            ("on", true),
            ("true", true),
            ("typo", true),
            ("2", true),
            ("", true),
        ] {
            // Seeded by hand: the writers refuse the spaces around " OFF ",
            // which a hand-edited file can still hold and the reader trims.
            std::fs::write(
                dir.join("settings.conf"),
                format!("privileged_face_consent={value}\n"),
            )
            .unwrap();
            assert_eq!(
                privileged_face_consent_required(),
                required,
                "file value {value:?}"
            );
            std::env::set_var("IRLUME_PRIVILEGED_FACE_CONSENT", value);
            assert_eq!(
                privileged_face_consent_required(),
                required,
                "env value {value:?}"
            );
            std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
        }
        // A non-Unicode override must not fall through to a file waiver.
        use std::os::unix::ffi::OsStringExt as _;
        write_kv("settings.conf", "privileged_face_consent", "0").unwrap();
        std::env::set_var(
            "IRLUME_PRIVILEGED_FACE_CONSENT",
            std::ffi::OsString::from_vec(vec![0xff]),
        );
        assert!(privileged_face_consent_required());
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        assert_eq!(privileged_face_consent_visible(), None);
        assert!(privileged_face_consent_required());
        std::env::remove_var("IRLUME_CONFIG_DIR");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The external-camera prohibition reads env-over-settings with Absent
    /// meaning off, exactly like the biopolicy gate it mirrors.
    #[test]
    fn forbid_external_cameras_env_wins_then_settings_then_default_off() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-extcam-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");

        // Absent key: off, and unambiguously so.
        assert_eq!(forbid_external_cameras_visible(), Some(false));

        // Settings file turns it on.
        write_kv("settings.conf", "forbid_external_cameras", "1").unwrap();
        assert_eq!(forbid_external_cameras_visible(), Some(true));

        // The env override wins over the file, in both directions.
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "0");
        assert_eq!(forbid_external_cameras_visible(), Some(false));
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "yes");
        assert_eq!(forbid_external_cameras_visible(), Some(true));

        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_policy_keys_reject_duplicate_and_malformed_lines_and_env_typos() {
        let _g = testenv::lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-cfg-sec-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");

        // Duplicate keys in settings.conf must fail closed (Some(true)) even
        // when the first line is 0.
        for duplicate in [
            "enforce_biopolicy=0\nenforce_biopolicy=1\n",
            "enforce_biopolicy=1\nenforce_biopolicy=0\n",
            "enforce_biopolicy=0\nenforce_biopolicy=0\n",
            "enforce_biopolicy: 0\n",
            "enforce_biopolicy=\n",
        ] {
            std::fs::write(dir.join("settings.conf"), duplicate).unwrap();
            assert_eq!(
                enforce_biopolicy_visible(),
                Some(true),
                "enforce_biopolicy must fail closed for {duplicate:?}"
            );
        }
        for duplicate in [
            "forbid_external_cameras=0\nforbid_external_cameras=1\n",
            "forbid_external_cameras=0\nforbid_external_cameras=0\n",
            "forbid_external_cameras: 0\n",
            "forbid_external_cameras=\n",
        ] {
            std::fs::write(dir.join("settings.conf"), duplicate).unwrap();
            assert_eq!(
                forbid_external_cameras_visible(),
                Some(true),
                "forbid_external_cameras must fail closed for {duplicate:?}"
            );
        }
        for duplicate in [
            "privileged_face_consent=0\nprivileged_face_consent=1\n",
            "privileged_face_consent=0\nprivileged_face_consent=0\n",
            "privileged_face_consent: 0\n",
            "privileged_face_consent=\n",
        ] {
            std::fs::write(dir.join("settings.conf"), duplicate).unwrap();
            assert_eq!(
                privileged_face_consent_visible(),
                Some(true),
                "privileged_face_consent must fail closed for {duplicate:?}"
            );
            assert!(privileged_face_consent_required(), "{duplicate:?}");
        }

        // Empty or whitespace-only env vars must NOT downgrade saved
        // settings.conf hardening; they fall through to settings.conf.
        std::fs::write(
            dir.join("settings.conf"),
            "enforce_biopolicy=1\nforbid_external_cameras=1\n",
        )
        .unwrap();
        for empty in ["", "   ", "\t "] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", empty);
            std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", empty);
            assert_eq!(
                enforce_biopolicy_visible(),
                Some(true),
                "empty env {empty:?} must fall through to settings.conf=1"
            );
            assert_eq!(
                forbid_external_cameras_visible(),
                Some(true),
                "empty env {empty:?} must fall through to settings.conf=1"
            );
        }

        // With settings.conf=0, empty env still falls through to false, whereas
        // unrecognized non-empty UTF-8 tokens fail closed (Some(true)).
        std::fs::write(
            dir.join("settings.conf"),
            "enforce_biopolicy=0\nforbid_external_cameras=0\n",
        )
        .unwrap();
        std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", "  ");
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "");
        assert_eq!(enforce_biopolicy_visible(), Some(false));
        assert_eq!(forbid_external_cameras_visible(), Some(false));

        for typo in ["enabled", "on_please", "2", "wat"] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", typo);
            std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", typo);
            assert_eq!(
                enforce_biopolicy_visible(),
                Some(true),
                "typo env {typo:?} must fail closed"
            );
            assert_eq!(
                forbid_external_cameras_visible(),
                Some(true),
                "typo env {typo:?} must fail closed"
            );
        }

        // Corrupted non-UTF-8 env values fail closed (Some(true)) even over settings.conf=0.
        use std::os::unix::ffi::OsStringExt as _;
        let bad_os = std::ffi::OsString::from_vec(vec![0xff]);
        std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", &bad_os);
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", &bad_os);
        assert_eq!(enforce_biopolicy_visible(), Some(true));
        assert_eq!(forbid_external_cameras_visible(), Some(true));

        // Legacy IRLUME_CAMERA_REQUIRE_FIXED=1 takes precedence in
        // forbid_external_cameras_visible() over both explicit 0 and unreadable settings.conf.
        std::env::set_var("IRLUME_FORBID_EXTERNAL_CAMERAS", "0");
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");
        assert_eq!(forbid_external_cameras_visible(), Some(true));
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        assert_eq!(forbid_external_cameras_visible(), Some(true));

        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_config_readers_reject_oversized_and_non_regular_files() {
        let _g = testenv::lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-cfg-bounded-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");

        // Exactly 64 KiB is accepted.
        let prefix = "enforce_biopolicy=1\nrgb=/dev/video0\n";
        let pad_len = (64 * 1024) - prefix.len();
        let mut exact = String::from(prefix);
        exact.push('#');
        exact.extend(std::iter::repeat_n('a', pad_len - 2));
        exact.push('\n');
        assert_eq!(exact.len(), 64 * 1024);
        let settings_path = dir.join("settings.conf");
        std::fs::write(&settings_path, &exact).unwrap();
        assert_eq!(read_regular_file(&settings_path).unwrap().len(), 64 * 1024);
        assert_eq!(enforce_biopolicy_visible(), Some(true));
        assert_eq!(
            read_kvs("settings.conf", &["rgb"]),
            vec![Some("/dev/video0".to_owned())]
        );

        // 64 KiB + 1 byte is rejected with InvalidData without modifying it.
        let mut oversized = exact;
        oversized.push('\n');
        assert_eq!(oversized.len(), 64 * 1024 + 1);
        std::fs::write(&settings_path, &oversized).unwrap();
        let err =
            read_regular_file(&settings_path).expect_err("oversized config file must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(matches!(
            observe_kv("settings.conf", "enforce_biopolicy"),
            KvObservation::Unknown(ref e) if e.kind() == std::io::ErrorKind::InvalidData
        ));
        assert_eq!(enforce_biopolicy_visible(), None);
        assert_eq!(forbid_external_cameras_visible(), None);
        assert_eq!(privileged_face_consent_visible(), None);
        assert!(privileged_face_consent_required());
        assert_eq!(read_kvs("settings.conf", &["rgb"]), vec![None]);
        let write_err = write_kv("settings.conf", "rgb", "/dev/video1")
            .expect_err("write_kv must refuse oversized config");
        assert_eq!(write_err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&settings_path).unwrap().len(), 64 * 1024 + 1);

        // read_kvs must not block on a FIFO without a writer.
        let fifo_path = dir.join("cameras.conf");
        let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path in the private test dir.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_kvs("cameras.conf", &["rgb", "ir"]));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("read_kvs must not block on a FIFO");
        assert_eq!(got, vec![None, None]);

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_writers_refuse_expanding_past_max_config_file_bytes() {
        let _g = testenv::lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-cfg-bounded-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prev_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
        let prev_bio = std::env::var_os("IRLUME_ENFORCE_BIOPOLICY");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

        // Build a valid near-64-KiB config file with preserved comments.
        let prefix = "enforce_biopolicy=1\n";
        let near_limit = MAX_CONFIG_FILE_BYTES - 8;
        let pad_len = near_limit - prefix.len();
        let mut original = String::from(prefix);
        original.push('#');
        original.extend(std::iter::repeat_n('c', pad_len - 2));
        original.push('\n');
        assert_eq!(original.len(), near_limit);

        let path = dir.join(SETTINGS_CONF);
        std::fs::write(&path, &original).unwrap();
        assert_eq!(enforce_biopolicy_visible(), Some(true));

        // Expanding past MAX_CONFIG_FILE_BYTES via write_kvs must fail with
        // InvalidInput and leave the existing file intact and readable.
        let err = write_kvs(SETTINGS_CONF, &[("forbid_external_cameras", "1")])
            .expect_err("write_kvs must refuse output exceeding MAX_CONFIG_FILE_BYTES");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("exceed"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(enforce_biopolicy_visible(), Some(true));

        // Expanding past MAX_CONFIG_FILE_BYTES via publish_kv_changes must
        // also fail with InvalidInput and leave the existing file intact.
        let err = publish_kv_changes(SETTINGS_CONF, &[("forbid_external_cameras", "1")], &[])
            .expect_err("publish_kv_changes must refuse output exceeding MAX_CONFIG_FILE_BYTES");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("exceed"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(enforce_biopolicy_visible(), Some(true));

        // An update that lands at exactly MAX_CONFIG_FILE_BYTES succeeds and
        // stays readable; removing a key via remove_kvs_locked also succeeds.
        write_kvs(SETTINGS_CONF, &[("k", "12345")])
            .expect("update fitting exactly within MAX_CONFIG_FILE_BYTES succeeds");
        assert_eq!(std::fs::read(&path).unwrap().len(), MAX_CONFIG_FILE_BYTES);
        assert_eq!(read_kv(SETTINGS_CONF, "k").as_deref(), Some("12345"));
        let lock = lock_exclusive(SETTINGS_CONF).unwrap();
        remove_kvs_locked(SETTINGS_CONF, &["k"], &lock).expect("remove_kvs_locked succeeds");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        for (var, prev) in [
            ("IRLUME_CONFIG_DIR", prev_cfg),
            ("IRLUME_ENFORCE_BIOPOLICY", prev_bio),
        ] {
            match prev {
                Some(v) => std::env::set_var(var, v),
                None => std::env::remove_var(var),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sandbox config root holding exactly `settings` (or no settings.conf
    /// for `None`), for the split camera pair readers.
    fn with_split_settings(name: &str, settings: Option<&str>, check: impl FnOnce()) {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(text) = settings {
            std::fs::write(dir.join("settings.conf"), text).unwrap();
        }
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        check();
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only the exact `experimental` value opens split pairs; every other
    /// reading, malformed or unreadable ones included, stays closed.
    #[test]
    fn split_camera_pairs_opens_only_on_the_exact_experimental_value() {
        use SplitCameraPairsObservation::{Default, Experimental, Invalid, Off};
        for (settings, expected) in [
            (None, Default),
            (Some(""), Default),
            (Some("# split_camera_pairs=experimental\n"), Default),
            (Some("split_camera_pairs_note=experimental\n"), Default),
            (Some("split_camera_pairs=experimental\n"), Experimental),
            (
                Some("  split_camera_pairs = experimental  \n"),
                Experimental,
            ),
            (Some("split_camera_pairs=off\n"), Off),
            (Some("split_camera_pairs=\n"), Invalid),
            (Some("split_camera_pairs=on\n"), Invalid),
            (Some("split_camera_pairs=Experimental\n"), Invalid),
            (Some("split_camera_pairs experimental\n"), Invalid),
            (Some("split_camera_pairs: experimental\n"), Invalid),
            (
                Some("split_camera_pairs=experimental\nsplit_camera_pairs=experimental\n"),
                Invalid,
            ),
            (
                Some("split_camera_pairs=off\nsplit_camera_pairs=experimental\n"),
                Invalid,
            ),
        ] {
            with_split_settings("split-pairs", settings, || {
                let observed = observe_split_camera_pairs();
                assert_eq!(observed, expected, "{settings:?}");
                assert_eq!(observed.enabled(), expected == Experimental, "{settings:?}");
            });
        }
    }

    #[test]
    fn unreadable_settings_keep_split_camera_pairs_closed() {
        let _g = testenv::lock();
        let dir =
            std::env::temp_dir().join(format!("irlume-cfg-split-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // A directory where the file should be cannot be read as text.
        std::fs::create_dir_all(dir.join("settings.conf")).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        assert_eq!(
            observe_split_camera_pairs(),
            SplitCameraPairsObservation::Unreadable
        );
        assert!(!observe_split_camera_pairs().enabled());
        assert!(!allow_external_split_cameras());
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// External split cameras need one well-formed on spelling; anything else
    /// keeps the built-in rule, and `forbid_external_cameras` is separate.
    #[test]
    fn external_split_cameras_need_one_well_formed_on_spelling() {
        for (settings, expected) in [
            (None, false),
            (Some("forbid_external_cameras=0\n"), false),
            (Some("allow_external_split_cameras=1\n"), true),
            (Some("allow_external_split_cameras = yes\n"), true),
            (
                Some("allow_external_split_cameras=on\nforbid_external_cameras=1\n"),
                true,
            ),
            (Some("allow_external_split_cameras=0\n"), false),
            (Some("allow_external_split_cameras=maybe\n"), false),
            (Some("allow_external_split_cameras=\n"), false),
            (Some("allow_external_split_cameras 1\n"), false),
            (
                Some("allow_external_split_cameras=1\nallow_external_split_cameras=1\n"),
                false,
            ),
        ] {
            with_split_settings("split-external", settings, || {
                assert_eq!(allow_external_split_cameras(), expected, "{settings:?}");
            });
        }
    }

    #[test]
    fn read_write_round_trip_preserves_comments() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        std::fs::write(
            config_path("cameras.conf"),
            "# header\n\n  rgb = /dev/video1 \nir=/dev/video3\n",
        )
        .unwrap();
        assert_eq!(
            read_kv("cameras.conf", "rgb").as_deref(),
            Some("/dev/video1")
        );
        assert_eq!(
            read_kv("cameras.conf", "ir").as_deref(),
            Some("/dev/video3")
        );
        assert_eq!(read_kv("cameras.conf", "missing"), None);

        // Update rgb, add a new key; comments + ir must survive.
        write_kv("cameras.conf", "rgb", "/dev/video9").unwrap();
        write_kv("cameras.conf", "fps", "30").unwrap();
        let text = std::fs::read_to_string(config_path("cameras.conf")).unwrap();
        assert!(text.contains("# header"));
        assert_eq!(
            read_kv("cameras.conf", "rgb").as_deref(),
            Some("/dev/video9")
        );
        assert_eq!(
            read_kv("cameras.conf", "ir").as_deref(),
            Some("/dev/video3")
        );
        assert_eq!(read_kv("cameras.conf", "fps").as_deref(), Some("30"));
        // No duplicate rgb line.
        assert_eq!(
            text.matches("rgb=").count() + text.matches("rgb ").count(),
            1
        );

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The writer lock is held for the guard's lifetime and released on drop:
    /// a second exclusive take succeeds after the first guard is gone, and it
    /// serializes against a concurrent holder rather than failing. Two
    /// threads, not two processes; flock's cross-process behavior is the
    /// kernel's contract, and what irlume adds (guard scope, sidecar path,
    /// release on drop) is what this covers.
    #[test]
    fn lock_exclusive_serializes_and_releases_on_drop() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        let first = lock_exclusive("cameras.conf").unwrap();
        assert!(
            config_path("cameras.conf.lock").exists(),
            "the sidecar lock file must live under the config root"
        );
        // A contender on another thread must not get through while the
        // first guard lives.
        let (tx, rx) = std::sync::mpsc::channel();
        let dir2 = dir.clone();
        let contender = std::thread::spawn(move || {
            // The var is process-global and already set; the clone only
            // keeps the dir alive for the assert below.
            let _ = &dir2;
            let _second = lock_exclusive("cameras.conf").unwrap();
            tx.send(()).unwrap();
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "the second take must block while the first guard is held"
        );
        drop(first);
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("dropping the guard must release the lock");
        contender.join().unwrap();

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_lock_exclusive_returns_none_while_held_and_acquires_after_drop() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-trylock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        let first = lock_exclusive("cameras.conf").unwrap();
        assert!(
            try_lock_exclusive("cameras.conf").unwrap().is_none(),
            "non-blocking try_lock_exclusive must return Ok(None) while lock is held"
        );
        drop(first);
        assert!(
            try_lock_exclusive("cameras.conf").unwrap().is_some(),
            "non-blocking try_lock_exclusive must acquire once the holder drops the lock"
        );

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_path_defaults_to_etc_irlume_without_the_override() {
        let _g = testenv::lock();
        std::env::remove_var("IRLUME_CONFIG_DIR");
        assert_eq!(
            config_path("cameras.conf"),
            PathBuf::from("/etc/irlume/cameras.conf")
        );
    }

    #[test]
    fn read_kv_skips_malformed_lines_and_empty_values() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-lines-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        std::fs::write(
            config_path("settings.conf"),
            "# comment with = sign\nnot a kv line\nempty=\nreal=value\n",
        )
        .unwrap();
        // A line without '=' and a commented '=' are both ignored.
        assert_eq!(read_kv("settings.conf", "not a kv line"), None);
        assert_eq!(read_kv("settings.conf", "# comment with "), None);
        // `key=` (empty value) reads as absent, not Some("").
        assert_eq!(read_kv("settings.conf", "empty"), None);
        assert_eq!(read_kv("settings.conf", "real").as_deref(), Some("value"));

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_config_reads_as_absent_not_a_crash() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-eperm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        // A directory where a file is expected: a non-NotFound, non-EACCES read
        // error (EISDIR). Takes the loud-warning branch and still yields None.
        std::fs::create_dir_all(config_path("weird.conf")).unwrap();
        assert_eq!(read_kv("weird.conf", "k"), None);

        // 0600-root-style file we cannot read: the expected unprivileged EACCES
        // is the quiet branch. Only meaningful when not running as root.
        #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let p = config_path("locked.conf");
            std::fs::write(&p, "k=v\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(read_kv("locked.conf", "k"), None);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_kv_collapses_preexisting_duplicate_keys() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        // A hand-edited file can carry the same key twice; an update must
        // leave exactly one line, holding the new value, and keep other keys.
        std::fs::write(
            config_path("cameras.conf"),
            "rgb=/dev/video0\nir=/dev/video2\nrgb=/dev/video4\n",
        )
        .unwrap();
        write_kv("cameras.conf", "rgb", "/dev/video8").unwrap();
        let text = std::fs::read_to_string(config_path("cameras.conf")).unwrap();
        assert_eq!(text.matches("rgb=").count(), 1);
        assert!(text.contains("rgb=/dev/video8"));
        assert_eq!(
            read_kv("cameras.conf", "ir").as_deref(),
            Some("/dev/video2")
        );

        // The file is (re)written 0600: these can hold device choices only the
        // operator should edit.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(config_path("cameras.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_camera_pin_publishes_four_keys_and_leaves_other_lines_alone() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        // A pre-existing comment, a capture-mode key the pin writer must not
        // touch, and stale rgb/ir lines to be replaced in place.
        std::fs::write(
            config_path("cameras.conf"),
            "# operator notes\ncapture_mode=sequential\nrgb=/dev/videoOLD\nir=/dev/videoOLDIR\n",
        )
        .unwrap();

        write_camera_pin("/dev/video0", "/dev/video2", "1d6b:0002:S1", "1d6b:0003:S1").unwrap();

        let pin = read_camera_pin();
        assert_eq!(pin.rgb.as_deref(), Some("/dev/video0"));
        assert_eq!(pin.ir.as_deref(), Some("/dev/video2"));
        assert_eq!(pin.rgb_id.as_deref(), Some("1d6b:0002:S1"));
        assert_eq!(pin.ir_id.as_deref(), Some("1d6b:0003:S1"));

        let text = std::fs::read_to_string(config_path("cameras.conf")).unwrap();
        assert!(text.contains("# operator notes"), "comment preserved");
        assert_eq!(
            read_kv("cameras.conf", "capture_mode").as_deref(),
            Some("sequential"),
            "an unrelated key in the same file is not disturbed"
        );
        // Exactly one line per pin key: the stale rgb/ir were replaced, not
        // appended alongside.
        for k in ["rgb", "ir", "rgb_id", "ir_id"] {
            assert_eq!(
                text.matches(&format!("{k}=")).count(),
                1,
                "key {k} must appear once"
            );
        }
        assert!(!text.contains("/dev/videoOLD"), "old paths are gone");

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_camera_pin_with_empty_identity_clears_a_stale_one() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-pinclr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        write_camera_pin("/dev/video0", "/dev/video2", "1d6b:0002:S1", "1d6b:0003:S1").unwrap();
        // Repin to nodes with no USB descriptor: empty ids must clear, not keep,
        // the old identity, so a reader does not re-anchor to the wrong sensor.
        write_camera_pin("/dev/video4", "/dev/video6", "", "").unwrap();

        let pin = read_camera_pin();
        assert_eq!(pin.rgb.as_deref(), Some("/dev/video4"));
        assert_eq!(pin.ir.as_deref(), Some("/dev/video6"));
        assert_eq!(pin.rgb_id, None, "empty id reads back as absent");
        assert_eq!(pin.ir_id, None, "empty id reads back as absent");

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_camera_pin_of_a_missing_file_is_all_absent() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-pinabs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        assert_eq!(read_camera_pin(), CameraPin::default());

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The property that makes the pin an anti-injection binding: a reader
    /// racing a repin sees the complete old tuple or the complete new one, never
    /// a mix. `read_camera_pin` reads the whole file once, so a rename between
    /// what used to be four separate opens can no longer split the pin. The
    /// harness the issue (#374) asked for: a reader thread in a tight loop while
    /// the writer alternates between two full tuples. The `saw_a && saw_b`
    /// assertion proves the writer actually raced the reader rather than the
    /// reader finishing first and reading one static value. The two atomic
    /// fsyncs inside each publish yield the CPU, so the reader interleaves even
    /// on a single core. This test would trip on the old four-open reader.
    #[test]
    fn read_camera_pin_never_observes_a_torn_pair_under_concurrent_writes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-pinrace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        let pin_a = CameraPin {
            rgb: Some("/dev/videoA0".into()),
            ir: Some("/dev/videoA2".into()),
            rgb_id: Some("aaaa:0001:AA".into()),
            ir_id: Some("aaaa:0002:AA".into()),
        };
        let pin_b = CameraPin {
            rgb: Some("/dev/videoB0".into()),
            ir: Some("/dev/videoB2".into()),
            rgb_id: Some("bbbb:0001:BB".into()),
            ir_id: Some("bbbb:0002:BB".into()),
        };
        // Start on A so a reader that beats the writer still sees a valid tuple.
        write_camera_pin(
            "/dev/videoA0",
            "/dev/videoA2",
            "aaaa:0001:AA",
            "aaaa:0002:AA",
        )
        .unwrap();

        let done = Arc::new(AtomicBool::new(false));
        let done_r = Arc::clone(&done);
        let (a, b) = (pin_a.clone(), pin_b.clone());
        let reader = std::thread::spawn(move || {
            let (mut saw_a, mut saw_b, mut reads) = (false, false, 0u64);
            while !done_r.load(Ordering::Relaxed) {
                let p = read_camera_pin();
                reads += 1;
                if p == a {
                    saw_a = true;
                } else if p == b {
                    saw_b = true;
                } else {
                    panic!("torn camera pin observed after {reads} reads: {p:?}");
                }
            }
            (saw_a, saw_b, reads)
        });

        for i in 0..400 {
            if i % 2 == 0 {
                write_camera_pin(
                    "/dev/videoB0",
                    "/dev/videoB2",
                    "bbbb:0001:BB",
                    "bbbb:0002:BB",
                )
                .unwrap();
            } else {
                write_camera_pin(
                    "/dev/videoA0",
                    "/dev/videoA2",
                    "aaaa:0001:AA",
                    "aaaa:0002:AA",
                )
                .unwrap();
            }
        }
        done.store(true, Ordering::Relaxed);

        let (saw_a, saw_b, reads) = reader.join().expect("reader must not observe a torn pin");
        assert!(reads > 0, "the reader loop must have run");
        assert!(
            saw_a && saw_b,
            "the writer must have raced the reader (saw_a={saw_a}, saw_b={saw_b}, reads={reads})"
        );

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whether the test runs as root, which reads through mode bits.
    fn running_as_root() -> bool {
        // SAFETY: `geteuid` takes no arguments, reads only the calling process's own
        // credentials, and is specified as always succeeding, so it has no
        // preconditions for the caller to uphold.
        unsafe { libc::geteuid() == 0 }
    }

    /// The writers' line rules: what reads back as the same single line is
    /// accepted, anything a line-based reader could split or trim is refused.
    /// Lengths are bytes, not characters.
    #[test]
    fn config_line_rules_accept_one_line_and_refuse_the_rest() {
        let (key_1024, key_1025) = ("a".repeat(1024), "a".repeat(1025));
        for key in [
            "",
            " rgb",
            "rgb ",
            "#rgb",
            "a=b",
            "rgb\nir",
            "k\rx",
            "k\tx",
            "k\u{85}x",
            "k\u{2028}x",
            "k\u{2029}x",
            &key_1025,
        ] {
            assert!(!config_key_is_serializable(key), "{key:?}");
        }
        for key in [
            "rgb",
            "key with spaces",
            "a#b",
            &key_1024,
            "capture_mode.3277:0059:200901010001+3277:0059:200901010001",
            "capture_mode_origin.046d:085e:abc+046d:085e:def",
        ] {
            assert!(config_key_is_serializable(key), "{key:?}");
        }

        let (value_4096, value_4097) = ("a".repeat(4096), "a".repeat(4097));
        // Two bytes per character: 2048 fit, 2049 are 4098 bytes.
        let (wide_4096, wide_4098) = ("é".repeat(2048), "é".repeat(2049));
        for value in [
            "x\nmode=automatic",
            "\rrgb=/dev/x",
            "x\u{85}y",
            "x\u{2028}y",
            "x\u{2029}",
            " x",
            "x ",
            "a\0b",
            "a\tb",
            &value_4097,
            &wide_4098,
        ] {
            assert!(!config_value_is_serializable(value), "{value:?}");
        }
        for value in [
            "",
            "auto-switch 1786320000",
            "046d:085e:e179cb54",
            "/dev/video0",
            "/custom/camera with spaces",
            "a=b",
            "#x",
            &value_4096,
            &wide_4096,
        ] {
            assert!(config_value_is_serializable(value), "{value:?}");
        }
    }

    /// A refused key or value is refused before any I/O, names neither the
    /// key nor the value, and leaves the file as it was; a group is all or
    /// nothing.
    #[test]
    fn write_kvs_refuses_keys_and_values_that_would_not_read_back() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-lines-in-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        let path = config_path("cameras.conf");
        let seed = b"# note\nrgb=/dev/video0\n";
        std::fs::write(&path, seed).unwrap();

        let key_prefix = format!("refusing to write {}: a key must", path.display());
        for key in ["capture_mode.x\nrgb=/dev/video9+y", "#rgb", ""] {
            let error = write_kv("cameras.conf", key, "v").unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{key:?}");
            let message = error.to_string();
            assert!(message.starts_with(&key_prefix), "{message}");
            assert!(message.contains("1024 bytes"), "{message}");
            assert!(!message.contains("video9"), "{message}");
            assert_eq!(std::fs::read(&path).unwrap(), seed, "{key:?}");
        }

        let value_prefix = format!("refusing to write {}: a value must", path.display());
        let long = "a".repeat(4097);
        for value in ["x\nmode=automatic", "x\u{2028}y", &long] {
            let error = write_kv("cameras.conf", "rgb_id", value).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{value:?}");
            let message = error.to_string();
            assert!(message.starts_with(&value_prefix), "{message}");
            assert!(message.contains("4096 bytes"), "{message}");
            assert!(
                message.contains("line breaks, control characters"),
                "{message}"
            );
            assert!(!message.contains("mode=automatic"), "{message}");
            assert!(!message.contains("aaaaaaaa"), "{message}");
            assert!(!message.contains('\u{2028}'), "{message}");
            assert_eq!(std::fs::read(&path).unwrap(), seed, "{value:?}");
        }

        // Each pair's key is checked before its value, and the first failing
        // pair in `updates` order is the one reported.
        let error = write_kv("cameras.conf", "#k", "x\ny").unwrap_err();
        assert!(error.to_string().starts_with(&key_prefix), "{error}");
        let error = write_kvs("cameras.conf", &[("ir", "a\nb"), ("#k", "v")]).unwrap_err();
        assert!(error.to_string().starts_with(&value_prefix), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), seed);

        // One bad update refuses the whole group.
        let error =
            write_kvs("cameras.conf", &[("ir", "/dev/video2"), ("ir_id", "a\nb")]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), seed);
        assert!(matches!(
            observe_kv("cameras.conf", "ir"),
            KvObservation::Absent
        ));

        // Refused before the config directory is created.
        let absent = dir.join("absent");
        std::env::set_var("IRLUME_CONFIG_DIR", &absent);
        let error = write_kv("cameras.conf", "rgb_id", "x\ny").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!absent.exists());
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        // What the rules accept reads back as written; an empty value clears.
        write_kv("cameras.conf", "k", "auto-switch 1786320000").unwrap();
        assert!(matches!(
            observe_kv("cameras.conf", "k"),
            KvObservation::Value(v) if v == "auto-switch 1786320000"
        ));
        write_kv("cameras.conf", "k", "a=b").unwrap();
        assert!(matches!(
            observe_kv("cameras.conf", "k"),
            KvObservation::Value(v) if v == "a=b"
        ));
        write_kv("cameras.conf", "k", "").unwrap();
        assert!(matches!(
            observe_kv("cameras.conf", "k"),
            KvObservation::Absent
        ));

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_kvs_populates_every_matching_slot_for_duplicate_requested_keys() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-dup-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        std::fs::write(
            config_path("cameras.conf"),
            "rgb=/dev/video0\nir=/dev/video2\nrgb=/dev/video9\n",
        )
        .unwrap();

        let got = read_kvs("cameras.conf", &["rgb", "missing", "rgb", "ir", "rgb"]);
        assert_eq!(
            got,
            vec![
                Some("/dev/video0".to_string()),
                None,
                Some("/dev/video0".to_string()),
                Some("/dev/video2".to_string()),
                Some("/dev/video0".to_string()),
            ]
        );

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_kvs_and_publish_kv_changes_handle_duplicate_update_keys_deterministically() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-dup-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        let path = config_path("cameras.conf");
        let seed = b"rgb=/dev/video0\n";
        std::fs::write(&path, seed).unwrap();

        // Public batch writers refuse duplicate keys before any I/O and do not
        // echo the key text.
        let err = write_kvs("cameras.conf", &[("rgb", "/dev/a"), ("rgb", "/dev/b")]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("duplicate key"),
            "unexpected error: {err}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), seed);

        let err = publish_kv_changes("cameras.conf", &[("ir", "/dev/c"), ("ir", "/dev/d")], &[])
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), seed);

        // Setting and removing the same key in one batch is also refused.
        let err = publish_kv_changes("cameras.conf", &[("rgb", "/dev/a")], &["rgb"]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), seed);

        // Pure line rewriters also collapse duplicates deterministically
        // without emitting duplicate keys.
        let updated = apply_kv_updates(
            "rgb=/dev/old\nir=/dev/ir0\n",
            &[
                ("rgb", "/dev/first"),
                ("rgb", "/dev/second"),
                ("new", "1"),
                ("new", "2"),
            ],
        );
        assert_eq!(updated, "rgb=/dev/second\nir=/dev/ir0\nnew=2\n");

        let changed = apply_kv_changes(
            "rgb=/dev/old\nir=/dev/ir0\n",
            &[
                ("rgb", "/dev/first"),
                ("rgb", "/dev/second"),
                ("ir", "/dev/ir1"),
            ],
            &["ir"],
        );
        assert_eq!(changed, "rgb=/dev/second\n");

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn write_camera_pin_reporting_surfaces_visible_not_durable() {
        use std::os::unix::fs::PermissionsExt;
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-pin-vnd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        // Seed the file and lock sidecar while the directory is readable, then
        // strip read permission (0o300) so rename lands while directory open
        // for fsync fails with EACCES.
        write_camera_pin("/dev/video0", "/dev/video2", "old-r", "old-i").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let outcome = write_camera_pin_reporting("/dev/video4", "/dev/video6", "new-r", "new-i");
        let can_open_dir = std::fs::File::open(&dir).is_ok();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        if can_open_dir {
            // Root / CAP_DAC_OVERRIDE bypasses 0o300; Durable is expected there.
            assert!(matches!(outcome, Ok(crate::AtomicWrite::Durable)));
        } else {
            assert!(
                matches!(outcome, Ok(crate::AtomicWrite::VisibleNotDurable(_))),
                "expected VisibleNotDurable when directory sync fails after rename, got {outcome:?}"
            );
        }
        let pin = read_camera_pin();
        assert_eq!(pin.rgb.as_deref(), Some("/dev/video4"));
        assert_eq!(pin.ir.as_deref(), Some("/dev/video6"));

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// observer and the writer, instead of blocking irlumed's start or a
    /// write, and it is left in place.
    #[test]
    fn config_readers_refuse_a_fifo_without_blocking() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        let path = config_path("cameras.conf");
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let observed = observe_camera_conf().selection;
            let written = write_kv("cameras.conf", "rgb_id", "a");
            let _ = tx.send((observed, written));
        });
        let (observed, written) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("reading a FIFO must not block");
        assert!(
            matches!(
                observed,
                CameraSelectionObservation::Unreadable {
                    kind: std::io::ErrorKind::InvalidInput,
                    ref detail,
                } if detail == "not a regular file"
            ),
            "{observed:?}"
        );
        let error = written.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
        assert!(
            error.to_string().contains("refusing to rewrite it"),
            "{error}"
        );
        use std::os::unix::fs::FileTypeExt;
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_fifo());
        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that exists but cannot be read is never rebuilt from empty,
    /// which would drop its other lines; the error keeps the read's kind.
    #[test]
    fn write_kvs_refuses_to_rebuild_an_unreadable_file() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-norebuild-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        let path = config_path("cameras.conf");

        // Bytes that are not UTF-8, after lines worth keeping.
        let seed: &[u8] = b"# operator notes\ncapture_mode.046d:085e:abc+046d:085e:def=sequential\nrgb=/dev/video0\n\xff\n";
        std::fs::write(&path, seed).unwrap();
        let prefix = format!("{} exists but cannot be read (", path.display());
        for error in [
            write_kv("cameras.conf", "rgb_id", "a").unwrap_err(),
            write_camera_pin("/dev/video4", "/dev/video6", "", "").unwrap_err(),
        ] {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
            let message = error.to_string();
            assert!(message.starts_with(&prefix), "{message}");
            assert!(message.contains("refusing to rewrite it"), "{message}");
            assert_eq!(std::fs::read(&path).unwrap(), seed);
        }

        // A symbolic link to a file that does not exist is not an absent
        // file: the link stays, and nothing is written through it.
        std::fs::remove_file(&path).unwrap();
        let target = dir.join("not-mounted-yet").join("cameras.conf");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        for error in [
            write_kv("cameras.conf", "rgb_id", "a").unwrap_err(),
            write_camera_pin("/dev/video4", "/dev/video6", "", "").unwrap_err(),
        ] {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
            assert!(
                error.to_string().contains("refusing to replace the link"),
                "{error}"
            );
            assert_eq!(std::fs::read_link(&path).unwrap(), target);
            assert!(!target.exists());
        }

        // A directory in the file's place.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let error = write_kv("cameras.conf", "rgb_id", "a").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::IsADirectory, "{error}");
        // An unsafe value is refused as such, before the read.
        let error = write_kv("cameras.conf", "rgb_id", "x\ny").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
        assert!(path.is_dir());
        std::fs::remove_dir(&path).unwrap();

        // Unreadable to an unprivileged caller. This exercises the kind
        // mapping only: the daemon keeps CAP_DAC_OVERRIDE, so mode bits never
        // make the file unreadable to it, and root reads through them here.
        if !running_as_root() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, "rgb=/dev/video0\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let error = write_kv("cameras.conf", "rgb_id", "a").unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{error}"
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"rgb=/dev/video0\n");
        }

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pin writer checks its values before it takes the lock, so a
    /// refused identity creates no config directory, file or lock sidecar,
    /// and a refused repin leaves the saved pin in place.
    #[test]
    fn write_camera_pin_validates_before_taking_the_lock() {
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-pincheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        let error = write_camera_pin(
            "/dev/video0",
            "/dev/video2",
            "046d:085e:x\nmode=automatic",
            "",
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!dir.exists(), "no directory, file or lock may be created");

        write_camera_pin("/dev/video0", "/dev/video2", "046d:085e:a", "").unwrap();
        let path = config_path("cameras.conf");
        let saved = std::fs::read(&path).unwrap();
        let error = write_camera_pin(
            "/dev/video4",
            "/dev/video6",
            "",
            "046d:085e:b\u{2028}ir=/dev/x",
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        match observe_camera_conf().selection {
            CameraSelectionObservation::Pinned { pair, .. } => {
                assert_eq!(pair.rgb, "/dev/video0");
                assert_eq!(pair.rgb_id.as_deref(), Some("046d:085e:a"));
            }
            other => panic!("the saved pin must stand, got {other:?}"),
        }

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The strict `cameras.conf` grammar (ADR-0029 §4), one labeled row per
    /// case, each asserting the selection and every ignored line.
    #[test]
    fn parse_camera_conf_follows_the_grammar() {
        use CameraConfProblem::{DuplicateKey, InvalidMode, PinnedWithoutPair, UnsafeValue};
        use CameraSelectionObservation::{Automatic, Fresh, Malformed, Pinned};
        use IgnoredLineReason::{NoSeparator, UnknownKey};
        let pair = |rgb: &str, ir: &str| PinnedPair {
            rgb: rgb.into(),
            ir: ir.into(),
            rgb_id: None,
            ir_id: None,
        };
        let video = pair("/dev/video0", "/dev/video2");
        let pinned = |pair: PinnedPair| Pinned {
            pair,
            explicit: false,
        };
        let bad = |line, problem| Malformed { line, problem };
        let skip = |line, reason| IgnoredLine { line, reason };
        let over_long = format!("rgb={}\n", "a".repeat(4097));
        let rows: Vec<(&str, &str, CameraSelectionObservation, Vec<IgnoredLine>)> = vec![
            // Basic readings.
            ("empty", "", Fresh, vec![]),
            ("comments only", "# a\n\n  # b\n", Fresh, vec![]),
            (
                "legacy capture-mode lines",
                "capture_mode.a+b=sequential\ncapture_mode_origin.a+b=auto-switch 1\ncapture_mode.a=concurrent\n",
                Fresh,
                vec![],
            ),
            ("one-sided", "rgb=/dev/video0\n", Fresh, vec![]),
            ("blank pair", "rgb=\nir=\n", Fresh, vec![]),
            (
                "pair, no ids",
                "rgb=/dev/video0\nir=/dev/video2\n",
                pinned(video.clone()),
                vec![],
            ),
            (
                "pair with ids",
                "rgb=/dev/video0\nir=/dev/video2\nrgb_id=046d:085e:e179cb54\nir_id=3443:c803\n",
                pinned(PinnedPair {
                    rgb_id: Some("046d:085e:e179cb54".into()),
                    ir_id: Some("3443:c803".into()),
                    ..video.clone()
                }),
                vec![],
            ),
            (
                "blank ids",
                "rgb=/dev/video0\nir=/dev/video2\nrgb_id=\nir_id= \n",
                pinned(video.clone()),
                vec![],
            ),
            (
                "spacing and CRLF",
                "  rgb = /dev/video0 \r\nir=/dev/video2\r\n",
                pinned(video.clone()),
                vec![],
            ),
            (
                "value holding =",
                "rgb=/custom/camera=ir\nir=/dev/video2\n",
                pinned(pair("/custom/camera=ir", "/dev/video2")),
                vec![],
            ),
            ("commented pin", "# rgb=/dev/x\n", Fresh, vec![]),
            // `mode` values.
            (
                "explicit pin",
                "mode=pinned\nrgb=/dev/video0\nir=/dev/video2\n",
                Pinned {
                    pair: video.clone(),
                    explicit: true,
                },
                vec![],
            ),
            (
                "pinned, no pair",
                "mode=pinned\n",
                bad(1, PinnedWithoutPair),
                vec![],
            ),
            (
                "pinned, one side",
                "rgb=/dev/video0\nmode=pinned\n",
                bad(2, PinnedWithoutPair),
                vec![],
            ),
            (
                "automatic, no pair",
                "mode=automatic\n",
                Automatic { retained: None },
                vec![],
            ),
            (
                "automatic with pair",
                "mode=automatic\nrgb=/dev/video0\nir=/dev/video2\n",
                Automatic {
                    retained: Some(video.clone()),
                },
                vec![],
            ),
            ("unknown value", "mode=auto\n", bad(1, InvalidMode), vec![]),
            ("blank value", "mode=\n", bad(1, InvalidMode), vec![]),
            ("capitalized value", "mode=Pinned\n", bad(1, InvalidMode), vec![]),
            // Duplicates and unsafe values.
            (
                "duplicate rgb",
                "rgb=/dev/a\nrgb=/dev/b\nir=/dev/c\n",
                bad(2, DuplicateKey("rgb")),
                vec![],
            ),
            (
                "duplicate blank id",
                "rgb_id=\nrgb_id=\n",
                bad(2, DuplicateKey("rgb_id")),
                vec![],
            ),
            (
                "duplicate mode",
                "mode=pinned\nmode=pinned\n",
                bad(2, DuplicateKey("mode")),
                vec![],
            ),
            ("interior CR", "ir=/dev/a\rb\n", bad(1, UnsafeValue("ir")), vec![]),
            ("interior tab", "ir=/dev/a\tb\n", bad(1, UnsafeValue("ir")), vec![]),
            (
                "U+2028 in an id",
                "rgb_id=046d:085e:x\u{2028}y\n",
                bad(1, UnsafeValue("rgb_id")),
                vec![],
            ),
            (
                "NEL in an id",
                "rgb_id=046d:085e:x\u{85}y\n",
                bad(1, UnsafeValue("rgb_id")),
                vec![],
            ),
            ("over-long value", &over_long, bad(1, UnsafeValue("rgb")), vec![]),
            // `trim` strips these at the ends; the value as written still
            // holds a line break.
            (
                "U+2028 after a value",
                "rgb=/dev/video0\u{2028}\nir=/dev/video2\n",
                bad(1, UnsafeValue("rgb")),
                vec![],
            ),
            (
                "U+2029 before a value",
                "rgb=/dev/video0\nir=\u{2029}/dev/video2\n",
                bad(2, UnsafeValue("ir")),
                vec![],
            ),
            (
                "NEL after a mode",
                "rgb=/dev/video0\nir=/dev/video2\nmode=pinned\u{85}\n",
                bad(3, UnsafeValue("mode")),
                vec![],
            ),
            (
                "spaces and tabs around values",
                "rgb = /dev/video0\t\n\tir=\t/dev/video2 \n",
                pinned(video.clone()),
                vec![],
            ),
            // Ignored lines.
            (
                "no separator",
                "rgb /dev/video0\nir=/dev/video2\n",
                Fresh,
                vec![skip(1, NoSeparator)],
            ),
            (
                "unknown key",
                "fps=30\nrgb=/dev/video0\nir=/dev/video2\n",
                pinned(video.clone()),
                vec![skip(1, UnknownKey)],
            ),
            ("empty key", "=x\n", Fresh, vec![skip(1, UnknownKey)]),
            (
                "key case",
                "Mode=pinned\nrgb=/dev/video0\nir=/dev/video2\n",
                pinned(video.clone()),
                vec![skip(1, UnknownKey)],
            ),
            // Order when there is more than one problem.
            (
                "unsafe beats invalid mode",
                "mode=auto\u{2028}x\n",
                bad(1, UnsafeValue("mode")),
                vec![],
            ),
            (
                "duplicate beats unsafe",
                "rgb=/dev/a\nrgb=/dev/b\tc\n",
                bad(2, DuplicateKey("rgb")),
                vec![],
            ),
            (
                "first line wins",
                "notes\nmode=x\nrgb=/dev/a\nrgb=/dev/b\n",
                bad(2, InvalidMode),
                vec![skip(1, NoSeparator)],
            ),
            (
                "line problem beats PinnedWithoutPair",
                "mode=pinned\nrgb=/dev/a\nrgb=/dev/b\n",
                bad(3, DuplicateKey("rgb")),
                vec![],
            ),
            (
                "scan continues",
                "rgb=/dev/a\nrgb=/dev/b\nnotes\nfps=1\n",
                bad(2, DuplicateKey("rgb")),
                vec![skip(3, NoSeparator), skip(4, UnknownKey)],
            ),
        ];
        for (label, input, selection, ignored) in rows {
            assert_eq!(
                parse_camera_conf(input),
                CameraConfObservation {
                    selection,
                    split: SplitConfObservation::None,
                    ignored,
                },
                "{label}"
            );
        }
    }

    #[test]
    fn camera_conf_problem_and_ignored_line_texts() {
        for (problem, text) in [
            (
                CameraConfProblem::DuplicateKey("rgb"),
                "'rgb' is set on more than one line",
            ),
            (
                CameraConfProblem::UnsafeValue("ir_id"),
                "the value of 'ir_id' has a line break or control character, or is over 4096 bytes",
            ),
            (
                CameraConfProblem::InvalidMode,
                "'mode' is neither 'automatic' nor 'pinned'",
            ),
            (
                CameraConfProblem::PinnedWithoutPair,
                "'mode=pinned' needs both 'rgb' and 'ir'",
            ),
        ] {
            assert_eq!(problem.to_string(), text);
        }
        assert_eq!(IgnoredLineReason::NoSeparator.to_string(), "it has no '='");
        assert_eq!(
            IgnoredLineReason::UnknownKey.to_string(),
            "its key is not one irlume recognizes"
        );
    }

    /// Only a missing file is fresh. Every file that exists but cannot be
    /// read, a dangling symbolic link included, is its own state (ADR-0029
    /// §4), so a pinned host never reads as fresh because of a read error.
    #[test]
    fn observe_camera_conf_reads_absent_as_fresh_and_read_errors_as_unreadable() {
        use std::io::ErrorKind;
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-camobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        let path = config_path("cameras.conf");
        let unreadable = |want: ErrorKind| match observe_camera_conf() {
            CameraConfObservation {
                selection: CameraSelectionObservation::Unreadable { kind, detail },
                ignored,
                ..
            } => {
                assert_eq!(kind, want);
                assert!(!detail.is_empty());
                assert!(ignored.is_empty());
            }
            other => panic!("expected Unreadable {want:?}, got {other:?}"),
        };

        assert_eq!(
            observe_camera_conf(),
            CameraConfObservation {
                selection: CameraSelectionObservation::Fresh,
                split: SplitConfObservation::None,
                ignored: vec![],
            }
        );

        let text = "# notes\nfps=30\nrgb=/dev/video0\nir=/dev/video2\n";
        std::fs::write(&path, text).unwrap();
        assert_eq!(observe_camera_conf(), parse_camera_conf(text));
        std::fs::remove_file(&path).unwrap();

        std::fs::create_dir(&path).unwrap();
        unreadable(ErrorKind::IsADirectory);
        std::fs::remove_dir(&path).unwrap();

        std::fs::write(&path, b"rgb=/dev/video0\n\xff\n").unwrap();
        unreadable(ErrorKind::InvalidData);

        if !running_as_root() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            unreadable(ErrorKind::PermissionDenied);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::remove_file(&path).unwrap();

        // A link whose target is missing: the name exists, so not fresh.
        std::os::unix::fs::symlink(dir.join("absent-target"), &path).unwrap();
        unreadable(ErrorKind::NotFound);

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every file irlume itself writes observes as a plain pin with no
    /// ignored line, and the observation names the same pair
    /// [`read_camera_pin`] returns.
    #[test]
    fn camera_conf_observation_agrees_with_read_camera_pin_on_files_irlume_writes() {
        fn agrees(label: &str) {
            let observed = observe_camera_conf();
            assert!(observed.ignored.is_empty(), "{label}: {observed:?}");
            let CameraSelectionObservation::Pinned {
                pair,
                explicit: false,
            } = observed.selection
            else {
                panic!("{label}: {:?}", observed.selection);
            };
            let pin = read_camera_pin();
            assert_eq!(Some(pair.rgb), pin.rgb, "{label}");
            assert_eq!(Some(pair.ir), pin.ir, "{label}");
            assert_eq!(pair.rgb_id, pin.rgb_id, "{label}");
            assert_eq!(pair.ir_id, pin.ir_id, "{label}");
        }
        let _g = testenv::lock();
        let dir = std::env::temp_dir().join(format!("irlume-cfg-camagree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        let path = config_path("cameras.conf");

        write_camera_pin(
            "/dev/video0",
            "/dev/video2",
            "046d:085e:e179cb54",
            "3443:c803",
        )
        .unwrap();
        agrees("new file");

        std::fs::write(
            &path,
            "# operator notes\ncapture_mode.046d:085e:abc+046d:085e:def=sequential\ncapture_mode_origin.046d:085e:abc+046d:085e:def=auto-switch 1786320000\n",
        )
        .unwrap();
        write_camera_pin("/dev/video4", "/dev/video6", "", "").unwrap();
        agrees("pin beside legacy capture-mode lines");

        write_kv(
            "cameras.conf",
            "capture_mode.3277:0059:200901010001+3277:0059:200901010001",
            "concurrent",
        )
        .unwrap();
        agrees("legacy capture-mode writer");

        std::fs::write(&path, "rgb=/dev/a\nrgb=/dev/b\nir=/dev/c\n").unwrap();
        assert_eq!(
            observe_camera_conf().selection,
            CameraSelectionObservation::Malformed {
                line: 2,
                problem: CameraConfProblem::DuplicateKey("rgb"),
            }
        );
        write_camera_pin("/dev/video0", "/dev/video2", "", "").unwrap();
        agrees("repin collapses a duplicate");

        write_camera_pin("", "", "", "").unwrap();
        assert_eq!(
            observe_camera_conf(),
            CameraConfObservation {
                selection: CameraSelectionObservation::Fresh,
                split: SplitConfObservation::None,
                ignored: vec![],
            }
        );
        assert_eq!(read_camera_pin(), CameraPin::default());

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod split_conf_tests {
    use super::{parse_camera_conf, CameraSelectionObservation, SplitConfObservation};

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PAIR: &str = "split1;a|c|usb2|8;b|c|usb2|5";

    #[test]
    fn no_split_keys_untouched() {
        let got = parse_camera_conf("rgb=/dev/video0\nir=/dev/video2\n");
        assert_eq!(got.split, SplitConfObservation::None);
        assert!(matches!(
            got.selection,
            CameraSelectionObservation::Pinned { .. }
        ));
    }

    #[test]
    fn the_generation_pair_without_a_selection_is_valid() {
        let got = parse_camera_conf(&format!(
            "rgb=/dev/a\nir=/dev/b\nsplit_generation=3\nsplit_digest={DIGEST}\n"
        ));
        assert!(
            !matches!(got.selection, CameraSelectionObservation::Malformed { .. }),
            "selection must stay usable: {:?}",
            got.selection
        );
        assert_eq!(
            got.split,
            SplitConfObservation::Reference {
                generation: 3,
                digest: DIGEST.to_owned(),
                pair: None
            }
        );
    }

    #[test]
    fn a_selected_pair_is_carried() {
        let got = parse_camera_conf(&format!(
            "split_generation=3\nsplit_digest={DIGEST}\nsplit_pair={PAIR}\n"
        ));
        assert_eq!(
            got.split,
            SplitConfObservation::Reference {
                generation: 3,
                digest: DIGEST.to_owned(),
                pair: Some(PAIR.to_owned())
            }
        );
    }

    #[test]
    fn split_pair_alone_is_malformed() {
        let got = parse_camera_conf(&format!("split_pair={PAIR}\n"));
        assert!(matches!(
            got.selection,
            CameraSelectionObservation::Malformed { .. }
        ));
        assert_eq!(got.split, SplitConfObservation::Malformed);
    }

    #[test]
    fn half_a_generation_pair_is_malformed() {
        for text in [
            "split_generation=3\n".to_owned(),
            format!("split_digest={DIGEST}\n"),
        ] {
            let got = parse_camera_conf(&text);
            assert!(
                matches!(got.selection, CameraSelectionObservation::Malformed { .. }),
                "{text}"
            );
            assert_eq!(got.split, SplitConfObservation::Malformed);
        }
    }

    #[test]
    fn a_malformed_pair_text_is_malformed() {
        let got = parse_camera_conf(&format!(
            "split_generation=3\nsplit_digest={DIGEST}\nsplit_pair=split2;x\n"
        ));
        assert!(matches!(
            got.selection,
            CameraSelectionObservation::Malformed { .. }
        ));
        assert_eq!(
            got.split,
            SplitConfObservation::MalformedSelection {
                generation: 3,
                digest: DIGEST.into(),
            }
        );
    }

    #[test]
    fn a_bad_generation_or_digest_value_is_malformed() {
        for text in [
            format!("split_generation=0\nsplit_digest={DIGEST}\n"),
            format!("split_generation=01\nsplit_digest={DIGEST}\n"),
            "split_generation=3\nsplit_digest=sha256:xyz\n".to_string(),
            format!(
                "split_generation=3\nsplit_digest=SHA256:{}\n",
                "a".repeat(64)
            ),
        ] {
            let got = parse_camera_conf(&text);
            assert!(
                matches!(got.selection, CameraSelectionObservation::Malformed { .. }),
                "{text}"
            );
            assert_eq!(got.split, SplitConfObservation::Malformed);
        }
    }

    #[test]
    fn a_malformed_file_with_split_keys_is_never_absent() {
        let got = parse_camera_conf(&format!(
            "rgb=/dev/a\nrgb=/dev/b\nsplit_generation=3\nsplit_digest={DIGEST}\n"
        ));
        assert!(matches!(
            got.selection,
            CameraSelectionObservation::Malformed { .. }
        ));
        assert_eq!(
            got.split,
            SplitConfObservation::Malformed,
            "split keys in a malformed file must refuse, never read as Absent"
        );
    }

    #[test]
    fn an_empty_split_value_is_malformed_not_absent() {
        let got = parse_camera_conf("split_generation=\n");
        assert!(matches!(
            got.selection,
            CameraSelectionObservation::Malformed { .. }
        ));
        assert_eq!(got.split, SplitConfObservation::Malformed);
    }

    #[test]
    fn unknown_split_like_keys_stay_ignored() {
        let got = parse_camera_conf("split_generation2=3\n");
        assert_eq!(got.split, SplitConfObservation::None);
        assert_eq!(got.ignored.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_ancestor_config_dir_is_unreadable_and_refused_for_writes() {
        let _g = crate::testenv::lock();
        let base = std::env::temp_dir().join(format!(
            "irlume-cfg-dangling-ancestor-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dangling_root = base.join("config-link");
        let missing_target = base.join("unmounted-target");
        std::os::unix::fs::symlink(&missing_target, &dangling_root).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &dangling_root);

        let obs = super::observe_camera_conf();
        assert!(
            matches!(obs.selection, CameraSelectionObservation::Unreadable { .. }),
            "dangling ancestor dir must read as Unreadable, not Fresh: {obs:?}"
        );
        assert!(
            super::write_kvs_reporting(super::CAMERAS_CONF, &[("rgb", "/dev/video0")]).is_err(),
            "write_kvs_reporting must refuse dangling ancestor config dir"
        );
        assert!(
            super::publish_kv_changes_reporting(
                super::CAMERAS_CONF,
                &[("rgb", "/dev/video0")],
                &[],
            )
            .is_err(),
            "publish_kv_changes_reporting must refuse dangling ancestor config dir"
        );
        // A regular file standing in as a parent directory produces ENOTDIR on
        // symlink_metadata; `no_dangling_link_on` must fail closed (`false`).
        let blocker = base.join("not-a-dir");
        std::fs::write(&blocker, b"file").unwrap();
        assert!(
            !super::no_dangling_link_on(&blocker.join("cameras.conf")),
            "non-NotFound symlink_metadata error (ENOTDIR) must fail closed"
        );

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn live_symlink_at_settings_conf_is_not_followed_and_reports_unreadable() {
        let _g = crate::testenv::lock();
        let base =
            std::env::temp_dir().join(format!("irlume-cfg-live-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("outside-target.conf");
        std::fs::write(
            &target,
            "privileged_face_consent=0\nface_sensor_policy=ir-only-experimental\n",
        )
        .unwrap();
        let settings = base.join(super::SETTINGS_CONF);
        std::os::unix::fs::symlink(&target, &settings).unwrap();
        std::env::set_var("IRLUME_CONFIG_DIR", &base);
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");

        let read_err = super::read_regular_file(&settings)
            .expect_err("read_regular_file must not follow a live symlink");
        assert_eq!(read_err.kind(), std::io::ErrorKind::InvalidInput);

        let snap = crate::SettingsSnapshot::observe();
        assert_eq!(snap.file_state, crate::SettingsFileState::Unreadable);
        assert_eq!(
            super::observe_face_sensor_policy(),
            super::FaceSensorPolicyObservation::Unreadable
        );
        assert!(
            super::privileged_face_consent_required(),
            "live symlink at settings.conf must fail closed to consent required"
        );
        assert!(
            super::write_kv(super::SETTINGS_CONF, "rgb_blc", "0").is_err(),
            "write_kv must refuse to rewrite a live symlink"
        );
        assert_eq!(std::fs::read_link(&settings).unwrap(), target);

        std::env::remove_var("IRLUME_CONFIG_DIR");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn nixos_declarative_symlink_reads_cleanly_while_write_and_arbitrary_symlinks_refuse() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};
        let _g = crate::testenv::lock();
        let root = std::env::temp_dir().join(format!(
            "irlume-cfg-nixos-declarative-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mkdir_0755 = |p: &std::path::Path| {
            std::fs::create_dir_all(p).unwrap();
            let mut cur = p.to_path_buf();
            loop {
                std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o755)).unwrap();
                if cur == root {
                    break;
                }
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent.to_path_buf();
            }
        };
        // SAFETY: `geteuid` takes no arguments and always succeeds.
        let euid = unsafe { libc::geteuid() };

        // 1. NixOS declarative layout:
        //    /etc/irlume/settings.conf -> /etc/static/irlume/settings.conf
        //    -> /nix/store/<hash>-etc-irlume-settings.conf (inside 0o1775 /nix/store).
        let etc_irlume = root.join("etc/irlume");
        let etc_static_irlume = root.join("etc/static/irlume");
        let nix_store = root.join("nix/store");
        mkdir_0755(&etc_irlume);
        mkdir_0755(&etc_static_irlume);
        mkdir_0755(&nix_store);
        let store_file = nix_store.join("aaaa1111-etc-irlume-settings.conf");
        let body = b"face_sensor_policy=ir-only-experimental\n";
        std::fs::write(&store_file, body).unwrap();
        std::fs::set_permissions(&store_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1775)).unwrap();

        let static_link = etc_static_irlume.join(super::SETTINGS_CONF);
        symlink(&store_file, &static_link).unwrap();
        let settings = etc_irlume.join(super::SETTINGS_CONF);
        symlink(&static_link, &settings).unwrap();

        let read =
            super::read_config_file_bytes_in(&root, &settings, super::MAX_CONFIG_FILE_BYTES, euid)
                .expect("verified NixOS declarative symlink chain must read cleanly");
        assert_eq!(read, body);

        // Imperative write MUST still refuse to rewrite the declarative symlink.
        std::env::set_var("IRLUME_CONFIG_DIR", &etc_irlume);
        assert!(
            super::write_kv(super::SETTINGS_CONF, "rgb_blc", "0").is_err(),
            "write_kv must refuse to rewrite a NixOS declarative symlink"
        );
        assert_eq!(std::fs::read_link(&settings).unwrap(), static_link);
        std::env::remove_var("IRLUME_CONFIG_DIR");

        // 2. Real NixOS `/etc/static` directory symlink layout:
        //    /etc/irlume/settings.conf -> ../static/irlume/settings.conf
        //    /etc/static -> /nix/store/<hash>-etc/etc
        std::fs::remove_file(&settings).unwrap();
        std::fs::remove_dir_all(root.join("etc/static")).unwrap();
        let etc_drv = nix_store.join("bbbb2222-etc/etc/irlume");
        mkdir_0755(&etc_drv);
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1775)).unwrap();
        symlink(&store_file, etc_drv.join(super::SETTINGS_CONF)).unwrap();
        symlink(nix_store.join("bbbb2222-etc/etc"), root.join("etc/static")).unwrap();
        symlink("../static/irlume/settings.conf", &settings).unwrap();
        let read =
            super::read_config_file_bytes_in(&root, &settings, super::MAX_CONFIG_FILE_BYTES, euid)
                .expect("relative NixOS /etc/static symlink chain must read cleanly");
        assert_eq!(read, body);

        // 3. Ownership and mode enforcement failures:
        // Wrong expected UID must fail closed.
        assert_eq!(
            super::read_config_file_bytes_in(
                &root,
                &settings,
                super::MAX_CONFIG_FILE_BYTES,
                euid.wrapping_add(1),
            )
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::InvalidInput
        );
        // Non-sticky group-writable /nix/store (2775) and world-writable (1777) must fail.
        for bad_store_mode in [0o2775, 0o1777] {
            std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(bad_store_mode))
                .unwrap();
            assert_eq!(
                super::read_config_file_bytes_in(
                    &root,
                    &settings,
                    super::MAX_CONFIG_FILE_BYTES,
                    euid,
                )
                .unwrap_err()
                .kind(),
                std::io::ErrorKind::InvalidInput,
                "/nix/store mode {bad_store_mode:o} must fail closed"
            );
        }
        std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o1775)).unwrap();
        // Group-writable final regular file (0o664) must fail closed.
        std::fs::set_permissions(&store_file, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            super::read_config_file_bytes_in(&root, &settings, super::MAX_CONFIG_FILE_BYTES, euid)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        std::fs::set_permissions(&store_file, std::fs::Permissions::from_mode(0o444)).unwrap();

        // 4. R3-VM1 #5: Root-owned non-declarative target (`/etc/passwd`) and
        //    `..` traversal out of `/etc/static` MUST still fail closed even when
        //    owner UID and modes match!
        let fake_passwd = root.join("etc/passwd");
        std::fs::write(&fake_passwd, b"root:x:0:0:root:/root:/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake_passwd, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_file(&settings).unwrap();
        symlink(&fake_passwd, &settings).unwrap();
        assert_eq!(
            super::read_config_file_bytes_in(&root, &settings, super::MAX_CONFIG_FILE_BYTES, euid)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput,
            "symlink to /etc/passwd must fail closed even when owned by expected_uid"
        );
        std::fs::remove_file(root.join("etc/static")).unwrap();
        mkdir_0755(&root.join("etc/static"));
        std::fs::remove_file(&settings).unwrap();
        symlink("../static/../../etc/passwd", &settings).unwrap();
        assert_eq!(
            super::read_config_file_bytes_in(&root, &settings, super::MAX_CONFIG_FILE_BYTES, euid)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput,
            "traversal escaping /etc/static to /etc/passwd must fail closed"
        );

        let _ = std::fs::set_permissions(&store_file, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::set_permissions(&nix_store, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn phase2_photometry_rollback_valve_defaults_on_and_disables_only_on_falsy() {
        let _g = crate::testenv::lock();
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                match self.0.as_ref() {
                    Some(v) => std::env::set_var("IRLUME_PHASE2_PHOTOMETRY", v),
                    None => std::env::remove_var("IRLUME_PHASE2_PHOTOMETRY"),
                }
            }
        }
        let _restore = Restore(std::env::var_os("IRLUME_PHASE2_PHOTOMETRY"));

        std::env::remove_var("IRLUME_PHASE2_PHOTOMETRY");
        assert!(super::phase2_photometry_enabled(), "unset must default ON");

        for val in ["0", "false", "FALSE", " no ", "off", "Off"] {
            std::env::set_var("IRLUME_PHASE2_PHOTOMETRY", val);
            assert!(
                !super::phase2_photometry_enabled(),
                "falsy {val:?} must disable phase2 photometry"
            );
        }

        for val in ["", "1", "true", "yes", "on", "unknown"] {
            std::env::set_var("IRLUME_PHASE2_PHOTOMETRY", val);
            assert!(
                super::phase2_photometry_enabled(),
                "non-falsy {val:?} must keep phase2 photometry enabled"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            std::env::set_var("IRLUME_PHASE2_PHOTOMETRY", &non_utf8);
            assert!(
                super::phase2_photometry_enabled(),
                "non-UTF-8 IRLUME_PHASE2_PHOTOMETRY must fail closed to enabled"
            );
        }
    }

    #[test]
    fn phase3_pad_rollback_valve_defaults_on_and_disables_only_on_falsy() {
        let _g = crate::testenv::lock();
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                match self.0.as_ref() {
                    Some(v) => std::env::set_var("IRLUME_PHASE3_PAD", v),
                    None => std::env::remove_var("IRLUME_PHASE3_PAD"),
                }
            }
        }
        let _restore = Restore(std::env::var_os("IRLUME_PHASE3_PAD"));

        std::env::remove_var("IRLUME_PHASE3_PAD");
        assert!(super::phase3_pad_enabled(), "unset must default ON");

        for val in ["0", "false", "FALSE", " no ", "off", "Off"] {
            std::env::set_var("IRLUME_PHASE3_PAD", val);
            assert!(
                !super::phase3_pad_enabled(),
                "falsy {val:?} must disable phase3 pad"
            );
        }

        for val in ["", "1", "true", "yes", "on", "unknown"] {
            std::env::set_var("IRLUME_PHASE3_PAD", val);
            assert!(
                super::phase3_pad_enabled(),
                "non-falsy {val:?} must keep phase3 pad enabled"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            std::env::set_var("IRLUME_PHASE3_PAD", &non_utf8);
            assert!(
                super::phase3_pad_enabled(),
                "non-UTF-8 IRLUME_PHASE3_PAD must fail closed to enabled"
            );
        }
    }

    #[test]
    fn phase4_guards_rollback_valve_defaults_on_and_disables_only_on_falsy() {
        let _g = crate::testenv::lock();
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                match self.0.as_ref() {
                    Some(v) => std::env::set_var("IRLUME_PHASE4_GUARDS", v),
                    None => std::env::remove_var("IRLUME_PHASE4_GUARDS"),
                }
            }
        }
        let _restore = Restore(std::env::var_os("IRLUME_PHASE4_GUARDS"));

        std::env::remove_var("IRLUME_PHASE4_GUARDS");
        assert!(super::phase4_guards_enabled(), "unset must default ON");

        for val in ["0", "false", "FALSE", " no ", "off", "Off"] {
            std::env::set_var("IRLUME_PHASE4_GUARDS", val);
            assert!(
                !super::phase4_guards_enabled(),
                "falsy {val:?} must disable phase4 guards"
            );
        }

        for val in ["", "1", "true", "yes", "on", "unknown"] {
            std::env::set_var("IRLUME_PHASE4_GUARDS", val);
            assert!(
                super::phase4_guards_enabled(),
                "non-falsy {val:?} must keep phase4 guards enabled"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            std::env::set_var("IRLUME_PHASE4_GUARDS", &non_utf8);
            assert!(
                super::phase4_guards_enabled(),
                "non-UTF-8 IRLUME_PHASE4_GUARDS must fail safe to enabled"
            );
        }
    }

    #[test]
    fn phase4_shadow_telemetry_defaults_off_and_enables_only_on_truthy() {
        let _g = crate::testenv::lock();
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                match self.0.as_ref() {
                    Some(v) => std::env::set_var("IRLUME_PHASE4_SHADOW_TELEMETRY", v),
                    None => std::env::remove_var("IRLUME_PHASE4_SHADOW_TELEMETRY"),
                }
            }
        }
        let _restore = Restore(std::env::var_os("IRLUME_PHASE4_SHADOW_TELEMETRY"));

        std::env::remove_var("IRLUME_PHASE4_SHADOW_TELEMETRY");
        assert!(
            !super::phase4_shadow_telemetry_enabled(),
            "unset must default OFF"
        );

        for val in ["", "0", "false", "FALSE", " no ", "off", "unknown"] {
            std::env::set_var("IRLUME_PHASE4_SHADOW_TELEMETRY", val);
            assert!(
                !super::phase4_shadow_telemetry_enabled(),
                "non-truthy {val:?} must keep phase4 shadow telemetry disabled"
            );
        }

        for val in ["1", "true", "TRUE", "yes", " on "] {
            std::env::set_var("IRLUME_PHASE4_SHADOW_TELEMETRY", val);
            assert!(
                super::phase4_shadow_telemetry_enabled(),
                "truthy {val:?} must enable phase4 shadow telemetry"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            std::env::set_var("IRLUME_PHASE4_SHADOW_TELEMETRY", &non_utf8);
            assert!(
                !super::phase4_shadow_telemetry_enabled(),
                "non-UTF-8 IRLUME_PHASE4_SHADOW_TELEMETRY must fail closed to disabled"
            );
        }
    }

    #[cfg(feature = "ablation-research")]
    #[test]
    fn tier2_challenge_opt_in_valve_defaults_off_and_enables_only_on_truthy() {
        let _g = crate::testenv::lock();
        struct Restore(Option<std::ffi::OsString>);
        impl Drop for Restore {
            fn drop(&mut self) {
                match self.0.as_ref() {
                    Some(v) => std::env::set_var("IRLUME_PHASE5_TIER2", v),
                    None => std::env::remove_var("IRLUME_PHASE5_TIER2"),
                }
            }
        }
        let _restore = Restore(std::env::var_os("IRLUME_PHASE5_TIER2"));

        std::env::remove_var("IRLUME_PHASE5_TIER2");
        assert!(
            !super::tier2_challenge_enabled(),
            "unset IRLUME_PHASE5_TIER2 must default OFF"
        );

        for val in ["1", "true", "TRUE", " yes ", "on", "On"] {
            std::env::set_var("IRLUME_PHASE5_TIER2", val);
            assert!(
                super::tier2_challenge_enabled(),
                "truthy {val:?} must enable tier2 challenge opt-in"
            );
        }

        for val in ["", "   ", "0", "false", "no", "off", "unknown", "2"] {
            std::env::set_var("IRLUME_PHASE5_TIER2", val);
            assert!(
                !super::tier2_challenge_enabled(),
                "non-truthy {val:?} must keep tier2 challenge disabled"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            std::env::set_var("IRLUME_PHASE5_TIER2", &non_utf8);
            assert!(
                !super::tier2_challenge_enabled(),
                "non-UTF-8 IRLUME_PHASE5_TIER2 must fail closed to disabled"
            );
        }
    }
}

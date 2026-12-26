// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Per-user TUI display preferences (`$XDG_CONFIG_HOME/irlume/tui.toml`).
//!
//! Strictly visual UI preferences (`mode`, `checklist_dismissed`, and
//! `high_contrast`). Never read by `irlumed`, never holds security policy,
//! credentials, or biometric data, and fails open to Simple Mode defaults when
//! missing, oversized, non-regular, or malformed.

use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum file size accepted for `tui.toml` (prevents unbounded reads).
const MAX_PREFS_BYTES: u64 = 4096;
/// Safe lower bound for persisted wide master-detail split ratio percentage.
pub(super) const SPLIT_RATIO_MIN_PCT: u8 = 35;
/// Safe upper bound for persisted wide master-detail split ratio percentage.
pub(super) const SPLIT_RATIO_MAX_PCT: u8 = 70;

/// Persisted display preferences for `irlume tui`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct UiPrefs {
    /// `false` = Simple Mode (4 calm destinations), `true` = Advanced Mode (8-page cockpit).
    pub(super) advanced: bool,
    /// User dismissed the Overview Day-1 guided setup checklist.
    pub(super) checklist_dismissed: bool,
    /// Force bold/underline high-contrast rendering without hue (ADR-0030 §6).
    pub(super) high_contrast: bool,
    /// Persisted wide master-detail left pane width percentage (`35..=70`).
    pub(super) split_ratio_pct: Option<u8>,
}

/// Resolve the user's UI preference file path, or `None` when disabled or
/// running with elevated root privileges over another user's home directory
/// without an explicit `IRLUME_TUI_CONFIG` override.
pub(super) fn resolve_path() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("IRLUME_TUI_CONFIG") {
        if explicit.is_empty() {
            return None;
        }
        return Some(PathBuf::from(explicit));
    }
    let (base_dir, target) = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            let base = PathBuf::from(xdg);
            let target = base.join("irlume").join("tui.toml");
            (base, target)
        } else {
            let home = PathBuf::from(std::env::var_os("HOME")?);
            if home.as_os_str().is_empty() {
                return None;
            }
            let target = home.join(".config").join("irlume").join("tui.toml");
            (home, target)
        }
    } else {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        if home.as_os_str().is_empty() {
            return None;
        }
        let target = home.join(".config").join("irlume").join("tui.toml");
        (home, target)
    };
    if running_elevated_for_other_user(&base_dir) {
        return None;
    }
    Some(target)
}

fn running_elevated_for_other_user(base_dir: &Path) -> bool {
    // SAFETY: `libc::geteuid` is an infallible read-only syscall with no preconditions.
    let is_root = unsafe { libc::geteuid() == 0 };
    if !is_root {
        return false;
    }
    if ["SUDO_USER", "DOAS_USER", "PKEXEC_UID"]
        .iter()
        .any(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()))
    {
        return true;
    }
    // Catch `su` (without `-`) or custom privilege wrappers where euid is 0
    // while `$XDG_CONFIG_HOME` / `$HOME` belongs to a non-root account.
    if std::fs::symlink_metadata(base_dir).is_ok_and(|meta| meta.uid() != 0) {
        return true;
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() && std::fs::symlink_metadata(home).is_ok_and(|meta| meta.uid() != 0) {
            return true;
        }
    }
    false
}

/// Load preferences from `path`; missing, symlinked, non-regular, oversized,
/// unreadable, or malformed inputs fail open to `UiPrefs::default()` (Simple Mode).
pub(super) fn load(path: &Path) -> UiPrefs {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return UiPrefs::default();
    };
    let Ok(meta) = file.metadata() else {
        return UiPrefs::default();
    };
    if !meta.is_file() || meta.len() > MAX_PREFS_BYTES {
        return UiPrefs::default();
    }
    let mut raw = Vec::new();
    if file
        .take(MAX_PREFS_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
    {
        return UiPrefs::default();
    }
    if raw.len() > MAX_PREFS_BYTES as usize {
        return UiPrefs::default();
    }
    let Ok(text) = String::from_utf8(raw) else {
        return UiPrefs::default();
    };
    parse(&text)
}

/// Parse the `key = value` TOML subset used by `tui.toml`.
pub(super) fn parse(raw: &str) -> UiPrefs {
    let mut prefs = UiPrefs::default();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let Some((key, val)) = stripped.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "mode" => {
                let unquoted = val
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .unwrap_or("")
                    .trim();
                if unquoted.eq_ignore_ascii_case("advanced") {
                    prefs.advanced = true;
                } else if unquoted.eq_ignore_ascii_case("simple") {
                    prefs.advanced = false;
                }
            }
            "checklist_dismissed" => {
                if val.eq_ignore_ascii_case("true") {
                    prefs.checklist_dismissed = true;
                } else if val.eq_ignore_ascii_case("false") {
                    prefs.checklist_dismissed = false;
                }
            }
            "high_contrast" => {
                if val.eq_ignore_ascii_case("true") {
                    prefs.high_contrast = true;
                } else if val.eq_ignore_ascii_case("false") {
                    prefs.high_contrast = false;
                }
            }
            "split_ratio_pct" => {
                if let Ok(pct) = val.parse::<u8>() {
                    prefs.split_ratio_pct =
                        Some(pct.clamp(SPLIT_RATIO_MIN_PCT, SPLIT_RATIO_MAX_PCT));
                }
            }
            _ => {}
        }
    }
    prefs
}

/// Serialize `prefs` into valid TOML.
pub(super) fn format(prefs: UiPrefs) -> String {
    let mode = if prefs.advanced { "advanced" } else { "simple" };
    let mut out = format!(
        "# irlume TUI display preferences (UI only; never read by irlumed).\n\
         mode = \"{mode}\"\n\
         checklist_dismissed = {}\n\
         high_contrast = {}\n",
        prefs.checklist_dismissed, prefs.high_contrast
    );
    if let Some(pct) = prefs.split_ratio_pct {
        let clamped = pct.clamp(SPLIT_RATIO_MIN_PCT, SPLIT_RATIO_MAX_PCT);
        out.push_str(&format!("split_ratio_pct = {clamped}\n"));
    }
    out
}

/// Atomically persist `prefs` to `path` via an exclusively created (`O_CREAT |
/// O_EXCL | O_NOFOLLOW`, `0o600`) sibling temp file and rename, cleaning up
/// the temp file on any write or rename failure.
pub(super) fn save(path: &Path, prefs: UiPrefs) -> std::io::Result<()> {
    let Some(file_name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
    else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UI preferences path must name a file",
        ));
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let payload = format(prefs);
    let mut created = None;
    for _ in 0..16 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    let (tmp, mut file) = created.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate unique temp file for UI preferences",
        )
    })?;
    if let Err(err) = file.write_all(payload.as_bytes()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

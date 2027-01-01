// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Immutable and image-based Linux host probing (`rpm-ostree`, `bootc`,
//! Copr `.repo` files, and `systemd-sysext` images).
//!
//! All live subprocess probes share a caller-supplied monotonic deadline and
//! cap each helper at [`crate::commands::INSTALL_ORIGIN_HELPER_TIMEOUT`] via
//! [`irlume_common::process::output_until_with_limit`]. All parsers and
//! filesystem detectors are pure or root-parameterized for deterministic unit
//! tests.

use irlume_common::platform::{
    detect_immutable_host_in, path_is_read_only, ImmutableKind, SystemCommand,
};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Canonical Copr repository channel configured under `/etc/yum.repos.d/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoprChannel {
    /// Stable Copr repository (`archledger/irlume`).
    Stable,
    /// Nightly Copr repository (`archledger/irlume-nightly`).
    Nightly,
}

/// Enabled `archledger/irlume` Copr channels found under `/etc/yum.repos.d/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoprRepoConfig {
    /// Only the stable release Copr (`archledger/irlume`) is enabled.
    Stable,
    /// Only the nightly Copr (`archledger/irlume-nightly`) is enabled.
    Nightly,
    /// Both `archledger/irlume` and `archledger/irlume-nightly` are enabled.
    Both,
}

/// Action for `irlume uninstall` on a layered `rpm-ostree` host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OstreeUninstallPlan {
    /// Run `rpm-ostree uninstall <packages...>` against the active target
    /// deployment (the pending deployment when staged, otherwise booted).
    Uninstall(Vec<String>),
    /// A pending deployment already removed all requested `irlume*` packages;
    /// invoking `rpm-ostree uninstall` again would fail with "is not currently
    /// requested", so only a reboot is needed to complete removal.
    AlreadyStaged,
    /// Status could not determine exact requested names; fall back to
    /// `rpm-ostree uninstall irlume`.
    Fallback,
}

/// Parsed summary of `rpm-ostree status --json` (with optional `bootc status --json`
/// fallback for pure `bootc` container hosts).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OstreeStatus {
    /// Active layered `irlume*` packages on the booted deployment (all
    /// `requested-local-packages` and `requested-local-fileoverride-packages`
    /// entries plus active `requested-packages` entries). Used for
    /// install-origin classification.
    pub layered_irlume_packages: Vec<String>,
    /// Requested `irlume*` packages on the deployment `rpm-ostree uninstall`
    /// operates on (pending deployment when staged, otherwise booted).
    /// `Some(empty)` when a pending deployment already removed all `irlume*`
    /// requests; `None` when not populated (e.g. `bootc`-only fallback).
    pub target_uninstall_packages: Option<Vec<String>>,
    /// Container image reference of the booted deployment, when booted from an OCI image.
    pub container_image: Option<String>,
    /// Whether a pending/staged deployment adds, removes, or updates layered
    /// `irlume*` packages (requiring a reboot before the change takes effect).
    pub pending_reboot_for_irlume: bool,
    /// Whether a pending/staged deployment updates the booted OCI base image
    /// (relevant when `irlume` is baked into a `bootc` base image).
    pub pending_base_image_update: bool,
    /// Whether a non-booted staged/pending deployment exists ahead of the booted one.
    pub staged_deployment_present: bool,
}

impl OstreeStatus {
    /// Whether the base `irlume` package itself (as `"irlume"`,
    /// architecture-qualified `"irlume.<arch>"`, or a local RPM NEVRA
    /// `"irlume-<digit>..."`) is actively layered on the booted deployment.
    /// Subpackage-only layering (such as `irlume-bitwarden-polkit` or
    /// `irlume-kcm.x86_64` on top of an image-baked `irlume`) or an inactive
    /// repo request absent from `"packages"` returns `false`.
    pub(crate) fn has_layered_base_irlume(&self) -> bool {
        self.layered_irlume_packages
            .iter()
            .any(|pkg| is_base_irlume_pkg(pkg))
    }

    /// Return the local RPM NEVRA entry when base `irlume` was layered via
    /// `requested-local-packages` or `requested-local-fileoverride-packages`
    /// (e.g. `"irlume-0.22.0-1.fc44.x86_64"`).
    pub(crate) fn layered_local_base_irlume(&self) -> Option<&str> {
        self.layered_irlume_packages
            .iter()
            .find(|pkg| is_irlume_nevra(pkg))
            .map(String::as_str)
    }

    /// Whether a staged pending deployment requests the base `irlume` package
    /// (before the user has rebooted into it).
    pub(crate) fn has_staged_base_irlume(&self) -> bool {
        self.staged_deployment_present
            && self
                .target_uninstall_packages
                .as_deref()
                .is_some_and(|pkgs| pkgs.iter().any(|pkg| is_base_irlume_pkg(pkg)))
    }

    /// Return the local RPM NEVRA entry when base `irlume` is staged in the
    /// pending deployment via `requested-local-packages` or
    /// `requested-local-fileoverride-packages`.
    pub(crate) fn staged_local_base_irlume(&self) -> Option<&str> {
        if !self.staged_deployment_present {
            return None;
        }
        self.target_uninstall_packages
            .as_deref()?
            .iter()
            .find(|pkg| is_irlume_nevra(pkg))
            .map(String::as_str)
    }

    /// Plan `rpm-ostree uninstall` against the target deployment (pending when
    /// staged, otherwise booted), excluding `irlume-bitwarden-polkit` (which
    /// serves Bitwarden independently and must survive uninstall per audit F6)
    /// and distinguishing an already-staged full removal from an unknown
    /// fallback so uninstall never passes obsolete booted NEVRAs or aborts
    /// with "is not currently requested".
    pub(crate) fn uninstall_plan(&self) -> OstreeUninstallPlan {
        match self.target_uninstall_packages.as_deref() {
            Some(pkgs) => {
                let removable: Vec<String> = pkgs
                    .iter()
                    .filter(|pkg| !is_bitwarden_polkit_pkg(pkg))
                    .cloned()
                    .collect();
                if !removable.is_empty() {
                    OstreeUninstallPlan::Uninstall(removable)
                } else if self.staged_deployment_present {
                    OstreeUninstallPlan::AlreadyStaged
                } else {
                    let booted: Vec<String> = self
                        .layered_irlume_packages
                        .iter()
                        .filter(|pkg| !is_bitwarden_polkit_pkg(pkg))
                        .cloned()
                        .collect();
                    if booted.is_empty() {
                        OstreeUninstallPlan::Fallback
                    } else {
                        OstreeUninstallPlan::Uninstall(booted)
                    }
                }
            }
            None => {
                let booted: Vec<String> = self
                    .layered_irlume_packages
                    .iter()
                    .filter(|pkg| !is_bitwarden_polkit_pkg(pkg))
                    .cloned()
                    .collect();
                if booted.is_empty() {
                    OstreeUninstallPlan::Fallback
                } else {
                    OstreeUninstallPlan::Uninstall(booted)
                }
            }
        }
    }
}

fn is_valid_rpm_arch(arch: &str) -> bool {
    !arch.is_empty()
        && arch.as_bytes()[0].is_ascii_alphabetic()
        && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_irlume_arch_qualified(pkg: &str) -> bool {
    pkg.strip_prefix("irlume.").is_some_and(is_valid_rpm_arch)
}

fn is_irlume_nevra(pkg: &str) -> bool {
    pkg.strip_prefix("irlume-")
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

fn is_base_irlume_pkg(pkg: &str) -> bool {
    pkg == "irlume" || is_irlume_arch_qualified(pkg) || is_irlume_nevra(pkg)
}

/// Whether `pkg` names the `irlume-bitwarden-polkit` policy package (plain
/// name, arch-qualified `irlume-bitwarden-polkit.<arch>`, or local RPM NEVRA
/// `irlume-bitwarden-polkit-<digit>...`). Per uninstall audit F6, this package
/// serves Bitwarden independently of irlume and must survive `irlume uninstall`.
pub(crate) fn is_bitwarden_polkit_pkg(pkg: &str) -> bool {
    pkg == "irlume-bitwarden-polkit"
        || pkg
            .strip_prefix("irlume-bitwarden-polkit.")
            .is_some_and(is_valid_rpm_arch)
        || pkg
            .strip_prefix("irlume-bitwarden-polkit-")
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// Outcome of scanning `/etc/yum.repos.d` for removable single-section Copr `.repo` files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CoprRepoScan {
    /// Regular, non-symlink `.repo` files containing exclusively one section
    /// belonging to the requested Copr channel (safe to unlink).
    pub removable: Vec<PathBuf>,
    /// Files referencing the requested Copr channel that cannot be safely
    /// deleted automatically (multi-section files or symlinks).
    pub unsafe_to_remove: Vec<PathBuf>,
}

/// Maximum size of a `.repo` file inspected under `/etc/yum.repos.d`.
const MAX_REPO_FILE_BYTES: u64 = 64 * 1024;

/// Detect the running host's immutable distribution class using the CLI's
/// `os-release` reader (which honors `IRLUME_OS_RELEASE` in tests and falls
/// back from `/etc/os-release` to `/usr/lib/os-release`).
pub(crate) fn host_immutable_kind() -> Option<ImmutableKind> {
    let os = crate::os_release::read_host().unwrap_or_default();
    detect_immutable_host_in(Path::new("/"), &os, path_is_read_only(Path::new("/usr")))
}

/// Whether a package name, architecture-qualified base name (`irlume.<arch>`),
/// or local RPM NEVRA string belongs to `irlume` and is safe to pass as a
/// non-flag argument to `rpm-ostree uninstall`.
pub(crate) fn is_safe_irlume_pkg_token(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.starts_with('-')
        && (raw == "irlume"
            || is_irlume_arch_qualified(raw)
            || raw
                .strip_prefix("irlume-")
                .is_some_and(|rest| !rest.is_empty() && rest.as_bytes()[0].is_ascii_alphanumeric()))
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'^' | b'~' | b':')
        })
}

fn json_string_array<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Vec<&'a str> {
    obj.get(key)
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn json_nonempty_str<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn requested_pkg_matches_active(requested: &str, active_packages: &[&str]) -> bool {
    let base_name = requested
        .rsplit_once('.')
        .filter(|(_, arch)| is_valid_rpm_arch(arch))
        .map_or(requested, |(name, _)| name);
    active_packages
        .iter()
        .any(|&pkg| pkg == requested || pkg == base_name)
}

/// Local RPM request arrays in `rpm-ostree status --json` (both regular
/// `rpm-ostree install ./foo.rpm` and `--force-replacefiles` local installs).
const OSTREE_LOCAL_REQUEST_KEYS: [&str; 2] = [
    "requested-local-packages",
    "requested-local-fileoverride-packages",
];

/// All requested `irlume*` entries from `requested-packages`,
/// `requested-local-packages`, and `requested-local-fileoverride-packages` on
/// a deployment (including inactive requests), used for `rpm-ostree uninstall`
/// and pending-change comparison.
fn deployment_requested_irlume(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["requested-packages"]
        .into_iter()
        .chain(OSTREE_LOCAL_REQUEST_KEYS)
    {
        for pkg in json_string_array(obj, key) {
            if is_safe_irlume_pkg_token(pkg) && !out.iter().any(|existing| existing == pkg) {
                out.push(pkg.to_owned());
            }
        }
    }
    out
}

/// Active layered `irlume*` packages on a deployment for origin classification:
/// - `requested-local-packages` and `requested-local-fileoverride-packages`
///   entries are always treated as active because `rpm-ostree` leaves
///   `"packages": []` on local-RPM layered deployments.
/// - `requested-packages` entries are filtered against `"packages"` when
///   `"packages"` is explicitly present as an array, so an inactive request
///   whose package is already baked into a `bootc` base image does not
///   misclassify the host as layered.
fn deployment_active_layered_irlume(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    let mut out = Vec::new();
    let active_packages: Option<Vec<&str>> = obj
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        });
    for pkg in json_string_array(obj, "requested-packages") {
        if !is_safe_irlume_pkg_token(pkg) || out.iter().any(|existing| existing == pkg) {
            continue;
        }
        let is_active = active_packages
            .as_deref()
            .is_none_or(|pkgs| requested_pkg_matches_active(pkg, pkgs));
        if is_active {
            out.push(pkg.to_owned());
        }
    }
    for key in OSTREE_LOCAL_REQUEST_KEYS {
        for pkg in json_string_array(obj, key) {
            if is_safe_irlume_pkg_token(pkg) && !out.iter().any(|existing| existing == pkg) {
                out.push(pkg.to_owned());
            }
        }
    }
    out
}

fn deployment_all_irlume_entries(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut out = deployment_requested_irlume(obj);
    for pkg in json_string_array(obj, "packages") {
        if is_safe_irlume_pkg_token(pkg) && !out.iter().any(|existing| existing == pkg) {
            out.push(pkg.to_owned());
        }
    }
    out.sort();
    out
}

fn deployment_container_image(obj: &serde_json::Map<String, serde_json::Value>) -> Option<&str> {
    json_nonempty_str(obj, "container-image-reference").or_else(|| {
        json_nonempty_str(obj, "origin").filter(|origin| {
            origin.starts_with("ostree-image-") || origin.starts_with("ostree-unverified-")
        })
    })
}

/// Parse `rpm-ostree status --json` output into [`OstreeStatus`].
///
/// Fails closed with `Err` on malformed JSON, a missing `deployments` array,
/// or the absence of a booted deployment.
pub(crate) fn parse_rpm_ostree_status_json(json: &str) -> Result<OstreeStatus, String> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid rpm-ostree status JSON: {e}"))?;
    let deployments = root
        .get("deployments")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "rpm-ostree status JSON missing deployments array".to_owned())?;

    let mut booted_idx: Option<usize> = None;
    for (idx, dep) in deployments.iter().enumerate() {
        if dep
            .as_object()
            .and_then(|o| o.get("booted"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            booted_idx = Some(idx);
            break;
        }
    }
    let booted_idx =
        booted_idx.ok_or_else(|| "rpm-ostree status JSON has no booted deployment".to_owned())?;
    let booted = deployments[booted_idx]
        .as_object()
        .ok_or_else(|| "booted deployment is not a JSON object".to_owned())?;

    // A pending/staged deployment sits ahead of the booted deployment
    // (`booted_idx > 0`, i.e. `deployments[0]` is not booted), or is explicitly
    // marked `"staged": true` while not booted. Older rollback deployments sit
    // after `booted_idx` with `staged != true` and must never trigger a pending
    // reboot warning.
    let pending = if booted_idx > 0 {
        deployments.first().and_then(serde_json::Value::as_object)
    } else {
        deployments.iter().find_map(|dep| {
            let obj = dep.as_object()?;
            let is_booted = obj
                .get("booted")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let is_staged = obj
                .get("staged")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            (!is_booted && is_staged).then_some(obj)
        })
    };

    let layered_irlume_packages = deployment_active_layered_irlume(booted);
    // Chained `rpm-ostree uninstall` operations target the pending deployment
    // when one is staged, otherwise the booted deployment. Never union booted
    // and pending requests, or obsolete booted NEVRAs / already-removed
    // subpackages abort `rpm-ostree uninstall` with "is not currently requested".
    // Exclude `irlume-bitwarden-polkit` so Bitwarden's polkit action survives
    // uninstall (audit F6, matching `dnf remove irlume`).
    let target_uninstall_packages = Some(
        match pending {
            Some(pending_obj) => deployment_requested_irlume(pending_obj),
            None => deployment_requested_irlume(booted),
        }
        .into_iter()
        .filter(|pkg| !is_bitwarden_polkit_pkg(pkg))
        .collect(),
    );
    let container_image = deployment_container_image(booted).map(str::to_owned);
    let staged_deployment_present = pending.is_some();

    let (pending_reboot_for_irlume, pending_base_image_update) = if let Some(pending_obj) = pending
    {
        let booted_entries = deployment_all_irlume_entries(booted);
        let pending_entries = deployment_all_irlume_entries(pending_obj);
        // Only attribute a pending reboot to irlume when the staged deployment
        // adds, removes, or changes a recorded irlume entry (such as a local
        // RPM NEVRA). `rpm-ostree status --json` does not include per-package
        // NEVRAs for repo-layered packages, so a differing whole-deployment
        // `checksum` alone cannot distinguish an irlume upgrade from an
        // unrelated OS or package update.
        let irlume_changed = booted_entries != pending_entries;
        let base_image_changed = if container_image.is_some() {
            let pending_img = deployment_container_image(pending_obj);
            let img_changed = pending_img.is_some() && pending_img != container_image.as_deref();
            let booted_base = json_nonempty_str(booted, "base-checksum")
                .or_else(|| json_nonempty_str(booted, "checksum"));
            let pending_base = json_nonempty_str(pending_obj, "base-checksum")
                .or_else(|| json_nonempty_str(pending_obj, "checksum"));
            let base_changed = match (booted_base, pending_base) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            img_changed || base_changed
        } else {
            false
        };
        (irlume_changed, base_image_changed)
    } else {
        (false, false)
    };

    Ok(OstreeStatus {
        layered_irlume_packages,
        target_uninstall_packages,
        container_image,
        pending_reboot_for_irlume,
        pending_base_image_update,
        staged_deployment_present,
    })
}

/// Parsed summary of `bootc status --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BootcStatus {
    /// Booted OCI container image reference, if `bootc` reports one.
    pub booted_image: Option<String>,
    /// Whether `status.staged` is non-null.
    pub staged_present: bool,
    /// Whether `status.booted.incompatible` is `true` (e.g. `rpm-ostree`
    /// package layering is active, so `bootc` does not manage the booted
    /// deployment and cannot distinguish layered vs baked packages).
    pub booted_incompatible: bool,
}

/// Parse `bootc status --json` output into [`BootcStatus`].
///
/// Fails closed with `Err` on malformed JSON or missing `status` object.
pub(crate) fn parse_bootc_status_json(json: &str) -> Result<BootcStatus, String> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid bootc status JSON: {e}"))?;
    let status = root
        .get("status")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "bootc status JSON missing status object".to_owned())?;

    let booted = status.get("booted").and_then(serde_json::Value::as_object);
    let booted_incompatible = booted
        .and_then(|b| b.get("incompatible"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let booted_image = booted
        .and_then(|b| b.get("image"))
        .and_then(serde_json::Value::as_object)
        .and_then(|img| img.get("image"))
        .and_then(|inner| match inner {
            serde_json::Value::String(s) => Some(s.as_str()),
            serde_json::Value::Object(map) => map.get("image").and_then(serde_json::Value::as_str),
            _ => None,
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let staged_present = status.get("staged").is_some_and(|value| !value.is_null());

    Ok(BootcStatus {
        booted_image,
        staged_present,
        booted_incompatible,
    })
}

#[derive(Debug)]
struct RepoSection {
    id: String,
    enabled: bool,
    baseurls: Vec<String>,
    continuation_lines: Vec<String>,
    has_other_source: bool,
}

fn repo_bool_is_false(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn parse_repo_sections(content: &str) -> Vec<RepoSection> {
    let mut sections: Vec<RepoSection> = Vec::new();
    let mut current: Option<RepoSection> = None;

    for raw_line in content.lines() {
        let is_continuation = raw_line.starts_with([' ', '\t']);
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if !is_continuation {
            if let Some(after_open) = line.strip_prefix('[') {
                if let Some(prev) = current.take() {
                    sections.push(prev);
                }
                let id = after_open
                    .strip_suffix(']')
                    .unwrap_or(after_open)
                    .trim()
                    .to_owned();
                // Always start a new section, even for empty `[]` or unclosed `[`
                // headers, so malformed trailing sections raise `sections.len() > 1`
                // and fail closed on auto-removal.
                current = Some(RepoSection {
                    id,
                    enabled: true,
                    baseurls: Vec::new(),
                    continuation_lines: Vec::new(),
                    has_other_source: false,
                });
                continue;
            }
        }
        let Some(sec) = current.as_mut() else {
            continue;
        };
        if is_continuation {
            // In dnf/yum `.repo` INI syntax, a non-comment line with leading
            // horizontal whitespace continues the preceding option even when
            // the continuation value contains `=` (e.g. a URL query parameter
            // such as `?mirror=backup`). Mark as carrying another source so
            // auto-removal and pure-Copr detection fail closed.
            sec.has_other_source = true;
            sec.continuation_lines.push(line.to_owned());
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            // Non-comment continuation line (such as a second URL under
            // `baseurl=`) or unparsed directive inside a section: mark as
            // carrying another source so auto-removal refuses.
            sec.has_other_source = true;
            sec.continuation_lines.push(line.to_owned());
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        match key.as_str() {
            "enabled" => sec.enabled = !repo_bool_is_false(val),
            "baseurl" => {
                if !sec.baseurls.is_empty()
                    || val.chars().any(|c| c.is_ascii_whitespace() || c == ',')
                {
                    sec.has_other_source = true;
                }
                sec.baseurls.push(val.to_owned());
            }
            "mirrorlist" | "metalink" | "include" => sec.has_other_source = true,
            _ => {}
        }
    }
    if let Some(last) = current {
        sections.push(last);
    }
    sections
}

fn copr_channel_from_url(url: &str) -> Option<CoprChannel> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_ascii_whitespace() || matches!(c, ',' | '?' | '#'))
    {
        return None;
    }
    let rest = trimmed
        .strip_prefix("https://download.copr.fedorainfracloud.org/results/")
        .or_else(|| trimmed.strip_prefix("https://copr-be.cloud.fedoraproject.org/results/"))?;
    let mut parts = rest.split('/');
    let owner = parts.next()?;
    let project = parts.next()?;
    if owner != "archledger" {
        return None;
    }
    match project {
        "irlume" => Some(CoprChannel::Stable),
        "irlume-nightly" => Some(CoprChannel::Nightly),
        _ => None,
    }
}

fn copr_channel_from_section_id(id: &str) -> Option<CoprChannel> {
    match id {
        "copr:copr.fedorainfracloud.org:archledger:irlume" => Some(CoprChannel::Stable),
        "copr:copr.fedorainfracloud.org:archledger:irlume-nightly" => Some(CoprChannel::Nightly),
        _ => None,
    }
}

fn classify_repo_section(sec: &RepoSection) -> Option<CoprChannel> {
    if sec.has_other_source {
        return None;
    }
    if let Some(url) = sec.baseurls.first().map(String::as_str) {
        if sec.baseurls.len() > 1 {
            return None;
        }
        let from_url = copr_channel_from_url(url)?;
        if let Some(from_id) = copr_channel_from_section_id(&sec.id) {
            if from_id != from_url {
                return None;
            }
        }
        return Some(from_url);
    }
    copr_channel_from_section_id(&sec.id)
}

/// Whether `sec` references `channel` even when mixed with another repository
/// source (inline multi-URL `baseurl`, continuation line, duplicate `baseurl=`,
/// `mirrorlist=`, `metalink=`, or `include=`), so safe-removal scans flag the
/// file as `unsafe_to_remove` without deleting it.
fn section_mentions_channel(sec: &RepoSection, channel: CoprChannel) -> bool {
    if classify_repo_section(sec) == Some(channel) {
        return true;
    }
    if let Some(from_id) = copr_channel_from_section_id(&sec.id) {
        if from_id != channel {
            return false;
        }
    }
    if !sec.baseurls.is_empty() || !sec.continuation_lines.is_empty() {
        sec.baseurls
            .iter()
            .chain(sec.continuation_lines.iter())
            .flat_map(|field| field.split(|c: char| c.is_ascii_whitespace() || c == ','))
            .any(|tok| copr_channel_from_url(tok) == Some(channel))
    } else {
        copr_channel_from_section_id(&sec.id) == Some(channel)
    }
}

fn read_repo_file_bounded(path: &Path, nofollow: bool) -> Option<String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut flags = libc::O_NONBLOCK | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_REPO_FILE_BYTES {
        return None;
    }
    let mut buf = String::new();
    file.take(MAX_REPO_FILE_BYTES + 1)
        .read_to_string(&mut buf)
        .ok()?;
    (buf.len() as u64 <= MAX_REPO_FILE_BYTES).then_some(buf)
}

fn read_regular_repo_file_nofollow(path: &Path) -> Option<String> {
    read_repo_file_bounded(path, true)
}

fn sorted_repo_entries(yum_repos_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(yum_repos_dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| !name.starts_with('.') && name.ends_with(".repo"))
        })
        .collect();
    paths.sort();
    paths
}

/// Detect which `archledger/irlume` Copr repositories are enabled under
/// `yum_repos_dir` (normally `/etc/yum.repos.d`), preserving ambiguity as
/// [`CoprRepoConfig::Both`] when both stable and nightly channels are enabled.
///
/// Disabled sections (`enabled=0`), mixed/multi-source sections, and spoofed
/// URLs are ignored.
pub(crate) fn detect_copr_repo_in(yum_repos_dir: &Path) -> Option<CoprRepoConfig> {
    let mut found_stable = false;
    let mut found_nightly = false;
    for path in sorted_repo_entries(yum_repos_dir) {
        let Some(text) = read_repo_file_bounded(&path, false) else {
            continue;
        };
        for sec in parse_repo_sections(&text) {
            if !sec.enabled || sec.has_other_source {
                continue;
            }
            match classify_repo_section(&sec) {
                Some(CoprChannel::Stable) => found_stable = true,
                Some(CoprChannel::Nightly) => found_nightly = true,
                None => {}
            }
        }
    }
    match (found_stable, found_nightly) {
        (true, true) => Some(CoprRepoConfig::Both),
        (true, false) => Some(CoprRepoConfig::Stable),
        (false, true) => Some(CoprRepoConfig::Nightly),
        (false, false) => None,
    }
}

fn is_clean_release_version(version: &str) -> bool {
    let mut count = 0usize;
    for seg in version.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn is_nightly_caret_version(version: &str) -> bool {
    version.split_once('^').is_some_and(|(base, snap)| {
        is_clean_release_version(base)
            && !snap.is_empty()
            && snap.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
    })
}

fn is_git_rev_part(part: &str) -> bool {
    part.strip_prefix("git")
        .or_else(|| part.strip_prefix('g'))
        .is_some_and(|hex| hex.len() >= 4 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_packit_main_nightly_release(release: &str) -> bool {
    let parts: Vec<&str> = release.split('.').collect();
    if parts.len() < 3 || parts[0].is_empty() || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    parts.iter().enumerate().skip(1).any(|(idx, &part)| {
        if part != "main" {
            return false;
        }
        let has_timestamp_before = idx >= 2
            && parts[idx - 1].len() >= 8
            && parts[idx - 1].bytes().all(|b| b.is_ascii_digit());
        let has_git_desc_after = (idx + 2 < parts.len()
            && !parts[idx + 1].is_empty()
            && parts[idx + 1].bytes().all(|b| b.is_ascii_digit())
            && is_git_rev_part(parts[idx + 2]))
            || (idx + 1 < parts.len() && is_git_rev_part(parts[idx + 1]));
        has_timestamp_before || has_git_desc_after
    })
}

fn is_rpm_dist_tag(part: &str) -> bool {
    part.strip_prefix("fc")
        .or_else(|| part.strip_prefix("eln"))
        .or_else(|| part.strip_prefix("el"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn is_stable_copr_release(release: &str) -> bool {
    let parts: Vec<&str> = release.split('.').collect();
    if parts.is_empty() || parts[0].is_empty() || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match parts.as_slice() {
        [_] => true,
        [_, dist] => is_rpm_dist_tag(dist),
        [_, dist, rebuild] => {
            is_rpm_dist_tag(dist)
                && !rebuild.is_empty()
                && rebuild.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

/// Disambiguate whether an installed `irlume` RPM NEVRA (from `rpm -q irlume`)
/// belongs to the Packit nightly Copr (`archledger/irlume-nightly`, ADR-0037)
/// or the stable release Copr (`archledger/irlume`), returning `None` when the
/// metadata is unavailable, malformed, or ambiguous (such as custom or PR RPMs).
pub(crate) fn classify_rpm_nevra_channel(nevra: &str) -> Option<CoprChannel> {
    let mut lines = nevra.lines().map(str::trim).filter(|l| !l.is_empty());
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let rest = line.strip_prefix("irlume-")?;
    let (raw_version, rel_arch) = rest.split_once('-')?;
    if rel_arch.contains('-') {
        return None;
    }
    let (release, arch) = rel_arch.rsplit_once('.')?;
    if !is_valid_rpm_arch(arch) {
        return None;
    }
    let version = match raw_version.split_once(':') {
        Some((epoch, after)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            after
        }
        _ => raw_version,
    };
    if is_nightly_caret_version(version)
        || (is_clean_release_version(version) && is_packit_main_nightly_release(release))
    {
        return Some(CoprChannel::Nightly);
    }
    if is_clean_release_version(version) && is_stable_copr_release(release) {
        return Some(CoprChannel::Stable);
    }
    None
}

/// Scan `yum_repos_dir` for `.repo` files matching `channel`, strictly
/// separating safe single-section non-symlink files from multi-section or
/// symlinked files that must never be auto-deleted.
pub(crate) fn scan_removable_copr_repo_files_in(
    yum_repos_dir: &Path,
    channel: CoprChannel,
) -> CoprRepoScan {
    let mut scan = CoprRepoScan::default();
    for path in sorted_repo_entries(yum_repos_dir) {
        let Ok(sym_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() {
            // Check whether the symlink points at a file mentioning our channel
            // so uninstall can warn the operator without deleting the link.
            if let Some(text) = read_repo_file_bounded(&path, false) {
                if parse_repo_sections(&text)
                    .iter()
                    .any(|sec| section_mentions_channel(sec, channel))
                {
                    scan.unsafe_to_remove.push(path);
                }
            }
            continue;
        }
        if !sym_meta.file_type().is_file() {
            continue;
        }
        let Some(text) = read_regular_repo_file_nofollow(&path) else {
            continue;
        };
        let sections = parse_repo_sections(&text);
        let mentions_channel = sections
            .iter()
            .any(|sec| section_mentions_channel(sec, channel));
        if !mentions_channel {
            continue;
        }
        if sections.len() == 1
            && !sections[0].has_other_source
            && classify_repo_section(&sections[0]) == Some(channel)
        {
            scan.removable.push(path);
        } else {
            scan.unsafe_to_remove.push(path);
        }
    }
    scan
}

/// Return only the regular, non-symlink, single-section `.repo` files for
/// `channel` under `yum_repos_dir` that are safe for automatic removal.
#[cfg(test)]
pub(crate) fn removable_copr_repo_files_in(
    yum_repos_dir: &Path,
    channel: CoprChannel,
) -> Vec<PathBuf> {
    scan_removable_copr_repo_files_in(yum_repos_dir, channel).removable
}

fn renameat2_noreplace_in_dir(
    dirfd: libc::c_int,
    from: &std::ffi::CStr,
    to: &std::ffi::CStr,
) -> std::io::Result<()> {
    loop {
        // SAFETY: `dirfd` is a valid open directory descriptor owned by caller,
        // and `from`/`to` are valid NUL-terminated basenames in that directory.
        let rc = unsafe {
            libc::renameat2(
                dirfd,
                from.as_ptr(),
                dirfd,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn unlinkat_in_dir(dirfd: libc::c_int, name: &std::ffi::CStr) -> std::io::Result<()> {
    loop {
        // SAFETY: `dirfd` is a valid open directory descriptor owned by caller,
        // and `name` is a valid NUL-terminated basename in that directory.
        let rc = unsafe { libc::unlinkat(dirfd, name.as_ptr(), 0) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn quarantine_repo_entry_in_dir(
    dirfd: libc::c_int,
    c_name: &std::ffi::CStr,
) -> std::io::Result<std::ffi::CString> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();

    for _ in 0..16 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".irlume-copr-remove-{pid}-{seq}.tmp");
        let c_tmp = std::ffi::CString::new(tmp_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let moved = match renameat2_noreplace_in_dir(dirfd, c_name, &c_tmp) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                // Filesystem without RENAME_NOREPLACE: verify our hidden temp
                // name does not exist yet via `fstatat(AT_SYMLINK_NOFOLLOW)`,
                // then perform `renameat` inside the pinned directory fd.
                // SAFETY: `libc::stat` is a plain C struct; all-zero bytes are valid.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let stat_res = loop {
                    // SAFETY: `dirfd` is an open directory fd, `c_tmp` is a valid
                    // NUL-terminated basename, and `st` is valid writable memory.
                    let stat_rc = unsafe {
                        libc::fstatat(dirfd, c_tmp.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                    };
                    if stat_rc == 0 {
                        break Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
                    }
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == std::io::ErrorKind::NotFound {
                        break Ok(());
                    }
                    break Err(err);
                };
                match stat_res {
                    Ok(()) => loop {
                        // SAFETY: `dirfd` is an open directory fd and both
                        // pointers are valid NUL-terminated basenames.
                        let rc = unsafe {
                            libc::renameat(dirfd, c_name.as_ptr(), dirfd, c_tmp.as_ptr())
                        };
                        if rc == 0 {
                            break Ok(());
                        }
                        let err = std::io::Error::last_os_error();
                        if err.kind() != std::io::ErrorKind::Interrupted {
                            break Err(err);
                        }
                    },
                    Err(err) => Err(err),
                }
            }
            other => other,
        };
        match moved {
            Ok(()) => return Ok(c_tmp),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate unique quarantine filename for Copr repo removal",
    ))
}

fn restore_quarantined_repo_entry_in_dir(
    dirfd: libc::c_int,
    c_tmp: &std::ffi::CStr,
    c_name: &std::ffi::CStr,
) -> std::io::Result<()> {
    match renameat2_noreplace_in_dir(dirfd, c_tmp, c_name) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
            // Without `RENAME_NOREPLACE`, `linkat` atomically refuses with
            // `EEXIST` if a newer writer already occupied `c_name`.
            loop {
                // SAFETY: `dirfd` is an open directory fd and both pointers are
                // valid NUL-terminated basenames in that directory.
                let rc = unsafe { libc::linkat(dirfd, c_tmp.as_ptr(), dirfd, c_name.as_ptr(), 0) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
            unlinkat_in_dir(dirfd, c_tmp)
        }
        other => other,
    }
}

/// Safely remove verified single-section, non-symlink Copr `.repo` files for
/// `channel` under `yum_repos_dir` without a validation-to-unlink TOCTOU window:
/// each pre-verified candidate is atomically quarantined to a hidden non-`.repo`
/// sibling name (`renameat2(..., RENAME_NOREPLACE)`), re-opened (`O_NOFOLLOW |
/// O_NONBLOCK`) and re-validated under the private name, then either unlinked
/// or atomically restored with `RENAME_NOREPLACE` if its contents changed.
pub(crate) fn remove_copr_repo_files_in(
    yum_repos_dir: &Path,
    channel: CoprChannel,
) -> Result<Vec<PathBuf>, String> {
    remove_copr_repo_files_in_with_hook(yum_repos_dir, channel, |_| {})
}

fn remove_copr_repo_files_in_with_hook(
    yum_repos_dir: &Path,
    channel: CoprChannel,
    mut before_quarantine: impl FnMut(&Path),
) -> Result<Vec<PathBuf>, String> {
    use std::ffi::CString;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let scan = scan_removable_copr_repo_files_in(yum_repos_dir, channel);
    let mut removed = Vec::new();
    let mut errors = Vec::new();

    if !scan.removable.is_empty() {
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(yum_repos_dir)
            .map_err(|e| format!("could not open {}: {e}", yum_repos_dir.display()))?;
        let dirfd = dir_file.as_raw_fd();

        for path in &scan.removable {
            let Some(name) = path.file_name() else {
                continue;
            };
            let Ok(c_name) = CString::new(name.as_bytes()) else {
                continue;
            };
            before_quarantine(path);
            // Move the candidate atomically to a hidden non-`.repo` temp name
            // in the same directory BEFORE opening & validating, eliminating
            // the TOCTOU window between `still_safe` and `unlinkat(basename)`.
            let c_tmp = match quarantine_repo_entry_in_dir(dirfd, &c_name) {
                Ok(tmp) => tmp,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    errors.push(format!("quarantine {}: {err}", path.display()));
                    continue;
                }
            };
            let fd = loop {
                // SAFETY: `dirfd` is an open directory descriptor owned by
                // `dir_file` and `c_tmp` is a valid NUL-terminated basename.
                let rc = unsafe {
                    libc::openat(
                        dirfd,
                        c_tmp.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if rc >= 0 {
                    break rc;
                }
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                    break rc;
                }
            };
            let still_safe = if fd >= 0 {
                // SAFETY: `fd` is a newly opened descriptor returned by `openat`.
                let file = unsafe { std::fs::File::from_raw_fd(fd) };
                file.metadata()
                    .ok()
                    .filter(|m| m.file_type().is_file() && m.len() <= MAX_REPO_FILE_BYTES)
                    .and_then(|_| {
                        let mut text = String::new();
                        file.take(MAX_REPO_FILE_BYTES + 1)
                            .read_to_string(&mut text)
                            .ok()?;
                        if text.len() as u64 > MAX_REPO_FILE_BYTES {
                            return None;
                        }
                        let sections = parse_repo_sections(&text);
                        Some(
                            sections.len() == 1
                                && !sections[0].has_other_source
                                && classify_repo_section(&sections[0]) == Some(channel),
                        )
                    })
                    .unwrap_or(false)
            } else {
                false
            };
            if !still_safe {
                match restore_quarantined_repo_entry_in_dir(dirfd, &c_tmp, &c_name) {
                    Ok(()) => errors.push(format!(
                        "{} changed or is not a single-section irlume Copr file; left untouched",
                        path.display()
                    )),
                    Err(err) => errors.push(format!(
                        "{} changed during removal and could not be restored from {} ({err})",
                        path.display(),
                        c_tmp.to_string_lossy()
                    )),
                }
                continue;
            }
            match unlinkat_in_dir(dirfd, &c_tmp) {
                Ok(()) => removed.push(path.clone()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    removed.push(path.clone());
                }
                Err(err) => errors.push(format!("unlink {}: {err}", path.display())),
            }
        }
    }

    if !scan.unsafe_to_remove.is_empty() {
        let names: Vec<String> = scan
            .unsafe_to_remove
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        errors.push(format!(
            "refused to delete multi-repo or symlinked file(s): {}; remove only the irlume section manually",
            names.join(", ")
        ));
    }

    if errors.is_empty() {
        Ok(removed)
    } else {
        Err(errors.join("; "))
    }
}

/// Whether `name` matches a versioned `systemd-sysext` image filename for
/// `irlume` (`irlume-<ver>.raw` or `irlume_<ver>.raw`, where `<ver>` begins
/// with an ASCII digit or `v` followed by an ASCII digit). Rejects unrelated
/// extensions such as `irlume-unrelated.raw` or `irlume-theme.raw`.
fn is_versioned_irlume_sysext_raw(name: &str) -> bool {
    let Some(base) = name.strip_suffix(".raw") else {
        return false;
    };
    let Some(stem) = base
        .strip_prefix("irlume-")
        .or_else(|| base.strip_prefix("irlume_"))
    else {
        return false;
    };
    let bytes = stem.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_digit)
        || (bytes.first() == Some(&b'v') && bytes.get(1).is_some_and(u8::is_ascii_digit))
}

fn detect_sysext_in_dir(root: &Path, rel_dir: &str, host_prefix: &str) -> Option<String> {
    let dir = root.join(rel_dir);
    if std::fs::metadata(dir.join("irlume.raw")).is_ok_and(|m| m.is_file()) {
        return Some(format!("{host_prefix}/irlume.raw"));
    }
    if let Ok(entries) = std::fs::read_dir(&dir) {
        let mut raw_matches: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                if !is_versioned_irlume_sysext_raw(&name) {
                    return None;
                }
                std::fs::metadata(e.path())
                    .is_ok_and(|m| m.is_file())
                    .then_some(name)
            })
            .collect();
        raw_matches.sort();
        if let Some(first) = raw_matches.into_iter().next() {
            return Some(format!("{host_prefix}/{first}"));
        }
    }
    if std::fs::metadata(dir.join("irlume")).is_ok_and(|m| m.is_dir()) {
        return Some(format!("{host_prefix}/irlume"));
    }
    None
}

/// Detect an installed or active `systemd-sysext` `irlume` extension under
/// `root`, checking runtime `/run/extensions` before persistent
/// `/var/lib/extensions` and returning its canonical host path (e.g.
/// `/run/extensions/irlume.raw`, `/run/extensions/irlume`,
/// `/var/lib/extensions/irlume.raw`, `/var/lib/extensions/irlume-0.22.0.raw`,
/// or `/var/lib/extensions/irlume_0.22.0.raw`).
///
/// Follows valid symlinks via `stat(2)` while rejecting dangling symlinks,
/// wrong file types, and unrelated extension names.
pub(crate) fn detect_sysext_in(root: &Path) -> Option<String> {
    detect_sysext_in_dir(root, "run/extensions", "/run/extensions")
        .or_else(|| detect_sysext_in_dir(root, "var/lib/extensions", "/var/lib/extensions"))
}

/// Bounded stdout + stderr cap for `rpm-ostree status --json` and
/// `bootc status --json`. OCI-based Fedora Atomic deployments embed ~50 KiB
/// of `base-commit-meta["ostree.manifest"]` per deployment (>100 KiB for two
/// deployments), so the default 64 KiB helper limit truncates valid status.
/// 4 MiB accommodates dozens of pinned OCI deployments while bounding memory.
const OSTREE_STATUS_JSON_MAX_OUTPUT: usize = 4 * 1024 * 1024;

fn run_json_helper_until(
    prog: SystemCommand,
    args: &[&str],
    deadline: Instant,
) -> Result<String, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err(format!("timed out before running {}", prog.basename()));
    }
    let mut cmd = if crate::is_root() {
        prog.command()
            .map_err(|e| format!("could not resolve {}: {e}", prog.basename()))?
    } else {
        std::process::Command::new(prog.basename())
    };
    cmd.args(args).env("LC_ALL", "C").env_remove("LANGUAGE");
    let step_deadline = deadline.min(now + crate::commands::INSTALL_ORIGIN_HELPER_TIMEOUT);
    let out = irlume_common::process::output_until_with_limit(
        &mut cmd,
        step_deadline,
        OSTREE_STATUS_JSON_MAX_OUTPUT,
    )
    .map_err(|e| format!("{} query failed ({}): {e}", prog.basename(), e.kind()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("{} exited {:?}", prog.basename(), out.status.code())
        } else {
            format!(
                "{} exited {:?}: {detail}",
                prog.basename(),
                out.status.code()
            )
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Convert `bootc status --json` fallback output into an [`OstreeStatus`] when
/// `rpm-ostree status --json` was unavailable or failed.
///
/// Fails closed with `rpm_err` when `bootc` marks the booted deployment
/// `incompatible: true` (e.g. `rpm-ostree` layering is active) or reports no
/// booted OCI image, preventing layered hosts from being misclassified as
/// baked `bootc` base images.
fn fallback_ostree_status_from_bootc(
    bootc_json: &str,
    rpm_err: String,
) -> Result<OstreeStatus, String> {
    let bootc = parse_bootc_status_json(bootc_json).map_err(|_| rpm_err.clone())?;
    if bootc.booted_incompatible || bootc.booted_image.is_none() {
        return Err(rpm_err);
    }
    Ok(OstreeStatus {
        layered_irlume_packages: Vec::new(),
        target_uninstall_packages: None,
        container_image: bootc.booted_image,
        pending_reboot_for_irlume: false,
        pending_base_image_update: bootc.staged_present,
        staged_deployment_present: bootc.staged_present,
    })
}

/// Query live `rpm-ostree status --json` (and optional `bootc status --json`
/// fallback) within `deadline`, capping each subprocess at
/// [`crate::commands::INSTALL_ORIGIN_HELPER_TIMEOUT`].
pub(crate) fn query_ostree_status_until(deadline: Instant) -> Result<OstreeStatus, String> {
    match run_json_helper_until(SystemCommand::RpmOstree, &["status", "--json"], deadline) {
        Ok(json) => {
            let mut status = parse_rpm_ostree_status_json(&json)?;
            if status.container_image.is_none() && Instant::now() < deadline {
                if let Ok(bootc_json) =
                    run_json_helper_until(SystemCommand::Bootc, &["status", "--json"], deadline)
                {
                    if let Ok(bootc) = parse_bootc_status_json(&bootc_json) {
                        if !bootc.booted_incompatible && bootc.booted_image.is_some() {
                            status.container_image = bootc.booted_image;
                            if bootc.staged_present {
                                status.staged_deployment_present = true;
                                status.pending_base_image_update = true;
                            }
                        }
                    }
                }
            }
            Ok(status)
        }
        Err(rpm_err) => {
            if Instant::now() >= deadline {
                return Err(rpm_err);
            }
            match run_json_helper_until(SystemCommand::Bootc, &["status", "--json"], deadline) {
                Ok(bootc_json) => fallback_ostree_status_from_bootc(&bootc_json, rpm_err),
                Err(_) => Err(rpm_err),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rpm_ostree_silverblue_layered_and_bootc_baked() {
        let silverblue = r#"{
            "deployments": [
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "aaaa1111",
                    "requested-packages": ["irlume", "irlume-kcm", "vim"],
                    "requested-local-packages": ["irlume-bitwarden-polkit-0.22.0-1.fc44.noarch"],
                    "packages": ["irlume", "irlume-kcm", "vim"]
                },
                {
                    "booted": false,
                    "staged": false,
                    "checksum": "0000old",
                    "requested-packages": ["vim"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(silverblue).unwrap();
        assert_eq!(
            parsed.layered_irlume_packages,
            vec![
                "irlume".to_owned(),
                "irlume-kcm".to_owned(),
                "irlume-bitwarden-polkit-0.22.0-1.fc44.noarch".to_owned(),
            ]
        );
        assert_eq!(parsed.container_image, None);
        // Rollback deployment at index 1 is NOT a staged/pending deployment.
        assert!(!parsed.staged_deployment_present);
        assert!(!parsed.pending_reboot_for_irlume);

        let bluefin = r#"{
            "deployments": [
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "bbbb2222",
                    "container-image-reference": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
                    "requested-packages": [],
                    "requested-local-packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(bluefin).unwrap();
        assert!(parsed.layered_irlume_packages.is_empty());
        assert_eq!(
            parsed.container_image.as_deref(),
            Some("ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable")
        );
        assert!(!parsed.staged_deployment_present);
        assert!(!parsed.pending_reboot_for_irlume);
    }

    #[test]
    fn parse_rpm_ostree_detects_staged_add_upgrade_remove_and_fails_closed() {
        // 1. Staged deployment adding irlume.
        let staged_add = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "new111",
                    "requested-packages": ["irlume"],
                    "packages": ["irlume"]
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "old000",
                    "requested-packages": [],
                    "packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(staged_add).unwrap();
        assert!(parsed.staged_deployment_present);
        assert!(parsed.pending_reboot_for_irlume);
        assert!(parsed.layered_irlume_packages.is_empty());

        // 2a. Staged deployment upgrading a local layered irlume RPM (NEVRA changed).
        let staged_local_upgrade = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "new222",
                    "requested-local-packages": ["irlume-0.22.0-1.fc44.x86_64"]
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "old111",
                    "requested-local-packages": ["irlume-0.21.0-1.fc44.x86_64"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(staged_local_upgrade).unwrap();
        assert!(parsed.staged_deployment_present);
        assert!(parsed.pending_reboot_for_irlume);
        assert_eq!(
            parsed.layered_irlume_packages,
            vec!["irlume-0.21.0-1.fc44.x86_64".to_owned()]
        );

        // 2b. Unrelated staged OS or package update while irlume is already
        // layered (identical irlume entries, different whole-deployment
        // checksum) must NOT emit a false irlume-specific reboot warning.
        let unrelated_with_layered_irlume = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "new223",
                    "requested-packages": ["irlume", "vim"]
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "old111",
                    "requested-packages": ["irlume"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(unrelated_with_layered_irlume).unwrap();
        assert!(parsed.staged_deployment_present);
        assert!(!parsed.pending_reboot_for_irlume);
        assert_eq!(parsed.layered_irlume_packages, vec!["irlume".to_owned()]);

        // 3. Staged deployment removing irlume.
        let staged_remove = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "new333",
                    "requested-packages": []
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "old222",
                    "requested-packages": ["irlume"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(staged_remove).unwrap();
        assert!(parsed.staged_deployment_present);
        assert!(parsed.pending_reboot_for_irlume);
        assert_eq!(parsed.layered_irlume_packages, vec!["irlume".to_owned()]);

        // 4. Unrelated staged package on host without irlume layered -> no irlume reboot warning.
        let unrelated = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "new444",
                    "requested-packages": ["htop"]
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "old333",
                    "requested-packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(unrelated).unwrap();
        assert!(parsed.staged_deployment_present);
        assert!(!parsed.pending_reboot_for_irlume);

        // 5. Staged base OCI image update sets `pending_base_image_update` only
        // (never `pending_reboot_for_irlume` when no layered irlume changed).
        let staged_bootc_base = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "img_new",
                    "base-checksum": "base_new",
                    "origin": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
                    "requested-packages": []
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "img_old",
                    "base-checksum": "base_old",
                    "origin": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
                    "requested-packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(staged_bootc_base).unwrap();
        assert_eq!(
            parsed.container_image.as_deref(),
            Some("ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable")
        );
        assert!(parsed.staged_deployment_present);
        assert!(!parsed.pending_reboot_for_irlume);
        assert!(parsed.pending_base_image_update);

        // Plain ostree refspec in `origin` is NOT treated as a container image.
        let plain_refspec = r#"{
            "deployments": [
                {
                    "booted": true,
                    "origin": "fedora:fedora/41/x86_64/silverblue",
                    "requested-packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(plain_refspec).unwrap();
        assert_eq!(parsed.container_image, None);

        // 6. Malformed JSON, missing deployments, or no booted deployment fail closed.
        assert!(parse_rpm_ostree_status_json("not json").is_err());
        assert!(parse_rpm_ostree_status_json("{}").is_err());
        assert!(parse_rpm_ostree_status_json(r#"{"deployments":[]}"#).is_err());
        assert!(parse_rpm_ostree_status_json(r#"{"deployments":[{"booted":false}]}"#).is_err());
    }

    #[test]
    fn parse_bootc_status_handles_booted_and_staged_states() {
        let no_staged = r#"{
            "apiVersion": "org.containers.bootc/v1alpha1",
            "kind": "Host",
            "status": {
                "staged": null,
                "booted": {
                    "image": {
                        "image": {
                            "image": "ghcr.io/ublue-os/bazzite:stable",
                            "transport": "registry"
                        }
                    }
                }
            }
        }"#;
        assert_eq!(
            parse_bootc_status_json(no_staged).unwrap(),
            BootcStatus {
                booted_image: Some("ghcr.io/ublue-os/bazzite:stable".to_owned()),
                staged_present: false,
                booted_incompatible: false,
            }
        );

        let with_staged = r#"{
            "status": {
                "staged": {
                    "image": {
                        "image": {
                            "image": "ghcr.io/ublue-os/bazzite:stable"
                        }
                    }
                },
                "booted": {
                    "image": {
                        "image": {
                            "image": "ghcr.io/ublue-os/bazzite:stable"
                        }
                    }
                }
            }
        }"#;
        assert_eq!(
            parse_bootc_status_json(with_staged).unwrap(),
            BootcStatus {
                booted_image: Some("ghcr.io/ublue-os/bazzite:stable".to_owned()),
                staged_present: true,
                booted_incompatible: false,
            }
        );

        // Layered rpm-ostree deployment on OCI Fedora Atomic (Kinoite/Silverblue):
        // bootc marks booted.incompatible=true and booted.image=null. Fallback
        // must fail closed instead of misclassifying as a baked bootc image.
        let layered_incompatible = r#"{
            "apiVersion": "org.containers.bootc/v1",
            "kind": "BootcHost",
            "status": {
                "staged": null,
                "booted": {
                    "image": null,
                    "incompatible": true
                }
            }
        }"#;
        assert_eq!(
            parse_bootc_status_json(layered_incompatible).unwrap(),
            BootcStatus {
                booted_image: None,
                staged_present: false,
                booted_incompatible: true,
            }
        );
        assert_eq!(
            fallback_ostree_status_from_bootc(layered_incompatible, "rpm-ostree failed".to_owned())
                .unwrap_err(),
            "rpm-ostree failed"
        );
        // Even if an incompatible bootc report still carried an image string,
        // fallback must fail closed so rpm-ostree layering is never hidden.
        let incompatible_with_image = r#"{
            "status": {
                "staged": null,
                "booted": {
                    "incompatible": true,
                    "image": { "image": { "image": "quay.io/fedora/fedora-kinoite:44" } }
                }
            }
        }"#;
        assert_eq!(
            fallback_ostree_status_from_bootc(
                incompatible_with_image,
                "rpm-ostree failed".to_owned()
            )
            .unwrap_err(),
            "rpm-ostree failed"
        );
        // Valid pure-bootc host still succeeds via fallback.
        let valid_bootc =
            fallback_ostree_status_from_bootc(with_staged, "rpm-ostree absent".to_owned()).unwrap();
        assert_eq!(
            valid_bootc.container_image.as_deref(),
            Some("ghcr.io/ublue-os/bazzite:stable")
        );
        assert!(valid_bootc.staged_deployment_present);
        assert!(valid_bootc.pending_base_image_update);

        assert!(parse_bootc_status_json("garbage").is_err());
        assert!(parse_bootc_status_json("{}").is_err());
    }

    #[test]
    fn parse_oci_layered_kinoite_over_100kib_manifest_json() {
        // Real OCI Fedora Atomic `rpm-ostree status --json` embeds ~50 KiB of
        // `base-commit-meta["ostree.manifest"]` per deployment (>100 KiB total).
        let big_manifest = "x".repeat(52_000);
        let payload = format!(
            r#"{{
                "deployments": [
                    {{
                        "booted": true,
                        "staged": false,
                        "checksum": "3023afd35e202ff4",
                        "base-checksum": "f25c41d8bec4184c",
                        "container-image-reference": "ostree-unverified-registry:quay.io/fedora/fedora-kinoite:44",
                        "requested-packages": [],
                        "requested-local-packages": [
                            "irlume-0.21.0-1.fc44.x86_64",
                            "irlume-bitwarden-polkit-0.21.0-1.fc44.noarch",
                            "irlume-kcm-0.21.0-1.fc44.x86_64",
                            "irlume-selinux-0.21.0-1.fc44.noarch"
                        ],
                        "base-commit-meta": {{ "ostree.manifest": "{big_manifest}" }}
                    }},
                    {{
                        "booted": false,
                        "staged": false,
                        "checksum": "f25c41d8bec4184c",
                        "container-image-reference": "ostree-unverified-registry:quay.io/fedora/fedora-kinoite:44",
                        "requested-packages": [],
                        "requested-local-packages": [],
                        "base-commit-meta": {{ "ostree.manifest": "{big_manifest}" }}
                    }}
                ]
            }}"#
        );
        assert!(
            payload.len() > 100 * 1024,
            "fixture must exceed the old 64 KiB helper limit"
        );
        let parsed = parse_rpm_ostree_status_json(&payload).unwrap();
        assert!(parsed.has_layered_base_irlume());
        assert_eq!(
            parsed.layered_local_base_irlume(),
            Some("irlume-0.21.0-1.fc44.x86_64")
        );
        assert_eq!(parsed.layered_irlume_packages.len(), 4);
        assert_eq!(
            parsed.container_image.as_deref(),
            Some("ostree-unverified-registry:quay.io/fedora/fedora-kinoite:44")
        );
        assert!(!parsed.pending_reboot_for_irlume);
    }

    #[test]
    fn copr_repo_detection_and_safe_single_section_removal() {
        use std::os::unix::fs::symlink;

        let (dir, _guard) = crate::testenv::scratch("copr-repo");
        let stable_body = "\
[copr:copr.fedorainfracloud.org:archledger:irlume]
name=Copr repo for irlume owned by archledger
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
type=rpm-md
gpgcheck=1
enabled=1
";
        let nightly_body = "\
[copr:copr.fedorainfracloud.org:archledger:irlume-nightly]
name=Copr nightly repo for irlume
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume-nightly/fedora-$releasever-$basearch/
enabled=1
gpgcheck=1
";
        let disabled_stable = stable_body.replace("enabled=1", "enabled=0");
        let spoofed_body = "\
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://evil.example/results/archledger/irlume/
enabled=1
";

        // 1. Disabled and spoofed repos are ignored.
        let repo_file = dir.join("_copr:copr.fedorainfracloud.org:archledger:irlume.repo");
        std::fs::write(&repo_file, &disabled_stable).unwrap();
        std::fs::write(dir.join("spoofed.repo"), spoofed_body).unwrap();
        assert_eq!(detect_copr_repo_in(&dir), None);

        // 2. Enabled nightly Copr detects Nightly; enabled stable detects Stable;
        // both enabled together preserve ambiguity as Both (never silently Stable).
        let nightly_file =
            dir.join("_copr:copr.fedorainfracloud.org:archledger:irlume-nightly.repo");
        std::fs::write(&nightly_file, nightly_body).unwrap();
        assert_eq!(detect_copr_repo_in(&dir), Some(CoprRepoConfig::Nightly));

        std::fs::write(&repo_file, stable_body).unwrap();
        assert_eq!(detect_copr_repo_in(&dir), Some(CoprRepoConfig::Both));

        std::fs::remove_file(&nightly_file).unwrap();
        assert_eq!(detect_copr_repo_in(&dir), Some(CoprRepoConfig::Stable));

        // 3. Multi-section file and symlinked .repo file MUST NOT be auto-removed.
        let multi = dir.join("combined.repo");
        std::fs::write(
            &multi,
            format!("{stable_body}\n[other-vendor]\nbaseurl=https://example.org/rpm/\nenabled=1\n"),
        )
        .unwrap();
        let target = dir.join("outside.txt");
        std::fs::write(&target, stable_body).unwrap();
        let link = dir.join("linked.repo");
        symlink(&target, &link).unwrap();

        let removable = removable_copr_repo_files_in(&dir, CoprChannel::Stable);
        assert_eq!(removable, vec![repo_file.clone()]);

        // remove_copr_repo_files_in removes ONLY the single-section regular file
        // and reports an error for the multi-repo and symlinked files without
        // touching them.
        let res = remove_copr_repo_files_in(&dir, CoprChannel::Stable);
        assert!(res.is_err(), "multi-repo/symlink presence must warn/err");
        assert!(!repo_file.exists(), "single-section repo should be removed");
        assert!(multi.exists(), "multi-repo file must be preserved");
        assert!(link.symlink_metadata().is_ok(), "symlink must be preserved");
        assert!(target.exists(), "symlink target must be preserved");

        // Clean single-section file alone removes with Ok.
        std::fs::remove_file(&multi).unwrap();
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&repo_file, stable_body).unwrap();
        let removed = remove_copr_repo_files_in(&dir, CoprChannel::Stable).unwrap();
        assert_eq!(removed, vec![repo_file.clone()]);
        assert!(!repo_file.exists());

        // 4. TOCTOU race: concurrent rewrite to multi-section or symlink right
        // before quarantine is caught after atomic rename, restored cleanly,
        // and leaves zero hidden `.irlume-copr-remove-*.tmp` files behind.
        let swapped_multi =
            format!("{stable_body}\n[extra]\nbaseurl=https://example.org/rpm/\nenabled=1\n");
        std::fs::write(&repo_file, stable_body).unwrap();
        let res = remove_copr_repo_files_in_with_hook(&dir, CoprChannel::Stable, |p| {
            std::fs::write(p, &swapped_multi).unwrap();
        });
        assert!(
            res.is_err(),
            "concurrently rewritten multi-section repo must not be deleted"
        );
        assert_eq!(
            std::fs::read_to_string(&repo_file).unwrap(),
            swapped_multi,
            "swapped multi-section repo must be restored verbatim"
        );
        assert!(
            !std::fs::read_dir(&dir).unwrap().flatten().any(|e| e
                .file_name()
                .to_string_lossy()
                .contains(".irlume-copr-remove-")),
            "no quarantine temp files may remain"
        );

        std::fs::write(&repo_file, stable_body).unwrap();
        let res = remove_copr_repo_files_in_with_hook(&dir, CoprChannel::Stable, |p| {
            std::fs::remove_file(p).unwrap();
            symlink(&target, p).unwrap();
        });
        assert!(
            res.is_err(),
            "concurrently swapped symlink must not be deleted"
        );
        assert!(
            repo_file
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink(),
            "swapped symlink must be restored intact"
        );
        assert!(target.exists(), "symlink target must remain intact");
        assert!(
            !std::fs::read_dir(&dir).unwrap().flatten().any(|e| e
                .file_name()
                .to_string_lossy()
                .contains(".irlume-copr-remove-")),
            "no quarantine temp files may remain after symlink restore"
        );
    }

    #[test]
    fn copr_repo_parser_refuses_multi_url_continuation_duplicate_mirrorlist_and_empty_section() {
        let (dir, _guard) = crate::testenv::scratch("copr-repo-hardening");
        let copr_url =
            "https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/";

        let cases = [
            (
                "inline-multi-url.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url} https://other.example/rpm/\n\
                     enabled=1\n"
                ),
            ),
            (
                "comma-multi-url.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url},https://other.example/rpm/\n\
                     enabled=1\n"
                ),
            ),
            (
                "continuation-url.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url}\n  https://other.example/rpm/\n\
                     enabled=1\n"
                ),
            ),
            (
                "continuation-url-with-equals.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url}\n  https://other.example/rpm/?mirror=backup\n\
                     enabled=1\n"
                ),
            ),
            (
                "duplicate-baseurl.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url}\n\
                     baseurl=https://other.example/rpm/\n\
                     enabled=1\n"
                ),
            ),
            (
                "with-mirrorlist.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url}\n\
                     mirrorlist=https://other.example/mirrors\n\
                     enabled=1\n"
                ),
            ),
            (
                "with-include.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url}\n\
                     include=/etc/yum.repos.d/other.repo\n\
                     enabled=1\n"
                ),
            ),
            (
                "trailing-empty-section.repo",
                format!(
                    "[copr:copr.fedorainfracloud.org:archledger:irlume]\n\
                     baseurl={copr_url}\n\
                     enabled=1\n\
                     []\n"
                ),
            ),
        ];

        for (name, body) in cases {
            let sub = dir.join(name.trim_end_matches(".repo"));
            std::fs::create_dir_all(&sub).unwrap();
            let path = sub.join(name);
            std::fs::write(&path, body).unwrap();

            // Mixed/multi-source sections are NOT auto-removable and are
            // flagged in unsafe_to_remove so uninstall warns without deleting.
            let scan = scan_removable_copr_repo_files_in(&sub, CoprChannel::Stable);
            assert!(
                scan.removable.is_empty(),
                "{name} must never be removable: {scan:?}"
            );
            assert_eq!(
                scan.unsafe_to_remove,
                vec![path.clone()],
                "{name} must be flagged unsafe_to_remove"
            );
            assert!(
                remove_copr_repo_files_in(&sub, CoprChannel::Stable).is_err(),
                "{name} must refuse automatic removal"
            );
            assert!(path.exists(), "{name} must remain untouched on disk");

            // All except trailing-empty-section also have `has_other_source`,
            // so detect_copr_repo_in ignores mixed sections cleanly.
            if name != "trailing-empty-section.repo" {
                assert_eq!(
                    detect_copr_repo_in(&sub),
                    None,
                    "{name} must not detect as pure Copr channel"
                );
            }
        }

        // URL query/fragment/whitespace/comma characters are rejected.
        assert_eq!(copr_channel_from_url(&format!("{copr_url}?foo=1")), None);
        assert_eq!(copr_channel_from_url(&format!("{copr_url}#frag")), None);
    }

    #[test]
    fn detect_sysext_finds_active_and_var_lib_images_in_priority_order() {
        use std::os::unix::fs::symlink;

        let (root, _guard) = crate::testenv::scratch("sysext-root");
        std::fs::create_dir_all(root.join("var/lib/extensions")).unwrap();
        std::fs::create_dir_all(root.join("run/extensions")).unwrap();
        assert_eq!(detect_sysext_in(&root), None);

        // Unrelated extension names and dangling symlinks must be rejected
        // under both /var/lib/extensions and /run/extensions.
        std::fs::write(root.join("var/lib/extensions/irlume-unrelated.raw"), b"img").unwrap();
        std::fs::write(root.join("var/lib/extensions/irlume-theme.raw"), b"img").unwrap();
        std::fs::write(root.join("run/extensions/irlume-unrelated.raw"), b"img").unwrap();
        symlink(
            root.join("nonexistent-raw"),
            root.join("var/lib/extensions/irlume-0.22.0.raw"),
        )
        .unwrap();
        symlink(
            root.join("nonexistent-run-raw"),
            root.join("run/extensions/irlume.raw"),
        )
        .unwrap();
        symlink(
            root.join("nonexistent-active"),
            root.join("run/extensions/irlume"),
        )
        .unwrap();
        assert_eq!(detect_sysext_in(&root), None);

        std::fs::remove_file(root.join("var/lib/extensions/irlume-0.22.0.raw")).unwrap();
        std::fs::remove_file(root.join("run/extensions/irlume.raw")).unwrap();
        std::fs::remove_file(root.join("run/extensions/irlume")).unwrap();

        // Directory extension fallback.
        std::fs::create_dir_all(root.join("var/lib/extensions/irlume")).unwrap();
        assert_eq!(
            detect_sysext_in(&root).as_deref(),
            Some("/var/lib/extensions/irlume")
        );

        // Underscore version convention (systemd-sysext(8) standard).
        std::fs::write(root.join("var/lib/extensions/irlume_0.22.0.raw"), b"img").unwrap();
        assert_eq!(
            detect_sysext_in(&root).as_deref(),
            Some("/var/lib/extensions/irlume_0.22.0.raw")
        );

        // Valid symlink to a regular versioned .raw image is accepted.
        let backing = root.join("store-irlume.raw");
        std::fs::write(&backing, b"img").unwrap();
        symlink(&backing, root.join("var/lib/extensions/irlume-0.22.0.raw")).unwrap();
        assert_eq!(
            detect_sysext_in(&root).as_deref(),
            Some("/var/lib/extensions/irlume-0.22.0.raw")
        );

        // Exact irlume.raw outranks versioned images in /var/lib/extensions.
        std::fs::write(root.join("var/lib/extensions/irlume.raw"), b"img").unwrap();
        assert_eq!(
            detect_sysext_in(&root).as_deref(),
            Some("/var/lib/extensions/irlume.raw")
        );

        // Active /run/extensions/* outranks all /var/lib/extensions entries,
        // supporting directory, versioned .raw, exact .raw, and valid symlinks.
        std::fs::create_dir_all(root.join("run/extensions/irlume")).unwrap();
        assert_eq!(
            detect_sysext_in(&root).as_deref(),
            Some("/run/extensions/irlume")
        );

        symlink(&backing, root.join("run/extensions/irlume-0.22.0.raw")).unwrap();
        assert_eq!(
            detect_sysext_in(&root).as_deref(),
            Some("/run/extensions/irlume-0.22.0.raw")
        );

        symlink(&backing, root.join("run/extensions/irlume.raw")).unwrap();
        assert_eq!(
            detect_sysext_in(&root).as_deref(),
            Some("/run/extensions/irlume.raw")
        );
    }

    #[test]
    fn parse_rpm_ostree_distinguishes_inactive_requests_local_fileoverride_and_pending_uninstall_target(
    ) {
        // 1. Inactive `requested-packages: ["irlume"]` with `"packages": []`
        // (e.g. a bootc base image where irlume is already baked in) does NOT
        // mark base irlume as actively layered, while retaining `"irlume"` in
        // `target_uninstall_packages`.
        let inactive_bootc = r#"{
            "deployments": [
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "aaaa",
                    "container-image-reference": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
                    "requested-packages": ["irlume", "irlume.x86_64"],
                    "requested-local-packages": [],
                    "packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(inactive_bootc).unwrap();
        assert!(parsed.layered_irlume_packages.is_empty());
        assert!(!parsed.has_layered_base_irlume());
        assert_eq!(
            parsed.uninstall_plan(),
            OstreeUninstallPlan::Uninstall(vec!["irlume".to_owned(), "irlume.x86_64".to_owned()])
        );

        // 2. Active arch-qualified request (`requested-packages: ["irlume.x86_64"]`)
        // matches `"packages": ["irlume"]`.
        let active_arch = r#"{
            "deployments": [
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "bbbb",
                    "requested-packages": ["irlume.x86_64"],
                    "requested-local-packages": [],
                    "packages": ["irlume"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(active_arch).unwrap();
        assert_eq!(
            parsed.layered_irlume_packages,
            vec!["irlume.x86_64".to_owned()]
        );
        assert!(parsed.has_layered_base_irlume());

        // 3. Fedora Kinoite 44 local-RPM layered deployment has empty `"packages": []`
        // and populates `requested-local-packages`: MUST remain active.
        let kinoite_local = r#"{
            "deployments": [
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "cccc",
                    "requested-packages": [],
                    "requested-local-packages": ["irlume-0.22.0-1.fc44.x86_64"],
                    "packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(kinoite_local).unwrap();
        assert_eq!(
            parsed.layered_irlume_packages,
            vec!["irlume-0.22.0-1.fc44.x86_64".to_owned()]
        );
        assert!(parsed.has_layered_base_irlume());
        assert_eq!(
            parsed.layered_local_base_irlume(),
            Some("irlume-0.22.0-1.fc44.x86_64")
        );

        // 3b. `rpm-ostree install --force-replacefiles ./irlume.rpm` records
        // packages in `requested-local-fileoverride-packages` with `"packages": []`:
        // MUST be active for origin classification, uninstall, and pending detection.
        let fileoverride_local = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "new_fo",
                    "requested-packages": [],
                    "requested-local-packages": [],
                    "requested-local-fileoverride-packages": ["irlume-0.22.1-1.fc44.x86_64"],
                    "packages": []
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "old_fo",
                    "requested-packages": [],
                    "requested-local-packages": [],
                    "requested-local-fileoverride-packages": ["irlume-0.22.0-1.fc44.x86_64"],
                    "packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(fileoverride_local).unwrap();
        assert_eq!(
            parsed.layered_irlume_packages,
            vec!["irlume-0.22.0-1.fc44.x86_64".to_owned()]
        );
        assert!(parsed.has_layered_base_irlume());
        assert_eq!(
            parsed.layered_local_base_irlume(),
            Some("irlume-0.22.0-1.fc44.x86_64")
        );
        assert!(parsed.pending_reboot_for_irlume);
        assert_eq!(
            parsed.uninstall_plan(),
            OstreeUninstallPlan::Uninstall(vec!["irlume-0.22.1-1.fc44.x86_64".to_owned()]),
            "pending deployment NEVRA alone must be passed to rpm-ostree uninstall"
        );

        // 4a. Pending-only subpackage addition (`irlume-kcm` staged in pending)
        // targets pending requests while booted origin reflects booted deployment.
        let pending_kcm = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "new999",
                    "requested-packages": ["irlume", "irlume-kcm"],
                    "packages": ["irlume", "irlume-kcm"]
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "old888",
                    "requested-packages": ["irlume"],
                    "packages": ["irlume"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(pending_kcm).unwrap();
        assert_eq!(parsed.layered_irlume_packages, vec!["irlume".to_owned()]);
        assert!(parsed.has_layered_base_irlume());
        assert!(parsed.pending_reboot_for_irlume);
        assert_eq!(
            parsed.uninstall_plan(),
            OstreeUninstallPlan::Uninstall(vec!["irlume".to_owned(), "irlume-kcm".to_owned()])
        );

        // 4b. Staged local-RPM upgrade: pending NEVRA replaces booted NEVRA;
        // booted NEVRA MUST NOT be included in uninstall requests.
        let staged_local_upgrade = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "up2",
                    "requested-local-packages": ["irlume-0.22.1-1.fc44.x86_64"],
                    "packages": []
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "up1",
                    "requested-local-packages": ["irlume-0.22.0-1.fc44.x86_64"],
                    "packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(staged_local_upgrade).unwrap();
        assert_eq!(
            parsed.layered_irlume_packages,
            vec!["irlume-0.22.0-1.fc44.x86_64".to_owned()]
        );
        assert_eq!(
            parsed.uninstall_plan(),
            OstreeUninstallPlan::Uninstall(vec!["irlume-0.22.1-1.fc44.x86_64".to_owned()])
        );

        // 4c. Staged subpackage removal (`irlume-kcm` in booted only, removed
        // in pending): only pending `"irlume"` is targeted.
        let staged_subpkg_remove = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "rm_sub2",
                    "requested-packages": ["irlume"],
                    "packages": ["irlume"]
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "rm_sub1",
                    "requested-packages": ["irlume", "irlume-kcm"],
                    "packages": ["irlume", "irlume-kcm"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(staged_subpkg_remove).unwrap();
        assert_eq!(
            parsed.uninstall_plan(),
            OstreeUninstallPlan::Uninstall(vec!["irlume".to_owned()])
        );

        // 4d. Already-staged full irlume removal in pending deployment: MUST
        // resolve to `AlreadyStaged` rather than passing booted `"irlume"`.
        let staged_full_remove = r#"{
            "deployments": [
                {
                    "booted": false,
                    "staged": true,
                    "checksum": "rm_all2",
                    "requested-packages": [],
                    "requested-local-packages": [],
                    "packages": []
                },
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "rm_all1",
                    "requested-packages": ["irlume"],
                    "packages": ["irlume"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(staged_full_remove).unwrap();
        assert!(parsed.has_layered_base_irlume());
        assert!(parsed.pending_reboot_for_irlume);
        assert_eq!(parsed.uninstall_plan(), OstreeUninstallPlan::AlreadyStaged);

        // 5. `irlume-bitwarden-polkit` (plain, arch-qualified, or local RPM
        // NEVRA) MUST be excluded from `uninstall_plan()` (audit F6) while
        // `irlume` and `irlume-kcm` ARE uninstalled and `layered_irlume_packages`
        // / `pending_reboot_for_irlume` still track `irlume-bitwarden-polkit`.
        let with_bw = r#"{
            "deployments": [
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "bw1",
                    "requested-packages": [
                        "irlume",
                        "irlume-kcm",
                        "irlume-bitwarden-polkit",
                        "irlume-bitwarden-polkit.noarch"
                    ],
                    "requested-local-packages": ["irlume-bitwarden-polkit-0.22.0-1.fc44.noarch"],
                    "packages": ["irlume", "irlume-kcm", "irlume-bitwarden-polkit"]
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(with_bw).unwrap();
        assert!(parsed.has_layered_base_irlume());
        assert_eq!(
            parsed.uninstall_plan(),
            OstreeUninstallPlan::Uninstall(vec!["irlume".to_owned(), "irlume-kcm".to_owned()])
        );
    }

    #[test]
    fn arch_qualified_base_pkg_tokens_are_retained_and_malformed_rejected() {
        // 1. Arch-qualified base package (`irlume.x86_64`) is retained and
        // recognized as layered base irlume (NOT treated as bootc-baked).
        let json = r#"{
            "deployments": [
                {
                    "booted": true,
                    "staged": false,
                    "checksum": "cccc3333",
                    "container-image-reference": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
                    "requested-packages": [
                        "irlume.x86_64",
                        "irlume-kcm.x86_64",
                        "irlume.",
                        "irlume..x86_64",
                        "irlume.a.b",
                        "irlume.123",
                        "irlume.x86/64",
                        "irlume-"
                    ],
                    "requested-local-packages": []
                }
            ]
        }"#;
        let parsed = parse_rpm_ostree_status_json(json).unwrap();
        assert_eq!(
            parsed.layered_irlume_packages,
            vec!["irlume.x86_64".to_owned(), "irlume-kcm.x86_64".to_owned()]
        );
        assert!(parsed.has_layered_base_irlume());
        assert_eq!(parsed.layered_local_base_irlume(), None);

        // 2. Arch-qualified subpackage alone does NOT mark base irlume as layered.
        let subpkg_only = OstreeStatus {
            layered_irlume_packages: vec!["irlume-kcm.x86_64".to_owned()],
            ..OstreeStatus::default()
        };
        assert!(!subpkg_only.has_layered_base_irlume());

        // 3. Direct token helper checks.
        for ok in [
            "irlume",
            "irlume.x86_64",
            "irlume.aarch64",
            "irlume.noarch",
            "irlume-kcm.x86_64",
            "irlume-0.22.0-1.fc44.x86_64",
        ] {
            assert!(is_safe_irlume_pkg_token(ok), "expected valid token: {ok}");
        }
        for bad in [
            "",
            "-irlume",
            "irlume.",
            "irlume..",
            "irlume..x86_64",
            "irlume.foo.bar",
            "irlume.123",
            "irlume._x86_64",
            "irlume.x86/64",
            "irlume-",
            "irlume--bad",
            "irlume-kcm;rm",
            "other-pkg",
        ] {
            assert!(
                !is_safe_irlume_pkg_token(bad),
                "expected invalid token rejected: {bad}"
            );
        }
    }

    #[test]
    fn classify_rpm_nevra_channel_disambiguates_nightly_stable_and_ambiguous() {
        // Packit main nightly builds (ADR-0037 section 2) and RPM caret snapshots.
        for nightly in [
            "irlume-0.22.0-1.20261231083012123456.main.42.g3c162b83.fc44.x86_64\n",
            "irlume-0.22.0-1.20261231083012.main.0.g3c162b83.fc45.x86_64",
            "irlume-0.22.0-1.20261231.main.fc44.x86_64",
            "irlume-0.22.0-1.main.139.g3c162b83.fc44.x86_64",
            "irlume-0.21.0^20261017git3c162b8-1.fc44.x86_64",
        ] {
            assert_eq!(
                classify_rpm_nevra_channel(nightly),
                Some(CoprChannel::Nightly),
                "expected nightly for {nightly:?}"
            );
        }

        // Clean Copr release builds.
        for stable in [
            "irlume-0.22.0-1.fc44.x86_64\n",
            "irlume-0.22.0-2.fc45.x86_64",
            "irlume-0.22.0-1.fc44.1.x86_64",
            "irlume-0.22.0-1.el10.x86_64",
            "irlume-0:0.22.0-1.fc44.x86_64",
        ] {
            assert_eq!(
                classify_rpm_nevra_channel(stable),
                Some(CoprChannel::Stable),
                "expected stable for {stable:?}"
            );
        }

        // Unavailable, malformed, custom, pre-release, PR, or multi-line outputs stay ambiguous.
        for ambiguous in [
            "",
            "   \n",
            "irlume",
            "irlume-0.22.0",
            "irlume-0.22.0-1.custom.fc44.x86_64",
            "irlume-0.22.0-1.20261231083012.pr1767.4.g3c162b83.fc44.x86_64",
            "irlume-0.22.0~rc1-1.fc44.x86_64",
            "irlume-0.22.0-1.fc44.x86_64\nirlume-0.22.0-1.20261231.main.1.g1234abcd.fc44.x86_64\n",
        ] {
            assert_eq!(
                classify_rpm_nevra_channel(ambiguous),
                None,
                "expected ambiguous None for {ambiguous:?}"
            );
        }
    }
}

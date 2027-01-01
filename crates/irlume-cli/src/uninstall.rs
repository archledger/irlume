// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! `irlume uninstall`: the safe teardown a package `remove` cannot do.
//!
//! Removing the distro package deletes the binary and `pam_irlume.so`, but the
//! package manager does not know about the pam.d edits that reference them. A
//! `pam_irlume.so` line left behind after the module is gone makes PAM fail to
//! load it, which can lock you out of login and sudo. So the irlume-specific
//! teardown has to run FIRST, and in this order:
//!
//!   1. un-wire PAM from every stack (greeters, sudo, lock screen)
//!   2. stop and disable the daemon
//!   3. disarm every enrolled user's TPM keyring seal
//!   4. wipe enrolled templates, sealed secrets, and config
//!
//! Only then does it remove irlume itself: the package through its manager (so
//! the package database stays consistent), or the hand-placed files for a
//! source install. It deletes the binary running this command last of all,
//! which is fine on Linux (the inode survives until the process exits). The
//! same teardown-then-remove backs the TUI's uninstall entry, which puts its
//! own double-confirmation in front of it and exits once it returns.

use crate::commands::{detect_install_origin, InstallOrigin};
use crate::is_root;
use crate::pamwire;
use irlume_common::platform::SystemCommand;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod retention;
mod runtime_environment;
mod selected_keyrings;
mod unit_environment;

/// What the teardown actually did, so the CLI and the TUI can report it the
/// same way.
pub struct TeardownReport {
    pub pam_unwired: bool,
    pub service_stopped: bool,
    pub users_cleared: usize,
    /// The run was asked to wipe (no `--keep-data`).
    pub data_wipe_requested: bool,
    /// The wipe was requested AND every deletion succeeded. The PR #337 review
    /// caught this meaning "wipe requested": every delete result was discarded,
    /// so a read-only or failing filesystem still produced the deleted-
    /// everything summary while live templates sat on disk.
    pub data_wiped: bool,
    /// The paths that still hold data after a failed wipe, for the output to
    /// name; empty when the wipe succeeded or was never requested.
    pub data_left: Vec<String>,
    /// What happened to the persisted TPM storage root key. Only attempted
    /// after a fully completed wipe: sealed envelopes are children of that
    /// key, so kept or leftover data must keep it (audit F4, 2026-09-17).
    pub srk_eviction: SrkOutcome,
    /// What happened to irlume's DA-exempt storage key (ADR-0034 §3), which
    /// can sit at any owner persistent handle. Attempted just before
    /// `srk_eviction`, under the same conditions.
    pub da_exempt_srk: DaExemptSrkOutcome,
    /// The TPM both evictions went through, when they were attempted (#1088).
    pub tpm_target: Option<runtime_environment::TpmTarget>,
    /// The storage keys irlumed's record keeps that are still persisted
    /// after the evictions (ADR-0034, Phase 3 amendment, "Uninstall").
    pub kept_keys: KeptKeys,
    /// Established from the held record, never inferred from wipe intent.
    pub retention: RetentionState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionState {
    /// The record could not be opened or its durable update was not confirmed.
    Unverified,
    /// The record is retained and a later teardown requires manual recovery.
    Retained,
    /// The record was durably marked clean; it remains as a lock-bearing inode.
    Clean,
}

/// The first argument `uninstall` does not accept, if any.
///
/// Extracted so the refusal is testable without running a teardown: the check
/// itself must never need a machine to prove.
fn unknown_arg(args: &[String]) -> Option<&String> {
    const KNOWN: &[&str] = &["--yes", "-y", "--keep-data", "uninstall"];
    args.iter().find(|a| !KNOWN.contains(&a.as_str()))
}

/// Why `irlume uninstall` refuses on NixOS before mutating PAM, TPM, or state.
const NIXOS_UNINSTALL_REFUSAL: &str = "\
[uninstall] refusing: on NixOS the system configuration owns the irlume package, \
systemd units, and PAM stacks, so imperative uninstall cannot remove them cleanly. \
Before disabling the service or removing local state, if any account holds a \
retained GNOME keyring token envelope from an earlier install, preserve the \
token envelopes and working delivery path until a supported keyring migration \
is complete (GNOME token disarm is unavailable; do not delete token files \
manually or that login keyring will be permanently locked). \
Once no retained GNOME keyring token depends on irlume, set \
`services.irlume.enable = false` in your NixOS configuration and run \
`nixos-rebuild switch`, then remove any leftover local state under \
`/var/lib/irlume` and `/etc/irlume` manually if desired (docs/user/NIXOS.md). \
Nothing was changed.";

/// Return an upfront refusal message (BEFORE any PAM, TPM, or state mutation)
/// when `irlume uninstall` cannot remove the package or binaries directly on
/// this immutable / image-based install origin.
fn immutable_uninstall_refusal(
    origin: &InstallOrigin,
    immutable: Option<irlume_common::platform::ImmutableKind>,
) -> Option<String> {
    use irlume_common::platform::ImmutableKind;
    match (origin, immutable) {
        (InstallOrigin::NixOs, _) | (_, Some(ImmutableKind::NixOs)) => {
            Some(NIXOS_UNINSTALL_REFUSAL.to_owned())
        }
        (InstallOrigin::BootcImage(img), _) => {
            let label = if img.is_empty() {
                "the base OCI image".to_owned()
            } else {
                format!("`{img}`")
            };
            Some(format!(
                "[uninstall] refusing: irlume is baked into {label} rather than layered via \
                 rpm-ostree, so rpm-ostree cannot uninstall it directly.\n\
                 [uninstall] disable PAM wiring first: sudo irlume login disable --apply\n\
                 [uninstall] then remove irlume from your Containerfile (or rebase to an image \
                 without irlume), run `sudo bootc upgrade`, and reboot. Remove leftover local \
                 state under `/var/lib/irlume` and `/etc/irlume` manually if desired. Nothing was \
                 changed."
            ))
        }
        (InstallOrigin::SystemdSysext(path), _) => {
            let where_at = if path.is_empty() {
                "/var/lib/extensions/irlume*".to_owned()
            } else {
                path.clone()
            };
            let remove_target = if where_at.starts_with("/run/extensions/") {
                format!(
                    "`{where_at}` (and any persistent copy under `/var/lib/extensions/irlume*`)"
                )
            } else {
                format!("`{where_at}`")
            };
            Some(format!(
                "[uninstall] refusing: irlume is installed as a systemd-sysext extension \
                 ({where_at}), so no package manager owns it.\n\
                 [uninstall] disable PAM wiring first: sudo irlume login disable --apply\n\
                 [uninstall] then remove {remove_target}, run \
                 `sudo systemd-sysext refresh`, and clean `/var/lib/irlume` and `/etc/irlume` \
                 manually if desired. Nothing was changed."
            ))
        }
        (InstallOrigin::Source, Some(ImmutableKind::Ostree)) => Some(
            "[uninstall] refusing: this ostree/bootc immutable host mounts /usr read-only, so \
             source-built files cannot be removed directly.\n\
             [uninstall] disable PAM wiring first: sudo irlume login disable --apply\n\
             [uninstall] if irlume was layered via rpm-ostree, reboot or run \
             `sudo rpm-ostree uninstall irlume`; if installed under `/usr/local` or via a \
             systemd-sysext extension (`/run/extensions/irlume*` or `/var/lib/extensions/irlume*`), \
             remove those files manually and run `sudo systemd-sysext refresh` if applicable. \
             Nothing was changed."
                .to_owned(),
        ),
        (InstallOrigin::Source, Some(ImmutableKind::TransactionalUpdate)) => Some(
            "[uninstall] refusing: this openSUSE transactional-update host mounts /usr read-only \
             on the live root, so source-built files cannot be removed directly.\n\
             [uninstall] disable PAM wiring first: sudo irlume login disable --apply\n\
             [uninstall] remove source-installed files inside a \
             `sudo transactional-update shell` transaction and reboot (or remove any \
             `/run/extensions/irlume*` or `/var/lib/extensions/irlume*` sysext image and run \
             `sudo systemd-sysext refresh`). Nothing was changed."
                .to_owned(),
        ),
        (InstallOrigin::Source, Some(ImmutableKind::SteamOs)) => Some(
            "[uninstall] refusing: SteamOS uses an A/B immutable root filesystem, so direct file \
             removal under /usr is not supported.\n\
             [uninstall] disable PAM wiring first: sudo irlume login disable --apply\n\
             [uninstall] remove any `/run/extensions/irlume*` or `/var/lib/extensions/irlume*` \
             sysext image and run `sudo systemd-sysext refresh`, or remove manually placed files \
             after `sudo steamos-readonly disable` (then re-enable with \
             `sudo steamos-readonly enable`). Nothing was changed."
                .to_owned(),
        ),
        (InstallOrigin::Source, Some(ImmutableKind::AbRoot)) => Some(
            "[uninstall] refusing: Vanilla OS (ABRoot) uses an immutable root filesystem, so \
             direct file removal under /usr is not supported.\n\
             [uninstall] disable PAM wiring first: sudo irlume login disable --apply\n\
             [uninstall] remove any `/run/extensions/irlume*` or `/var/lib/extensions/irlume*` \
             sysext image (`sudo systemd-sysext refresh`) or remove files inside an \
             `abroot shell` transaction and reboot. Nothing was changed."
                .to_owned(),
        ),
        (InstallOrigin::Source, Some(ImmutableKind::ReadOnlyUsr)) => Some(
            "[uninstall] refusing: /usr is mounted read-only on this immutable host, so direct \
             file removal under /usr would fail with EROFS.\n\
             [uninstall] disable PAM wiring first: sudo irlume login disable --apply\n\
             [uninstall] remove any `/run/extensions/irlume*` or `/var/lib/extensions/irlume*` \
             extension (`sudo systemd-sysext refresh`) or remove irlume through your \
             distribution's image/update mechanism. Nothing was changed."
                .to_owned(),
        ),
        _ => None,
    }
}

/// Validate arguments and host platform before any root check, confirmation,
/// or state mutation. Extracted so tests can inject `is_nixos` directly and
/// verify zero teardown mutations.
fn run_preflight(
    args: &[String],
    is_nixos: bool,
    on_supported: impl FnOnce(bool, bool) -> ExitCode,
) -> ExitCode {
    // Refuse anything this command does not know, BEFORE it can delete a thing.
    // `--keep-data` mistyped as `--keep-dat` used to be ignored in silence, and
    // with `--yes` beside it the run wiped every enrolled face, sealed secret and
    // recovery envelope that the flag was there to protect. A destructive verb is
    // the last place to guess what the operator meant.
    if let Some(bad) = unknown_arg(args) {
        eprintln!("[uninstall] unknown argument '{bad}' (accepts: --yes/-y, --keep-data)");
        eprintln!("[uninstall] nothing was removed.");
        return ExitCode::from(2);
    }
    if is_nixos {
        eprintln!("{NIXOS_UNINSTALL_REFUSAL}");
        return ExitCode::FAILURE;
    }
    let assume_yes = args.iter().any(|a| a == "--yes" || a == "-y");
    let keep_data = args.iter().any(|a| a == "--keep-data");
    on_supported(assume_yes, keep_data)
}

pub fn run(args: &[String]) -> ExitCode {
    run_preflight(args, crate::nixos::host_is_nixos(), run_supported)
}

fn run_supported(assume_yes: bool, keep_data: bool) -> ExitCode {
    if !is_root() {
        eprintln!("[uninstall] needs root: sudo irlume uninstall");
        return ExitCode::FAILURE;
    }

    // A GNOME keyring token arm (#250) means the user's login keyring is keyed
    // to a secret that exists ONLY in the sealed envelope. Deleting it here
    // would make that keyring permanently unreachable. Token disarm is
    // unavailable (ADR-0003, amendment 2026-11-10); refuse while a token is
    // retained. No force flag bypasses this guard.
    // Enumerate ENVELOPES, not enrolled users: `keyring arm` needs no
    // enrollment, so a user can hold a sealed token and never appear in
    // `storage::list_users()`. And an envelope this cannot READ is not an
    // envelope that holds no token; the enumerator errors rather than skipping,
    // because guessing here erases the only copy of the secret a login keyring
    // is encrypted under. The one exception is what root does not own inside
    // an account's own ~/.local/share/irlume: only a root irlumed writes a
    // store there, so one that account wrote is named instead.
    // The sweep covers EVERY state root, not just the one this process's
    // environment resolves: a source install (install-host.sh) points the
    // daemon at the admin's ~/.local/share/irlume, which a root shell never
    // sees, and the homes wipe below would delete that envelope without this
    // refusal ever firing (2026-09-17 uninstall audit).
    let token_users = match sealed_token_holders() {
        Ok(sweep) => {
            for note in &sweep.notes {
                eprintln!("[uninstall] {note}");
            }
            sweep.holders
        }
        Err(store) => {
            eprintln!(
                "[uninstall] refusing: could not read the sealed-envelope store ({store}). \
                 One of these may hold a GNOME keyring token, and deleting it would \
                 leave that keyring encrypted under a secret nothing can reproduce. \
                  Preserve the store and its configuration. See {guide}: \
                  fixing this error alone does not clear an earlier retained record.",
                guide = retention::RECOVERY_GUIDE,
            );
            return ExitCode::FAILURE;
        }
    };
    if !token_users.is_empty() {
        eprintln!(
            "[uninstall] refusing: the login keyring of {} is keyed to an irlume-held \
             token, and uninstalling now would lock it permanently.",
            token_users.join(", ")
        );
        eprintln!(
            "[uninstall] GNOME token disarm is unavailable. Retain the envelopes and \
             working delivery path; a supported keyring migration is required before \
             uninstalling. Do not delete the token files manually."
        );
        return ExitCode::FAILURE;
    }

    // Establish the install origin conclusively BEFORE starting destructive
    // teardown: a transient package-DB or command failure must never be
    // misclassified as a source install and trigger direct file deletion.
    let origin = match detect_install_origin() {
        Ok(origin) => origin,
        Err(reason) => {
            eprintln!(
                "[uninstall] refusing: could not determine how irlume was installed ({}).",
                terminal_safe(&reason)
            );
            eprintln!(
                "[uninstall] nothing was changed. Repair the package manager database or \
                 verify package status before running `sudo irlume uninstall` again."
            );
            return ExitCode::FAILURE;
        }
    };
    if let Some(refusal) =
        immutable_uninstall_refusal(&origin, crate::immutable::host_immutable_kind())
    {
        eprintln!("{refusal}");
        return ExitCode::FAILURE;
    }

    println!("irlume uninstall will:");
    println!("  1. remove irlume from every PAM stack (greeters, sudo, lock screen)");
    println!("  2. stop and disable the irlumed service");
    if keep_data {
        println!("  3. keep enrollment, template-key/recovery state, and application config (--keep-data)");
        println!("     keyring disarm still runs; program files and packaged models are removed");
    } else {
        println!("  3. disarm the keyring seal, then delete every enrolled face,");
        println!("     sealed secret, and config file");
    }
    println!("  4. remove irlume itself (the package, or the installed files)");
    println!("  Save earlier unit/envfile configurations and resolved store paths outside the wipe trees first.");
    println!(
        "  Failed or retained-data teardown can block later attempts; recovery is manual ({})",
        retention::RECOVERY_GUIDE
    );
    println!();

    if !assume_yes {
        if !stdin_is_tty() {
            eprintln!(
                "[uninstall] refusing to run unconfirmed without a terminal; pass --yes to proceed"
            );
            return ExitCode::FAILURE;
        }
        // Double confirmation: a typed word, then a final y/N. Uninstall deletes
        // sealed secrets that cannot be recovered, so make it deliberate.
        print!("Type 'uninstall' to continue: ");
        let _ = std::io::stdout().flush();
        let mut typed = String::new();
        if std::io::stdin().read_line(&mut typed).is_err() || typed.trim() != "uninstall" {
            println!("[uninstall] cancelled; nothing was changed.");
            return ExitCode::FAILURE;
        }
        print!("Really remove irlume from this machine? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut yn = String::new();
        if std::io::stdin().read_line(&mut yn).is_err() || !matches!(yn.trim(), "y" | "Y" | "yes") {
            println!("[uninstall] cancelled; nothing was changed.");
            return ExitCode::FAILURE;
        }
    }

    let report = perform_teardown(keep_data);

    println!();
    println!(
        "[uninstall] PAM un-wired: {}",
        if report.pam_unwired {
            "yes (no stack references irlume)"
        } else {
            "WARNING: some stack may still reference irlume; check `irlume login status`"
        }
    );
    println!(
        "[uninstall] service stopped: {}",
        yn(report.service_stopped)
    );
    // Three states, not two: a requested wipe that FAILED must never read as a
    // completed one (PR #337 review), so the warning names what still holds
    // data instead of borrowing the success phrasing.
    let data_status = if !report.data_wipe_requested {
        "data kept".to_string()
    } else if report.data_wiped {
        "enrollments, seals, models, and config deleted".to_string()
    } else {
        format!(
            "WARNING: the data wipe was incomplete; data remains at {}",
            report.data_left.join(", ")
        )
    };
    println!(
        "[uninstall] users disarmed: {} ({data_status})",
        report.users_cleared
    );
    println!(
        "[uninstall] TPM storage root key: {}",
        srk_outcome_line(&report.srk_eviction)
    );
    if let Some(line) = da_exempt_srk_line(&report.da_exempt_srk) {
        println!("[uninstall] DA-exempt TPM storage key: {line}");
    }
    for line in kept_key_lines(&report.kept_keys, report.tpm_target.as_ref()) {
        println!("[uninstall] TPM storage key left: {line}");
    }
    if let Some(target) = &report.tpm_target {
        println!("[uninstall] TPM checked: {}", tpm_target_line(target));
    }

    // A stack the disable had to leave as it is still names pam_irlume.so.
    // Removing the module under it would turn that rule into one PAM cannot
    // load, which a `required` rule an administrator wrote turns into a failed
    // login even with the right password. irlume stays installed until no
    // stack references it.
    if let Some(refusal) = removal_refusal(&report) {
        println!();
        println!("[uninstall] {refusal}");
        return ExitCode::FAILURE;
    }

    // Now actually remove irlume: the package via its manager, or the
    // hand-placed files for a source install. Done last, because it deletes the
    // binary running this very command (fine on Linux: the inode survives until
    // this process exits).
    println!();
    // Read once, so the removal and its manual fallback name the same packages.
    let arch_packages = arch_packages_for(&origin);
    let ostree_plan = ostree_uninstall_plan_for(&origin);
    // Clean the leftovers a package `remove` doesn't (recognized irlume
    // drop-ins, empty dirs, repo) ONLY after confirmed package/source removal;
    // on removal failure, preserve installed runtime files and channel config.
    let removed = remove_and_clean_with(
        Ok(&origin),
        |o| remove_irlume(o, &arch_packages, &ostree_plan, keep_data),
        |o| clean_residuals(o, keep_data),
    );
    // Name the one deliberate leave-behind the audit found (F6): the polkit
    // action file `irlume bitwarden setup --apply` wrote serves Bitwarden, not
    // irlume, so it survives the uninstall - but never as a surprise.
    if let Some(notice) = bitwarden_polkit_notice() {
        println!("[uninstall] {notice}");
    }
    // Snapshot tooling keeps copies of everything the wipe just deleted: on the
    // #335 audit box, snapper's pacman hooks had snapshotted the templates, the
    // sealed keyring blob, and the recovery envelope. Detection is evidence-only
    // (no snapshot tool is ever run) and can only ADD listing advice; the
    // warning itself does not depend on it, because snapshots outlive the tools
    // that made them (PR #337 review). Skipped when --keep-data skipped the wipe.
    let snapshots = if report.data_wipe_requested {
        detect_snapshot_tools()
    } else {
        SnapshotEvidence::default()
    };
    let removal_failed = removed.is_err();
    match removed {
        Ok(what) => {
            println!("[uninstall] {what}");
            println!("[uninstall] {}", closing_line(&report, &snapshots));
        }
        Err(e) => {
            println!("[uninstall] could not finish removal automatically: {e}");
            println!("[uninstall] the teardown above is done; remove the package by hand:");
            println!("  {}", removal_hint(&origin, &arch_packages));
            println!("[uninstall] {}", retention_notice(report.retention));
        }
    }
    // The exit code has to carry what the text already says. Returning success
    // after "the data wipe was incomplete" or "could not finish removal" told
    // every script, and every operator who checks `$?`, that a machine had been
    // cleaned when enrolled templates and sealed envelopes were still on disk.
    let wipe_incomplete = report.data_wipe_requested && !report.data_wiped;
    if removal_failed || wipe_incomplete {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Why irlume itself is not removed after this teardown, when it is not: a
/// PAM stack still references `pam_irlume.so` (one `login disable` keeps as
/// it is, such as a stack with a line that ends in `\`).
fn removal_refusal(report: &TeardownReport) -> Option<String> {
    let retry = match report.retention {
        RetentionState::Retained => retention::manual_recovery(),
        RetentionState::Unverified => format!("The retention state at {} is unverified. Preserve earlier configuration/store evidence, data and the SRK; do not assume a retry is safe. Follow {} before another attempt.", retention::PATH, retention::RECOVERY_GUIDE),
        RetentionState::Clean => "The retention record is clean; after fixing the reported refusal, run `sudo irlume uninstall` again.".into(),
    };
    if !report.data_left.is_empty()
        || (report.data_wipe_requested && !report.data_wiped)
        || !report.service_stopped
    {
        let detail = if report.data_left.is_empty() {
            "daemon stop or requested cleanup did not complete".into()
        } else {
            terminal_safe(&report.data_left.join(", "))
        };
        return Some(format!(
            "irlume stays installed: teardown is incomplete ({detail}). {retry}"
        ));
    }
    (!report.pam_unwired).then(|| {
        format!(
            "irlume stays installed: a PAM stack still references pam_irlume.so (the lines \
         above name it), and removing the module under it can make that stack fail. \
         Take irlume's lines out of it by hand (`irlume login status` shows which). {retry}"
        )
    })
}

/// Run installation removal and residual cleanup in strict order: require a
/// conclusive install origin, run `remove`, and invoke `clean` ONLY after
/// `remove` succeeds so failed package removals preserve installed runtime
/// files, drop-ins, and install-channel configuration.
fn remove_and_clean_with<R, C>(
    origin: Result<&InstallOrigin, &str>,
    remove: R,
    clean: C,
) -> Result<String, String>
where
    R: FnOnce(&InstallOrigin) -> Result<String, String>,
    C: FnOnce(&InstallOrigin),
{
    let origin = origin.map_err(str::to_owned)?;
    let outcome = remove(origin)?;
    clean(origin);
    Ok(outcome)
}

/// Remove irlume itself. Package installs go through the package manager (so the
/// package database stays consistent); a source install has its hand-placed
/// files deleted directly. `--yes`/confirmation already happened in `run`.
fn remove_irlume(
    origin: &InstallOrigin,
    arch_packages: &[String],
    ostree_plan: &crate::immutable::OstreeUninstallPlan,
    keep_data: bool,
) -> Result<String, String> {
    match origin {
        InstallOrigin::Copr | InstallOrigin::CoprNightly | InstallOrigin::LocalRpm(_) => {
            run_pkg(SystemCommand::Dnf, &["remove", "-y", "irlume"])
        }
        InstallOrigin::OstreeCopr
        | InstallOrigin::OstreeCoprNightly
        | InstallOrigin::OstreeLocalRpm(_) => {
            remove_ostree_with(ostree_plan, |args| run_pkg(SystemCommand::RpmOstree, args))
        }
        InstallOrigin::TransactionalRpm => run_pkg(
            SystemCommand::TransactionalUpdate,
            &["--non-interactive", "pkg", "rm", "irlume"],
        )
        .map(|msg| format!("{msg} (reboot to activate the new snapshot: systemctl reboot)")),
        InstallOrigin::BootcImage(_) | InstallOrigin::SystemdSysext(_) | InstallOrigin::NixOs => {
            Err(immutable_uninstall_refusal(origin, None)
                .unwrap_or_else(|| "cannot uninstall this immutable origin automatically".into()))
        }
        // purge, not remove, so any packaged conffiles go too (nothing left).
        InstallOrigin::Ppa | InstallOrigin::PpaNightly | InstallOrigin::LocalDeb => {
            run_pkg(SystemCommand::AptGet, &["purge", "-y", "irlume"])
        }
        // -Rns to match the manual hint: without -n, pacman keeps a .pacsave
        // of the backup-marked /etc/pam.d/irlume-retry-reset. `-R` does not
        // resolve what a package provides, so it is given the names the
        // packages are installed under (`irlume-git` on the nightly lane,
        // ADR-0037), with the KCM, which depends on irlume, in the same call.
        InstallOrigin::ArchPkg | InstallOrigin::ArchGit => {
            let args = arch_remove_args(arch_packages);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            run_pkg(SystemCommand::Pacman, &args)
        }
        InstallOrigin::Source => remove_source_files(keep_data),
    }
}

fn remove_ostree_with(
    plan: &crate::immutable::OstreeUninstallPlan,
    mut run_ostree: impl FnMut(&[&str]) -> Result<String, String>,
) -> Result<String, String> {
    match plan {
        crate::immutable::OstreeUninstallPlan::AlreadyStaged => Ok(
            "rpm-ostree package removal already staged (reboot to complete removal: systemctl reboot)"
                .to_owned(),
        ),
        crate::immutable::OstreeUninstallPlan::Uninstall(pkgs) => {
            let args = ostree_remove_args(pkgs);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_ostree(&arg_refs)
                .map(|msg| format!("{msg} (reboot to complete removal: systemctl reboot)"))
        }
        crate::immutable::OstreeUninstallPlan::Fallback => {
            let args = ostree_remove_args(&[]);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_ostree(&arg_refs)
                .map(|msg| format!("{msg} (reboot to complete removal: systemctl reboot)"))
        }
    }
}

/// Plan `rpm-ostree uninstall` against the active target deployment (pending
/// when staged, otherwise booted); returns `Fallback` for non-ostree origins
/// or status query failures.
fn ostree_uninstall_plan_for(origin: &InstallOrigin) -> crate::immutable::OstreeUninstallPlan {
    match origin {
        InstallOrigin::OstreeCopr
        | InstallOrigin::OstreeCoprNightly
        | InstallOrigin::OstreeLocalRpm(_) => {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            crate::immutable::query_ostree_status_until(deadline)
                .map(|s| s.uninstall_plan())
                .unwrap_or(crate::immutable::OstreeUninstallPlan::Fallback)
        }
        _ => crate::immutable::OstreeUninstallPlan::Fallback,
    }
}

/// The `rpm-ostree` removal arguments for layered `irlume*` packages, pure so
/// tests pin multi-package uninstall (`irlume`, `irlume-kcm`,
/// `irlume-selinux`), exclusion of `irlume-bitwarden-polkit` (audit F6), and
/// fallback to `irlume`.
fn ostree_remove_args(packages: &[String]) -> Vec<String> {
    let mut args = vec!["uninstall".to_owned()];
    let filtered: Vec<&String> = packages
        .iter()
        .filter(|pkg| !crate::immutable::is_bitwarden_polkit_pkg(pkg))
        .collect();
    if filtered.is_empty() {
        args.push("irlume".to_owned());
    } else {
        args.extend(filtered.into_iter().cloned());
    }
    args
}

/// The pacman packages an Arch origin removes, from
/// [`arch_installed_packages`]; empty for every other origin, which never
/// runs pacman.
fn arch_packages_for(origin: &InstallOrigin) -> Vec<String> {
    match origin {
        InstallOrigin::ArchPkg | InstallOrigin::ArchGit => arch_installed_packages(),
        _ => Vec::new(),
    }
}

/// The names irlume's pacman packages are installed under: the KCM first,
/// when installed, then irlume itself, each found through what it provides
/// (`pacman -Qq` prints the providing package's name), so whichever KCM is
/// installed goes with whichever main package (the release `irlume-kcm`
/// beside the AUR's `irlume-git`, ADR-0037 §4). Falls back to `irlume` when
/// pacman answers nothing.
fn arch_installed_packages() -> Vec<String> {
    arch_installed_packages_via(|provided| {
        let mut cmd = if is_root() {
            SystemCommand::Pacman.command().ok()?
        } else {
            SystemCommand::Pacman
                .command()
                .unwrap_or_else(|_| Command::new(SystemCommand::Pacman.basename()))
        };
        let out = cmd.args(["-Qq", provided]).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    })
}

/// [`arch_installed_packages`] with `pacman -Qq <provided>` injected.
fn arch_installed_packages_via(query: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let installed = |provided: &str| -> Option<String> {
        query(provided).map(|out| out.split_whitespace().next().unwrap_or(provided).to_owned())
    };
    let mut names: Vec<String> = installed("irlume-kcm").into_iter().collect();
    names.push(installed("irlume").unwrap_or_else(|| "irlume".to_owned()));
    names
}

/// Run a package-manager removal from a fixed system prefix (never via
/// `PATH`); map a non-zero exit to a readable error.
fn run_pkg(cmd: SystemCommand, args: &[&str]) -> Result<String, String> {
    let name = cmd.basename();
    println!(
        "[uninstall] removing the package: {name} {}",
        args.join(" ")
    );
    let mut command = cmd
        .command()
        .map_err(|e| format!("could not run {name} ({e})"))?;
    run_pkg_command(name, &mut command, args)
}

fn run_pkg_command(name: &str, command: &mut Command, args: &[&str]) -> Result<String, String> {
    match command.args(args).status() {
        Ok(s) if s.success() => Ok(format!("removed the {name} package")),
        Ok(s) => Err(format!("{name} exited with {s}")),
        Err(e) => Err(format!("could not run {name} ({e})")),
    }
}

/// The pacman removal arguments for `packages`, pure so the hint parity is
/// pinned by a test.
fn arch_remove_args(packages: &[String]) -> Vec<String> {
    let mut args = vec!["-Rns".to_owned(), "--noconfirm".to_owned()];
    args.extend(packages.iter().cloned());
    args
}

/// Delete the files a source install placed: the two binaries (this one and its
/// sibling irlumed), the PAM module, the systemd unit + drop-ins, and the model
/// tree. The state/config dirs are already gone from the teardown. Best-effort;
/// reports the count removed.
///
/// This also sweeps files only a PACKAGE lane places (the libexec helpers, the
/// retry-reset PAM service, the /usr/lib unit copies, the tmpfiles rule, the
/// AppArmor profile file): `install_origin()` reaches this function only when
/// the package database has no irlume entry, so by construction no package
/// owns those paths here and nothing else would ever remove them
/// (2026-09-17 uninstall audit).
fn remove_source_files(keep_data: bool) -> Result<String, String> {
    let mut targets: Vec<PathBuf> = Vec::new();

    // The running binary and irlumed next to it.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            targets.push(dir.join("irlumed"));
        }
        targets.push(exe);
    }
    targets.extend(source_file_targets());
    // Also sweep any multiarch `/usr/lib/<arch>/security`, `/lib/<arch>/security`,
    // and `/usr/local/lib/<arch>/security` directories present on this host.
    for parent in ["/usr/lib", "/lib", "/usr/local/lib"] {
        let Ok(entries) = std::fs::read_dir(parent) else {
            continue;
        };
        for entry in entries.flatten() {
            let sec = entry.path().join("security");
            if sec.is_dir() {
                for module in ["pam_irlume.so", "pam_irlume_view.so"] {
                    let candidate = sec.join(module);
                    if !targets.contains(&candidate) {
                        targets.push(candidate);
                    }
                }
            }
        }
    }
    remove_irlume_systemd_dropins(Path::new("/"), keep_data);
    // Model share dirs (common source-install prefixes) and the derived
    // host-local prepacked ONNX cache (ADR-0047).
    remove_sweep_dirs(Path::new("/"));
    // The wallet handoff helpers' directory (package lanes fill it; the
    // password-verify helper beside it is in the target list above).
    let _ = std::fs::remove_dir_all("/usr/libexec/irlume");

    let desktop_removed = remove_source_desktop_files(Path::new("/usr/local/share"))
        .map_err(|e| format!("could not remove the source-installed desktop entry: {e}"))?;
    let removed = desktop_removed
        + remove_source_targets_and_reload(
            &targets,
            || systemctl(&["daemon-reload"]),
            reload_udev_rules,
        );
    if removed == 0 {
        return Err("found no source-installed files to remove (already gone?)".into());
    }
    Ok(format!("removed {removed} source-installed file(s)"))
}

const UDEV_RULE_NAME: &str = "72-irlume-ir-nodes.rules";

fn is_udev_rule_target(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some(UDEV_RULE_NAME)
}

fn remove_source_targets_and_reload(
    targets: &[PathBuf],
    reload_systemd: impl FnOnce() -> bool,
    reload_udev: impl FnOnce() -> bool,
) -> usize {
    let mut removed = 0;
    let mut udev_removed = false;
    for path in targets {
        if std::fs::remove_file(path).is_ok() {
            removed += 1;
            if is_udev_rule_target(path) {
                udev_removed = true;
            }
        }
    }
    let _ = reload_systemd();
    if udev_removed {
        let _ = reload_udev();
    }
    removed
}

fn reload_udev_rules() -> bool {
    let Some(path) = irlume_common::platform::SystemCommand::Udevadm.path() else {
        return false;
    };
    Command::new(path)
        .args(["control", "--reload-rules"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The constant file targets of a source removal (everything except the
/// running binary and its sibling, which depend on `current_exe`). Pure so a
/// test can pin every lane artifact this must cover.
fn source_file_targets() -> Vec<PathBuf> {
    let mut targets: Vec<PathBuf> = Vec::new();
    // The PAM module, wherever the loader keeps modules on this distro.
    for d in [
        "/usr/lib/security",
        "/usr/lib64/security",
        "/lib/security",
        "/lib64/security",
        "/usr/lib/x86_64-linux-gnu/security",
        "/lib/x86_64-linux-gnu/security",
        "/usr/lib/aarch64-linux-gnu/security",
        "/lib/aarch64-linux-gnu/security",
        "/usr/lib/i386-linux-gnu/security",
        "/lib/i386-linux-gnu/security",
        "/usr/local/lib/security",
        "/usr/local/lib64/security",
        "/usr/local/lib/x86_64-linux-gnu/security",
        "/usr/local/lib/aarch64-linux-gnu/security",
    ] {
        targets.push(PathBuf::from(d).join("pam_irlume.so"));
        targets.push(PathBuf::from(d).join("pam_irlume_view.so"));
    }
    targets.push(PathBuf::from(
        "/usr/share/polkit-1/actions/org.irlume.enroll.policy",
    ));
    targets.push(PathBuf::from(
        "/usr/share/polkit-1/actions/org.irlume.recovery-manage.policy",
    ));
    targets.push(PathBuf::from("/etc/systemd/system/irlumed.service"));
    for dir in [
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ] {
        for unit in [
            "irlume-lightdm-prepare.service",
            "irlume-lightdm-refresh.service",
            "irlume-lightdm-refresh.path",
            "irlume-lightdm-refresh.timer",
            "lightdm.service.d/50-irlume-pam.conf",
        ] {
            targets.push(PathBuf::from(dir).join(unit));
        }
    }
    // Package-path unit copies: orphaned whenever this function runs (a
    // package entry would have routed removal through the package manager).
    for d in ["/usr/lib/systemd/system", "/lib/systemd/system"] {
        for unit in [
            "irlumed.service",
            "irlumed.socket",
            "irlume-reconcile.path",
            "irlume-reconcile.service",
            "irlume-reconcile.timer",
            "irlume-runner-prune.service",
            "irlume-runner-prune.timer",
        ] {
            targets.push(PathBuf::from(d).join(unit));
        }
    }
    // The tmpfiles rule (packaged location plus the admin override location),
    // the IR-node udev hardening rule (source-install location plus packaged
    // locations when removing an installation with a lost package database),
    // and the AppArmor profile file; the profile itself is unloaded by the
    // teardown before this runs.
    for d in ["/usr/lib/tmpfiles.d", "/etc/tmpfiles.d"] {
        targets.push(PathBuf::from(d).join("irlume.conf"));
    }
    for d in [
        "/etc/udev/rules.d",
        "/usr/lib/udev/rules.d",
        "/lib/udev/rules.d",
    ] {
        targets.push(PathBuf::from(d).join(UDEV_RULE_NAME));
    }
    targets.push(PathBuf::from("/etc/apparmor.d/usr.bin.irlumed"));
    targets.push(PathBuf::from("/etc/apparmor.d/usr.local.bin.irlumed"));
    // The privileged-verification helper and irlume's PAM service file.
    targets.push(PathBuf::from("/usr/libexec/irlume-password-verify"));
    targets.push(PathBuf::from("/etc/pam.d/irlume-retry-reset"));
    targets
}

/// Only the two files placed by install-host.sh. Leave system package entries,
/// user overrides, and the shared applications/icon directories alone.
fn remove_source_desktop_files(share: &Path) -> std::io::Result<usize> {
    let mut removed = 0;
    for relative in [
        "applications/io.github.archledger.Irlume.desktop",
        "icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg",
    ] {
        match std::fs::remove_file(share.join(relative)) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(removed)
}

/// Non-user-data directories swept by `irlume uninstall` on both source
/// removals and package residual cleanup, regardless of `--keep-data`.
/// Includes `/var/cache/irlume` (derived reproducible prepacked ONNX weights,
/// ADR-0047) and never includes `/var/lib/irlume` or `/etc/irlume`.
const UNINSTALL_SWEEP_DIRS: [&str; 3] = [
    "/usr/share/irlume",
    "/usr/local/share/irlume",
    "/var/cache/irlume",
];

fn remove_sweep_dirs(root: &Path) {
    for rel in UNINSTALL_SWEEP_DIRS {
        let target = root.join(rel.trim_start_matches('/'));
        let _ = std::fs::remove_dir_all(target);
    }
}

/// Recognized irlume-generated systemd drop-ins under
/// `/etc/systemd/system/irlumed.service.d`. Administrator-owned drop-ins
/// (such as custom `Environment=` or resource-limit overrides) are never
/// removed.
const IRLUME_SYSTEMD_DROPINS: &[&str] = &["50-irlume-debug.conf"];

/// Safely remove only `known_names` regular files inside
/// `<root>/etc/systemd/system/<dropin_dir_name>` using
/// `O_DIRECTORY | O_NOFOLLOW` + `unlinkat` so neither a symlinked drop-in file
/// nor a symlinked drop-in directory is ever followed or deleted, then remove
/// `<dropin_dir_name>` via `unlinkat(..., AT_REMOVEDIR)` only when empty and
/// matching the verified `(dev, ino)`.
fn remove_known_systemd_dropins(root: &Path, dropin_dir_name: &str, known_names: &[&str]) {
    use std::ffi::{CString, OsStr};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    let Ok(sys_dir) = open_dir(&root.join("etc/systemd/system")) else {
        return;
    };
    let Ok(dropin_dir) = openat_file(
        &sys_dir,
        OsStr::new(dropin_dir_name),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    ) else {
        return;
    };
    let Ok(dir_meta) = dropin_dir.metadata() else {
        return;
    };
    let dir_id = (dir_meta.dev(), dir_meta.ino());

    for name in known_names {
        let Ok(entry_fd) = openat_file(
            &dropin_dir,
            OsStr::new(name),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) else {
            continue;
        };
        let Ok(meta) = entry_fd.metadata() else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        if let Ok(c_name) = CString::new(name.as_bytes()) {
            // SAFETY: `dropin_dir` is an open directory descriptor owned by
            // this function and `c_name` is a valid NUL-terminated basename.
            let _ = unsafe { libc::unlinkat(dropin_dir.as_raw_fd(), c_name.as_ptr(), 0) };
        }
    }

    if let Ok(check_fd) = openat_file(
        &sys_dir,
        OsStr::new(dropin_dir_name),
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    ) {
        if check_fd
            .metadata()
            .is_ok_and(|m| m.is_dir() && (m.dev(), m.ino()) == dir_id)
        {
            if let Ok(c_dir) = CString::new(dropin_dir_name.as_bytes()) {
                // SAFETY: `sys_dir` is an open directory descriptor owned by
                // this function and `c_dir` is a valid NUL-terminated basename.
                let _ = unsafe {
                    libc::unlinkat(sys_dir.as_raw_fd(), c_dir.as_ptr(), libc::AT_REMOVEDIR)
                };
            }
        }
    }
}

/// Remove only recognized irlume-generated drop-ins under
/// `<root>/etc/systemd/system/irlumed.service.d`, and remove the directory
/// itself ONLY when empty (never `remove_dir_all`, never following symlinks).
/// Respects `--keep-data` by preserving the drop-in directory untouched when
/// data/config is kept.
fn remove_irlume_systemd_dropins(root: &Path, keep_data: bool) {
    if keep_data {
        return;
    }
    remove_known_systemd_dropins(root, "irlumed.service.d", IRLUME_SYSTEMD_DROPINS);
}

/// Remove irlume artifacts a package `remove` leaves behind: recognized
/// irlume-generated systemd drop-ins (not administrator-owned drop-ins, and
/// skipped under `--keep-data`), empty share dirs and derived cache dirs a
/// package manager can leave, and the install channel the installer added.
/// Runs only after confirmed installation removal.
fn clean_residuals(origin: &InstallOrigin, keep_data: bool) {
    // `irlume logs debug on` drops 50-irlume-debug.conf in; remove only
    // recognized irlume-generated drop-ins and remove the dir only if empty.
    remove_irlume_systemd_dropins(Path::new("/"), keep_data);
    let _ = systemctl(&["daemon-reload"]);
    // Empty model/onnxruntime share dirs and derived prepacked ONNX cache.
    remove_sweep_dirs(Path::new("/"));
    // Ask the same channel manager that created the repository to remove its
    // exact identity. Generated filenames vary by distro/release, and keyrings
    // are shared ownership domains, so neither is safe to infer and unlink.
    if let Err(e) = remove_install_channel(origin) {
        eprintln!("[uninstall] warning: install channel may remain: {e}");
    }
}

fn install_channel_command(
    origin: &InstallOrigin,
) -> Option<(SystemCommand, &'static [&'static str])> {
    match origin {
        InstallOrigin::Copr => Some((
            SystemCommand::Dnf,
            &["-y", "copr", "remove", "archledger/irlume"],
        )),
        InstallOrigin::CoprNightly => Some((
            SystemCommand::Dnf,
            &["-y", "copr", "remove", "archledger/irlume-nightly"],
        )),
        InstallOrigin::Ppa => Some((
            SystemCommand::AddAptRepository,
            &["-y", "--remove", "--ppa", "ppa:archledger/irlume"],
        )),
        // The nightly PPA, never the release one in its place (ADR-0037 §4).
        InstallOrigin::PpaNightly => Some((
            SystemCommand::AddAptRepository,
            &["-y", "--remove", "--ppa", "ppa:archledger/irlume-nightly"],
        )),
        _ => None,
    }
}

/// `configured` is what apt lists. It matters for a release .deb only: the
/// installer used to add the PPA on every Ubuntu release and fall back to the
/// .deb, which leaves a source no package came from, so the origin reads as local.
fn remove_install_channel_with(
    origin: &InstallOrigin,
    configured: &[crate::commands::PpaLane],
    mixed: &[(std::path::PathBuf, Vec<String>)],
    mut run: impl FnMut(SystemCommand, &[&str]) -> Result<(), String>,
) -> Result<(), String> {
    // `add-apt-repository --remove` matches a deb822 stanza our PPA is in
    // and removes the WHOLE stanza (software-properties with deb822 PPA
    // handling; verified on 0.99.49.4), so a stanza that also carries a
    // repository that is not ours must never go through it. Only the paths
    // that invoke add-apt-repository check this - a PPA origin's own
    // cleanup and the local-.deb lane sweep - so a Copr cleanup is never
    // refused for apt's sake. The refusal runs no command and changes no
    // bytes; it says how to remove only the PPA URI value by hand (a
    // successful vendor removal instead rewrites every sources file it
    // loaded and can normalize formatting in files it did not touch).
    if matches!(
        origin,
        InstallOrigin::Ppa | InstallOrigin::PpaNightly | InstallOrigin::LocalDeb
    ) {
        if let Some((file, foreign)) = mixed.first() {
            let foreign = foreign.join(" ");
            let more = if mixed.len() > 1 {
                format!(" (and {} more files like it)", mixed.len() - 1)
            } else {
                String::new()
            };
            return Err(format!(
                "{}{more} mixes the irlume PPA with another repository ({foreign}); \
                 add-apt-repository would remove the whole stanza. Nothing was \
                 changed. Remove only the irlume URI value, keeping the URIs \
                 field, the other values and every other field:\n  sudoedit {}",
                file.display(),
                file.display()
            ));
        }
    }
    if let Some((cmd, args)) = install_channel_command(origin) {
        return run(cmd, args);
    }
    if matches!(origin, InstallOrigin::LocalDeb) {
        for lane in configured {
            let lane_origin = match lane {
                crate::commands::PpaLane::Release => InstallOrigin::Ppa,
                crate::commands::PpaLane::Nightly => InstallOrigin::PpaNightly,
            };
            if let Some((cmd, args)) = install_channel_command(&lane_origin) {
                run(cmd, args)?;
            }
        }
    }
    Ok(())
}

/// Remove only the single-section Copr `.repo` file(s) matching the detected
/// `rpm-ostree` Copr channel under `yum_repos_dir`. Never touches the opposite
/// channel when both Copr repos are configured (ADR-0037), and leaves both
/// untouched for `OstreeLocalRpm` (including ambiguous dual-repo detection).
fn remove_ostree_copr_channel_in(
    yum_repos_dir: &Path,
    origin: &InstallOrigin,
) -> Result<(), String> {
    match origin {
        InstallOrigin::OstreeCopr => crate::immutable::remove_copr_repo_files_in(
            yum_repos_dir,
            crate::immutable::CoprChannel::Stable,
        )
        .map(|_| ()),
        InstallOrigin::OstreeCoprNightly => crate::immutable::remove_copr_repo_files_in(
            yum_repos_dir,
            crate::immutable::CoprChannel::Nightly,
        )
        .map(|_| ()),
        _ => Ok(()),
    }
}

/// [`remove_install_channel_with`] for the real machine: what apt lists, and
/// the `.sources` files that mix our PPA with a repository that is not ours,
/// which no automatic removal may touch.
fn remove_install_channel(origin: &InstallOrigin) -> Result<(), String> {
    if matches!(
        origin,
        InstallOrigin::OstreeCopr
            | InstallOrigin::OstreeCoprNightly
            | InstallOrigin::OstreeLocalRpm(_)
    ) {
        return remove_ostree_copr_channel_in(Path::new("/etc/yum.repos.d"), origin);
    }
    let configured = crate::commands::configured_ppa_lanes();
    let mixed =
        crate::commands::ppa_sources_mixing_foreign_uris_in(std::path::Path::new("/etc/apt"));
    remove_install_channel_with(origin, &configured, &mixed, |cmd, args| {
        let name = cmd.basename();
        let mut command = cmd
            .command()
            .map_err(|e| format!("could not run {name} ({e})"))?;
        match command.args(args).status() {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(format!("{name} exited with {status}")),
            Err(e) => Err(format!("could not run {name} ({e})")),
        }
    })
}

/// Where systemd records each timer's last-trigger stamp.
const TIMER_STAMP_DIR: &str = "/var/lib/systemd/timers";

/// Delete systemd's `stamp-*` files for irlume's timer units under `dir`. The
/// stamps are systemd's own bookkeeping, so no package owns them and disabling
/// the timer leaves them behind (#335). Best-effort like the other residual
/// cleaners: a missing directory or file is simply nothing to do.
fn remove_timer_stamps(dir: &str) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("stamp-irlume") && name.ends_with(".timer") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

/// Delete the machine-API session lock from `dir`, root's session directory
/// (`machine::ROOT_SESSION_DIR`), and nothing else there.
///
/// The PAM lock in the same directory stays, as does the one earlier releases
/// kept in `/run/lock`: the teardown's PAM step has released it, so another
/// irlume changing PAM may hold it or be waiting for it by now, and once the
/// file is unlinked the next operation would create and lock a new one and run
/// beside that holder. Both are empty files on the `/run` tmpfs, gone at the
/// next boot.
fn remove_session_lock(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(crate::machine::SESSION_LOCK_NAME));
}

/// The filesystem facts that say a known snapshot tool is present (#335).
/// Gathered from cheap existence checks only; the tools' own commands are never
/// run, because detection must not be able to mutate snapshot state or fail the
/// uninstall. Positive evidence only ADDS listing advice to the closing line;
/// negative evidence proves nothing (PR #337 review: a Timeshift RSYNC snapshot
/// on an external disk outlives an uninstalled Timeshift, and a plain btrfs
/// snapshot or a backup needs neither tool), so no all-clear is ever built on it.
#[derive(Default)]
struct SnapshotEvidence {
    snapper: bool,
    timeshift: bool,
}

fn detect_snapshot_tools() -> SnapshotEvidence {
    detect_snapshot_tools_at(Path::new("/"))
}

/// Detection against an injected filesystem root, so the tests exercise the
/// real path set under a directory they own; production passes `/`.
fn detect_snapshot_tools_at(root: &Path) -> SnapshotEvidence {
    SnapshotEvidence {
        snapper: snapper_evidence(root),
        timeshift: timeshift_evidence(root),
    }
}

/// snapper is present when its binary exists AND etc/snapper/configs holds at
/// least one config, or when a package-manager hook re-snapshots every
/// transaction: snap-pac's pacman hooks (the mechanism that snapshotted the
/// #335 audit box) or openSUSE's zypp commit plugin.
fn snapper_evidence(root: &Path) -> bool {
    let bin = [
        "usr/bin/snapper",
        "usr/sbin/snapper",
        "usr/local/bin/snapper",
    ]
    .iter()
    .any(|p| root.join(p).exists());
    if bin && dir_has_entries(&root.join("etc/snapper/configs")) {
        return true;
    }
    for d in ["usr/share/libalpm/hooks", "etc/pacman.d/hooks"] {
        let d = root.join(d);
        if dir_has_entry_named(&d, "snap-pac") || dir_has_entry_named(&d, "snapper") {
            return true;
        }
    }
    dir_has_entry_named(&root.join("usr/lib/zypp/plugins/commit"), "snapper")
}

/// Timeshift needs less corroboration than snapper: its binary or etc/timeshift
/// only exist when someone installed it, and it exists only to take snapshots.
fn timeshift_evidence(root: &Path) -> bool {
    [
        "usr/bin/timeshift",
        "usr/sbin/timeshift",
        "usr/local/bin/timeshift",
        "etc/timeshift",
    ]
    .iter()
    .any(|p| root.join(p).exists())
}

/// True when `dir` holds at least one READABLE entry. Unreadable entries are
/// skipped, not counted: `ReadDir` yields `Some(Err(_))` for an entry it cannot
/// read, and treating that as evidence contradicted the no-evidence contract
/// (PR #337 review). A missing or unreadable dir is likewise no evidence, never
/// an error: detection must not fail the uninstall (#335).
fn dir_has_entries(dir: &Path) -> bool {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries.flatten().next().is_some(),
        Err(_) => false,
    }
}

/// True when `dir` holds an entry whose name contains `needle`, compared in
/// lowercase. Same tolerance as `dir_has_entries`.
fn dir_has_entry_named(dir: &Path, needle: &str) -> bool {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if e.file_name()
                .to_string_lossy()
                .to_lowercase()
                .contains(needle)
            {
                return true;
            }
        }
    }
    false
}

/// The closing line of a successful removal, pure over the teardown report and
/// the snapshot evidence so every arm is unit tested. Repository-manager
/// removal is reported before this line, and shared signing keys may remain, so
/// no branch claims complete channel cleanup. After a wipe, this process also
/// cannot see inside snapshots or backups. A failed wipe never borrows the
/// deleted phrasing; it names the paths that still hold data.
fn closing_line(report: &TeardownReport, snapshots: &SnapshotEvidence) -> String {
    format!(
        "{}\n{}",
        closing_data_line(report, snapshots),
        retention_notice(report.retention)
    )
}

fn retention_notice(state: RetentionState) -> String {
    match state {
        RetentionState::Retained => format!("WARNING: the SRK-retention record {} remains `retain`; later uninstall attempts will refuse even after a successful --keep-data or intentional override keep. Preserve earlier configuration/store evidence and the SRK. Manual recovery is required; see {}. Do not unlink or replace the record.", retention::PATH, retention::RECOVERY_GUIDE),
        RetentionState::Unverified => format!("WARNING: the state of {} could not be confirmed. Preserve the record, earlier configurations, data and SRK; see {} before another teardown. Do not unlink or replace it.", retention::PATH, retention::RECOVERY_GUIDE),
        RetentionState::Clean => format!("The clean SRK-retention record remains at {} as a synchronization file; it does not block a later teardown.", retention::PATH),
    }
}

fn closing_data_line(report: &TeardownReport, snapshots: &SnapshotEvidence) -> String {
    const CHANNEL_RESIDUAL_NOTE: &str =
        "The install-channel removal is reported separately; shared signing keys may remain.";
    if !report.data_wipe_requested {
        return format!(
            "irlume is removed; your enrolled faces, template-key/recovery state, and application config \
             were kept (--keep-data); keyring disarm still ran. {CHANNEL_RESIDUAL_NOTE}"
        );
    }
    if !report.data_wiped {
        return format!(
            "irlume is removed, but the requested data wipe was incomplete: data \
             remains at {}; filesystem snapshots and backups may also retain copies. \
             {CHANNEL_RESIDUAL_NOTE}",
            report.data_left.join(", "),
        );
    }
    let mut line = format!(
        "irlume is removed. Live irlume data was deleted, but filesystem snapshots and \
         backups may still contain the deleted templates and sealed secrets. \
         {CHANNEL_RESIDUAL_NOTE}"
    );
    let mut list_cmds: Vec<&str> = Vec::new();
    if snapshots.snapper {
        list_cmds.push("`snapper list`");
    }
    if snapshots.timeshift {
        list_cmds.push("`timeshift --list`");
    }
    if !list_cmds.is_empty() {
        line.push_str(&format!(" List them with {}.", list_cmds.join(" and ")));
    }
    line
}

/// Run the four teardown steps in the lockout-safe order. Public so the TUI
/// calls the identical sequence behind its own confirmation.
pub fn perform_teardown(keep_data: bool) -> TeardownReport {
    // Persist uncertainty before observing a generation or changing anything.
    // A failed attempt must not let a later retry forget an earlier store.
    let mut retained = match retention::Retention::begin(Path::new(retention::PATH), 0) {
        Ok(retained) => retained,
        Err(e) => return refused_teardown(keep_data, e),
    };
    report_with_retention(&mut retained, |retained| {
        perform_held_teardown(keep_data, retained)
    })
}

fn report_with_retention(
    retained: &mut retention::Retention,
    teardown: impl FnOnce(&mut retention::Retention) -> TeardownReport,
) -> TeardownReport {
    let mut report = teardown(retained);
    report.retention = retained.state();
    report
}

fn perform_held_teardown(keep_data: bool, retained: &mut retention::Retention) -> TeardownReport {
    if let Err(e) = retained.require_fresh() {
        return refused_teardown(keep_data, e);
    }
    // The state roots outside the default, resolved before anything is
    // removed: the one irlumed's unit names is lost once the unit goes, and
    // every one of them is both disarmed and wiped below. The token guard
    // read the same roots before the teardown began and refused on an error;
    // one that appears only now (the unit became unreadable since) keeps the
    // wipe from counting as complete, and with it the SRK eviction.
    // Each account's own tree is held open from here on, and one that is not
    // a real directory of that account's or root's is only named. The unit's
    // root is used here only when it is no account's tree, since those are
    // never reached through a path again.
    let default_root = irlume_common::state_dir();
    let accounts = sweep_accounts();
    let mut homes = home_trees(&accounts, &default_root);
    let account_trees: Vec<PathBuf> = accounts.iter().map(|a| home_state_path(&a.home)).collect();
    let snapshot = match runtime_environment::capture() {
        Ok(snapshot) => snapshot,
        Err(e) => {
            let _ = retained.rollback_unmutated();
            return refused_teardown(keep_data, e);
        }
    };
    let unit_roots = unit_state_roots(&snapshot, &default_root);
    // If a root-configured systemd unit explicitly selected a user's home tree
    // as `IRLUME_STATE_DIR` and that tree was skipped, keep SRK retention
    // fail-closed regardless of the skipped entry's UID.
    for home in &mut homes {
        if let HomeTree::Skipped {
            path, entry_owner, ..
        } = home
        {
            if unit_roots.contains(path) {
                *entry_owner = None;
            }
        }
    }
    let mut extra_roots = unit_roots.clone();
    extra_roots.retain(|root| !account_trees.contains(root));
    homes.extend(
        extra_roots
            .iter()
            .filter_map(|root| resolve_unit_tree(root, 0)),
    );
    // Freeze explicit stores before stopping the daemon or removing its unit.
    // Unknown selection is a preflight refusal, never permission to wipe the
    // default tree and then evict the key underneath an undiscovered store.
    let selected = (|| {
        let mut dirs = unit_keyring_dirs(&snapshot);
        for root in &extra_roots {
            let dir = root.join("keyring");
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
        let stores = selected_keyrings::hold(&dirs, 0)?;
        let other_overrides = snapshot.disk.values[2..].iter().any(Option::is_some);
        token_free(sealed_token_holders_with(
            irlume_core::keyring::list_sealed_kinds(),
            &homes,
            &extra_roots,
            &dirs,
            0,
        ))?;
        Ok::<_, String>((dirs, stores, other_overrides))
    })();
    let (keyring_dirs, selected_stores, unit_other_overrides) = match selected {
        Ok(selected) => selected,
        Err(e) => {
            let _ = retained.rollback_unmutated();
            return TeardownReport {
                pam_unwired: false,
                service_stopped: false,
                users_cleared: 0,
                data_wipe_requested: !keep_data,
                data_wiped: false,
                data_left: vec![format!(
                    "store discovery refused before teardown: {}",
                    terminal_safe(&e)
                )],
                srk_eviction: SrkOutcome::Kept,
                da_exempt_srk: DaExemptSrkOutcome::Kept,
                tpm_target: None,
                kept_keys: KeptKeys::NotChecked,
                retention: RetentionState::Unverified,
            };
        }
    };
    let config_root = irlume_common::config::config_path("");
    if let Err(e) = check_wipe_roots_preserve_retention(
        &[default_root.as_path(), config_root.as_path()],
        &extra_roots,
        &homes,
        Path::new(retention::PATH),
    ) {
        let _ = retained.rollback_unmutated();
        return refused_teardown(keep_data, e);
    }
    // Hold a systemd Manager.RefUnit reference across revalidation, stop, wipe,
    // and final SRK-eviction quiescence checks so stopping a disabled or
    // otherwise unreferenced `irlumed.service` does not trigger
    // `CollectMode=inactive` unit GC and clear its InvocationID/ExecMain*
    // generation evidence. Dropped explicitly before `finish_teardown` disables
    // and removes units.
    let unit_pin = snapshot.pin_for_teardown();
    if let Err(e) = snapshot.revalidate() {
        let _ = retained.rollback_unmutated();
        return refused_teardown(keep_data, e);
    }
    // 1. PAM FIRST. Un-wire every greeter, the lock screen, sudo, and polkit
    //    (disable puts the opt-in stacks in scope regardless of flags) so no
    //    stack references pam_irlume.so once the module is removed.
    let _ = pamwire::run(
        Some("disable"),
        &["--apply".to_string(), "--with-sudo".to_string()],
    );
    // Host-wide fail-closed scan: managed stacks, custom services,
    // `include`/`substack` targets, `/etc/pam.d/kde-fingerprint`, and
    // `/etc/pam.conf` must all be free of `pam_irlume.so` before deleting the
    // shared object (preventing live `libpam.so.0` `rc=28` lockouts).
    let wired_pam_paths = pamwire::wired_host_pam_paths();
    let pam_unwired = wired_pam_paths.is_empty();
    if !pam_unwired {
        let listed = wired_pam_paths
            .iter()
            .map(|p| terminal_safe(&p.display().to_string()))
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!(
            "[uninstall] PAM still references pam_irlume.so (or could not be verified): {listed}"
        );
        let _ = retained.rollback_unmutated();
        return refused_teardown(
            keep_data,
            format!("PAM still references irlume ({listed}); data and installation are retained"),
        );
    }
    // LiteRT admission compares login stacks with the recipes recorded for
    // the wiring, so they are removed with it, even when --keep-data keeps
    // the rest of /etc/irlume. The disable above normally removes them; this
    // is the backstop, and its failure is reported.
    if let Err(e) = pamwire::remove_login_recipes() {
        eprintln!("[uninstall] warning: login recipe record remains: {e}");
    }

    // 2. Stop and disable the daemon, and the self-heal units with it. Leaving
    //    those enabled means a uninstalled irlume still wakes up on a PAM change
    //    or on the timer; they self-gate on the marker so they would no-op, but
    //    an uninstall should not leave units armed. Their failure is not counted
    //    against the daemon's: a box that never enabled login never had them.
    if let Err(e) = snapshot.revalidate() {
        return refused_teardown(keep_data, e);
    }
    for unit in runtime_environment::ACTIVATORS {
        let _ = systemctl_quiet(&["stop", unit]);
    }
    let stop = systemctl(&["stop", "irlumed.service"]);
    if let Err(e) = snapshot.quiescent() {
        return refused_teardown(keep_data, e);
    }
    // The socket unit does not unlink its socket file on stop, and a stopped
    // daemon leaves /run/irlume.sock behind as a stale node (found by the
    // 0.11.0rc1 uninstall-cleanliness audit). Remove it when the service is
    // down; a live daemon would only recreate it, so only try after a stop.
    if stop {
        let sock = std::path::Path::new("/run/irlume.sock");
        if sock.exists() {
            let _ = std::fs::remove_file(sock);
        }
        // The tmpfiles-created IR-emitter lock directory (#542): tmpfs, but
        // the uninstall's own cleanliness standard removed the stale socket
        // for exactly this residue class (0.11.0rc1 audit).
        let _ = std::fs::remove_dir_all("/run/lock/irlume");
        // The machine-API session lock root uses without a runtime directory.
        remove_session_lock(Path::new(crate::machine::ROOT_SESSION_DIR));
    }
    // Keep the unit/drop-ins until all data cleanup has succeeded. In
    // particular disable can remove linked units and must also wait.
    let finish_services = || {
        let disable = systemctl(&["disable", "irlumed.service"]);
        if !disable {
            return false;
        }
        // Disable socket, timer, path, and auxiliary units BEFORE removing
        // `/etc/systemd/system/*` unit files so systemd removes `.wants/`
        // symlinks cleanly (leaving no dangling `sockets.target.wants/irlumed.socket`
        // or `timers.target.wants/irlume-runner-prune.timer` links). Run quietly
        // so static or absent units never spam stderr.
        for unit in [
            "irlumed.socket",
            "irlume-runner-prune.timer",
            "irlume-reconcile.path",
            "irlume-reconcile.timer",
            "irlume-reconcile.service",
            "irlume-lightdm-refresh.path",
            "irlume-lightdm-refresh.timer",
            "irlume-lightdm-refresh.service",
            "irlume-runner-prune.service",
        ] {
            let _ = systemctl_quiet(&["disable", "--now", unit]);
        }
        // `systemctl enable` copies units into /etc/systemd/system/ (Arch's
        // systemd does this for units with [Install] aliases) - files pacman/apt
        // do not own, so package removal leaves them behind as the second
        // RC2 audit finding (4 files + a still-enabled timer). Remove exactly the
        // irlume-named units from /etc; package-owned /usr/lib copies are the
        // package manager's business.
        for unit in [
            "irlume-runner-prune.timer",
            "irlume-runner-prune.service",
            "irlume-reconcile.path",
            "irlume-reconcile.timer",
            "irlume-reconcile.service",
            "irlumed.socket",
            "irlumed.service",
            "irlume-lightdm-prepare.service",
            "irlume-lightdm-refresh.path",
            "irlume-lightdm-refresh.timer",
            "irlume-lightdm-refresh.service",
        ] {
            let _ = systemctl_quiet(&["reset-failed", unit]);
            let p = std::path::Path::new("/etc/systemd/system").join(unit);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        // Never stop the preparation unit: its reverse Requires dependency could
        // stop LightDM. Keep runtime view files until reboot for sessions that
        // inherited its namespace; ordinary PAM aliases still follow host policy.
        // Remove only the recognized LightDM drop-in and empty directory without
        // following symlinks so administrator-owned LightDM drop-ins stay safe.
        remove_known_systemd_dropins(Path::new("/"), "lightdm.service.d", &["50-irlume-pam.conf"]);
        // Reload so a later `systemctl list-unit-files` reflects the removal.
        let _ = systemctl(&["daemon-reload"]);
        // AppArmor: removing the package deletes /etc/apparmor.d/usr.bin.irlumed
        // (or /etc/apparmor.d/usr.local.bin.irlumed for source installs) but does
        // NOT unload the profile from the kernel. Unload both profile locations
        // explicitly; absence of apparmor_parser is not an error (non-AA boxes).
        let aa_loaded = SystemCommand::ApparmorStatus
            .command()
            .ok()
            .and_then(|mut cmd| cmd.output().ok())
            .is_some_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).contains("irlumed")
            });
        for profile in APPARMOR_PROFILES {
            if std::path::Path::new(profile).exists() || aa_loaded {
                if let Ok(mut cmd) = SystemCommand::ApparmorParser.command() {
                    let _ = cmd
                        .args(["-R", profile])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
            }
        }
        // systemd keeps a monotonic stamp per timer under /var/lib/systemd/timers
        // and deletes it neither on disable nor on package remove: the #335 audit
        // found stamp-irlume-reconcile.timer still there after the uninstall AND a
        // reboot. Removed here, right after the unit that owned it.
        remove_timer_stamps(TIMER_STAMP_DIR);
        disable
    };
    let service_stopped = stop;

    // A running daemon can publish another envelope during disarm/wipe.
    if !stop {
        return TeardownReport {
            pam_unwired,
            service_stopped,
            users_cleared: 0,
            data_wipe_requested: !keep_data,
            data_wiped: false,
            data_left: vec!["daemon did not stop; data left in place".into()],
            srk_eviction: SrkOutcome::Kept,
            da_exempt_srk: DaExemptSrkOutcome::Kept,
            tpm_target: None,
            kept_keys: KeptKeys::NotChecked,
            retention: RetentionState::Unverified,
        };
    }

    // irlumed and the units that start it are stopped, so irlumed seals
    // nothing from here on. Read the stores again before any envelope,
    // enrollment or state tree is removed: an envelope sealed up to the stop
    // is seen here, and a GNOME keyring token among them keeps every envelope
    // and tree in place.
    if let Err(e) = token_free(sealed_token_holders_with(
        irlume_core::keyring::list_sealed_kinds(),
        &homes,
        &extra_roots,
        &keyring_dirs,
        0,
    )) {
        return TeardownReport {
            pam_unwired,
            service_stopped,
            users_cleared: 0,
            data_wipe_requested: !keep_data,
            data_wiped: false,
            data_left: vec![format!(
                "store check refused after the daemon stopped; data left in place: {}; PAM is \
                 un-wired and irlumed is stopped: to bring irlume's login path back, token \
                 delivery included, run `sudo systemd-tmpfiles --create irlume.conf` and \
                 `sudo systemctl start irlumed.socket` (a source install: \
                 `sudo systemctl start irlumed` alone), or reboot; then run \
                 `sudo irlume login enable --apply` with the options used before",
                terminal_safe(&e)
            )],
            srk_eviction: SrkOutcome::Kept,
            da_exempt_srk: DaExemptSrkOutcome::Kept,
            tpm_target: None,
            kept_keys: KeptKeys::NotChecked,
            retention: RetentionState::Unverified,
        };
    }

    // The storage keys irlumed's record keeps, read now that irlumed is
    // stopped and before the wipe removes the record (ADR-0034, Phase 3
    // amendment, "Uninstall"), from each state root irlumed may use, as the
    // unit's environment was captured before its removal: the unit's first,
    // which irlumed itself uses, even when it is an account's tree (a
    // source install's), then the default. Advisory: it chooses what is
    // reported after the evictions, never what is evicted.
    let kept = kept_keys_in(unit_roots.iter().chain(std::iter::once(&default_root)));

    // 3. Disarm every non-token TPM keyring seal directly from each keyring
    //    directory (enrolled and unenrolled accounts alike), and 4. wipe the
    //    per-user enrollment + sealed secrets unless data is being kept. Every
    //    deletion result is collected: a discarded Err here is what let a
    //    failed wipe report itself as "deleted" (PR #337 review), so any
    //    failure lands in data_left and pulls data_wiped false.
    let users = irlume_core::storage::list_users();
    let mut data_left: Vec<String> = Vec::new();
    let (selected_cleared, selected_left) = selected_keyrings::disarm(&selected_stores, 0);
    if !selected_left.is_empty() {
        // A selected store may be inside any tree below. Keep every tree on a
        // refusal so a later recursive wipe cannot erase the refused entry.
        return TeardownReport {
            pam_unwired, service_stopped, users_cleared: selected_cleared,
            data_wipe_requested: !keep_data, data_wiped: false,
            data_left: selected_left.into_iter().chain(std::iter::once(
                "remaining state/config trees kept because selected keyring disarm was incomplete".into()
            )).collect(),
            srk_eviction: SrkOutcome::Kept,
            da_exempt_srk: DaExemptSrkOutcome::Kept,
            tpm_target: None,
            kept_keys: KeptKeys::NotChecked,
            retention: RetentionState::Unverified,
        };
    }
    let (default_cleared, default_left) = disarm_default_keyring();
    data_left.extend(default_left);
    // Source-lane roots: disarm their seals too. The wipe below takes the
    // whole tree, but a --keep-data uninstall must still disarm, and the
    // count must reflect only envelopes this teardown actually removed.
    let (home_cleared, home_left) = disarm_home_trees(&homes);
    data_left.extend(home_left);
    let users_cleared = selected_cleared + default_cleared + home_cleared;
    if !data_left.is_empty() {
        // Keep every tree on a disarm refusal or deletion failure so a later
        // recursive wipe cannot erase a refused token or unverified envelope.
        return TeardownReport {
            pam_unwired,
            service_stopped,
            users_cleared,
            data_wipe_requested: !keep_data,
            data_wiped: false,
            data_left: data_left
                .into_iter()
                .chain(std::iter::once(
                    "remaining state/config trees kept because keyring disarm was incomplete"
                        .into(),
                ))
                .collect(),
            srk_eviction: SrkOutcome::Kept,
            da_exempt_srk: DaExemptSrkOutcome::Kept,
            tpm_target: None,
            kept_keys: KeptKeys::NotChecked,
            retention: RetentionState::Unverified,
        };
    }
    if !keep_data {
        for user in &users {
            if let Err(e) = irlume_core::storage::delete(user) {
                let path = irlume_core::storage::profile_path(user);
                eprintln!(
                    "[uninstall] could not delete the enrollment of {user} at {}: {e}",
                    path.display()
                );
                data_left.push(path.display().to_string());
            }
        }
    }

    // 4 (cont). Remove the state and config trees: any
    //    remaining sealed envelopes, cameras.conf/settings.conf (and any
    //    legacy third-party-model leftovers from pre-ADR-0015 installs).
    //    Guarded so --keep-data leaves them for a later reinstall.
    if !keep_data {
        // Through `state_dir()`, not the bare constant: the user enumeration
        // above already honors IRLUME_STATE_DIR, so deleting the literal path
        // here meant a SANDBOXED teardown reached into live /var/lib/irlume and
        // took the enrollments, template keys, recovery envelopes and keyring
        // seals with it. That is not hypothetical; the same split resolution in
        // template_key.rs destroyed a real machine's keys on 2026-08-05.
        for dir in wipe_data_trees(&[default_root]) {
            data_left.push(dir.display().to_string());
        }
        // Per-user XDG state (~/.local/share/irlume): login-runner records and
        // similar, and a source install's state. Root cannot know every
        // human's $HOME, so sweep the HOMEs of human accounts (uid >= 1000)
        // and root's own. Files owned by root inside a user HOME (written by a
        // past `sudo irlume` run) still remove fine here because teardown
        // itself runs as root; the residue the 0.11.0rc1 audit found was
        // exactly such a root-owned file a non-root sweep would miss. Only a
        // tree verified inside its home is removed, through the directory
        // that holds it; anything else there is named and left.
        data_left.extend(wipe_home_trees(&homes));
        // Unit-selected state roots use the same descriptor-held, ownership-
        // checked wipe as homes above. Removed links leave a retention note.
    }

    if let Err(e) = selected_keyrings::empty(&selected_stores, &keyring_dirs) {
        data_left.push(e);
    }
    // Keyring-only enumeration cannot prove a held state tree is empty: a
    // renamed tree may still contain only template keys or recovery envelopes.
    if !keep_data {
        for home in &homes {
            if let HomeTree::Verified(tree) = home {
                let empty = fd_path(&tree.dir)
                    .and_then(std::fs::read_dir)
                    .map(|mut entries| entries.next().is_none());
                if !matches!(empty, Ok(true)) {
                    data_left.push(format!(
                        "{} (held state tree still contains data or is unreadable)",
                        terminal_safe(&tree.path.display().to_string())
                    ));
                }
            }
        }
    }
    if let Err(e) = snapshot.still_quiescent() {
        data_left.push(e);
    }
    // Configuration can name a custom store. Keep it through every preceding
    // refusal so the next attempt finds that store again.
    if !keep_data && data_left.is_empty() {
        data_left.extend(
            wipe_data_trees(&[config_root])
                .iter()
                .map(|p| p.display().to_string()),
        );
    }
    let data_wipe_requested = !keep_data;
    let mut data_wiped = data_wipe_requested && data_left.is_empty();
    // The persisted SRK is evicted only when NO sealed envelope can still
    // exist anywhere (audit F4 + the #757 review): `data_wiped` proves the
    // wiped trees are gone, but sealed data can live under the env overrides
    // (`IRLUME_KEYRING_DIR`, `IRLUME_RECOVERY_DIR`,
    // `IRLUME_TEMPLATE_KEY_DIR`) that the wipe never touched, so an active
    // override blocks eviction outright. The unit's other envelope overrides
    // were captured before removing it. The frozen multi-root/all-kind envelope
    // enumeration must re-run EMPTY after the wipe (an unreadable store also
    // blocks it; the guard's own contract, and so does anything it only
    // named). Absent and Foreign are successes; a TPM error is non-fatal (the
    // key is a benign orphan).
    let eligible = may_evict_srk(
        data_wiped,
        srk_override_dirs_active() || unit_other_overrides || retained.prior_uncertain,
        sealed_token_holders_with(
            irlume_core::keyring::list_sealed_kinds(),
            &homes,
            &extra_roots,
            &keyring_dirs,
            0,
        )
        .and_then(TokenSweep::srk_survivors),
    );
    let record_ready = if eligible {
        match snapshot
            .still_quiescent()
            .and_then(|()| retained.complete())
        {
            Ok(()) => true,
            Err(e) => {
                data_left.push(e);
                data_wiped = false;
                false
            }
        }
    } else {
        false
    };
    // The DA-exempt key first: it can be at any owner handle, the original
    // key's included, so the original key's line then describes what is left.
    // Both go through irlumed's TPM and its original key's handle, as its
    // unit sets them, not through what this process carries (#1088).
    let (da_exempt_srk, srk_eviction, tpm_target, kept_keys) = if record_ready {
        let target = snapshot.tpm_target();
        let tcti = target.tcti.as_deref();
        if tcti.is_none() && crate::tpm_device().is_none() {
            // Avoid probing libtss2 TCTI drivers on hosts with no TPM device
            // node and no explicit IRLUME_TCTI configured (prevents stderr
            // `ERROR:tcti:` spam while keeping clean absent outcomes).
            let (keys, unread) = kept;
            let kept_keys = KeptKeys::Checked {
                left: if keys.is_empty() {
                    Ok(Vec::new())
                } else {
                    Err("no TPM device present".into())
                },
                unread,
            };
            (
                DaExemptSrkOutcome::Evicted(Vec::new()),
                SrkOutcome::Absent,
                Some(target),
                kept_keys,
            )
        } else {
            let da_exempt = match irlume_core::tpm::evict_da_exempt_srks_through(tcti) {
                Ok(handles) => DaExemptSrkOutcome::Evicted(handles),
                Err(e) => DaExemptSrkOutcome::Failed(e.to_string()),
            };
            let handle = irlume_core::tpm::srk_handle_for(target.srk_handle.as_deref());
            let original = match irlume_core::tpm::evict_persistent_srk_through(tcti, handle) {
                Ok(irlume_core::tpm::SrkEviction::Evicted) => SrkOutcome::Evicted,
                Ok(irlume_core::tpm::SrkEviction::Absent) => SrkOutcome::Absent,
                Ok(irlume_core::tpm::SrkEviction::Foreign) => SrkOutcome::Foreign,
                Err(e) => SrkOutcome::Failed(e.to_string()),
            };
            // Then what the record keeps, on the same TPM: read, never evicted.
            let (keys, unread) = kept;
            let kept_keys = KeptKeys::Checked {
                left: irlume_core::storage_key::still_persisted_through(tcti, &keys)
                    .map_err(|e| e.to_string()),
                unread,
            };
            (da_exempt, original, Some(target), kept_keys)
        }
    } else {
        (
            DaExemptSrkOutcome::Kept,
            SrkOutcome::Kept,
            None,
            KeptKeys::NotChecked,
        )
    };
    let mut report = TeardownReport {
        pam_unwired,
        service_stopped,
        users_cleared,
        data_wipe_requested,
        data_wiped,
        data_left,
        srk_eviction,
        da_exempt_srk,
        tpm_target,
        kept_keys,
        retention: RetentionState::Unverified,
    };
    drop(unit_pin);
    if finish_teardown(&report, finish_services) == Some(false) {
        report.data_wiped = false;
        report
            .data_left
            .push("service disabling failed; final unit cleanup was not performed".into());
    }
    report
}

/// Canonical path of the durable SRK retention record, resolving symlinked
/// parent components (such as `/tmp` or `/var/run` in sandboxes) when present.
fn canonical_retention_path(retention_path: &Path) -> PathBuf {
    if let Ok(path) = std::fs::canonicalize(retention_path) {
        return path;
    }
    if let (Some(parent), Some(name)) = (retention_path.parent(), retention_path.file_name()) {
        if let Ok(parent) = std::fs::canonicalize(parent) {
            return parent.join(name);
        }
    }
    retention_path.to_path_buf()
}

/// Confirm that none of the trees eligible for removal covers the durable SRK
/// retention record.
///
/// Only the fixed system/config roots, unit-selected `extra_roots`, and
/// `HomeTree::Verified` directories are checked. Verified home directories are
/// compared directly by `(st_dev, st_ino)` via `fstat` on their open
/// `O_NOFOLLOW` descriptor rather than reading `/proc/self/fd/...`, so an
/// unprivileged user cannot race an `rmdir` or plant a `"<path> (deleted)"`
/// symlink to abort uninstall and poison retention; `(dev, ino)` matching also
/// catches bind mounts. Raw per-account home paths and `HomeTree::Skipped`
/// entries are never canonicalized.
fn check_wipe_roots_preserve_retention(
    fixed_roots: &[&Path],
    extra_roots: &[PathBuf],
    homes: &[HomeTree],
    retention_path: &Path,
) -> Result<(), String> {
    use std::collections::BTreeSet;
    use std::os::unix::fs::MetadataExt as _;

    let retention = canonical_retention_path(retention_path);
    let mut retention_ids: BTreeSet<(u64, u64)> = BTreeSet::new();
    for ancestor in retention.ancestors() {
        match std::fs::metadata(ancestor) {
            Ok(meta) => {
                retention_ids.insert((meta.dev(), meta.ino()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot stat retention path ancestor: {e}")),
        }
    }
    let check_resolved = |resolved: PathBuf| -> Result<(), String> {
        if retention.starts_with(&resolved) {
            return Err("wipe would remove the durable SRK retention record".into());
        }
        if let Ok(meta) = std::fs::metadata(&resolved) {
            if retention_ids.contains(&(meta.dev(), meta.ino())) {
                return Err("wipe would remove the durable SRK retention record".into());
            }
        }
        Ok(())
    };
    for root in fixed_roots
        .iter()
        .copied()
        .chain(extra_roots.iter().map(PathBuf::as_path))
    {
        match std::fs::canonicalize(root) {
            Ok(resolved) => check_resolved(resolved)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot resolve wipe root: {e}")),
        }
    }
    for home in homes {
        if let HomeTree::Verified(tree) = home {
            let meta = tree
                .dir
                .metadata()
                .map_err(|e| format!("cannot stat wipe root: {e}"))?;
            if retention_ids.contains(&(meta.dev(), meta.ino())) {
                return Err("wipe would remove the durable SRK retention record".into());
            }
        }
    }
    Ok(())
}

fn refused_teardown(keep_data: bool, reason: String) -> TeardownReport {
    TeardownReport {
        pam_unwired: false,
        service_stopped: false,
        users_cleared: 0,
        data_wipe_requested: !keep_data,
        data_wiped: false,
        data_left: vec![terminal_safe(&reason)],
        srk_eviction: SrkOutcome::Kept,
        da_exempt_srk: DaExemptSrkOutcome::Kept,
        tpm_target: None,
        kept_keys: KeptKeys::NotChecked,
        retention: RetentionState::Unverified,
    }
}

fn finish_teardown(report: &TeardownReport, finish: impl FnOnce() -> bool) -> Option<bool> {
    if removal_refusal(report).is_some() {
        None
    } else {
        Some(finish())
    }
}

/// True when any of the env overrides that can hold sealed data OUTSIDE the
/// wiped trees is set for this process (the #757 review). Unit-selected
/// directories are captured separately before the unit is removed.
fn srk_override_dirs_active() -> bool {
    [
        "IRLUME_KEYRING_DIR",
        "IRLUME_RECOVERY_DIR",
        "IRLUME_TEMPLATE_KEY_DIR",
    ]
    .iter()
    .any(|k| std::env::var_os(k).is_some())
}

/// The eviction gate, pure so its contract is testable: a completed wipe
/// alone is NOT sufficient - an active override means out-of-tree envelopes
/// may survive, and a non-empty or unreadable post-wipe enumeration means
/// sealed data is still there. Every blocker keeps the key.
fn may_evict_srk(
    data_wiped: bool,
    override_active: bool,
    envelopes: Result<Vec<String>, String>,
) -> bool {
    data_wiped && !override_active && matches!(envelopes, Ok(envelopes) if envelopes.is_empty())
}

/// An account whose home may hold per-user irlume state.
struct Account {
    name: String,
    uid: u32,
    home: PathBuf,
}

/// The accounts whose homes the uninstaller sweeps, from /etc/passwd: the
/// human ones and root. An unreadable passwd names none.
fn sweep_accounts() -> Vec<Account> {
    sweep_accounts_in(&std::fs::read_to_string("/etc/passwd").unwrap_or_default())
}

fn sweep_accounts_in(passwd: &str) -> Vec<Account> {
    let mut accounts = human_accounts_in(passwd);
    accounts.extend(root_home_in(passwd).map(|home| Account {
        name: "root".into(),
        uid: 0,
        home,
    }));
    accounts
}

/// Human accounts (uid 1000 to 60000, below the nobody range) with an
/// absolute home. A malformed line is skipped, not fatal.
fn human_accounts_in(passwd: &str) -> Vec<Account> {
    passwd
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let (name, uid, home) = (fields.first()?, fields.get(2)?, fields.get(5)?);
            let uid: u32 = uid.parse().ok()?;
            ((1000..=60000).contains(&uid) && home.starts_with('/')).then(|| Account {
                name: (*name).to_string(),
                uid,
                home: PathBuf::from(home),
            })
        })
        .collect()
}

/// Where an account's own irlume state lives below its home.
const HOME_STATE: [&str; 3] = [".local", "share", "irlume"];

fn home_state_path(home: &Path) -> PathBuf {
    home.join(HOME_STATE.iter().collect::<PathBuf>())
}

/// A per-account state tree, `<home>/.local/share/irlume`, as the uninstaller
/// found it. Every step below the home is opened without following a
/// symbolic link, so a tree is always the one inside that home.
#[derive(Debug)]
enum HomeTree {
    /// A real directory owned by root or by the account: its envelopes are
    /// read, its seals disarmed and the tree removed.
    Verified(VerifiedTree),
    /// Something else is there. It is neither read nor removed, and the
    /// output names it with the reason. `entry_owner` records the UID of the
    /// skipped link/non-dir/entry when known (`None` for unit-configured roots
    /// or uninspectable errors, which always stay fail-closed).
    Skipped {
        path: PathBuf,
        account: String,
        reason: String,
        entry_owner: Option<u32>,
    },
}

/// A verified per-account tree, held open. Everything done to it goes
/// through these descriptors, never through its path again.
#[derive(Debug)]
struct VerifiedTree {
    /// For messages only.
    path: PathBuf,
    account: String,
    /// `<home>/.local/share`, the directory holding the tree.
    parent: std::fs::File,
    /// The tree itself.
    dir: std::fs::File,
}

/// Unit-selected state roots share the home-tree deletion safeguards. Only a
/// real root-controlled directory named `irlume` is eligible for whole-tree
/// removal; other paths remain visible to the leftover and SRK gates.
fn resolve_unit_tree(path: &Path, owner: u32) -> Option<HomeTree> {
    use std::os::unix::fs::MetadataExt as _;
    let skip = |reason: String| {
        Some(HomeTree::Skipped {
            path: path.into(),
            account: "irlumed unit".into(),
            reason,
            entry_owner: None,
        })
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => return skip(e.to_string()),
        _ => {}
    }
    if path.file_name().is_none_or(|name| name != "irlume") {
        return skip("not an `irlume` directory; left for the administrator".into());
    }
    let Some(parent_path) = path.parent() else {
        return skip("no parent directory".into());
    };
    let parent = match open_dir(parent_path) {
        Ok(dir) => dir,
        Err(e) => return skip(e.to_string()),
    };
    let dir = match open_child_dir(&parent, "irlume") {
        Ok(Child::Dir(dir)) => dir,
        Ok(Child::Absent) => return None,
        _ => return skip("not a real directory, or cannot be opened".into()),
    };
    match dir.metadata() {
        Ok(meta) if meta.uid() == owner && meta.mode() & 0o022 == 0 => {}
        _ => return skip("directory is not controlled by the expected owner".into()),
    }
    Some(HomeTree::Verified(VerifiedTree {
        path: path.into(),
        account: "irlumed unit".into(),
        parent,
        dir,
    }))
}

/// The per-account trees below `accounts`' homes, each path once, leaving out
/// `default_root`, the state root this process already uses. A human
/// account's tree is where a source install keeps the machine state
/// (`install-host.sh` writes `IRLUME_STATE_DIR` into the unit, not the shell)
/// and the login runner keeps its records; root's is where `install-host.sh`
/// run directly as root keeps it.
fn home_trees(accounts: &[Account], default_root: &Path) -> Vec<HomeTree> {
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut trees = Vec::new();
    for account in accounts {
        let path = home_state_path(&account.home);
        if path == default_root || seen.contains(&path) {
            continue;
        }
        seen.push(path);
        trees.extend(resolve_home_tree(account));
    }
    trees
}

/// `account`'s state tree, `None` when there is none.
fn resolve_home_tree(account: &Account) -> Option<HomeTree> {
    use std::os::unix::fs::MetadataExt as _;
    let path = home_state_path(&account.home);
    let skipped = |reason: String, entry_owner: Option<u32>| {
        Some(HomeTree::Skipped {
            path: path.clone(),
            account: account.name.clone(),
            reason,
            entry_owner,
        })
    };
    let (parent, dir) = match open_home_tree(&account.home, &path) {
        OpenHomeTree::Found(parent, dir) => (parent, dir),
        OpenHomeTree::Absent => return None,
        OpenHomeTree::Skipped {
            reason,
            entry_owner,
        } => return skipped(reason, entry_owner),
    };
    let owner = match dir.metadata() {
        Ok(meta) => meta.uid(),
        Err(e) => return skipped(format!("could not be inspected: {e}"), None),
    };
    if owner != 0 && owner != account.uid {
        return skipped(
            format!(
                "it is owned by uid {owner}, neither root nor {}",
                account.name
            ),
            Some(owner),
        );
    }
    Some(HomeTree::Verified(VerifiedTree {
        path,
        account: account.name.clone(),
        parent,
        dir,
    }))
}

/// Outcome of walking `<home>/.local/share/irlume` without following symlinks.
enum OpenHomeTree {
    Found(std::fs::File, std::fs::File),
    Absent,
    Skipped {
        reason: String,
        entry_owner: Option<u32>,
    },
}

/// `<home>/.local/share` and the tree in it (`path`), each step below the
/// home opened without following a link.
fn open_home_tree(home: &Path, path: &Path) -> OpenHomeTree {
    let uninspectable = |e: std::io::Error| OpenHomeTree::Skipped {
        reason: format!("could not be inspected: {e}"),
        entry_owner: None,
    };
    // The home itself comes from the account database, which only root
    // writes, and may be reached through a link (/home is one on Fedora
    // Atomic).
    let mut dir = match open_dir(home) {
        Ok(dir) => dir,
        Err(e) if is_absent(&e) => return OpenHomeTree::Absent,
        Err(e) => return uninspectable(e),
    };
    let mut parent = None;
    for (at, name) in HOME_STATE.iter().enumerate() {
        let child = match open_child_dir(&dir, name) {
            Ok(Child::Dir(child)) => child,
            Ok(Child::Absent) => return OpenHomeTree::Absent,
            // Name a link only when something is there through it.
            Ok(Child::Link(owner)) => {
                return match std::fs::metadata(path) {
                    Err(e) if is_absent(&e) => OpenHomeTree::Absent,
                    _ => OpenHomeTree::Skipped {
                        reason: format!(
                            "{} is a symbolic link, which is not followed",
                            HOME_STATE[..=at].join("/")
                        ),
                        entry_owner: owner,
                    },
                }
            }
            // A file on the way means there is no tree; one in its place is
            // named, since a plain removal could not take it.
            Ok(Child::Other(_)) if at + 1 < HOME_STATE.len() => return OpenHomeTree::Absent,
            Ok(Child::Other(owner)) => {
                return OpenHomeTree::Skipped {
                    reason: "it is not a directory".into(),
                    entry_owner: owner,
                };
            }
            Err(e) => return uninspectable(e),
        };
        parent = Some(std::mem::replace(&mut dir, child));
    }
    match parent {
        Some(parent) => OpenHomeTree::Found(parent, dir),
        None => OpenHomeTree::Absent,
    }
}

/// Whether an error means the path is not there: missing, or a file where a
/// directory would have to be.
fn is_absent(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// What [`open_child_dir`] found under a name.
enum Child {
    /// A real directory, open.
    Dir(std::fs::File),
    Absent,
    /// A symbolic link, not followed, with its own owner UID.
    Link(Option<u32>),
    /// Anything else that is not a directory (a file, a FIFO, a device), with
    /// its own owner UID.
    Other(Option<u32>),
}

/// Open the directory `path`, following links in it.
fn open_dir(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
}

/// Open `name` in the open directory `parent` as a directory, never through
/// a link. O_DIRECTORY refuses a FIFO or device before any open can block.
fn open_child_dir(parent: &std::fs::File, name: impl AsRef<Path>) -> std::io::Result<Child> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let name = name.as_ref();
    let path = fd_path(parent)?.join(name);
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(dir) => Ok(Child::Dir(dir)),
        Err(e) => match openat_file(
            parent,
            name.as_os_str(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) {
            Ok(fd) => match fd.metadata() {
                Ok(meta) if meta.file_type().is_symlink() => Ok(Child::Link(Some(meta.uid()))),
                Ok(meta) if !meta.is_dir() => Ok(Child::Other(Some(meta.uid()))),
                _ => Err(e),
            },
            Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => Ok(Child::Absent),
            Err(_) => Err(e),
        },
    }
}

/// The path of the open directory `dir` through `/proc/self/fd`. A name
/// joined to it resolves inside that very directory, wherever it has since
/// moved, and never through a link above it. Checked, so that a missing
/// `/proc` is an error rather than an empty directory.
fn fd_path(dir: &std::fs::File) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let (held, seen) = (dir.metadata()?, std::fs::metadata(&path)?);
    if (held.dev(), held.ino()) != (seen.dev(), seen.ino()) {
        return Err(std::io::Error::other(
            "/proc/self/fd does not resolve to the open directory",
        ));
    }
    Ok(path)
}

/// Whether an envelope or keyring directory in an account's tree that
/// cannot be read refuses the uninstall, by its own `owner`: root's does,
/// and so does one whose owner cannot be read, which is never taken from
/// the directory above it. The account's own is only named.
fn unreadable_refuses(owner: Option<u32>, root_uid: u32) -> bool {
    owner.is_none_or(|uid| uid == root_uid)
}

/// Symlinks removed from a verified tree, split by owner so only symlinks
/// owned by `root_uid` retain the TPM SRK while non-root user symlinks are
/// logged without poisoning `data_wiped` or SRK retention.
#[derive(Default)]
struct RemovedLinks {
    root_owned: usize,
    user_owned: usize,
}

/// Remove everything in the open directory `dir`, each entry relative to
/// the directory that holds it and never through a link: an entry is
/// examined without following it, a directory is opened without following
/// it and emptied only when it is the one examined, and a link is removed,
/// not what it points to. An entry that `owners` do not own is left in place
/// and added to `kept`, named below the tree (`at`): an account could have
/// moved it in, and root removing it would delete what that account cannot.
#[cfg(test)]
fn clear_dir(
    dir: &std::fs::File,
    at: &Path,
    owners: &[u32],
    kept: &mut Vec<PathBuf>,
    links: &mut usize,
) -> std::io::Result<()> {
    let mut tracked = RemovedLinks::default();
    clear_dir_tracking_root(dir, at, owners, 0, kept, &mut tracked)?;
    *links += tracked.root_owned + tracked.user_owned;
    Ok(())
}

fn clear_dir_tracking_root(
    dir: &std::fs::File,
    at: &Path,
    owners: &[u32],
    root_uid: u32,
    kept: &mut Vec<PathBuf>,
    links: &mut RemovedLinks,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let here = fd_path(dir)?;
    let names = std::fs::read_dir(&here)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    let gone = |result: std::io::Result<()>| match result {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    for name in names {
        let shown = at.join(&name);
        let seen = match std::fs::symlink_metadata(here.join(&name)) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if !owners.contains(&seen.uid()) {
            kept.push(shown);
            continue;
        }
        if !seen.is_dir() {
            gone(std::fs::remove_file(here.join(&name)))?;
            if seen.file_type().is_symlink() {
                if seen.uid() == root_uid {
                    links.root_owned += 1;
                } else {
                    links.user_owned += 1;
                }
            }
            continue;
        }
        let child = match open_child_dir(dir, &name)? {
            Child::Dir(child) => child,
            Child::Absent => continue,
            // It changed since it was examined.
            Child::Link(_) | Child::Other(_) => {
                kept.push(shown);
                continue;
            }
        };
        let held = child.metadata()?;
        if (held.dev(), held.ino()) != (seen.dev(), seen.ino()) {
            kept.push(shown);
            continue;
        }
        clear_dir_tracking_root(&child, &shown, owners, root_uid, kept, links)?;
        match std::fs::remove_dir(here.join(&name)) {
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                if !kept.iter().any(|path| path.starts_with(&shown)) {
                    kept.push(shown);
                }
            }
            other => gone(other)?,
        }
    }
    Ok(())
}

/// Whether a readable envelope inside a per-account `keyring/` directory is
/// trusted as a live root-sealed envelope.
///
/// Trust `entry_owner == Some(root_uid)` even when `keyring/` itself is owned
/// by the account (legacy/source `IRLUME_STATE_DIR=/home/<user>/.local/share/irlume`
/// where root `irlumed` writes `0600 root:root` envelopes into a user-owned
/// directory), requiring `nlink == 1` when `dir_owner != Some(root_uid)` to
/// reject planted hardlinks on `fs.protected_hardlinks=0` systems.
fn sweep_entry_trusted(
    dir_owner: Option<u32>,
    entry_owner: Option<u32>,
    entry_nlink: Option<u64>,
    root_uid: u32,
) -> bool {
    if entry_owner != Some(root_uid) {
        return false;
    }
    if dir_owner == Some(root_uid) {
        return true;
    }
    entry_nlink == Some(1)
}

/// Hardlink count of a regular file `name` inside `dir`, opened without
/// following symlinks (`None` for symlinks, non-regular files, or errors).
fn entry_regular_nlink(dir: &std::fs::File, name: &std::ffi::OsStr) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    let fd = openat_file(dir, name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC).ok()?;
    let meta = fd.metadata().ok()?;
    meta.file_type().is_file().then(|| meta.nlink())
}

/// Whether the open directory `dir` contains at least one `*.json` entry owned
/// by `owner_uid` (either a single-link regular file or a symlink owned by
/// `owner_uid`), inspected via `openat(..., O_PATH | O_NOFOLLOW)`.
fn dir_has_owned_envelope(dir: &std::fs::File, owner_uid: u32) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let pinned = fd_path(dir)?;
    for entry in std::fs::read_dir(&pinned)? {
        let entry = entry?;
        let name = entry.file_name();
        if Path::new(&name).extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(fd) = openat_file(
            dir,
            &name,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) else {
            continue;
        };
        let Ok(meta) = fd.metadata() else {
            continue;
        };
        if meta.uid() == owner_uid
            && (meta.file_type().is_symlink() || (meta.file_type().is_file() && meta.nlink() == 1))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

impl VerifiedTree {
    /// The tree's keyring directory, never through a link.
    fn keyring(&self) -> std::io::Result<Child> {
        open_child_dir(&self.dir, "keyring")
    }

    /// Whether the tree's keyring directory is owned by `uid` (root outside
    /// tests), contains a single-link `*.json` envelope or symlink owned by
    /// `uid` inside a user-owned `keyring/` directory (legacy/source installs
    /// where `irlumed` wrote root-owned envelopes into `~/.local/share/irlume/keyring`),
    /// or links to a root-owned store ([`Self::linked_root_store`]). One that
    /// cannot be opened is judged by its own owner, not followed; when that
    /// cannot be read either, the answer is unknown.
    fn keeps_store_of(&self, uid: u32) -> Result<bool, String> {
        use std::os::unix::fs::MetadataExt as _;
        let shown = self.path.join("keyring");
        match self.keyring() {
            Ok(Child::Dir(dir)) => {
                let meta = dir
                    .metadata()
                    .map_err(|e| format!("{}: {e}", shown.display()))?;
                if meta.uid() == uid {
                    return Ok(true);
                }
                dir_has_owned_envelope(&dir, uid).map_err(|e| format!("{}: {e}", shown.display()))
            }
            Ok(Child::Link(_)) => self.linked_root_store(uid).map(|store| store.is_some()),
            Ok(_) => Ok(false),
            Err(e) => match self.keyring_owner() {
                Some(owner) => Ok(owner == uid),
                None => Err(format!("{}: {e}", shown.display())),
            },
        }
    }

    /// The owner of the tree's `keyring` entry itself, not followed; `None`
    /// when it cannot be read.
    fn keyring_owner(&self) -> Option<u32> {
        use std::os::unix::fs::MetadataExt as _;
        let tree = fd_path(&self.dir).ok()?;
        std::fs::symlink_metadata(tree.join("keyring"))
            .ok()
            .map(|meta| meta.uid())
    }

    /// Where a link at the tree's `keyring` leads, opened, when BOTH the
    /// symlink itself and its target directory are owned by `root_uid`: a root
    /// irlumed's store linked into the tree, whose tokens the wipe would strand
    /// by removing only the link. Pins `keyring` with `openat(..., O_PATH |
    /// O_NOFOLLOW | O_CLOEXEC)` and reads the link target from that pinned
    /// descriptor via `readlinkat(fd, "")` so an unprivileged account cannot
    /// swap the symlink between ownership verification and target opening.
    /// `None` when the link leads nowhere, into a loop, or to anything else;
    /// an error when where it leads cannot be established.
    fn linked_root_store(&self, root_uid: u32) -> Result<Option<std::fs::File>, String> {
        use std::os::unix::fs::MetadataExt as _;
        let shown = self.path.join("keyring");
        let fail = |e: std::io::Error| format!("{}: {e}", shown.display());
        let nothing = |e: &std::io::Error| is_absent(e) || e.raw_os_error() == Some(libc::ELOOP);
        let link_fd = match openat_file(
            &self.dir,
            std::ffi::OsStr::new("keyring"),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ) {
            Ok(fd) => fd,
            Err(e) if nothing(&e) => return Ok(None),
            Err(e) => return Err(fail(e)),
        };
        let link_meta = link_fd.metadata().map_err(fail)?;
        if !link_meta.file_type().is_symlink() || link_meta.uid() != root_uid {
            return Ok(None);
        }
        let target = match readlink_pinned(&link_fd) {
            Ok(target) => target,
            Err(e) if nothing(&e) => return Ok(None),
            Err(e) => return Err(fail(e)),
        };
        let Some(target_opath) =
            resolve_trusted_dir_from(&self.dir, Path::new(&target), root_uid).map_err(fail)?
        else {
            return Ok(None);
        };
        let dir = match reopen_opath_dir(&target_opath) {
            Ok(dir) => dir,
            Err(e) if nothing(&e) => return Ok(None),
            Err(e) => return Err(fail(e)),
        };
        let owner = dir.metadata().map_err(fail)?.uid();
        Ok((owner == root_uid).then_some(dir))
    }

    /// Disarm every trusted `root_uid`-owned non-token envelope in this
    /// verified tree's `keyring/` directory (enrolled and unenrolled accounts
    /// alike). Mirrors [`Self::sweep`]'s trust boundary: non-root files,
    /// corrupt user junk, dangling user symlinks, forged user tokens, and
    /// hardlinked entries in a non-root `keyring/` dir are ignored without
    /// deleting them or poisoning `left`. Never follows symlinks, re-verifies
    /// `(dev, ino, uid, nlink)` and envelope kind through an `O_NOFOLLOW`
    /// pinned descriptor right before unlinking, never deletes a `root_uid`-
    /// owned GNOME keyring token, ignores concurrent `NotFound` at unlink,
    /// records any refusal or error into `left`, and increments `cleared` only
    /// for envelopes actually removed.
    fn disarm_with(
        &self,
        root_uid: u32,
        unlink: &mut impl FnMut(&Path) -> std::io::Result<()>,
    ) -> (usize, Vec<String>) {
        self.disarm_inner(root_uid, None, None, unlink)
    }

    fn disarm_inner(
        &self,
        root_uid: u32,
        dir_owner_override: Option<u32>,
        entry_owner_override: Option<EntryOwnerOverride<'_>>,
        unlink: &mut impl FnMut(&Path) -> std::io::Result<()>,
    ) -> (usize, Vec<String>) {
        use std::os::unix::fs::MetadataExt as _;
        let mut cleared = 0;
        let mut left = Vec::new();
        let shown = self.path.join("keyring");
        let dir = match self.keyring() {
            Ok(Child::Dir(dir)) => dir,
            Ok(Child::Absent | Child::Link(_) | Child::Other(_)) => return (0, left),
            // Match `sweep_inner`: judge an unopenable `keyring/` by its own
            // owner so an unprivileged user cannot DoS uninstall with chmod 000.
            Err(e) => match self.keyring_owner() {
                Some(owner) if owner != root_uid => return (0, left),
                _ => {
                    left.push(terminal_safe(&format!(
                        "{} (could not open keyring directory: {e})",
                        shown.display()
                    )));
                    return (0, left);
                }
            },
        };
        let dir_owner = dir_owner_override.or_else(|| dir.metadata().ok().map(|meta| meta.uid()));
        let pinned = match fd_path(&dir) {
            Ok(path) => path,
            Err(e) => {
                if unreadable_refuses(dir_owner, root_uid) {
                    left.push(terminal_safe(&format!(
                        "{} (could not pin keyring directory: {e})",
                        shown.display()
                    )));
                }
                return (0, left);
            }
        };
        let entries = match irlume_core::keyring::inspect_sealed_at(&pinned) {
            Ok(entries) => entries,
            Err(e) => {
                if unreadable_refuses(dir_owner, root_uid) {
                    let detail = e
                        .to_string()
                        .replace(&pinned.display().to_string(), &shown.display().to_string());
                    left.push(terminal_safe(&format!(
                        "{} (keyring disarm failed: {detail})",
                        shown.display()
                    )));
                }
                return (0, left);
            }
        };
        for entry in entries {
            let shown_file = shown.join(&entry.file_name);
            let owner = match entry_owner_override {
                Some(override_fn) => override_fn(&entry.file_name, entry.owner),
                None => entry.owner,
            };
            match entry.kind {
                Ok(kind) => {
                    let nlink = if dir_owner == Some(root_uid) {
                        None
                    } else {
                        entry_regular_nlink(&dir, &entry.file_name)
                    };
                    if !sweep_entry_trusted(dir_owner, owner, nlink, root_uid) {
                        continue;
                    }
                    if kind == irlume_core::envelope::SecretKind::GnomeKeyringToken {
                        left.push(terminal_safe(&format!(
                            "{} (GNOME token appeared since preflight; token disarm is \
                             unavailable, so the envelope is left in place)",
                            shown_file.display()
                        )));
                        continue;
                    }
                }
                Err(e) => {
                    if unreadable_refuses(owner, root_uid) {
                        left.push(terminal_safe(&format!(
                            "{} (unreadable root-owned keyring entry left in place: {e})",
                            shown_file.display()
                        )));
                    }
                    continue;
                }
            }
            // Pin and re-verify the entry through `openat(..., O_NOFOLLOW)`
            // before unlinking so a concurrent swap in a user-writable
            // `keyring/` directory can never trick root into deleting a
            // swapped-in GNOME keyring token, symlink, hardlink, or user file.
            let opath = match openat_file(
                &dir,
                &entry.file_name,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) {
                Ok(fd) => fd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    left.push(terminal_safe(&format!(
                        "{} (could not pin envelope before disarm: {e})",
                        shown_file.display()
                    )));
                    continue;
                }
            };
            let meta = match opath.metadata() {
                Ok(meta) => meta,
                Err(e) => {
                    left.push(terminal_safe(&format!(
                        "{} (could not inspect pinned envelope before disarm: {e})",
                        shown_file.display()
                    )));
                    continue;
                }
            };
            if !meta.is_file()
                || meta.uid() != root_uid
                || (dir_owner != Some(root_uid) && meta.nlink() != 1)
            {
                left.push(terminal_safe(&format!(
                    "{} (envelope type, owner, or link count changed before disarm; left in place)",
                    shown_file.display()
                )));
                continue;
            }
            let file = match reopen_opath_file(&opath, root_uid) {
                Ok(file) => file,
                Err(e) => {
                    left.push(terminal_safe(&format!(
                        "{} (could not reopen pinned envelope before disarm: {e})",
                        shown_file.display()
                    )));
                    continue;
                }
            };
            let envelope = match read_pinned_envelope(file) {
                Ok(env) => env,
                Err(e) => {
                    left.push(terminal_safe(&format!(
                        "{} (unreadable envelope before disarm; left in place: {e})",
                        shown_file.display()
                    )));
                    continue;
                }
            };
            if envelope.secret == irlume_core::envelope::SecretKind::GnomeKeyringToken {
                left.push(terminal_safe(&format!(
                    "{} (GNOME token appeared since preflight; token disarm is unavailable, so \
                     the envelope is left in place)",
                    shown_file.display()
                )));
                continue;
            }
            let recheck = match openat_file(
                &dir,
                &entry.file_name,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) {
                Ok(fd) => fd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    left.push(terminal_safe(&format!(
                        "{} (could not recheck envelope before disarm: {e})",
                        shown_file.display()
                    )));
                    continue;
                }
            };
            let now = match recheck.metadata() {
                Ok(meta) => meta,
                Err(e) => {
                    left.push(terminal_safe(&format!(
                        "{} (could not re-inspect envelope before disarm: {e})",
                        shown_file.display()
                    )));
                    continue;
                }
            };
            if !now.is_file()
                || (now.dev(), now.ino(), now.uid(), now.nlink())
                    != (meta.dev(), meta.ino(), meta.uid(), meta.nlink())
                || (dir_owner != Some(root_uid) && now.nlink() != 1)
            {
                left.push(terminal_safe(&format!(
                    "{} (envelope identity changed before disarm; left in place)",
                    shown_file.display()
                )));
                continue;
            }
            let pinned_file = pinned.join(&entry.file_name);
            match unlink(&pinned_file) {
                Ok(()) => cleared += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    eprintln!(
                        "{}",
                        terminal_safe(&format!(
                            "[uninstall] could not disarm keyring seal at {}: {e}",
                            shown_file.display()
                        ))
                    );
                    left.push(terminal_safe(&format!(
                        "{} (could not disarm keyring seal: {e})",
                        shown_file.display()
                    )));
                }
            }
        }
        (cleared, left)
    }

    /// Remove the tree through the directory that holds it, and only while
    /// the name there is still the directory that was verified. A tree that
    /// unlinked and empty counts as removed; a renamed tree does not.
    fn wipe_as(&self, root_uid: u32) -> std::io::Result<RemovedLinks> {
        use std::os::unix::fs::MetadataExt as _;
        let path = fd_path(&self.parent)?.join("irlume");
        let now = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.dir.metadata()?.nlink() == 0
                    && std::fs::read_dir(fd_path(&self.dir)?)?.next().is_none()
                {
                    return Ok(RemovedLinks::default());
                }
                return Err(std::io::Error::other(
                    "held state tree moved; its data is retained",
                ));
            }
            Err(e) => return Err(e),
        };
        let verified = self.dir.metadata()?;
        if !now.is_dir() || (now.dev(), now.ino()) != (verified.dev(), verified.ino()) {
            return Err(std::io::Error::other(
                "it was replaced after it was checked",
            ));
        }
        self.remove_held_as(&[verified.uid(), 0, root_uid], root_uid)
    }

    /// The removal after [`Self::wipe_as`]'s check. The tree is emptied through
    /// the directory held since it was verified ([`clear_dir_tracking_root`]),
    /// so a tree renamed away and replaced after the check is still the one
    /// emptied, and what took its name is never read; that name is then removed
    /// only as an empty directory. What `owners` do not own is left in place
    /// and named in the error.
    #[cfg(test)]
    fn remove_held(&self, owners: &[u32]) -> std::io::Result<usize> {
        self.remove_held_as(owners, 0)
            .map(|links| links.root_owned + links.user_owned)
    }

    fn remove_held_as(&self, owners: &[u32], root_uid: u32) -> std::io::Result<RemovedLinks> {
        let mut kept = Vec::new();
        let mut links = RemovedLinks::default();
        clear_dir_tracking_root(
            &self.dir,
            Path::new(""),
            owners,
            root_uid,
            &mut kept,
            &mut links,
        )?;
        match std::fs::remove_dir(fd_path(&self.parent)?.join("irlume")) {
            Ok(()) => Ok(links),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && kept.is_empty() => Ok(links),
            Err(_) if !kept.is_empty() => Err(std::io::Error::other(terminal_safe(&format!(
                "{} owned by another account, left in place",
                kept.iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )))),
            Err(e) => Err(e),
        }
    }

    /// Count the tree's sealed envelopes into `sweep`. Envelopes owned by
    /// `root_uid` (requiring `nlink == 1` when `keyring/` itself is not owned
    /// by `root_uid`, to protect legacy/source user-owned `keyring/` dirs
    /// without permitting planted hardlinks on `fs.protected_hardlinks=0`) or
    /// reached through a root-owned symlink to a root-owned store/envelope are
    /// classified as live `GnomeKeyringToken` or SRK-dependent holders. User-
    /// owned files (`entry.owner != Some(root_uid)`) are ignored so an
    /// unprivileged user cannot plant fake envelopes to DoS uninstall or poison
    /// SRK retention. Unreadable entries owned by `root_uid` (or with unknown
    /// owner) still refuse fail-closed.
    fn sweep(&self, root_uid: u32, sweep: &mut TokenSweep) -> Result<(), String> {
        self.sweep_inner(root_uid, None, sweep)
    }

    fn sweep_inner(
        &self,
        root_uid: u32,
        dir_owner_override: Option<u32>,
        sweep: &mut TokenSweep,
    ) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt as _;
        let shown = self.path.join("keyring");
        let refuses = |owner: Option<u32>| unreadable_refuses(owner, root_uid);
        let note = |sweep: &mut TokenSweep, what: &Path, why: &str, blocks_srk: bool| {
            let msg = format!("{}: {} {why}", self.account, what.display());
            if blocks_srk {
                sweep.srk_blockers.push(msg.clone());
            }
            sweep.notes.push(msg);
        };
        let unread = |e: &dyn std::fmt::Display| {
            format!(
                "could not be read ({e}); root does not own it, so it does not stop the uninstall"
            )
        };
        let dir = match self.keyring() {
            Ok(Child::Dir(dir)) => dir,
            Ok(Child::Absent) => return Ok(()),
            // The wipe removes only the link; a root store it leads to
            // stays, and the SRK eviction after the wipe would strand a token
            // there, so that store counts as any root store does.
            Ok(Child::Link(owner)) => match self.linked_root_store(root_uid)? {
                Some(dir) => dir,
                None => {
                    note(
                        sweep,
                        &shown,
                        "is a symbolic link to no directory root owns, which is not followed",
                        refuses(owner),
                    );
                    return Ok(());
                }
            },
            Ok(Child::Other(owner)) => {
                note(
                    sweep,
                    &shown,
                    "is not a directory, so it was not read",
                    refuses(owner),
                );
                return Ok(());
            }
            // Judged by its own owner, not the tree's: a root store inside an
            // account's tree cannot be opened (a root-squashed or FUSE mount,
            // an I/O error), or whose it is cannot be read.
            Err(e) => match self.keyring_owner() {
                Some(owner) if owner != root_uid => {
                    note(sweep, &shown, &unread(&e), false);
                    return Ok(());
                }
                _ => return Err(format!("{}: {e}", shown.display())),
            },
        };
        let dir_owner = dir_owner_override.or_else(|| dir.metadata().ok().map(|meta| meta.uid()));
        let listed = fd_path(&dir).map_err(|e| e.to_string()).and_then(|pinned| {
            irlume_core::keyring::inspect_sealed_at(&pinned).map_err(|e| {
                e.to_string()
                    .replace(&pinned.display().to_string(), &shown.display().to_string())
            })
        });
        let entries = match listed {
            Ok(entries) => entries,
            Err(e) if refuses(dir_owner) => return Err(format!("{}: {e}", shown.display())),
            Err(e) => {
                note(sweep, &shown, &unread(&e), false);
                return Ok(());
            }
        };
        for entry in entries {
            let file = shown.join(&entry.file_name);
            match entry.kind {
                Ok(kind) => {
                    let nlink = if dir_owner == Some(root_uid) {
                        None
                    } else {
                        entry_regular_nlink(&dir, &entry.file_name)
                    };
                    if sweep_entry_trusted(dir_owner, entry.owner, nlink, root_uid) {
                        sweep.count(entry.user, kind);
                    } else if kind == irlume_core::envelope::SecretKind::GnomeKeyringToken {
                        note(
                            sweep,
                            &file,
                            "is not a root-owned single-link envelope; ignored as a sealed keyring token",
                            false,
                        );
                    }
                }
                // An envelope root owns, linked in via a root-owned symlink
                // under an envelope's name: the wipe removes only the link, so
                // its token counts.
                Err(e) => match linked_root_envelope(&dir, &entry.file_name, root_uid) {
                    Some(kind) => sweep.count(entry.user, kind),
                    None if refuses(entry.owner) => {
                        return Err(format!("{}: {e}", file.display()));
                    }
                    None => note(sweep, &file, &unread(&e), false),
                },
            }
        }
        Ok(())
    }
}

/// Test hook overriding observed entry ownership for mixed-owner directory
/// unit tests without requiring root privileges.
type EntryOwnerOverride<'a> = &'a dyn Fn(&std::ffi::OsStr, Option<u32>) -> Option<u32>;

/// Read and validate a [`irlume_core::envelope::SealedEnvelope`] from an
/// already-opened regular-file descriptor without touching any path again.
fn read_pinned_envelope(
    file: std::fs::File,
) -> Result<irlume_core::envelope::SealedEnvelope, String> {
    use std::io::Read as _;
    let max_bytes = irlume_core::envelope::MAX_ENVELOPE_BYTES;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("sealed envelope exceeds {max_bytes} bytes"));
    }
    let envelope: irlume_core::envelope::SealedEnvelope =
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if envelope.version != irlume_core::envelope::CURRENT_VERSION {
        return Err(format!(
            "unsupported TPM envelope version: {}",
            envelope.version
        ));
    }
    Ok(envelope)
}

/// What a root-owned link at an envelope's name in the open keyring directory
/// `keyring` seals, when it resolves through trusted `openat` traversal
/// (rejecting any non-root symlink at any depth, never calling
/// `std::fs::canonicalize`) to a regular file `root_uid` owns that loads as an
/// envelope: one a root irlumed wrote, linked there. `None` for any non-link,
/// non-root symlink, untrusted ancestor symlink, or non-envelope target.
fn linked_root_envelope(
    keyring: &std::fs::File,
    name: &std::ffi::OsStr,
    root_uid: u32,
) -> Option<irlume_core::envelope::SecretKind> {
    use std::os::unix::fs::MetadataExt as _;

    let link_fd = openat_file(
        keyring,
        name,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
    .ok()?;
    let link_meta = link_fd.metadata().ok()?;
    if !link_meta.file_type().is_symlink() || link_meta.uid() != root_uid {
        return None;
    }
    let target = readlink_pinned(&link_fd).ok()?;
    let target_opath = resolve_trusted_file_from(keyring, Path::new(&target), root_uid).ok()??;
    let file = reopen_opath_file(&target_opath, root_uid).ok()?;
    read_pinned_envelope(file).ok().map(|env| env.secret)
}

/// Disarm every non-token envelope in the default keyring directory, including
/// accounts without a face enrollment. Refuses GNOME keyring tokens and
/// unreadable entries, pushes any error into the returned list, and increments
/// the count only for envelopes actually removed.
fn disarm_default_keyring() -> (usize, Vec<String>) {
    disarm_default_keyring_with(
        &irlume_core::keyring::keyring_dir(),
        irlume_core::keyring::list_sealed_kinds(),
        irlume_core::keyring::forget_non_token,
    )
}

fn disarm_default_keyring_with(
    keyring_dir: &Path,
    listed: irlume_common::Result<Vec<(String, irlume_core::envelope::SecretKind)>>,
    mut forget: impl FnMut(&str) -> irlume_common::Result<()>,
) -> (usize, Vec<String>) {
    let mut cleared = 0;
    let mut left = Vec::new();
    let entries = match listed {
        Ok(entries) => entries,
        Err(e) => {
            left.push(terminal_safe(&format!(
                "{} (keyring disarm failed: {e})",
                keyring_dir.display()
            )));
            return (0, left);
        }
    };
    for (user, kind) in entries {
        let path = keyring_dir.join(format!("{user}.json"));
        if kind == irlume_core::envelope::SecretKind::GnomeKeyringToken {
            left.push(terminal_safe(&format!(
                "{} (GNOME token appeared since preflight; token disarm is unavailable, so the \
                 envelope is left in place)",
                path.display()
            )));
            continue;
        }
        match forget(&user) {
            Ok(()) => cleared += 1,
            Err(e) => {
                eprintln!(
                    "{}",
                    terminal_safe(&format!(
                        "[uninstall] could not disarm keyring seal for {user} at {}: {e}",
                        path.display()
                    ))
                );
                left.push(terminal_safe(&format!(
                    "{} (could not disarm keyring seal: {e})",
                    path.display()
                )));
            }
        }
    }
    (cleared, left)
}

/// Disarm every trusted root-owned non-token seal in the verified trees of
/// `homes`. Returns the number of envelopes actually removed and any errors or
/// refused entries.
fn disarm_home_trees(homes: &[HomeTree]) -> (usize, Vec<String>) {
    disarm_home_trees_as(homes, 0)
}

/// [`disarm_home_trees`] with root's uid injected (for tests that stand in for
/// root), matching [`wipe_home_trees_as`] and [`VerifiedTree::sweep`].
fn disarm_home_trees_as(homes: &[HomeTree], root_uid: u32) -> (usize, Vec<String>) {
    disarm_home_trees_with(homes, root_uid, |path| std::fs::remove_file(path))
}

fn disarm_home_trees_with(
    homes: &[HomeTree],
    root_uid: u32,
    mut unlink: impl FnMut(&Path) -> std::io::Result<()>,
) -> (usize, Vec<String>) {
    let mut cleared = 0;
    let mut left = Vec::new();
    for home in homes {
        if let HomeTree::Verified(tree) = home {
            let (tree_cleared, tree_left) = tree.disarm_with(root_uid, &mut unlink);
            cleared += tree_cleared;
            left.extend(tree_left);
        }
    }
    (cleared, left)
}

/// Remove the verified trees of `homes`, and return what still holds data
/// for the report: a tree that could not be removed, every skipped tree owned
/// by root (or holding a root-owned keyring store), and any root-owned symlink
/// removed without following.
fn wipe_home_trees(homes: &[HomeTree]) -> Vec<String> {
    wipe_home_trees_as(homes, 0)
}

/// [`wipe_home_trees`] with root's uid injected (for tests that stand in for
/// root). Only root-owned symbolic links and root-owned (or root-store-holding
/// or uninspectable) skipped trees are reported in `data_left` to retain the
/// TPM SRK; user-owned symlinks/skipped entries are logged without poisoning
/// `data_wiped` or SRK retention.
fn wipe_home_trees_as(homes: &[HomeTree], root_uid: u32) -> Vec<String> {
    let mut left = Vec::new();
    for home in homes {
        match home {
            HomeTree::Verified(tree) => match tree.wipe_as(root_uid) {
                Ok(links) => {
                    if links.user_owned > 0 {
                        eprintln!(
                            "[uninstall] {} (removed; ignored {} non-root symbolic link(s) without following)",
                            terminal_safe(&tree.path.display().to_string()),
                            links.user_owned
                        );
                    }
                    if links.root_owned > 0 {
                        left.push(format!(
                            "{} (removed; it held {} symbolic link(s), removed without following them, \
                             so what they led to was not examined and the TPM storage key is kept)",
                            terminal_safe(&tree.path.display().to_string()),
                            links.root_owned
                        ));
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[uninstall] could not remove {}: {e} (files remain)",
                        terminal_safe(&tree.path.display().to_string())
                    );
                    left.push(format!(
                        "{} (user state)",
                        terminal_safe(&tree.path.display().to_string())
                    ));
                }
            },
            HomeTree::Skipped {
                path,
                reason,
                entry_owner,
                ..
            } => {
                let blocks_srk = unreadable_refuses(*entry_owner, root_uid)
                    || !matches!(skipped_tree_keyring(path, root_uid), Ok(None));
                if blocks_srk {
                    left.push(format!(
                        "{} (user state, not removed: {reason})",
                        terminal_safe(&path.display().to_string())
                    ));
                } else {
                    eprintln!(
                        "[uninstall] {} (non-root user state skipped: {reason})",
                        terminal_safe(&path.display().to_string())
                    );
                }
            }
        }
    }
    left
}

/// What the token guard found.
#[derive(Debug, Default)]
struct TokenSweep {
    /// The accounts whose sealed envelope is a GNOME keyring token.
    holders: Vec<String>,
    /// Every kind still depends on the SRK, not only GNOME tokens.
    envelopes: Vec<String>,
    /// Advisory and blocking notes by path, for stderr output.
    notes: Vec<String>,
    /// Subset of `notes` that are root-owned, unknown-owner, or hold a
    /// root-owned keyring store and therefore block SRK eviction.
    srk_blockers: Vec<String>,
}

impl TokenSweep {
    fn srk_survivors(self) -> Result<Vec<String>, String> {
        match self.srk_blockers.into_iter().next() {
            Some(note) => Err(note),
            None => Ok(self.envelopes),
        }
    }

    fn collect(&mut self, sealed: Vec<(String, irlume_core::envelope::SecretKind)>) {
        for (user, kind) in sealed {
            self.count(user, kind);
        }
    }

    fn count(&mut self, user: String, kind: irlume_core::envelope::SecretKind) {
        if !self.envelopes.contains(&user) {
            self.envelopes.push(user.clone());
        }
        if kind == irlume_core::envelope::SecretKind::GnomeKeyringToken
            && !self.holders.contains(&user)
        {
            self.holders.push(user);
        }
    }
}

/// The state root irlumed's unit names, when it is not `default` and exists
/// or cannot be inspected (reading it then fails and the sweep refuses,
/// instead of quietly leaving out the store the daemon uses).
/// `install-host.sh` writes it for a source install whatever account ran it
/// (one resolved through NSS, or with a UID outside the human range).
fn unit_state_roots(snapshot: &runtime_environment::Snapshot, default: &Path) -> Vec<PathBuf> {
    snapshot.disk.values[0]
        .clone()
        .filter(|root| root != default)
        .into_iter()
        .collect()
}

/// systemd's unit directories for system services, highest precedence first.
const UNIT_LAYERS: [&str; 12] = [
    "etc/systemd/system.control",
    "run/systemd/system.control",
    "run/systemd/transient",
    "run/systemd/generator.early",
    "etc/systemd/system",
    "etc/systemd/system.attached",
    "run/systemd/system",
    "run/systemd/system.attached",
    "run/systemd/generator",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
    "run/systemd/generator.late",
];

/// A directory variable selected on disk, verified against a running system
/// daemon when present: the unit file from the highest layer that has one
/// (`install-host.sh` writes /etc, a package ships /usr/lib), then every
/// layer's drop-ins merged by name, a higher layer's file masking a lower
/// one's, applied in name order; the last assignment wins, and an empty
/// `Environment=` resets. A file that exists and cannot be read is an error:
/// the directory it would name is unknown.
#[cfg(test)]
fn unit_env_under(root: &Path, var: &str) -> Result<Option<PathBuf>, String> {
    let texts = unit_texts_under(root)?;
    unit_environment::value(root, &texts, var)
}

/// A directory variable as irlumed gets it from systemd ([`daemon_env`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DaemonEnv {
    /// Set to this absolute directory.
    Set(PathBuf),
    /// Not set: irlumed uses its default.
    NotSet,
    /// Cannot be told from here: the unit reads an `EnvironmentFile=` or
    /// passes the variable from the manager's own environment
    /// (`PassEnvironment=`), a value is relative or quoted in a way not
    /// decoded here, or systemd cannot be asked while irlumed's unit is
    /// installed.
    Unknown,
}

/// `var` as systemd assembles irlumed's environment (systemd.exec(5),
/// "Environment variables in spawned processes"), later sources winning:
/// the manager's global environment (`systemctl show-environment`), the
/// manager's own environment where `PassEnvironment=` names it, the unit's
/// `Environment=`, and its `EnvironmentFile=`s; `UnsetEnvironment=` removes
/// it at the end. The unit's lists come from the manager (`systemctl show
/// irlumed.service`), which has merged every drop-in. With no irlumed unit
/// loaded, it is not set.
pub(crate) fn daemon_env(var: &str) -> DaemonEnv {
    let systemctl = |args: &[&str]| {
        let path = irlume_common::platform::SystemCommand::Systemctl.path()?;
        let out = std::process::Command::new(path)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        // In a chroot, or offline, systemctl skips these verbs and exits 0
        // with nothing on stdout.
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        (out.status.success() && !text.trim().is_empty()).then_some(text)
    };
    let unit = systemctl(&[
        "show",
        "irlumed.service",
        "-p",
        "LoadState",
        "-p",
        "Environment",
        "-p",
        "EnvironmentFiles",
        "-p",
        "PassEnvironment",
        "-p",
        "UnsetEnvironment",
    ]);
    daemon_env_from(
        var,
        unit.as_deref(),
        || systemctl(&["show-environment"]),
        || unit_texts_under(Path::new("/")).map(|texts| !texts.is_empty()),
    )
}

/// [`daemon_env`] over `systemctl show` output (`None` when systemd could not
/// be asked), the global environment (`None` likewise) and whether an
/// irlumed unit file is installed.
fn daemon_env_from(
    var: &str,
    unit: Option<&str>,
    global: impl FnOnce() -> Option<String>,
    unit_installed: impl FnOnce() -> Result<bool, String>,
) -> DaemonEnv {
    let property = |name: &str| {
        unit?.lines().find_map(|line| {
            line.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
        })
    };
    let words = |name: &str| -> Vec<String> {
        property(name)
            .unwrap_or("")
            .split_whitespace()
            .map(|word| word.trim_matches('"').to_string())
            .collect()
    };
    match property("LoadState") {
        Some("loaded") => {}
        Some(_) => return DaemonEnv::NotSet,
        // systemd could not be asked: without a unit file irlumed is not a
        // systemd service here; with one, its environment is unknown.
        None => {
            return match unit_installed() {
                Ok(false) => DaemonEnv::NotSet,
                _ => DaemonEnv::Unknown,
            }
        }
    }
    if property("EnvironmentFiles").is_some_and(|files| !files.trim().is_empty()) {
        return DaemonEnv::Unknown;
    }
    let assignment = format!("{var}=");
    let value = match property("Environment").filter(|env| env.contains(&assignment)) {
        // A value with a space or an escape is printed in a form not decoded
        // here.
        Some(env) if env.contains(['"', '\\', '\'']) => return DaemonEnv::Unknown,
        Some(env) => env
            .split_whitespace()
            .filter_map(|word| word.strip_prefix(&assignment))
            .next_back()
            .map(str::to_string),
        None => None,
    };
    let value = match value {
        Some(value) => value,
        None if words("PassEnvironment").iter().any(|name| name == var) => {
            return DaemonEnv::Unknown
        }
        None => {
            let Some(global) = global() else {
                return DaemonEnv::Unknown;
            };
            match global_env_in(&global, var) {
                Ok(Some(value)) => value,
                Ok(None) => return DaemonEnv::NotSet,
                Err(()) => return DaemonEnv::Unknown,
            }
        }
    };
    let unset = words("UnsetEnvironment");
    if unset
        .iter()
        .any(|word| *word == var || *word == format!("{var}={value}"))
    {
        return DaemonEnv::NotSet;
    }
    // irlumed takes a relative value against its working directory; it is
    // not resolved here.
    if value.starts_with('/') {
        DaemonEnv::Set(PathBuf::from(value))
    } else {
        DaemonEnv::Unknown
    }
}

/// `var` in `systemctl show-environment` output, one `NAME=value` per line.
/// A value systemd had to quote (`$'...'`, for characters outside its plain
/// set) is not decoded here: `Err`.
fn global_env_in(text: &str, var: &str) -> Result<Option<String>, ()> {
    let mut found = None;
    for line in text.lines() {
        if let Some(value) = line
            .strip_prefix(var)
            .and_then(|rest| rest.strip_prefix('='))
        {
            if value.starts_with("$'") {
                return Err(());
            }
            found = Some(value.to_string());
        }
    }
    Ok(found)
}

/// The text of irlumed's unit, the highest layer's, then its drop-ins merged
/// by name in name order. A file that exists and cannot be
/// read is an error.
fn unit_texts_under(root: &Path) -> Result<Vec<String>, String> {
    let read = |path: &Path| {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(meta) if meta.file_type().is_symlink() => {
                if std::fs::read_link(path).ok().as_deref() == Some(Path::new("/dev/null")) {
                    return Ok(Some(String::new())); // a mask, not a lower-layer fallback
                }
                if path.file_name().is_some_and(|n| n == "irlumed.service") {
                    let target = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
                    if target.extension().is_some_and(|e| e == "service")
                        && target.file_name() != path.file_name()
                    {
                        return Err("irlumed aliases another service; its additional drop-ins are unresolved".into());
                    }
                }
            }
            _ => {}
        }
        unit_environment::read_text(path).map(Some)
    };
    let mut texts = Vec::new();
    for layer in UNIT_LAYERS {
        if let Some(text) = read(&root.join(layer).join("irlumed.service"))? {
            texts.push(text);
            break;
        }
    }
    let mut drop_ins: std::collections::BTreeMap<std::ffi::OsString, PathBuf> =
        std::collections::BTreeMap::new();
    // Name-specific drop-ins take precedence over service-wide ones even
    // across layers. Names that differ still apply in lexical order.
    for dir in ["irlumed.service.d", "service.d"]
        .into_iter()
        .flat_map(|name| {
            UNIT_LAYERS
                .into_iter()
                .map(move |layer| root.join(layer).join(name))
        })
    {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        for entry in entries {
            let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if path.extension().is_some_and(|ext| ext == "conf") {
                if let Some(name) = path.file_name() {
                    // Layers come highest first: the first file of a name wins.
                    drop_ins.entry(name.to_os_string()).or_insert(path);
                }
            }
        }
    }
    for path in drop_ins.values() {
        texts.extend(read(path)?);
    }
    Ok(texts)
}

/// The keyring directory irlumed's unit points `IRLUME_KEYRING_DIR` at, when
/// it is not the one this process uses: a separately started CLI does not
/// inherit the daemon's environment, so its own default misses that store.
fn unit_keyring_dirs(snapshot: &runtime_environment::Snapshot) -> Vec<PathBuf> {
    snapshot.disk.values[1].clone().into_iter().collect()
}

/// Root's home in a passwd text (uid 0), `None` when it names none.
fn root_home_in(passwd: &str) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.get(2) == Some(&"0"))
            .then(|| fields.get(5).filter(|home| home.starts_with('/')))
            .flatten()
            .map(PathBuf::from)
    })
}

/// Users whose sealed envelope anywhere on this host is a GNOME keyring
/// token, with what the sweep passed over, or the store description on a
/// read failure that refuses. An envelope this cannot read is not one that
/// holds no token (the guard's own contract), so a failure refuses, except in
/// a per-account tree for what root does not own ([`VerifiedTree::sweep`]).
fn sealed_token_holders() -> Result<TokenSweep, String> {
    let default = irlume_common::state_dir();
    let snapshot = runtime_environment::capture()?;
    sealed_token_holders_with(
        irlume_core::keyring::list_sealed_kinds(),
        &home_trees(&sweep_accounts(), &default),
        &unit_state_roots(&snapshot, &default),
        &unit_keyring_dirs(&snapshot),
        0,
    )
}

/// [`sealed_token_holders`] for the login guards (`login disable`, a
/// stranding enable, a machine rollback): a per-user state root counts only
/// when its keyring directory is a real directory owned by root, which only
/// a root irlumed writes. A user owns their home, so without that anyone
/// could plant an envelope, or an unreadable one, that makes a root disable
/// refuse, and the machine API has no `--force` past it. The uninstall sweep
/// deletes those trees, so it counts every envelope in them that it can
/// read, and refuses on one it cannot only when root owns it.
pub(crate) fn root_sealed_token_holders() -> Result<Vec<String>, String> {
    let default = irlume_common::state_dir();
    let snapshot = runtime_environment::capture()?;
    let mut homes = Vec::new();
    let mut dirs = Vec::new();
    for home in home_trees(&sweep_accounts(), &default) {
        match home {
            HomeTree::Verified(tree) => {
                if tree.keeps_store_of(0)? {
                    homes.push(HomeTree::Verified(tree));
                }
            }
            // A tree uninstall does not remove can still hold a keyring
            // store a root irlumed wrote, and a login stack may deliver its
            // token: the guards keep counting it, through the directory the
            // check held (sealed_token_holders_with).
            skipped @ HomeTree::Skipped { .. } => homes.push(skipped),
        }
    }
    // What irlumed's own unit names is trusted by where it comes from (a unit
    // file only root writes), links followed as irlumed follows them.
    let roots = unit_state_roots(&snapshot, &default);
    dirs.extend(unit_keyring_dirs(&snapshot));
    Ok(sealed_token_holders_with(
        irlume_core::keyring::list_sealed_kinds(),
        &homes,
        &roots,
        &dirs,
        0,
    )?
    .holders)
}

/// A keyring store in a tree uninstall skips, held open: the directory the
/// ownership check was made on, and the path it is named by in messages.
struct HeldStore {
    shown: PathBuf,
    dir: std::fs::File,
}

impl HeldStore {
    /// The sealed envelopes in the held directory, read through its
    /// descriptor (so a directory put at its path since the check is never
    /// read), bounded and without following a link at an envelope's name.
    fn sealed_kinds(&self) -> Result<Vec<(String, irlume_core::envelope::SecretKind)>, String> {
        let shown = self.shown.display().to_string();
        let pinned = fd_path(&self.dir).map_err(|e| format!("{shown}: {e}"))?;
        irlume_core::keyring::list_sealed_kinds_at(&pinned).map_err(|e| {
            format!(
                "{shown}: {}",
                e.to_string().replace(&pinned.display().to_string(), &shown)
            )
        })
    }
}

/// Open `name` relative to `dir` with the given `libc::openat` flags.
fn openat_file(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    flags: libc::c_int,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    let c_name = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path component contains interior NUL",
        )
    })?;
    // SAFETY: `dir` is an open file descriptor owned by the caller and `c_name`
    // is a valid NUL-terminated string. `flags` never includes `O_CREAT`.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c_name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened descriptor returned by `openat`.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Open `/` with `O_PATH | O_DIRECTORY | O_CLOEXEC` as an anchor for race-free
/// component-by-component traversal.
fn open_root_opath() -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: `"/"` is a static NUL-terminated path and no `O_CREAT` flag is set.
    let fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened descriptor returned by `open`.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Read the target of a symbolic link pinned via `O_PATH | O_NOFOLLOW` using
/// Linux's empty-path `readlinkat(fd, "")` so the symlink cannot be swapped
/// between ownership verification and target resolution.
fn readlink_pinned(link_fd: &std::fs::File) -> std::io::Result<std::ffi::OsString> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::ffi::OsStringExt as _;
    const MAX_LINK_BYTES: usize = 65_536;
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        // SAFETY: `link_fd` is an open `O_PATH | O_NOFOLLOW` symlink descriptor,
        // `c""` is a valid empty NUL-terminated string (Linux >= 2.6.39), and
        // `buf` has `buf.len()` writable bytes.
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
        let Ok(len) = usize::try_from(n) else {
            return Err(std::io::Error::other("readlinkat returned negative length"));
        };
        if len < buf.len() {
            buf.truncate(len);
            return Ok(std::ffi::OsString::from_vec(buf));
        }
        if cap >= MAX_LINK_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "symbolic link target exceeds maximum length",
            ));
        }
        cap = cap.saturating_mul(2).min(MAX_LINK_BYTES);
    }
}

/// Reopen a pinned `O_PATH` directory descriptor as a readable directory via
/// `/proc/self/fd/<fd>`, verifying `(dev, ino)` identity matches the pinned
/// inode.
fn reopen_opath_dir(opath: &std::fs::File) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let expected = opath.metadata()?;
    let proc_path = format!("/proc/self/fd/{}", opath.as_raw_fd());
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(&proc_path)?;
    let actual = dir.metadata()?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err(std::io::Error::other(
            "/proc/self/fd did not resolve to the pinned directory",
        ));
    }
    Ok(dir)
}

/// Reopen a pinned `O_PATH` regular-file descriptor owned by `root_uid` as a
/// readable file via `/proc/self/fd/<fd>` with `O_NONBLOCK | O_CLOEXEC`,
/// verifying `(dev, ino)`, regular file type, and ownership match the pinned
/// inode.
fn reopen_opath_file(opath: &std::fs::File, root_uid: u32) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let expected = opath.metadata()?;
    if !expected.is_file() || expected.uid() != root_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "pinned target is not a regular file owned by expected root uid",
        ));
    }
    let proc_path = format!("/proc/self/fd/{}", opath.as_raw_fd());
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&proc_path)?;
    let actual = file.metadata()?;
    if !actual.is_file()
        || actual.uid() != root_uid
        || (actual.dev(), actual.ino()) != (expected.dev(), expected.ino())
    {
        return Err(std::io::Error::other(
            "/proc/self/fd did not resolve to the pinned regular file",
        ));
    }
    Ok(file)
}

/// Walk `path` component-by-component from `start` (or `/` when `path` is
/// absolute) using `openat(..., O_PATH | O_NOFOLLOW | O_CLOEXEC)`, rejecting
/// any symbolic link not owned by `root_uid` at any depth. Returns `Ok(None)`
/// when the target does not exist, hits a non-directory, hits a symlink loop,
/// or traverses a non-root symbolic link; returns `Err` when traversal cannot
/// be verified (for example `EACCES`), keeping callers fail-closed.
fn resolve_trusted_dir_from(
    start: &std::fs::File,
    path: &Path,
    root_uid: u32,
) -> std::io::Result<Option<std::fs::File>> {
    resolve_trusted_opath_from(start, path, root_uid, true)
}

/// Same component-by-component `openat(..., O_PATH | O_NOFOLLOW | O_CLOEXEC)`
/// traversal as [`resolve_trusted_dir_from`], resolving to a final regular file
/// owned by `root_uid` instead of a directory (and rejecting any non-root
/// symlink at any depth, including the final target).
fn resolve_trusted_file_from(
    start: &std::fs::File,
    path: &Path,
    root_uid: u32,
) -> std::io::Result<Option<std::fs::File>> {
    resolve_trusted_opath_from(start, path, root_uid, false)
}

fn resolve_trusted_opath_from(
    start: &std::fs::File,
    path: &Path,
    root_uid: u32,
    want_dir: bool,
) -> std::io::Result<Option<std::fs::File>> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Component;

    enum Step {
        Root,
        Parent,
        Normal(OsString),
    }

    fn push_front_components(queue: &mut VecDeque<Step>, path: &Path) {
        let mut steps = Vec::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => steps.push(Step::Root),
                Component::CurDir => {}
                Component::ParentDir => steps.push(Step::Parent),
                Component::Normal(name) => steps.push(Step::Normal(name.to_os_string())),
                Component::Prefix(_) => {}
            }
        }
        for step in steps.into_iter().rev() {
            queue.push_front(step);
        }
    }

    const MAX_SYMLINK_HOPS: usize = 40;
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    let nothing = |e: &std::io::Error| is_absent(e) || e.raw_os_error() == Some(libc::ELOOP);
    let mut queue = VecDeque::new();
    push_front_components(&mut queue, path);
    let mut owned: Option<std::fs::File> = None;
    let mut hops = 0usize;

    while let Some(step) = queue.pop_front() {
        match step {
            Step::Root => {
                owned = Some(open_root_opath()?);
            }
            Step::Parent => {
                let cur = owned.as_ref().unwrap_or(start);
                match openat_file(
                    cur,
                    std::ffi::OsStr::new(".."),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                ) {
                    Ok(next) => owned = Some(next),
                    Err(e) if nothing(&e) => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
            Step::Normal(name) => {
                let cur = owned.as_ref().unwrap_or(start);
                let next = match openat_file(
                    cur,
                    &name,
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ) {
                    Ok(fd) => fd,
                    Err(e) if nothing(&e) => return Ok(None),
                    Err(e) => return Err(e),
                };
                let meta = next.metadata()?;
                if meta.file_type().is_symlink() {
                    if meta.uid() != root_uid {
                        return Ok(None);
                    }
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Ok(None);
                    }
                    let target = match readlink_pinned(&next) {
                        Ok(target) => target,
                        Err(e) if nothing(&e) => return Ok(None),
                        Err(e) => return Err(e),
                    };
                    if target.is_empty() {
                        return Ok(None);
                    }
                    push_front_components(&mut queue, Path::new(&target));
                } else if meta.is_dir() {
                    owned = Some(next);
                } else if !want_dir && queue.is_empty() && meta.is_file() && meta.uid() == root_uid
                {
                    return Ok(Some(next));
                } else {
                    return Ok(None);
                }
            }
        }
    }

    if !want_dir {
        return Ok(None);
    }
    match owned {
        Some(fd) => Ok(Some(fd)),
        None => start.try_clone().map(Some),
    }
}

/// The keyring store in a per-account tree uninstall skips, when it is a
/// directory that `root_uid` owns: the uninstall and login guards count its
/// tokens although the tree is not removed. A link at the store's name is
/// followed only to such a directory (a root irlumed's store linked there),
/// and the store is then named by where the link leads, as
/// [`VerifiedTree::linked_root_store`] does for a tree that is removed; a
/// link to anything else, to nothing or into a loop is no store, and so is a
/// path that cannot be followed because of a loop or a non-root symlink at
/// any ancestor depth. The directory is pinned and opened via `openat` and
/// `/proc/self/fd` without pathname TOCTOU, and its owner is read from the
/// open directory, which is what the guards then read
/// ([`HeldStore::sealed_kinds`]). `Ok(None)` when there is no such store; an
/// error when whether there is one cannot be established, so the guards stay
/// fail-closed.
fn skipped_tree_keyring(tree: &Path, root_uid: u32) -> Result<Option<HeldStore>, String> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let keyring = tree.join("keyring");
    let fail = |e: std::io::Error| format!("{}: {e}", keyring.display());
    let nothing = |e: &std::io::Error| is_absent(e) || e.raw_os_error() == Some(libc::ELOOP);
    if !tree.is_absolute() {
        return Ok(None);
    }
    let root_fd = open_root_opath().map_err(fail)?;
    let Some(tree_fd) = resolve_trusted_dir_from(&root_fd, tree, root_uid).map_err(fail)? else {
        return Ok(None);
    };
    let entry = match openat_file(
        &tree_fd,
        std::ffi::OsStr::new("keyring"),
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    ) {
        Ok(fd) => fd,
        Err(e) if nothing(&e) => return Ok(None),
        Err(e) => return Err(fail(e)),
    };
    let meta = entry.metadata().map_err(fail)?;
    let (shown, dir) = if meta.file_type().is_symlink() {
        if meta.uid() != root_uid {
            return Ok(None);
        }
        let target = match readlink_pinned(&entry) {
            Ok(target) => target,
            Err(e) if nothing(&e) => return Ok(None),
            Err(e) => return Err(fail(e)),
        };
        let Some(target_opath) =
            resolve_trusted_dir_from(&tree_fd, Path::new(&target), root_uid).map_err(fail)?
        else {
            return Ok(None);
        };
        let dir = match reopen_opath_dir(&target_opath) {
            Ok(dir) => dir,
            Err(e) if nothing(&e) => return Ok(None),
            Err(e) => return Err(fail(e)),
        };
        let shown = std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .unwrap_or_else(|_| {
                if Path::new(&target).is_absolute() {
                    PathBuf::from(&target)
                } else {
                    tree.join(&target)
                }
            });
        (shown, dir)
    } else if meta.is_dir() {
        if meta.uid() != root_uid {
            return Ok(None);
        }
        let dir = match reopen_opath_dir(&entry) {
            Ok(dir) => dir,
            Err(e) if nothing(&e) => return Ok(None),
            Err(e) => return Err(fail(e)),
        };
        (keyring.clone(), dir)
    } else {
        return Ok(None);
    };
    let owner = dir.metadata().map_err(fail)?.uid();
    Ok((owner == root_uid).then_some(HeldStore { shown, dir }))
}

/// `Ok` when a completed sweep found no GNOME keyring token. A token keeps
/// every envelope and tree in place: token disarm is unavailable (ADR-0003,
/// amendment 2026-11-10), so removing its envelope would leave that login
/// keyring keyed to a secret nothing holds. A sweep that could not complete
/// is passed through, because a store it could not read may hold one.
fn token_free(sweep: Result<TokenSweep, String>) -> Result<(), String> {
    let sweep = sweep?;
    if sweep.holders.is_empty() {
        Ok(())
    } else {
        Err(format!("GNOME token holders: {}", sweep.holders.join(", ")))
    }
}

/// [`sealed_token_holders`] with the default-root enumeration, the
/// per-account trees, the unit's roots and keyring directories, and root's
/// uid injected, so the sweep and the failure contract are unit-testable.
/// Its notes, holders and error name files an account named, so they come
/// back [`terminal_safe`].
fn sealed_token_holders_with(
    default: irlume_common::Result<Vec<(String, irlume_core::envelope::SecretKind)>>,
    homes: &[HomeTree],
    roots: &[PathBuf],
    keyring_dirs: &[PathBuf],
    root_uid: u32,
) -> Result<TokenSweep, String> {
    match sweep_sealed_token_holders(default, homes, roots, keyring_dirs, root_uid) {
        Ok(sweep) => Ok(TokenSweep {
            holders: sweep.holders.iter().map(|h| terminal_safe(h)).collect(),
            envelopes: sweep.envelopes.iter().map(|h| terminal_safe(h)).collect(),
            notes: sweep.notes.iter().map(|n| terminal_safe(n)).collect(),
            srk_blockers: sweep
                .srk_blockers
                .iter()
                .map(|n| terminal_safe(n))
                .collect(),
        }),
        Err(e) => Err(terminal_safe(&e)),
    }
}

/// Text that may hold a name an account chose, for the terminal: each
/// control character, and each invisible formatting character that changes
/// how the text around it is shown (bidirectional marks, embeddings,
/// overrides and isolates, zero-width characters), is written as its escape
/// (`\u{1b}`, `\n`, `\u{202e}`), so a crafted file name cannot move the
/// cursor, recolor, reorder or forge a line of the output.
fn terminal_safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || is_format_char(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Invisible Unicode formatting characters that change how the text around
/// them is displayed: the Arabic letter mark, zero-width space, joiners and
/// direction marks, bidirectional embeddings and overrides, the word joiner
/// and invisible operators, bidirectional isolates, and the byte-order mark.
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

fn sweep_sealed_token_holders(
    default: irlume_common::Result<Vec<(String, irlume_core::envelope::SecretKind)>>,
    homes: &[HomeTree],
    roots: &[PathBuf],
    keyring_dirs: &[PathBuf],
    root_uid: u32,
) -> Result<TokenSweep, String> {
    let mut sweep = TokenSweep::default();
    sweep.collect(default.map_err(|e| format!("{e}"))?);
    for home in homes {
        match home {
            HomeTree::Verified(tree) => tree.sweep(root_uid, &mut sweep)?,
            HomeTree::Skipped {
                path,
                account,
                reason,
                entry_owner,
            } => {
                let msg = format!(
                    "{account}: {} is neither read nor removed: {reason}",
                    path.display()
                );
                sweep.notes.push(msg.clone());
                // The tree is not removed, but a keyring store in it that
                // root owns may hold a token a login stack delivers: it
                // counts, fail-closed, as a root store does. Only a root-owned
                // (or unknown-owner / unit-configured) skipped entry or one
                // containing a root-owned keyring store blocks SRK eviction.
                let root_store = skipped_tree_keyring(path, root_uid)?;
                let has_root_store = root_store.is_some();
                if let Some(store) = root_store {
                    sweep.collect(store.sealed_kinds()?);
                }
                if unreadable_refuses(*entry_owner, root_uid) || has_root_store {
                    sweep.srk_blockers.push(msg);
                }
            }
        }
    }
    // A unit root that is an account's verified tree was swept above, under
    // the rules for what that account could have put there itself, as the
    // teardown handles it.
    let swept = |root: &PathBuf| {
        homes
            .iter()
            .any(|home| matches!(home, HomeTree::Verified(tree) if tree.path == *root))
    };
    for root in roots.iter().filter(|root| !swept(root)) {
        sweep.collect(
            irlume_core::keyring::list_sealed_kinds_in(root)
                .map_err(|e| format!("{}: {e}", root.join("keyring").display()))?,
        );
    }
    for dir in keyring_dirs {
        sweep.collect(
            irlume_core::keyring::list_sealed_kinds_at(dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?,
        );
    }
    Ok(sweep)
}

/// Delete the given data trees and return the ones that still exist afterwards.
/// A missing tree is a success (nothing to wipe); any other failure is reported
/// on the spot AND returned, so the caller can refuse to claim a completed wipe
/// (PR #337 review: this used to only print, and the report still said wiped).
/// Takes the trees as a parameter so a failing removal is testable against
/// paths the test owns.
fn wipe_data_trees(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut remaining = Vec::new();
    for dir in dirs {
        if let Err(e) = std::fs::remove_dir_all(dir) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "[uninstall] could not remove {}: {e} (files remain)",
                    dir.display()
                );
                remaining.push(dir.clone());
            }
        }
    }
    remaining
}

/// The package-removal command for how irlume was installed. Pure so it is unit
/// tested; the teardown above is what actually touches the system.
/// `arch_packages` is what an Arch origin's removal named (the KCM with
/// irlume: pacman refuses to remove irlume alone while a KCM depends on it);
/// dnf and apt remove what depends on irlume themselves.
pub fn removal_hint(origin: &InstallOrigin, arch_packages: &[String]) -> String {
    match origin {
        InstallOrigin::Copr | InstallOrigin::CoprNightly | InstallOrigin::LocalRpm(_) => {
            "sudo dnf remove irlume".into()
        }
        InstallOrigin::OstreeCopr
        | InstallOrigin::OstreeCoprNightly
        | InstallOrigin::OstreeLocalRpm(_) => {
            "sudo rpm-ostree uninstall irlume && sudo systemctl reboot".into()
        }
        InstallOrigin::BootcImage(_) => {
            "bootc image: remove irlume from your Containerfile, run sudo bootc upgrade, and reboot"
                .into()
        }
        InstallOrigin::TransactionalRpm => {
            "sudo transactional-update --non-interactive pkg rm irlume && sudo systemctl reboot"
                .into()
        }
        InstallOrigin::SystemdSysext(path) => {
            let safe_path = !path.is_empty()
                && (path.starts_with("/run/extensions/")
                    || path.starts_with("/var/lib/extensions/"))
                && !path.contains("..")
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
            let target = if safe_path {
                path.as_str()
            } else {
                "/var/lib/extensions/irlume*"
            };
            let rm_flag = if target.ends_with(".raw") || target.contains('*') {
                "-f"
            } else {
                "-rf"
            };
            format!("sudo rm {rm_flag} {target} && sudo systemd-sysext refresh")
        }
        InstallOrigin::NixOs => {
            "NixOS: set services.irlume.enable = false and run sudo nixos-rebuild switch".into()
        }
        InstallOrigin::Ppa | InstallOrigin::PpaNightly | InstallOrigin::LocalDeb => {
            "sudo apt remove irlume".into()
        }
        InstallOrigin::ArchPkg | InstallOrigin::ArchGit => {
            let names = match (arch_packages.is_empty(), origin) {
                (false, _) => arch_packages.join(" "),
                (true, InstallOrigin::ArchGit) => "irlume-git".to_owned(),
                (true, _) => "irlume".to_owned(),
            };
            format!("sudo pacman -Rns {names}")
        }
        InstallOrigin::Source => {
            "source install: remove the binaries you placed (e.g. /usr/local/bin/irlume, \
             /usr/local/bin/irlumed) and the systemd unit"
                .into()
        }
    }
}

const APPARMOR_PROFILES: [&str; 2] = [
    "/etc/apparmor.d/usr.bin.irlumed",
    "/etc/apparmor.d/usr.local.bin.irlumed",
];

fn systemctl(args: &[&str]) -> bool {
    let Some(path) = irlume_common::platform::SystemCommand::Systemctl.path() else {
        return false;
    };
    Command::new(path)
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn systemctl_quiet(args: &[&str]) -> bool {
    let Some(path) = irlume_common::platform::SystemCommand::Systemctl.path() else {
        return false;
    };
    Command::new(path)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn yn(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no (may not have been running)"
    }
}

fn stdin_is_tty() -> bool {
    #[expect(clippy::undocumented_unsafe_blocks, reason = "doc backlog")]
    unsafe {
        libc::isatty(0) == 1
    }
}

/// What the teardown did - or deliberately did not - about irlume's persisted
/// TPM storage root key (audit F4, 2026-09-17: the persistent SRK handle was
/// live residue only irlume could name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SrkOutcome {
    /// A full, completed wipe: our SRK was evicted from its persistent handle.
    Evicted,
    /// A full wipe, and no key occupied the handle (already clean).
    Absent,
    /// A full wipe, but the handle holds a key that is not ours; never touched.
    Foreign,
    /// No attempt: data was kept or the wipe did not complete, and sealed
    /// data that still exists may be a child of that key.
    Kept,
    /// Attempted but the TPM could not be reached. Non-fatal: the teardown
    /// still removed everything on disk; the key is a benign orphan.
    Failed(String),
}

/// What the teardown did about irlume's DA-exempt storage key (ADR-0034 §3),
/// found by scanning the owner persistent handles: its handle is recorded in
/// the state directory, which the wipe has removed by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaExemptSrkOutcome {
    /// No attempt, for the reasons [`SrkOutcome::Kept`] gives.
    Kept,
    /// The handles it was evicted from; none when no handle held it.
    Evicted(Vec<u32>),
    /// The scan or an eviction failed. Non-fatal, as [`SrkOutcome::Failed`].
    Failed(String),
}

/// The line for a [`DaExemptSrkOutcome`], or `None` when the storage root
/// key's line already says it all: no attempt, or no such key.
fn da_exempt_srk_line(outcome: &DaExemptSrkOutcome) -> Option<String> {
    match outcome {
        DaExemptSrkOutcome::Kept => None,
        DaExemptSrkOutcome::Evicted(handles) if handles.is_empty() => None,
        DaExemptSrkOutcome::Evicted(handles) => Some(format!(
            "evicted from {}",
            handles
                .iter()
                .map(|handle| format!("{handle:#010x}"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        DaExemptSrkOutcome::Failed(e) => Some(format!(
            "could not check or evict ({e}); a benign orphan unless removed by hand"
        )),
    }
}

/// The storage keys irlumed's record keeps (ADR-0034, Phase 3 amendment,
/// "Uninstall"): read before the wipe, and checked after the evictions on
/// the TPM they went through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptKeys {
    /// No eviction was attempted, so every key stays for the data kept.
    NotChecked,
    Checked {
        /// The kept keys still persisted at their handle with their TPM
        /// name, or why the TPM could not be read.
        left: Result<Vec<irlume_core::storage_key::KeptKey>, String>,
        /// Each record that could not be read, so a key it keeps is unknown.
        unread: Vec<String>,
    },
}

/// The keys the records under `roots` keep, each TPM object (handle and
/// name) once, in the role the first root's record gives it, and each record
/// that could not be read.
fn kept_keys_in<'a>(
    roots: impl IntoIterator<Item = &'a PathBuf>,
) -> (Vec<irlume_core::storage_key::KeptKey>, Vec<String>) {
    let mut kept: Vec<irlume_core::storage_key::KeptKey> = Vec::new();
    let mut unread = Vec::new();
    for root in roots {
        match irlume_core::storage_key::kept_keys_in(root) {
            Ok(keys) => {
                for key in keys {
                    if !kept
                        .iter()
                        .any(|seen| seen.handle == key.handle && seen.name == key.name)
                    {
                        kept.push(key);
                    }
                }
            }
            Err(e) => unread.push(e.to_string()),
        }
    }
    (kept, unread)
}

/// One line per kept key still persisted, with the manual path (ADR-0034,
/// "What doctor reports": irlume never evicts a key a fresh derivation does
/// not give), and one per record or TPM read that failed. The commands go to
/// the TPM `target` names: tpm2-tools reads `-T`, not `IRLUME_TCTI`, so a
/// transport irlumed's unit sets is passed with it, quoted as one argument.
/// The handles and names come out of the record bounded and in hex; the
/// errors are printed through [`terminal_safe`].
fn kept_key_lines(kept: &KeptKeys, target: Option<&runtime_environment::TpmTarget>) -> Vec<String> {
    use irlume_core::storage_key::KeptKeyRole;
    let KeptKeys::Checked { left, unread } = kept else {
        return Vec::new();
    };
    let tcti = match target.and_then(|target| target.tcti.as_deref()) {
        Some(tcti) => format!(" -T {}", crate::shell_single_quote(&terminal_safe(tcti))),
        None => String::new(),
    };
    let list = format!(
        "list the owner handles with `tpm2_getcap{tcti} handles-persistent` on the TPM \
         checked below"
    );
    let mut lines = Vec::new();
    match left {
        Ok(keys) => {
            for key in keys {
                let handle = key.handle;
                let what = match key.role {
                    KeptKeyRole::Original => "irlume's original storage key",
                    KeptKeyRole::DaExempt => "irlume's DA-exempt storage key",
                    KeptKeyRole::Superseded => "a key irlume's DA-exempt storage key superseded",
                };
                lines.push(format!(
                    "{what} at {handle:#010x} (TPM name {}), which irlumed's record keeps, is \
                     still persisted: irlume evicts a storage key only when today's derivation \
                     gives it. Find what else uses it first (`tpm2_readpublic{tcti} -c \
                     {handle:#010x}`); if nothing does, evict it by hand with `sudo \
                     tpm2_evictcontrol{tcti} -C o -c {handle:#010x}`. Both go to the TPM \
                     checked below. Do not clear the whole TPM for this: that also drops every \
                     other key sealed in it, such as a disk's",
                    key.name
                ));
            }
        }
        Err(e) => lines.push(format!(
            "could not check whether the storage keys irlumed's record keeps are still \
             persisted ({}); {list}",
            terminal_safe(e)
        )),
    }
    for e in unread {
        lines.push(format!(
            "could not read irlumed's record of its storage keys ({}), so a key it keeps may \
             still be persisted; {list}",
            terminal_safe(e)
        ));
    }
    lines
}

/// Which TPM the evictions went through and which handle the original key was
/// looked for at (#1088), so that a check that reached another TPM never reads
/// as "already clean" without saying so. The values come from irlumed's unit
/// or this process, and are printed through [`terminal_safe`].
fn tpm_target_line(target: &runtime_environment::TpmTarget) -> String {
    let source = if target.from_unit {
        "irlumed's unit"
    } else {
        "this process (no irlumed unit is installed)"
    };
    let transport = match &target.tcti {
        Some(tcti) => format!("IRLUME_TCTI={}", terminal_safe(tcti)),
        None => "the default transport (/dev/tpm0, then /dev/tpmrm0)".to_string(),
    };
    let handle = irlume_core::tpm::srk_handle_for(target.srk_handle.as_deref());
    let named = match &target.srk_handle {
        Some(value) => format!(" (IRLUME_SRK_HANDLE={})", terminal_safe(value)),
        None => String::new(),
    };
    format!(
        "{transport}, original key at {handle:#010x}{named}, as {source} sets them; the \
         DA-exempt key is looked for at every owner handle"
    )
}

/// One honest line per [`SrkOutcome`]. `Kept` and `Failed` must never read as
/// "cleaned": the exit code and the operator's next decision both hang on the
/// difference.
fn srk_outcome_line(outcome: &SrkOutcome) -> String {
    match outcome {
        SrkOutcome::Evicted => "evicted from its persistent handle".to_string(),
        SrkOutcome::Absent => "not present (already clean)".to_string(),
        SrkOutcome::Foreign => {
            "left in place: the persistent handle holds a key that is not irlume's".to_string()
        }
        SrkOutcome::Kept => "kept: sealed data was kept, the wipe was incomplete, or not every \
             envelope's location could be proven empty - the key survives for it"
            .to_string(),
        SrkOutcome::Failed(e) => {
            format!("could not check or evict ({e}); a benign orphan unless removed by hand")
        }
    }
}

/// The uninstaller's leave-behind notice for the Bitwarden polkit action
/// (audit F6, 2026-09-17): `irlume bitwarden setup --apply` writes Bitwarden's
/// own polkit policy file, and the uninstaller deliberately leaves it - it
/// serves Bitwarden, not irlume. Named in the output when present so the
/// residue is never a surprise.
fn bitwarden_polkit_notice_at(path: &std::path::Path) -> Option<String> {
    if path.exists() {
        Some(format!(
            "left in place (serves Bitwarden, not irlume): {}. Remove it by hand if \
             Bitwarden is not used on this machine.",
            path.display()
        ))
    } else {
        None
    }
}

fn bitwarden_polkit_notice() -> Option<String> {
    bitwarden_polkit_notice_at(std::path::Path::new(
        "/usr/share/polkit-1/actions/com.bitwarden.Bitwarden.policy",
    ))
}

#[cfg(test)]
mod tests {

    #[test]
    fn source_desktop_removal_preserves_neighbors_and_is_idempotent() {
        let root = std::env::temp_dir().join(format!(
            "irlume-desktop-removal-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        for relative in [
            "applications/io.github.archledger.Irlume.desktop",
            "icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg",
        ] {
            let file = root.join(relative);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, b"irlume fixture").unwrap();
            std::fs::write(file.with_file_name("unrelated"), b"keep").unwrap();
        }
        assert_eq!(super::remove_source_desktop_files(&root).unwrap(), 2);
        assert_eq!(super::remove_source_desktop_files(&root).unwrap(), 0);
        for dir in ["applications", "icons/hicolor/scalable/apps"] {
            assert_eq!(
                std::fs::read(root.join(dir).join("unrelated")).unwrap(),
                b"keep"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_desktop_removal_reports_errors_without_removing_directories() {
        let root = std::env::temp_dir().join(format!(
            "irlume-desktop-removal-error-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let unexpected_dir = root.join("applications/io.github.archledger.Irlume.desktop");
        std::fs::create_dir_all(&unexpected_dir).unwrap();
        assert!(super::remove_source_desktop_files(&root).is_err());
        assert!(unexpected_dir.is_dir());
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A destructive verb must not guess. `--keep-data` mistyped is the whole
    /// reason this exists: it used to be ignored, and with `--yes` beside it the
    /// run wiped every enrolled face, sealed secret and recovery envelope the
    /// flag was there to keep.
    /// Every SRK outcome line must say what actually happened, and the two
    /// non-cleaned outcomes (`Kept`, `Failed`) must never be mistakable for a
    /// cleaned one (the PR #337 rule, applied to the TPM key: a state that
    /// leaves residue may not borrow the success phrasing).
    /// #1088: the report names the TPM the evictions went through and the
    /// handle the original key was looked for at, with the source of both,
    /// and prints a unit's value only as one safe line.
    #[test]
    fn the_report_names_the_tpm_the_evictions_went_through() {
        use super::runtime_environment::TpmTarget;
        let line = super::tpm_target_line(&TpmTarget {
            tcti: Some("swtpm:host=127.0.0.1,port=2331".into()),
            srk_handle: Some("0x81010010".into()),
            from_unit: true,
        });
        assert!(
            line.contains("IRLUME_TCTI=swtpm:host=127.0.0.1,port=2331"),
            "{line}"
        );
        assert!(
            line.contains("original key at 0x81010010 (IRLUME_SRK_HANDLE=0x81010010)"),
            "{line}"
        );
        assert!(line.contains("as irlumed's unit sets them"), "{line}");
        let line = super::tpm_target_line(&TpmTarget {
            tcti: None,
            srk_handle: None,
            from_unit: false,
        });
        assert!(line.contains("the default transport"), "{line}");
        assert!(line.contains("original key at 0x81010002,"), "{line}");
        assert!(
            line.contains("this process (no irlumed unit is installed)"),
            "{line}"
        );
        let line = super::tpm_target_line(&TpmTarget {
            tcti: Some("swtpm:\u{1b}[2J".into()),
            srk_handle: Some("junk".into()),
            from_unit: true,
        });
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(
            line.contains("original key at 0x81010002 (IRLUME_SRK_HANDLE=junk)"),
            "{line}"
        );
    }

    #[test]
    fn srk_outcome_lines_are_distinct_and_honest() {
        let evicted = super::srk_outcome_line(&super::SrkOutcome::Evicted);
        let absent = super::srk_outcome_line(&super::SrkOutcome::Absent);
        let foreign = super::srk_outcome_line(&super::SrkOutcome::Foreign);
        let kept = super::srk_outcome_line(&super::SrkOutcome::Kept);
        let failed =
            super::srk_outcome_line(&super::SrkOutcome::Failed("no TPM device".to_string()));
        for (name, line) in [
            ("evicted", &evicted),
            ("absent", &absent),
            ("foreign", &foreign),
            ("kept", &kept),
            ("failed", &failed),
        ] {
            assert!(!line.is_empty(), "{name} line must exist");
        }
        let lines = [&evicted, &absent, &foreign, &kept, &failed];
        for i in 0..lines.len() {
            for j in (i + 1)..lines.len() {
                assert_ne!(lines[i], lines[j], "outcome lines must be distinct");
            }
        }
        assert!(evicted.contains("evicted"));
        assert!(
            kept.contains("kept") && !kept.contains("evicted"),
            "Kept must read as kept, not cleaned"
        );
        assert!(
            failed.contains("no TPM device") && !failed.contains("evicted from"),
            "Failed must carry the error and not read as cleaned"
        );
        assert!(
            foreign.contains("not irlume's"),
            "Foreign must say the key is not ours"
        );
    }

    /// The DA-exempt key adds a line only when there is something to say:
    /// handles it was evicted from, or a failure, never a cleaned-sounding
    /// line for a run that did not look.
    #[test]
    fn the_da_exempt_key_line_names_handles_and_failures_only() {
        use super::{da_exempt_srk_line, DaExemptSrkOutcome};
        assert_eq!(da_exempt_srk_line(&DaExemptSrkOutcome::Kept), None);
        assert_eq!(
            da_exempt_srk_line(&DaExemptSrkOutcome::Evicted(Vec::new())),
            None
        );
        assert_eq!(
            da_exempt_srk_line(&DaExemptSrkOutcome::Evicted(vec![0x8101_0003])),
            Some("evicted from 0x81010003".to_string())
        );
        let failed = da_exempt_srk_line(&DaExemptSrkOutcome::Failed("no TPM device".into()))
            .expect("a failure is reported");
        assert!(failed.contains("no TPM device") && failed.contains("benign orphan"));
    }

    /// ADR-0034, Phase 3 amendment, "Uninstall": the keys irlumed's record
    /// keeps are read from every state root it may use, each TPM object once
    /// in the role the first root's record gives it (the unit's, which
    /// irlumed uses), and a record that cannot be read is named rather than
    /// read as none.
    #[test]
    fn the_kept_keys_are_read_from_each_state_root() {
        let dir = std::env::temp_dir().join(format!(
            "irlume-kept-keys-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let (default, unit, broken) = (dir.join("default"), dir.join("unit"), dir.join("broken"));
        for root in [&default, &unit, &broken] {
            std::fs::create_dir_all(root).unwrap();
        }
        let record = |persisted: (u32, &str), superseded: (u32, &str)| {
            format!(
                r#"{{"version":1,"persisted":{{"handle":{},"name":"{}"}},
                   "superseded":[{{"handle":{},"name":"{}"}}]}}"#,
                persisted.0, persisted.1, superseded.0, superseded.1
            )
        };
        // The default root's record from before a start adopted the key it
        // superseded again; the unit's from after.
        std::fs::write(
            default.join("tpm-storage-key"),
            record((0x8101_0003, "000b01"), (0x8101_0002, "000b02")),
        )
        .unwrap();
        std::fs::write(
            unit.join("tpm-storage-key"),
            record((0x8101_0002, "000b02"), (0x8101_0004, "000b03")),
        )
        .unwrap();
        std::fs::write(broken.join("tpm-storage-key"), "not a record").unwrap();
        let roots = [unit, default, broken, dir.join("absent")];
        let (kept, unread) = super::kept_keys_in(&roots);
        std::fs::remove_dir_all(&dir).unwrap();
        use irlume_core::storage_key::KeptKeyRole;
        let keys: Vec<(KeptKeyRole, u32, &str)> = kept
            .iter()
            .map(|key| (key.role, key.handle, key.name.as_str()))
            .collect();
        assert_eq!(
            keys,
            [
                (KeptKeyRole::DaExempt, 0x8101_0002, "000b02"),
                (KeptKeyRole::Superseded, 0x8101_0004, "000b03"),
                (KeptKeyRole::DaExempt, 0x8101_0003, "000b01"),
            ],
            "one line per TPM object, in the unit's record's role"
        );
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(unread[0].contains("broken"), "{unread:?}");
    }

    /// Each kept key still persisted after the evictions gets its handle,
    /// its TPM name, the manual command and its warning; a TPM or record
    /// that could not be read is named with the way to look by hand; and
    /// nothing is said when no eviction ran. The commands carry the
    /// transport irlumed's unit sets with `-T`, quoted as one argument,
    /// since tpm2-tools does not read `IRLUME_TCTI`.
    #[test]
    fn the_kept_key_lines_name_the_manual_path() {
        use super::{kept_key_lines, KeptKeys};
        use irlume_core::storage_key::{KeptKey, KeptKeyRole};
        assert!(kept_key_lines(&KeptKeys::NotChecked, None).is_empty());
        assert!(kept_key_lines(
            &KeptKeys::Checked {
                left: Ok(Vec::new()),
                unread: Vec::new(),
            },
            None
        )
        .is_empty());
        let key = |role, handle| KeptKey {
            role,
            handle,
            name: "000b0123".into(),
        };
        let lines = kept_key_lines(
            &KeptKeys::Checked {
                left: Ok(vec![
                    key(KeptKeyRole::Original, 0x8101_0002),
                    key(KeptKeyRole::DaExempt, 0x8101_0003),
                    key(KeptKeyRole::Superseded, 0x8101_0004),
                ]),
                unread: vec!["/var/lib/irlume/tpm-storage-key: \u{1b}]0;x\u{7}".into()],
            },
            None,
        );
        assert_eq!(lines.len(), 4, "{lines:?}");
        for (line, (what, handle)) in lines.iter().zip([
            ("original storage key", "0x81010002"),
            ("irlume's DA-exempt storage key at", "0x81010003"),
            ("DA-exempt storage key superseded", "0x81010004"),
        ]) {
            assert!(
                line.contains(what)
                    && line.contains("000b0123")
                    && line.contains(&format!("tpm2_readpublic -c {handle}"))
                    && line.contains(&format!("sudo tpm2_evictcontrol -C o -c {handle}"))
                    && line.contains("Do not clear the whole TPM"),
                "{line}"
            );
        }
        assert!(
            lines[3].contains("could not read") && !lines[3].chars().any(char::is_control),
            "{:?}",
            lines[3]
        );
        let failed = kept_key_lines(
            &KeptKeys::Checked {
                left: Err("no TPM device".into()),
                unread: Vec::new(),
            },
            None,
        );
        assert_eq!(failed.len(), 1);
        assert!(
            failed[0].contains("no TPM device")
                && failed[0].contains("tpm2_getcap handles-persistent")
                && !failed[0].contains("evictcontrol"),
            "{}",
            failed[0]
        );

        // irlumed's unit names a transport: every command passes it with
        // `-T`, and a hostile value stays one shell argument.
        let target = |tcti: &str| super::runtime_environment::TpmTarget {
            tcti: Some(tcti.into()),
            srk_handle: None,
            from_unit: true,
        };
        let swtpm = target("swtpm:host=localhost,port=2321");
        let one = kept_key_lines(
            &KeptKeys::Checked {
                left: Ok(vec![key(KeptKeyRole::Superseded, 0x8101_0004)]),
                unread: vec!["unreadable".into()],
            },
            Some(&swtpm),
        );
        const T: &str = "-T 'swtpm:host=localhost,port=2321'";
        assert!(
            one[0].contains(&format!("tpm2_readpublic {T} -c 0x81010004"))
                && one[0].contains(&format!("sudo tpm2_evictcontrol {T} -C o -c 0x81010004")),
            "{}",
            one[0]
        );
        assert!(
            one[1].contains(&format!("tpm2_getcap {T} handles-persistent")),
            "{}",
            one[1]
        );
        let hostile = target("device:/dev/tpm0'; rm -rf / #");
        let quoted = kept_key_lines(
            &KeptKeys::Checked {
                left: Ok(vec![key(KeptKeyRole::Superseded, 0x8101_0004)]),
                unread: Vec::new(),
            },
            Some(&hostile),
        );
        assert!(
            quoted[0].contains(r#"-T 'device:/dev/tpm0'"'"'; rm -rf / #'"#),
            "{}",
            quoted[0]
        );
    }

    /// The Bitwarden polkit notice names the exact file only when it exists,
    /// so the leave-behind is a named fact, never a surprise (audit F6).
    #[test]
    fn bitwarden_notice_names_the_file_only_when_present() {
        let dir = std::env::temp_dir().join(format!(
            "irlume-bw-notice-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let absent = dir.join("com.bitwarden.Bitwarden.policy");
        assert!(super::bitwarden_polkit_notice_at(&absent).is_none());

        std::fs::write(&absent, b"<policykit-policy/>").unwrap();
        let notice = super::bitwarden_polkit_notice_at(&absent).unwrap();
        assert!(
            notice.contains(absent.to_str().unwrap()),
            "must name the exact path"
        );
        assert!(
            notice.contains("serves Bitwarden"),
            "must say why it is left in place"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The eviction gate keeps the key on every blocker (#757 review): a
    /// completed wipe alone would miss envelopes under the env overrides, and
    /// a non-empty or unreadable post-wipe enumeration means sealed data is
    /// still on the host.
    #[test]
    fn srk_eviction_requires_proof_that_no_envelope_survives() {
        let holders = |v: Result<Vec<String>, String>| v;
        assert!(
            super::may_evict_srk(true, false, holders(Ok(Vec::new()))),
            "completed wipe + no overrides + empty enumeration = evict"
        );
        assert!(
            !super::may_evict_srk(false, false, holders(Ok(Vec::new()))),
            "kept data or an incomplete wipe keeps the key"
        );
        assert!(
            !super::may_evict_srk(true, true, holders(Ok(Vec::new()))),
            "an active override dir means out-of-tree envelopes may exist"
        );
        assert!(
            !super::may_evict_srk(true, false, holders(Ok(vec!["alice".to_string()]))),
            "a surviving envelope holder keeps the key"
        );
        assert!(
            !super::may_evict_srk(true, false, holders(Err("unreadable".to_string()))),
            "an unreadable store is not proof of emptiness"
        );
    }

    #[test]
    fn uninstall_refuses_an_argument_it_does_not_know() {
        let argv = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            unknown_arg(&argv(&["uninstall", "--keep-dat", "--yes"])).map(String::as_str),
            Some("--keep-dat"),
            "a mistyped --keep-data must be caught, not ignored"
        );
        assert_eq!(
            unknown_arg(&argv(&["uninstall", "--purge"])).map(String::as_str),
            Some("--purge")
        );
        // Every accepted spelling passes, alone and together.
        for ok in [
            vec!["uninstall"],
            vec!["uninstall", "--yes"],
            vec!["uninstall", "-y"],
            vec!["uninstall", "--keep-data"],
            vec!["uninstall", "--keep-data", "--yes"],
        ] {
            assert!(unknown_arg(&argv(&ok)).is_none(), "{ok:?} must be accepted");
        }
    }
    use super::*;

    #[test]
    fn removal_hint_maps_each_origin_to_its_package_manager() {
        assert_eq!(
            removal_hint(&InstallOrigin::Copr, &[]),
            "sudo dnf remove irlume"
        );
        assert_eq!(
            removal_hint(&InstallOrigin::LocalRpm(String::new()), &[]),
            "sudo dnf remove irlume"
        );
        assert_eq!(
            removal_hint(&InstallOrigin::Ppa, &[]),
            "sudo apt remove irlume"
        );
        assert_eq!(
            removal_hint(&InstallOrigin::LocalDeb, &[]),
            "sudo apt remove irlume"
        );
        assert_eq!(
            removal_hint(&InstallOrigin::ArchPkg, &[]),
            "sudo pacman -Rns irlume"
        );
        assert_eq!(
            removal_hint(&InstallOrigin::ArchGit, &[]),
            "sudo pacman -Rns irlume-git"
        );
        assert!(removal_hint(&InstallOrigin::Source, &[]).contains("source install"));
        // Other origins never ask pacman.
        assert!(arch_packages_for(&InstallOrigin::Copr).is_empty());
        assert!(arch_packages_for(&InstallOrigin::Ppa).is_empty());
        assert!(arch_packages_for(&InstallOrigin::Source).is_empty());
    }

    /// A release .deb can sit beside a PPA source the installer added and then fell
    /// back from: it never served this machine, so its origin reads as a local .deb,
    /// and a series with no Release file fails every `apt update` on it. Uninstalling
    /// removes what apt lists, through the tool that made it, and no more.
    #[test]
    fn a_local_deb_beside_a_ppa_source_removes_what_apt_lists() {
        use crate::commands::PpaLane;
        let calls = |origin: &InstallOrigin, configured: &[PpaLane]| {
            let mut seen = Vec::new();
            remove_install_channel_with(origin, configured, &[], |cmd, args| {
                seen.push(format!("{} {}", cmd.basename(), args.join(" ")));
                Ok(())
            })
            .unwrap();
            seen
        };
        let release = "add-apt-repository -y --remove --ppa ppa:archledger/irlume";
        let nightly = "add-apt-repository -y --remove --ppa ppa:archledger/irlume-nightly";
        assert_eq!(
            calls(&InstallOrigin::LocalDeb, &[PpaLane::Release]),
            vec![release]
        );
        assert_eq!(
            calls(&InstallOrigin::LocalDeb, &[PpaLane::Nightly]),
            vec![nightly]
        );
        assert_eq!(
            calls(
                &InstallOrigin::LocalDeb,
                &[PpaLane::Release, PpaLane::Nightly]
            ),
            vec![release, nightly]
        );
        assert_eq!(calls(&InstallOrigin::LocalDeb, &[]), Vec::<String>::new());
        // A source install owes apt nothing, and a PPA install removes its own lane
        // as before, whatever else is listed.
        assert_eq!(
            calls(&InstallOrigin::Source, &[PpaLane::Release]),
            Vec::<String>::new()
        );
        assert_eq!(
            calls(&InstallOrigin::Ppa, &[PpaLane::Nightly]),
            vec![release]
        );
        let failed = remove_install_channel_with(
            &InstallOrigin::LocalDeb,
            &[PpaLane::Release],
            &[],
            |_, _| Err("no tool".into()),
        );
        assert_eq!(failed, Err("no tool".to_owned()), "the caller warns");
    }

    /// A stanza that mixes our PPA with a repository that is not ours must
    /// never go to `add-apt-repository`: with deb822 PPA handling
    /// (software-properties 0.99.49.4, verified against its own
    /// `_remove_deb822_source` on synthetic sources) the tool matches the
    /// stanza and removes it whole, deleting the unrelated repository with
    /// it. Only the paths that invoke add-apt-repository refuse - the PPA
    /// origins' own cleanup and the local-.deb lane sweep - and the refusal
    /// runs no command, changes nothing, and says how to remove only the
    /// irlume URI value by hand. A Copr cleanup still runs: it calls dnf,
    /// and apt's predicament must not block it.
    #[test]
    fn a_stanza_mixing_the_ppa_with_a_foreign_repository_is_never_removed_automatically() {
        use crate::commands::PpaLane;
        let mixed = vec![(
            std::path::PathBuf::from("/etc/apt/sources.list.d/mixed.sources"),
            vec!["https://example.test/ubuntu".to_string()],
        )];
        for label in ["local-deb", "ppa", "ppa-nightly"] {
            let origin = match label {
                "local-deb" => &InstallOrigin::LocalDeb,
                "ppa" => &InstallOrigin::Ppa,
                _ => &InstallOrigin::PpaNightly,
            };
            let mut ran = false;
            let refused =
                remove_install_channel_with(origin, &[PpaLane::Release], &mixed, |_, _| {
                    ran = true;
                    Ok(())
                });
            assert!(
                !ran,
                "no removal tool may run while a stanza is mixed ({label})"
            );
            let err = refused.expect_err("the refusal is an error the caller warns with");
            assert!(
                err.contains("mixed.sources")
                    && err.contains("https://example.test/ubuntu")
                    && err.contains("sudoedit")
                    && err.contains("URI value")
                    && err.contains("Nothing was changed"),
                "guidance names the file, the foreign URI, the URI-value edit and the no-change fact: {err}"
            );
        }
        // The dnf paths are not add-apt-repository: never refused for apt's sake.
        for label in ["copr", "copr-nightly"] {
            let origin = if label == "copr" {
                &InstallOrigin::Copr
            } else {
                &InstallOrigin::CoprNightly
            };
            let mut ran = Vec::new();
            remove_install_channel_with(origin, &[], &mixed, |cmd, args| {
                ran.push(format!("{} {}", cmd.basename(), args.join(" ")));
                Ok(())
            })
            .unwrap();
            assert!(
                ran.iter().all(|c| c.starts_with("dnf")) && !ran.is_empty(),
                "the dnf cleanup still runs ({label}): {ran:?}"
            );
        }
    }

    /// A local .deb cleanup is driven by what apt actually lists, read from
    /// the entries themselves: `Enabled: no` PPA entries are disabled, so no
    /// removal is invoked on their behalf and the user's files keep their
    /// bytes, while an active own PPA still removes through the same path and
    /// unrelated entries never enter the decision.
    #[test]
    fn local_deb_cleanup_spares_disabled_ppas_and_unrelated_entries() {
        use crate::commands::{configured_ppa_lanes_in, PpaLane};
        let apt =
            std::env::temp_dir().join(format!("irlume-deb822-cleanup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&apt);
        let list_d = apt.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let foreign =
            "Types: deb\nURIs: https://example.org/ubuntu\nSuites: noble\nComponents: main\n";
        let ours = "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\n";
        let off_list =
            "# deb https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu noble main\n";
        let calls = || {
            let mut seen = Vec::new();
            let configured = configured_ppa_lanes_in(&apt);
            remove_install_channel_with(&InstallOrigin::LocalDeb, &configured, &[], |cmd, args| {
                seen.push(format!("{} {}", cmd.basename(), args.join(" ")));
                Ok(())
            })
            .unwrap();
            (configured, seen)
        };
        let disabled_sources = format!("{foreign}\n{ours}Enabled: no\n");
        std::fs::write(list_d.join("irlume.sources"), &disabled_sources).unwrap();
        std::fs::write(list_d.join("nightly.list"), off_list).unwrap();
        let (configured, seen) = calls();
        assert_eq!(
            configured,
            Vec::<PpaLane>::new(),
            "a disabled PPA is not listed"
        );
        assert!(seen.is_empty(), "so no removal runs: {seen:?}");
        assert_eq!(
            std::fs::read(list_d.join("irlume.sources")).unwrap(),
            disabled_sources.as_bytes(),
            "the disabled entry keeps its bytes"
        );
        assert_eq!(
            std::fs::read(list_d.join("nightly.list")).unwrap(),
            off_list.as_bytes(),
            "the commented entry keeps its bytes"
        );
        // The same files with the PPA entry active again: exactly its own
        // removal runs, through the installer's tool, and the unrelated
        // entries beside it are still only read.
        std::fs::write(list_d.join("irlume.sources"), format!("{foreign}\n{ours}")).unwrap();
        let (configured, seen) = calls();
        assert_eq!(configured, vec![PpaLane::Release]);
        assert_eq!(
            seen,
            vec!["add-apt-repository -y --remove --ppa ppa:archledger/irlume"]
        );
        assert!(
            std::fs::read_to_string(list_d.join("irlume.sources"))
                .unwrap()
                .contains("example.org"),
            "the foreign entry is still there, unread"
        );
        std::fs::remove_dir_all(&apt).unwrap();
    }

    // Repository/key directories are shared ownership domains. A filename is
    // not proof that irlume or either channel manager owns an entry.
    #[test]
    fn channel_cleanup_preserves_unknown_entries_with_irlume_in_their_names() {
        let dir = std::env::temp_dir().join(format!("irlume-repo-clean-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            "_copr:copr.fedorainfracloud.org:archledger:irlume.repo",
            "archledger-ubuntu-irlume-resolute.sources",
            "IRLUME-2026.gpg",
            "administrator-irlume-notes.repo",
            "shared-irlume-signing-key.gpg",
            "other-product.repo",
        ];
        for (index, f) in files.iter().enumerate() {
            std::fs::write(dir.join(f), format!("foreign bytes {index}\n")).unwrap();
        }
        std::os::unix::fs::symlink("other-product.repo", dir.join("irlume-current.repo")).unwrap();
        std::fs::create_dir(dir.join("irlume-repository.d")).unwrap();

        let mut invoked = None;
        remove_install_channel_with(&InstallOrigin::Ppa, &[], &[], |cmd, args| {
            invoked = Some((
                cmd.basename().to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>(),
            ));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            invoked,
            Some((
                "add-apt-repository".to_owned(),
                vec![
                    "-y".to_owned(),
                    "--remove".to_owned(),
                    "--ppa".to_owned(),
                    "ppa:archledger/irlume".to_owned()
                ]
            ))
        );
        for (index, f) in files.iter().enumerate() {
            assert_eq!(
                std::fs::read(dir.join(f)).unwrap(),
                format!("foreign bytes {index}\n").as_bytes(),
                "unknown entry {f} must remain byte-identical"
            );
        }
        assert!(std::fs::symlink_metadata(dir.join("irlume-current.repo"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(dir.join("irlume-repository.d").is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_channel_cleanup_uses_the_installer_repository_identity() {
        assert_eq!(
            install_channel_command(&InstallOrigin::Copr),
            Some((
                SystemCommand::Dnf,
                &["-y", "copr", "remove", "archledger/irlume"][..]
            ))
        );
        assert_eq!(
            install_channel_command(&InstallOrigin::Ppa),
            Some((
                SystemCommand::AddAptRepository,
                &["-y", "--remove", "--ppa", "ppa:archledger/irlume"][..]
            ))
        );
        assert_eq!(
            install_channel_command(&InstallOrigin::CoprNightly),
            Some((
                SystemCommand::Dnf,
                &["-y", "copr", "remove", "archledger/irlume-nightly"][..]
            ))
        );
        assert_eq!(
            install_channel_command(&InstallOrigin::PpaNightly),
            Some((
                SystemCommand::AddAptRepository,
                &["-y", "--remove", "--ppa", "ppa:archledger/irlume-nightly"][..]
            ))
        );
        assert_eq!(install_channel_command(&InstallOrigin::Source), None);
        assert_eq!(install_channel_command(&InstallOrigin::LocalDeb), None);
        assert_eq!(install_channel_command(&InstallOrigin::ArchGit), None);
    }

    #[test]
    fn yn_reports_yes_or_the_maybe_not_running_note() {
        assert_eq!(yn(true), "yes");
        assert_eq!(yn(false), "no (may not have been running)");
    }

    // The stamp cleaner (#335) runs against systemd's timer-stamp directory,
    // where irlume's stamps sit next to every other timer's; it must take only
    // the irlume ones. Exercised on an owned temp dir through the same `dir`
    // parameter the teardown passes TIMER_STAMP_DIR.
    #[test]
    fn remove_timer_stamps_deletes_only_irlume_stamp_files() {
        let dir = std::env::temp_dir().join(format!("irlume-timer-stamps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ours = ["stamp-irlume-reconcile.timer"];
        let theirs = [
            "stamp-fstrim.timer",
            "stamp-logrotate.timer",
            // Not a stamp: the shape matters, not just the irlume name.
            "irlume-reconcile.timer",
        ];
        for f in ours.iter().chain(theirs.iter()) {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        remove_timer_stamps(dir.to_str().unwrap());
        for f in ours {
            assert!(!dir.join(f).exists(), "{f} should have been removed");
        }
        for f in theirs {
            assert!(dir.join(f).exists(), "{f} must be left alone");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_timer_stamps_tolerates_a_missing_directory() {
        remove_timer_stamps("/nonexistent/irlume-timer-stamp-dir");
    }

    /// The teardown removes root's session lock but leaves the PAM lock beside
    /// it in place, same inode, while another process holds it: unlinking it
    /// would let the next PAM operation lock a new file and run beside that
    /// holder.
    #[test]
    fn teardown_leaves_the_pam_lock_another_operation_holds() {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::io::AsRawFd as _;
        let dir = std::env::temp_dir().join(format!("irlume-session-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let session = dir.join(crate::machine::SESSION_LOCK_NAME);
        let pam = dir.join("pam.lock");
        std::fs::write(&session, b"").unwrap();
        let holder = std::fs::File::create(&pam).unwrap();
        // SAFETY: the descriptor is owned by `holder`, which outlives the call.
        let locked = unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(locked, 0, "lock the PAM lock");
        let inode = holder.metadata().unwrap().ino();
        remove_session_lock(&dir);
        assert!(!session.exists(), "the session lock was left");
        assert_eq!(
            std::fs::metadata(&pam).map(|meta| meta.ino()).ok(),
            Some(inode),
            "the PAM lock a process holds was removed"
        );
        drop(holder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A report shaped like a run whose only interesting facts are the wipe
    // fields; the PAM/service fields are irrelevant to the closing line.
    fn report(requested: bool, wiped: bool, left: &[&str]) -> TeardownReport {
        TeardownReport {
            pam_unwired: true,
            service_stopped: true,
            users_cleared: 1,
            data_wipe_requested: requested,
            data_wiped: wiped,
            data_left: left.iter().map(|s| s.to_string()).collect(),
            srk_eviction: if wiped {
                SrkOutcome::Absent
            } else {
                SrkOutcome::Kept
            },
            da_exempt_srk: if wiped {
                DaExemptSrkOutcome::Evicted(Vec::new())
            } else {
                DaExemptSrkOutcome::Kept
            },
            tpm_target: None,
            kept_keys: KeptKeys::NotChecked,
            retention: if wiped {
                RetentionState::Clean
            } else {
                RetentionState::Retained
            },
        }
    }

    /// irlume itself is removed only once no PAM stack references it.
    #[test]
    fn irlume_is_not_removed_while_a_pam_stack_references_it() {
        let mut wired = report(true, true, &[]);
        assert_eq!(removal_refusal(&wired), None);
        wired.pam_unwired = false;
        let refusal = removal_refusal(&wired).expect("a refusal");
        assert!(
            refusal.contains("stays installed") && refusal.contains("sudo irlume uninstall"),
            "{refusal}"
        );
    }

    // The closing line is the uninstall's last word, and the PR #337 review
    // proved the old contract wrong twice: negative tool detection licensed an
    // all-clear that snapshots on external disks falsify, and a failed wipe
    // borrowed the success phrasing. The new contract: a completed wipe ALWAYS
    // warns about snapshots and backups, evidence only appends listing advice.
    #[test]
    fn closing_line_after_a_wipe_always_warns_even_with_no_tool_evidence() {
        let line = closing_line(&report(true, true, &[]), &SnapshotEvidence::default());
        assert!(
            line.contains("snapshots and backups may still contain the deleted templates"),
            "{line}"
        );
        assert!(
            !line.contains("no repo, drop-in, or data left behind"),
            "the retired all-gone claim must not come back: {line}"
        );
        assert!(
            !line.contains("no repo or drop-in left behind"),
            "channel cleanup can fail and shared key material may remain: {line}"
        );
        assert!(
            line.contains("install-channel removal is reported separately")
                && line.contains("shared signing keys may remain"),
            "the closing copy must preserve the channel/key uncertainty: {line}"
        );
        assert!(
            !line.contains("snapper") && !line.contains("timeshift"),
            "no tool advice without evidence: {line}"
        );
    }

    #[test]
    fn closing_line_appends_listing_advice_only_on_positive_evidence() {
        let wiped = report(true, true, &[]);
        let snapper = closing_line(
            &wiped,
            &SnapshotEvidence {
                snapper: true,
                timeshift: false,
            },
        );
        assert!(snapper.contains("may still contain"), "{snapper}");
        assert!(snapper.contains("`snapper list`"), "{snapper}");
        assert!(!snapper.contains("timeshift"), "{snapper}");

        let timeshift = closing_line(
            &wiped,
            &SnapshotEvidence {
                snapper: false,
                timeshift: true,
            },
        );
        assert!(timeshift.contains("`timeshift --list`"), "{timeshift}");

        let both = closing_line(
            &wiped,
            &SnapshotEvidence {
                snapper: true,
                timeshift: true,
            },
        );
        assert!(
            both.contains("`snapper list` and `timeshift --list`"),
            "{both}"
        );
    }

    #[test]
    fn closing_line_with_keep_data_states_the_data_was_kept() {
        let line = closing_line(&report(false, false, &[]), &SnapshotEvidence::default());
        assert!(line.contains("were kept"), "{line}");
        assert!(
            !line.contains("may still contain") && !line.contains("deleted"),
            "kept data needs no deletion talk: {line}"
        );
        assert!(
            !line.contains("no repo or drop-in left behind")
                && line.contains("install-channel removal is reported separately")
                && line.contains("shared signing keys may remain"),
            "a channel-manager failure must not be contradicted by the closing copy: {line}"
        );
    }

    #[test]
    fn closing_line_after_a_failed_wipe_names_the_leftovers_and_never_claims_deletion() {
        let line = closing_line(
            &report(true, false, &["/var/lib/irlume", "/etc/irlume"]),
            &SnapshotEvidence::default(),
        );
        assert!(line.contains("incomplete"), "{line}");
        assert!(line.contains("/var/lib/irlume, /etc/irlume"), "{line}");
        assert!(
            !line.contains("data was deleted") && !line.contains("left behind"),
            "a failed wipe must not borrow the success phrasing: {line}"
        );
    }

    // The wipe helper is what data_wiped now means (PR #337 review): a tree it
    // could not remove must come back to the caller, not vanish into stderr.
    // remove_dir_all on a regular FILE fails on any filesystem, root or not, so
    // the failure fixture is deterministic.
    #[test]
    fn a_keyring_directory_or_link_root_owns_counts_for_the_login_guards() {
        use std::os::unix::fs::MetadataExt as _;

        // A user namespace can report the real root owner's unmapped UID as
        // the overflow UID. Match the fixture's observed owner, not its UID
        // in the initial namespace.
        let root_uid = std::fs::metadata("/").unwrap().uid();
        let other_uid = if root_uid == 0 { 1 } else { 0 };
        let base = std::env::temp_dir().join(format!("irlume-root-owned-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        std::fs::create_dir_all(&tree_path).unwrap();
        let tree = verified(resolve_home_tree(&alice));
        assert_eq!(
            tree.keeps_store_of(root_uid),
            Ok(false),
            "no keyring directory"
        );
        // A symlink owned by the store owner pointing to a directory owned by
        // the same UID is followed as a trusted store.
        let owned_target = base.join("trusted-target");
        std::fs::create_dir_all(&owned_target).unwrap();
        std::os::unix::fs::symlink(&owned_target, tree_path.join("keyring")).unwrap();
        assert_eq!(
            tree.keeps_store_of(alice.uid),
            Ok(true),
            "a link owned by the store owner pointing to that owner's directory is followed"
        );
        assert_eq!(
            tree.keeps_store_of(other_uid),
            Ok(false),
            "a link to a directory owned by a different UID does not count"
        );
        std::fs::remove_file(tree_path.join("keyring")).unwrap();
        // A non-root-owned symlink pointing to a root-owned directory (e.g. `/`)
        // must NOT be trusted as a root store (R2-SEC2-01 local DoS prevention).
        std::os::unix::fs::symlink("/", tree_path.join("keyring")).unwrap();
        if alice.uid != root_uid {
            assert_eq!(
                tree.keeps_store_of(root_uid),
                Ok(false),
                "an unprivileged user's symlink to a root-owned directory must not count as a root store"
            );
        } else {
            assert_eq!(
                tree.keeps_store_of(root_uid),
                Ok(true),
                "a root-owned symlink to a root-owned directory still counts"
            );
        }
        assert_eq!(
            tree.keeps_store_of(other_uid),
            Ok(false),
            "a link to a directory owned by a different UID does not count"
        );
        std::fs::remove_file(tree_path.join("keyring")).unwrap();
        std::fs::create_dir(tree_path.join("keyring")).unwrap();
        assert_eq!(tree.keeps_store_of(alice.uid), Ok(true), "its owner's");
        if alice.uid != root_uid {
            assert_eq!(
                tree.keeps_store_of(root_uid),
                Ok(false),
                "a directory this user owns"
            );
        }
        if !is_root() {
            // Inside a tree this process cannot search, the answer is unknown.
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tree_path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let answer = tree.keeps_store_of(0);
            std::fs::set_permissions(&tree_path, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(answer.is_err_and(|e| e.contains("irlume/keyring")));
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A tree uninstall skips (for example one another account owns) can
    /// still hold a real keyring store root owns; the login guards count it.
    /// A link at the store's own name, or a store root does not own, is not.
    #[test]
    fn a_skipped_trees_root_owned_keyring_still_counts_for_the_login_guards() {
        use std::os::unix::fs::MetadataExt as _;
        // What the guards are handed: the store's path in messages.
        let shown = |answer: Result<Option<HeldStore>, String>| answer.map(|o| o.map(|h| h.shown));
        let base =
            std::env::temp_dir().join(format!("irlume-skipped-keyring-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let tree = base.join("irlume");
        std::fs::create_dir_all(&tree).unwrap();
        assert_eq!(
            shown(skipped_tree_keyring(&tree, 0)),
            Ok(None),
            "no keyring directory"
        );
        std::fs::create_dir(tree.join("keyring")).unwrap();
        let owner = std::fs::metadata(tree.join("keyring")).unwrap().uid();
        // This process stands in for root: the store is "root's" when the
        // injected root uid is its owner.
        assert_eq!(
            shown(skipped_tree_keyring(&tree, owner)),
            Ok(Some(tree.join("keyring")))
        );
        assert_eq!(
            shown(skipped_tree_keyring(&tree, owner + 1)),
            Ok(None),
            "not root's"
        );
        std::fs::remove_dir(tree.join("keyring")).unwrap();
        // A link counts only when it leads to a directory root owns, named by
        // where it leads; one to nothing or into a loop is no store.
        let store = base.join("store");
        std::fs::create_dir(&store).unwrap();
        std::os::unix::fs::symlink(&store, tree.join("keyring")).unwrap();
        assert_eq!(
            shown(skipped_tree_keyring(&tree, owner)),
            Ok(Some(std::fs::canonicalize(&store).unwrap())),
            "a link to root's store"
        );
        // Its tokens count for the guards although the tree is skipped.
        std::fs::write(store.join("carol.json"), TOKEN_ENVELOPE).unwrap();
        let skipped = HomeTree::Skipped {
            path: tree.clone(),
            account: "bob".into(),
            reason: "owned by another account".into(),
            entry_owner: Some(owner),
        };
        assert_eq!(
            sealed_token_holders_with(Ok(Vec::new()), &[skipped], &[], &[], owner)
                .unwrap()
                .holders,
            vec!["carol".to_string()]
        );
        std::fs::remove_file(store.join("carol.json")).unwrap();
        assert_eq!(
            shown(skipped_tree_keyring(&tree, owner + 1)),
            Ok(None),
            "a link to a store root does not own"
        );
        for target in [base.join("nowhere"), tree.join("keyring")] {
            std::fs::remove_file(tree.join("keyring")).unwrap();
            std::os::unix::fs::symlink(&target, tree.join("keyring")).unwrap();
            assert_eq!(
                shown(skipped_tree_keyring(&tree, owner)),
                Ok(None),
                "{target:?}"
            );
        }
        // Inside a tree this process cannot search, whether a store is there
        // cannot be established: an error, so the guards refuse.
        if !is_root() {
            std::fs::remove_file(tree.join("keyring")).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o000)).unwrap();
            let answer = shown(skipped_tree_keyring(&tree, owner));
            std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(answer.is_err(), "{answer:?}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The guards read a skipped tree's store through the directory the
    /// check held: one renamed away and replaced by an empty directory after
    /// the check still counts its token. A loop above the store, which no
    /// store can be inside, is no store rather than an error.
    #[test]
    fn a_skipped_store_is_read_through_the_held_directory_and_a_loop_above_it_is_none() {
        use std::os::unix::fs::MetadataExt as _;
        let base = std::env::temp_dir().join(format!("irlume-skipped-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let tree = base.join("irlume");
        std::fs::create_dir_all(tree.join("keyring")).unwrap();
        std::fs::write(tree.join("keyring/carol.json"), TOKEN_ENVELOPE).unwrap();
        let owner = std::fs::metadata(tree.join("keyring")).unwrap().uid();
        let held = skipped_tree_keyring(&tree, owner)
            .unwrap()
            .expect("root's store");
        std::fs::rename(tree.join("keyring"), base.join("moved")).unwrap();
        std::fs::create_dir(tree.join("keyring")).unwrap();
        let kinds = held.sealed_kinds().unwrap();
        assert_eq!(kinds.len(), 1, "{kinds:?}");
        assert_eq!(kinds[0].0, "carol");
        // A self-referential link above the store: the path cannot be
        // followed, and nothing is there.
        let looped = base.join("loop");
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        assert!(matches!(
            skipped_tree_keyring(&looped.join("share/irlume"), owner),
            Ok(None)
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_daemon_environment_follows_systemd_and_is_unknown_where_it_cannot_be_read() {
        const VAR: &str = "IRLUME_STATE_DIR";
        let env = |unit: Option<&str>, global: Option<&str>| {
            let global = global.map(str::to_string);
            daemon_env_from(VAR, unit, || global, || Ok(true))
        };
        let loaded = |rest: &str| format!("LoadState=loaded\n{rest}");
        let set = |dir: &str| DaemonEnv::Set(PathBuf::from(dir));
        let global = Some("LANG=C\nPATH=/usr/bin\nIRLUME_STATE_DIR=/srv/global\n");
        let plain = Some("LANG=C\nPATH=/usr/bin\n");
        // No unit loaded, or systemd not asked and no unit file installed.
        assert_eq!(
            env(Some("LoadState=not-found\n"), global),
            DaemonEnv::NotSet
        );
        assert_eq!(
            daemon_env_from(VAR, None, || None, || Ok(false)),
            DaemonEnv::NotSet
        );
        // systemd not asked with a unit file installed, or not readable.
        assert_eq!(env(None, global), DaemonEnv::Unknown);
        assert_eq!(
            daemon_env_from(VAR, None, || None, || Err("unreadable".into())),
            DaemonEnv::Unknown
        );
        // The global environment, then the unit's, which wins.
        assert_eq!(
            env(Some(&loaded("Environment=\n")), plain),
            DaemonEnv::NotSet
        );
        assert_eq!(
            env(Some(&loaded("Environment=\n")), global),
            set("/srv/global")
        );
        assert_eq!(
            env(Some(&loaded("Environment=\n")), None),
            DaemonEnv::Unknown
        );
        assert_eq!(
            env(
                Some(&loaded("Environment=\n")),
                Some("IRLUME_STATE_DIR=$'/a\\nb'\n")
            ),
            DaemonEnv::Unknown
        );
        let unit =
            loaded("Environment=IRLUME_SOCKET=/run/irlume.sock IRLUME_STATE_DIR=/srv/unit\n");
        assert_eq!(env(Some(&unit), global), set("/srv/unit"));
        assert_eq!(
            env(
                Some(&loaded("Environment=\"IRLUME_STATE_DIR=/srv/a b\"\n")),
                global
            ),
            DaemonEnv::Unknown
        );
        // Unset last, whatever the source, bare or with its value.
        for unset in ["IRLUME_STATE_DIR", "IRLUME_STATE_DIR=/srv/unit"] {
            let unit = format!("{unit}UnsetEnvironment={unset}\n");
            assert_eq!(env(Some(&unit), global), DaemonEnv::NotSet, "{unset}");
        }
        // A relative or empty value is resolved by irlumed, not here.
        assert_eq!(
            env(
                Some(&loaded("Environment=IRLUME_STATE_DIR=var/x\n")),
                global
            ),
            DaemonEnv::Unknown
        );
        assert_eq!(
            env(Some(&loaded("Environment=IRLUME_STATE_DIR=\n")), global),
            DaemonEnv::Unknown
        );
        // Passed from the manager's own environment, which is not read here,
        // unless the unit sets it; another variable passed does not count.
        let pass = loaded("PassEnvironment=LANG IRLUME_STATE_DIR\n");
        assert_eq!(env(Some(&pass), plain), DaemonEnv::Unknown);
        assert_eq!(
            env(
                Some(&format!("{pass}Environment=IRLUME_STATE_DIR=/srv/unit\n")),
                plain
            ),
            set("/srv/unit")
        );
        assert_eq!(
            env(Some(&loaded("PassEnvironment=LANG\n")), plain),
            DaemonEnv::NotSet
        );
        // An environment file is not read here.
        assert_eq!(
            env(
                Some(&loaded(
                    "EnvironmentFiles=/etc/default/irlumed (ignore_errors=yes)\n"
                )),
                plain
            ),
            DaemonEnv::Unknown
        );
    }

    #[test]
    fn environment_review2_report_distinguishes_clean_and_unverified_records() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = std::env::temp_dir().join(format!("irlume-report-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = std::fs::metadata(&root).unwrap().uid();
        let mut held = retention::Retention::begin(&root.join("record"), owner).unwrap();
        let clean = report_with_retention(&mut held, |held| {
            held.complete().unwrap();
            report(true, true, &[])
        });
        assert_eq!(clean.retention, RetentionState::Clean);
        let notice = retention_notice(clean.retention);
        assert!(notice.contains(retention::PATH));
        assert!(notice.contains("does not block"));
        assert!(!notice.contains("WARNING"));
        let unreadable = root.join("not-a-file");
        std::fs::create_dir(&unreadable).unwrap();
        let error = retention::Retention::begin(&unreadable, owner)
            .err()
            .unwrap();
        let unknown = refused_teardown(false, error);
        assert_eq!(unknown.retention, RetentionState::Unverified);
        let notice = retention_notice(unknown.retention);
        assert!(notice.contains("could not be confirmed"));
        assert!(notice.contains(retention::RECOVERY_GUIDE));
        assert!(removal_refusal(&unknown).is_some());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn environment_review2_successful_retention_warns_about_future_teardown() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root =
            std::env::temp_dir().join(format!("irlume-report-retained-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = std::fs::metadata(&root).unwrap().uid();
        let mut held = retention::Retention::begin(&root.join("record"), owner).unwrap();
        for keep_data in [true, false] {
            let completed = report_with_retention(&mut held, |_| {
                let mut completed = report(!keep_data, !keep_data, &[]);
                completed.srk_eviction = SrkOutcome::Kept; // also the intentional override case
                completed
            });
            assert_eq!(completed.retention, RetentionState::Retained);
            assert!(removal_refusal(&completed).is_none());
            let text = closing_line(&completed, &SnapshotEvidence::default());
            assert!(text.contains("WARNING"), "{text}");
            assert!(text.contains(retention::PATH), "{text}");
            assert!(
                text.contains("later uninstall attempts will refuse"),
                "{text}"
            );
            assert!(text.contains("manual-uninstall-recovery"), "{text}");
        }
        drop(held);
        assert!(retention::Retention::begin(&root.join("record"), owner)
            .unwrap()
            .require_fresh()
            .is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn environment_review2_early_refusal_requires_manual_reconciliation_not_blind_retry() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = std::env::temp_dir().join(format!("irlume-report-early-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = std::fs::metadata(&root).unwrap().uid();
        let mut held = retention::Retention::begin(&root.join("record"), owner).unwrap();
        let early = report_with_retention(&mut held, |_| {
            refused_teardown(false, "PAM/config refused before inventory".into())
        });
        assert_eq!(early.retention, RetentionState::Retained);
        let text = removal_refusal(&early).unwrap();
        assert!(text.contains("PAM/config refused"));
        assert!(text.contains("manual-uninstall-recovery"), "{text}");
        assert!(text.contains("Fixing the reported error alone"), "{text}");
        drop(held);
        let retry = retention::Retention::begin(&root.join("record"), owner).unwrap();
        let text = retry.require_fresh().unwrap_err();
        assert!(text.contains("manual-uninstall-recovery"), "{text}");
        assert!(text.contains("unlink or replace"), "{text}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn environment_review_moved_template_only_tree_keeps_srk() {
        use std::os::unix::fs::MetadataExt as _;
        let base = std::env::temp_dir().join(format!("irlume-review-move-{}", std::process::id()));
        let path = base.join("irlume");
        std::fs::create_dir_all(path.join("template-keys")).unwrap();
        std::fs::write(path.join("template-keys/alice.json"), PASSWORD_ENVELOPE).unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        let home = resolve_unit_tree(&path, uid).unwrap();
        std::fs::rename(&path, base.join("moved")).unwrap();
        let left = wipe_home_trees_as(&[home], uid);
        assert!(
            !left.is_empty(),
            "movement must not count as a completed wipe"
        );
        assert!(!may_evict_srk(left.is_empty(), false, Ok(Vec::new())));
        assert!(base.join("moved/template-keys/alice.json").exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn environment_review_incomplete_disarm_refuses_installation_removal_even_with_keep_data() {
        for keep in [false, true] {
            let mut outcome = report(!keep, false, &["/custom/store (unlink failed)"]);
            outcome.pam_unwired = true;
            outcome.service_stopped = true;
            assert!(removal_refusal(&outcome).unwrap().contains("/custom/store"));
        }
    }

    #[test]
    fn environment_unit_tree_keeps_srk_for_linked_pcr_envelopes() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let base = std::env::temp_dir().join(format!("irlume-unit-tree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("irlume");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("alice.json"), PASSWORD_ENVELOPE).unwrap();
        let uid = std::fs::metadata(&root).unwrap().uid();
        assert!(matches!(
            resolve_unit_tree(&root, uid.wrapping_add(1)),
            Some(HomeTree::Skipped { .. })
        ));
        std::os::unix::fs::symlink(&outside, root.join("template-keys")).unwrap();
        let tree = resolve_unit_tree(&root, uid).unwrap();
        let left = wipe_home_trees_as(&[tree], uid);
        assert!(!left.is_empty(), "removed link must retain a leftover note");
        assert!(!root.exists());
        assert!(outside.join("alice.json").exists());
        assert!(!may_evict_srk(left.is_empty(), false, Ok(Vec::new())));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn environment_generated_and_type_dropins_follow_specificity_and_masks() {
        let root = std::env::temp_dir().join(format!("irlume-env-layers-{}", std::process::id()));
        let put = |rel: &str, text: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, format!("[Service]\n{text}\n")).unwrap();
        };
        put(
            "usr/lib/systemd/system/irlumed.service",
            "Environment=IRLUME_KEYRING_DIR=/vendor",
        );
        put(
            "run/systemd/generator.early/irlumed.service",
            "Environment=IRLUME_KEYRING_DIR=/generated",
        );
        assert_eq!(
            unit_env_under(&root, "IRLUME_KEYRING_DIR").unwrap(),
            Some("/generated".into())
        );
        put(
            "etc/systemd/system/service.d/10-path.conf",
            "Environment=IRLUME_KEYRING_DIR=/generic",
        );
        put(
            "usr/lib/systemd/system/irlumed.service.d/10-path.conf",
            "Environment=IRLUME_KEYRING_DIR=/specific",
        );
        assert_eq!(
            unit_env_under(&root, "IRLUME_KEYRING_DIR").unwrap(),
            Some("/specific".into())
        );
        put(
            "run/systemd/system/service.d/20-later.conf",
            "Environment=IRLUME_KEYRING_DIR=/later",
        );
        assert_eq!(
            unit_env_under(&root, "IRLUME_KEYRING_DIR").unwrap(),
            Some("/later".into())
        );
        std::os::unix::fs::symlink(
            "/dev/null",
            root.join("usr/lib/systemd/system/irlumed.service.d/20-later.conf"),
        )
        .unwrap();
        assert_eq!(
            unit_env_under(&root, "IRLUME_KEYRING_DIR").unwrap(),
            Some("/specific".into())
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn environment_custom_password_store_must_keep_srk() {
        let dir = std::env::temp_dir().join(format!("irlume-env-srk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("alice.json"), PASSWORD_ENVELOPE).unwrap();
        let sweep =
            sealed_token_holders_with(Ok(Vec::new()), &[], &[], std::slice::from_ref(&dir), 0)
                .unwrap();
        assert!(
            sweep.holders.is_empty(),
            "passwords do not block login disable"
        );
        assert!(
            !may_evict_srk(true, false, sweep.srk_survivors()),
            "a surviving password envelope needs its SRK too"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn environment_files_override_inline_assignments_with_their_own_quoting() {
        let root = std::env::temp_dir().join(format!("irlume-envfiles-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        std::fs::write(
            root.join("etc/systemd/system/irlumed.service"),
            "[Service]\nEnvironmentFile=/etc/irlume.env\nEnvironment=IRLUME_KEYRING_DIR=/inline\n",
        )
        .unwrap();
        for (input, expected) in [
            ("IRLUME_KEYRING_DIR= /srv/key\\\nrings  \n", "/srv/keyrings"),
            ("IRLUME_KEYRING_DIR='/srv/key rings'\n", "/srv/key rings"),
            ("IRLUME_KEYRING_DIR=\"/srv/\\$keys\\q\"\n", "/srv/$keys\\q"),
            (
                "# comment\nIRLUME_KEYRING_DIR=/srv/%n#literal\n",
                "/srv/%n#literal",
            ),
        ] {
            std::fs::write(root.join("etc/irlume.env"), input).unwrap();
            assert_eq!(
                unit_env_under(&root, "IRLUME_KEYRING_DIR").unwrap(),
                Some(expected.into()),
                "{input:?}"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unreadable_environment_files_refuse_even_when_optional() {
        let root =
            std::env::temp_dir().join(format!("irlume-envfile-refusal-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        // A directory is deterministically unreadable as file data, including as root.
        std::fs::create_dir_all(root.join("etc/irlume.env")).unwrap();
        for prefix in ["", "-"] {
            std::fs::write(
                root.join("etc/systemd/system/irlumed.service"),
                format!("[Service]\nEnvironmentFile={prefix}/etc/irlume.env\n"),
            )
            .unwrap();
            assert!(unit_env_under(&root, "IRLUME_KEYRING_DIR").is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_unset_resets_preceding_layers_only() {
        let root = std::env::temp_dir().join(format!("irlume-unset-reset-{}", std::process::id()));
        let dropins = root.join("etc/systemd/system/irlumed.service.d");
        std::fs::create_dir_all(&dropins).unwrap();
        std::fs::write(root.join("etc/systemd/system/irlumed.service"),
            "[Service]\nEnvironment=IRLUME_KEYRING_DIR=/keys\nUnsetEnvironment=IRLUME_KEYRING_DIR\n").unwrap();
        std::fs::write(
            dropins.join("10-reset.conf"),
            "[Service]\nUnsetEnvironment=\n",
        )
        .unwrap();
        assert_eq!(
            unit_env_under(&root, "IRLUME_KEYRING_DIR").unwrap(),
            Some("/keys".into())
        );
        std::fs::write(
            dropins.join("20-unset.conf"),
            "[Service]\nUnsetEnvironment=IRLUME_KEYRING_DIR=/keys\n",
        )
        .unwrap();
        assert_eq!(unit_env_under(&root, "IRLUME_KEYRING_DIR").unwrap(), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_unit_environment_follows_systemd_layering() {
        let root = std::env::temp_dir().join(format!("irlume-unit-layers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let put = |rel: &str, text: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let env = |var: &str| unit_env_under(&root, var).unwrap();
        assert_eq!(env("IRLUME_STATE_DIR"), None, "no unit anywhere");
        // A packaged unit under /usr/lib, then /etc's copy of the unit wins.
        put(
            "usr/lib/systemd/system/irlumed.service",
            "[Service]\nEnvironment=IRLUME_STATE_DIR=/a\n",
        );
        assert_eq!(env("IRLUME_STATE_DIR"), Some(PathBuf::from("/a")));
        put(
            "etc/systemd/system/irlumed.service",
            "[Service]\nExecStart=/x\n",
        );
        assert_eq!(
            env("IRLUME_STATE_DIR"),
            None,
            "only the highest unit file counts"
        );
        // Drop-ins from every layer, in name order; /etc masks /run by name.
        put(
            "run/systemd/system/irlumed.service.d/10-state.conf",
            "[Service]\nEnvironment=IRLUME_STATE_DIR=/run\n",
        );
        assert_eq!(env("IRLUME_STATE_DIR"), Some(PathBuf::from("/run")));
        put(
            "etc/systemd/system/irlumed.service.d/10-state.conf",
            "[Service]\nEnvironment=IRLUME_STATE_DIR=/etc\n",
        );
        assert_eq!(env("IRLUME_STATE_DIR"), Some(PathBuf::from("/etc")));
        put(
            "usr/lib/systemd/system/irlumed.service.d/20-keys.conf",
            "[Service]\nEnvironment=IRLUME_KEYRING_DIR=/keys\n",
        );
        assert_eq!(env("IRLUME_KEYRING_DIR"), Some(PathBuf::from("/keys")));
        // An empty assignment resets what came before.
        put(
            "run/systemd/system/irlumed.service.d/30-reset.conf",
            "[Service]\nEnvironment=\n",
        );
        assert_eq!(env("IRLUME_STATE_DIR"), None);
        // UnsetEnvironment= removes a variable whatever came after it.
        put(
            "run/systemd/system/irlumed.service.d/30-reset.conf",
            "[Service]\nUnsetEnvironment=IRLUME_KEYRING_DIR\n",
        );
        put(
            "usr/lib/systemd/system/irlumed.service.d/40-keys.conf",
            "[Service]\nEnvironment=IRLUME_KEYRING_DIR=/later\n",
        );
        assert_eq!(env("IRLUME_KEYRING_DIR"), None);
        assert_eq!(env("IRLUME_STATE_DIR"), Some(PathBuf::from("/etc")));
        put(
            "run/systemd/system/irlumed.service.d/30-reset.conf",
            "[Service]\nUnsetEnvironment=IRLUME_STATE_DIR=/elsewhere\n",
        );
        assert_eq!(
            env("IRLUME_STATE_DIR"),
            Some(PathBuf::from("/etc")),
            "another value"
        );
        put(
            "run/systemd/system/irlumed.service.d/30-reset.conf",
            "[Service]\nUnsetEnvironment=IRLUME_STATE_DIR=/etc\n",
        );
        assert_eq!(env("IRLUME_STATE_DIR"), None, "the value it has");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn token_free_refuses_a_token_and_passes_a_sweep_error_through() {
        let dir = std::env::temp_dir().join(format!("irlume-token-free-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sweep =
            || sealed_token_holders_with(Ok(Vec::new()), &[], &[], std::slice::from_ref(&dir), 0);
        std::fs::write(dir.join("alice.json"), PASSWORD_ENVELOPE).unwrap();
        assert_eq!(token_free(sweep()), Ok(()));
        std::fs::write(dir.join("carol.json"), TOKEN_ENVELOPE).unwrap();
        assert_eq!(
            token_free(sweep()),
            Err("GNOME token holders: carol".to_string())
        );
        std::fs::write(dir.join("dave.json"), b"not an envelope").unwrap();
        let err = token_free(sweep()).unwrap_err();
        assert!(err.contains(dir.to_str().unwrap()), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The teardown runs systemctl and the PAM tools, so no test drives it.
    /// This pins the order in its source: the stores are read again once
    /// irlumed has stopped, ahead of the removal calls listed below, and a
    /// refusal returns before the first of them.
    #[test]
    fn teardown_rereads_the_stores_after_the_stop_and_before_any_data_removal() {
        let source = include_str!("uninstall.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        let body = code
            .split_once("fn perform_held_teardown(")
            .expect("the teardown function")
            .1;
        // rustfmt puts a top-level item's closing brace alone in column 0.
        let body = body.split_once("\n}\n").expect("the function's end").0;
        let stopped = body.find("if !stop {").expect("the stop check");
        let reread = body[stopped..]
            .find("token_free(sealed_token_holders_with(")
            .map(|at| stopped + at)
            .expect("a store re-read after the stop check");
        assert!(
            body[..reread].trim_end().ends_with("if let Err(e) ="),
            "the re-read's refusal is handled where it is made"
        );
        let mut first_removal = body.len();
        for removal in [
            "selected_keyrings::disarm(",
            "disarm_default_keyring(",
            "storage::delete(",
            "disarm_home_trees(",
            "wipe_data_trees(",
            "wipe_home_trees(",
            "selected_keyrings::empty(",
        ] {
            let first = body
                .find(removal)
                .unwrap_or_else(|| panic!("{removal} is not in the teardown"));
            assert!(reread < first, "{removal} precedes the store re-read");
            first_removal = first_removal.min(first);
        }
        assert!(
            body[reread..first_removal].contains("return TeardownReport {"),
            "a refused re-read returns before the first removal"
        );
    }

    #[test]
    fn a_keyring_directory_the_unit_names_is_swept_too() {
        let dir = std::env::temp_dir().join(format!("irlume-unit-keyring-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("carol.json"), TOKEN_ENVELOPE).unwrap();
        let sweep = |dirs: &[PathBuf]| sealed_token_holders_with(Ok(Vec::new()), &[], &[], dirs, 0);
        assert_eq!(
            sweep(std::slice::from_ref(&dir)).unwrap().holders,
            vec!["carol".to_string()]
        );
        std::fs::write(dir.join("dave.json"), b"not an envelope").unwrap();
        let err = sweep(std::slice::from_ref(&dir)).unwrap_err();
        assert!(err.contains(dir.to_str().unwrap()), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            unit_environment::value(
                Path::new("/"),
                &[
                    "[Service]\nEnvironment=IRLUME_KEYRING_DIR=/srv/keys IRLUME_STATE_DIR_X=/x\n"
                        .into()
                ],
                "IRLUME_KEYRING_DIR"
            )
            .unwrap(),
            Some(PathBuf::from("/srv/keys"))
        );
        assert_eq!(
            unit_environment::value(
                Path::new("/"),
                &["[Service]\nEnvironment=IRLUME_STATE_DIR_X=/x\n".into()],
                "IRLUME_STATE_DIR"
            )
            .unwrap(),
            None,
            "a longer name is another variable"
        );
    }

    #[test]
    fn the_unit_names_the_state_root_install_host_configured() {
        let unit = "[Service]\nExecStart=/usr/local/bin/irlumed\n\
            Environment=\"ORT_DYLIB_PATH=/opt/ort/libonnxruntime.so\"\n\
            Environment=\"IRLUME_STATE_DIR=/home/ldap user/.local/share/irlume\"\n";
        assert_eq!(
            unit_environment::value(Path::new("/"), &[unit.into()], "IRLUME_STATE_DIR").unwrap(),
            Some(PathBuf::from("/home/ldap user/.local/share/irlume"))
        );
        assert_eq!(
            unit_environment::value(
                Path::new("/"),
                &["[Service]\nEnvironment=A=1 IRLUME_STATE_DIR=/srv/irlume B=2\n".into()],
                "IRLUME_STATE_DIR"
            )
            .unwrap(),
            Some(PathBuf::from("/srv/irlume"))
        );
        assert_eq!(
            unit_environment::value(
                Path::new("/"),
                &["[Service]\nExecStart=/x\n".into()],
                "IRLUME_STATE_DIR"
            )
            .unwrap(),
            None
        );
        assert!(unit_environment::value(
            Path::new("/"),
            &["[Service]\nEnvironment=IRLUME_STATE_DIR=relative\n".into()],
            "IRLUME_STATE_DIR"
        )
        .is_err());
    }

    #[test]
    fn root_home_comes_from_the_uid_0_entry() {
        assert_eq!(
            root_home_in("bin:x:1:1::/:/sbin/nologin\nroot:x:0:0:root:/var/root:/bin/sh\n"),
            Some(PathBuf::from("/var/root"))
        );
        assert_eq!(root_home_in("root:x:0:0:root::/bin/sh\n"), None, "no home");
        assert_eq!(
            root_home_in("alice:x:1000:1000::/home/alice:/bin/sh\n"),
            None
        );
    }

    #[test]
    fn human_homes_skips_system_accounts_and_malformed_lines() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\n\
            bin:x:1:1::/:/sbin/nologin\n\
            alice:x:1000:1000::/home/alice:/bin/sh\n\
            broken line\n\
            relative:x:1001:1001::home/relative:/bin/sh\n\
            nouid:x:abc:1002::/home/nouid:/bin/sh\n\
            nobody:x:65534:65534::/:/sbin/nologin\n\
            bob:x:60000:60000::/home/bob:/bin/bash\n";
        let named = |accounts: Vec<Account>| -> Vec<(String, u32, PathBuf)> {
            accounts
                .into_iter()
                .map(|a| (a.name, a.uid, a.home))
                .collect()
        };
        assert_eq!(
            named(human_accounts_in(passwd)),
            vec![
                ("alice".into(), 1000, PathBuf::from("/home/alice")),
                ("bob".into(), 60000, PathBuf::from("/home/bob")),
            ]
        );
        // The sweep adds root's own home.
        assert_eq!(
            named(sweep_accounts_in(passwd)).last(),
            Some(&("root".into(), 0, PathBuf::from("/root")))
        );
    }

    #[test]
    fn wipe_data_trees_returns_the_trees_it_could_not_remove() {
        let root = std::env::temp_dir().join(format!("irlume-wipe-trees-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state/sub")).unwrap();
        std::fs::write(root.join("state/sub/profile.json"), b"x").unwrap();
        std::fs::write(root.join("not-a-dir"), b"x").unwrap();
        let removable = root.join("state");
        let stuck = root.join("not-a-dir");
        let missing = root.join("never-existed");

        let remaining = wipe_data_trees(&[removable.clone(), stuck.clone(), missing]);

        assert_eq!(remaining, vec![stuck], "only the failed tree comes back");
        assert!(!removable.exists(), "the removable tree must be gone");
        let _ = std::fs::remove_dir_all(&root);
    }

    // Detection through the injected root, over the REAL path set: an empty
    // root yields no evidence, the audit box's snap-pac hook yields snapper,
    // the binary-plus-config pair yields snapper, /etc/timeshift yields
    // Timeshift. This is the wiring test the first cut lacked (PR #337 review:
    // the helpers were tested, the detectors were dead code to the suite).
    #[test]
    fn detect_snapshot_tools_at_reads_the_evidence_under_the_injected_root() {
        let root = std::env::temp_dir().join(format!("irlume-snap-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let none = detect_snapshot_tools_at(&root);
        assert!(!none.snapper && !none.timeshift, "empty root, no evidence");

        // The #335 audit mechanism: snap-pac's pacman hook, no snapper binary.
        std::fs::create_dir_all(root.join("usr/share/libalpm/hooks")).unwrap();
        std::fs::write(
            root.join("usr/share/libalpm/hooks/05-snap-pac-pre.hook"),
            b"x",
        )
        .unwrap();
        assert!(detect_snapshot_tools_at(&root).snapper, "hook is evidence");
        let _ = std::fs::remove_dir_all(root.join("usr"));

        // Binary alone is not enough; binary plus a config is.
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::write(root.join("usr/bin/snapper"), b"x").unwrap();
        assert!(
            !detect_snapshot_tools_at(&root).snapper,
            "an installed but unconfigured snapper is not evidence"
        );
        std::fs::create_dir_all(root.join("etc/snapper/configs")).unwrap();
        std::fs::write(root.join("etc/snapper/configs/root"), b"x").unwrap();
        let snapper = detect_snapshot_tools_at(&root);
        assert!(snapper.snapper, "binary plus config is evidence");
        assert!(!snapper.timeshift);

        std::fs::create_dir_all(root.join("etc/timeshift")).unwrap();
        assert!(detect_snapshot_tools_at(&root).timeshift);
        let _ = std::fs::remove_dir_all(&root);
    }

    // The evidence helpers must read "cannot look" as "no evidence" rather than
    // an error, because detection may never fail the uninstall (#335).
    #[test]
    fn dir_evidence_helpers_report_contents_and_tolerate_absence() {
        let dir = std::env::temp_dir().join(format!("irlume-snap-evidence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!dir_has_entries(&dir), "empty dir");
        std::fs::write(dir.join("05-snap-pac-pre.hook"), b"x").unwrap();
        assert!(dir_has_entries(&dir));
        assert!(dir_has_entry_named(&dir, "snap-pac"));
        assert!(!dir_has_entry_named(&dir, "snapper"));
        let missing = Path::new("/nonexistent/irlume-evidence-dir");
        assert!(!dir_has_entries(missing));
        assert!(!dir_has_entry_named(missing, "snapper"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // run_pkg maps a package manager's exit into a readable Result: success →
    // Ok, non-zero → Err naming the tool, spawn failure → Err. Exercised with
    // the harmless `true`/`false` shells and a bin that does not exist (never a
    // real package manager, which would touch the system).
    #[test]
    fn run_pkg_maps_exit_status_to_a_result() {
        // Even read-only PATH consumers must share the lock: the TUI child-
        // process fixtures temporarily replace PATH with a private tool tree.
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            run_pkg_command("true", &mut Command::new("true"), &["remove", "irlume"]).unwrap(),
            "removed the true package"
        );
        let nonzero = run_pkg_command("false", &mut Command::new("false"), &[]).unwrap_err();
        assert!(nonzero.contains("false exited with"), "{nonzero}");
        let missing = run_pkg_command(
            "irlume-no-such-pkg-manager-xyz",
            &mut Command::new("irlume-no-such-pkg-manager-xyz"),
            &[],
        )
        .unwrap_err();
        assert!(missing.contains("could not run"), "{missing}");
    }

    // ---- 2026-09-17 uninstall-audit coverage --------------------------------

    #[test]
    fn arch_removal_matches_the_manual_hint() {
        // The automatic path and the printed hint must agree; without -n,
        // pacman leaves a .pacsave of the backup-marked retry-reset file.
        // The hint names the same packages as the removal, so with a KCM
        // installed it names the KCM too: pacman refuses irlume alone.
        let hint_matches = |origin: &InstallOrigin, packages: &[&str]| {
            let packages: Vec<String> = packages.iter().map(|p| (*p).to_owned()).collect();
            let args = arch_remove_args(&packages);
            assert_eq!(
                removal_hint(origin, &packages),
                format!("sudo pacman {}", args.join(" ").replace(" --noconfirm", ""))
            );
            args
        };
        let release = hint_matches(&InstallOrigin::ArchPkg, &["irlume"]);
        assert_eq!(release, ["-Rns", "--noconfirm", "irlume"]);
        hint_matches(&InstallOrigin::ArchPkg, &["irlume-kcm", "irlume"]);
        // The nightly lane removes its packages under their own names, the
        // KCM with them, since -R does not resolve provides (ADR-0037 §4).
        let nightly = hint_matches(&InstallOrigin::ArchGit, &["irlume-kcm-git", "irlume-git"]);
        assert_eq!(
            nightly,
            ["-Rns", "--noconfirm", "irlume-kcm-git", "irlume-git"]
        );
        assert_eq!(
            removal_hint(
                &InstallOrigin::ArchGit,
                &["irlume-kcm-git".to_owned(), "irlume-git".to_owned()]
            ),
            "sudo pacman -Rns irlume-kcm-git irlume-git"
        );
        hint_matches(&InstallOrigin::ArchGit, &["irlume-kcm", "irlume-git"]);
        // Whichever KCM provides irlume-kcm goes with whichever main
        // package: the release KCM beside irlume-git too.
        let names = |pairs: &'static [(&'static str, &'static str)]| {
            arch_installed_packages_via(move |provided| {
                pairs
                    .iter()
                    .find(|(p, _)| *p == provided)
                    .map(|(_, name)| format!("{name}\n"))
            })
        };
        assert_eq!(
            names(&[("irlume", "irlume-git"), ("irlume-kcm", "irlume-kcm")]),
            ["irlume-kcm", "irlume-git"]
        );
        assert_eq!(
            names(&[("irlume", "irlume-git"), ("irlume-kcm", "irlume-kcm-git")]),
            ["irlume-kcm-git", "irlume-git"]
        );
        assert_eq!(names(&[("irlume", "irlume")]), ["irlume"]);
        assert_eq!(names(&[]), ["irlume"]);
    }

    #[test]
    fn source_targets_cover_every_source_and_dbless_lane_file() {
        let targets = source_file_targets();
        let has = |p: &str| targets.iter().any(|t| t == &PathBuf::from(p));
        // The original source lane.
        for p in [
            "/usr/lib64/security/pam_irlume.so",
            "/usr/share/polkit-1/actions/org.irlume.enroll.policy",
            "/etc/systemd/system/irlumed.service",
            "/etc/udev/rules.d/72-irlume-ir-nodes.rules",
        ] {
            assert!(has(p), "missing source target {p}");
        }
        // The package-lane files that outlive a lost package database (the
        // audit's F2): only this function removes them when no package owns
        // them, so every one must be named here.
        for p in [
            "/usr/libexec/irlume-password-verify",
            "/etc/pam.d/irlume-retry-reset",
            "/usr/lib/systemd/system/irlumed.service",
            "/usr/lib/systemd/system/irlumed.socket",
            "/usr/lib/systemd/system/irlume-reconcile.timer",
            "/usr/lib/systemd/system/irlume-runner-prune.timer",
            "/lib/systemd/system/irlumed.service",
            "/usr/lib/tmpfiles.d/irlume.conf",
            "/etc/tmpfiles.d/irlume.conf",
            "/usr/lib/udev/rules.d/72-irlume-ir-nodes.rules",
            "/lib/udev/rules.d/72-irlume-ir-nodes.rules",
            "/etc/apparmor.d/usr.bin.irlumed",
        ] {
            assert!(has(p), "missing dbless-lane target {p}");
        }
    }

    #[test]
    fn remove_source_targets_unlinks_udev_rule_and_reloads_only_when_removed() {
        let root = std::env::temp_dir().join(format!(
            "irlume-uninstall-udev-reload-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let rules_dir = root.join("etc/udev/rules.d");
        std::fs::create_dir_all(&rules_dir).unwrap();
        let rule = rules_dir.join(UDEV_RULE_NAME);
        let other = root.join("etc/systemd/system/irlumed.service");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();

        // Removing non-udev targets reloads systemd without calling udevadm.
        std::fs::write(&other, "[Unit]\n").unwrap();
        let mut systemd_reloads = 0;
        let mut udev_reloads = 0;
        let removed = remove_source_targets_and_reload(
            &[other.clone(), rule.clone()],
            || {
                systemd_reloads += 1;
                true
            },
            || {
                udev_reloads += 1;
                true
            },
        );
        assert_eq!(removed, 1);
        assert!(!other.exists());
        assert_eq!(systemd_reloads, 1);
        assert_eq!(udev_reloads, 0);

        // Removing the IR udev rule unlinks it and reloads udev rules.
        std::fs::write(&rule, "ACTION==\"add\"\n").unwrap();
        let removed = remove_source_targets_and_reload(
            &[rule.clone()],
            || {
                systemd_reloads += 1;
                true
            },
            || {
                udev_reloads += 1;
                true
            },
        );
        assert_eq!(removed, 1);
        assert!(!rule.exists());
        assert_eq!(systemd_reloads, 2);
        assert_eq!(udev_reloads, 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_sweep_dirs_remove_model_cache_without_touching_state_root() {
        assert!(UNINSTALL_SWEEP_DIRS.contains(&"/var/cache/irlume"));
        assert!(!UNINSTALL_SWEEP_DIRS.contains(&"/var/lib/irlume"));
        assert!(!UNINSTALL_SWEEP_DIRS.contains(&"/etc/irlume"));

        let root = std::env::temp_dir().join(format!(
            "irlume-uninstall-cache-sweep-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let cache = root.join("var/cache/irlume/onnx/deadbeef");
        let share = root.join("usr/share/irlume/models");
        let state = root.join("var/lib/irlume/enrollments");
        let cfg = root.join("etc/irlume");
        for dir in [&cache, &share, &state, &cfg] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(cache.join("model.onnx.data"), b"derived").unwrap();
        std::fs::write(state.join("user.enc"), b"enrollment").unwrap();
        std::fs::write(cfg.join("settings.conf"), b"model_cache=1\n").unwrap();

        remove_sweep_dirs(&root);

        assert!(!root.join("var/cache/irlume").exists());
        assert!(!root.join("usr/share/irlume").exists());
        assert!(state.join("user.enc").is_file());
        assert!(cfg.join("settings.conf").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn extra_state_roots_name_existing_home_state_only() {
        let base = std::env::temp_dir().join(format!("irlume-extra-roots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let with_state = test_account(&base, "a");
        let without = test_account(&base, "b");
        let duplicated = test_account(&base, "a");
        let default = base.join("default-state");
        std::fs::create_dir_all(home_state_path(&with_state.home)).unwrap();
        // Existing home state is named once; a home without it and the
        // default root (however the environment resolved it) never appear.
        let paths = |trees: Vec<HomeTree>| -> Vec<PathBuf> {
            trees
                .into_iter()
                .map(|tree| verified(Some(tree)).path)
                .collect()
        };
        let accounts = [with_state, without, duplicated];
        assert_eq!(
            paths(home_trees(&accounts, &default)),
            vec![home_state_path(&accounts[0].home)]
        );
        // The default root is excluded even when a home points at it.
        let as_default = home_state_path(&accounts[0].home);
        assert!(home_trees(&accounts[..1], &as_default).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn token_guard_sweeps_extra_roots_and_fails_closed_on_unreadable_ones() {
        // A root irlumed's unit names holding an envelope the loader cannot
        // parse must surface as a REFUSAL-grade error naming that root:
        // skipping it is what let the homes wipe destroy a token nobody
        // examined (audit F1).
        let base = std::env::temp_dir().join(format!("irlume-token-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("srv/irlume");
        std::fs::create_dir_all(root.join("keyring")).unwrap();
        std::fs::write(root.join("keyring/carol.json"), b"not an envelope").unwrap();
        let err =
            sealed_token_holders_with(Ok(Vec::new()), &[], std::slice::from_ref(&root), &[], 0)
                .unwrap_err();
        assert!(
            err.contains(root.join("keyring").to_str().unwrap()),
            "error must name the swept root: {err}"
        );
        let _ = std::fs::remove_dir_all(&base);
        // An empty sweep is an empty holder list, and non-token kinds in the
        // default root stay irrelevant.
        let sweep = sealed_token_holders_with(
            Ok(vec![(
                "alice".into(),
                irlume_core::envelope::SecretKind::LoginPassword,
            )]),
            &[],
            &[],
            &[],
            0,
        )
        .unwrap();
        assert!(sweep.holders.is_empty() && sweep.notes.is_empty());
    }

    // ---- per-account trees: read and removed only inside each home --------

    const TOKEN_ENVELOPE: &str =
        r#"{"version":1,"secret":"GnomeKeyringToken","pcrs":[],"public":"","private":""}"#;
    const PASSWORD_ENVELOPE: &str = r#"{"version":1,"pcrs":[],"public":"","private":""}"#;

    /// An account named `name` with a fresh home under `base`, whose uid is
    /// this process's, so the home and everything the test puts in it is
    /// that account's own.
    fn test_account(base: &Path, name: &str) -> Account {
        use std::os::unix::fs::MetadataExt as _;
        let home = base.join(name);
        std::fs::create_dir_all(&home).unwrap();
        let uid = std::fs::metadata(&home).unwrap().uid();
        Account {
            name: name.into(),
            uid,
            home,
        }
    }

    fn verified(tree: Option<HomeTree>) -> VerifiedTree {
        match tree {
            Some(HomeTree::Verified(tree)) => tree,
            other => panic!("expected a verified tree, got {other:?}"),
        }
    }

    fn skipped(tree: Option<HomeTree>) -> String {
        match tree {
            Some(HomeTree::Skipped { reason, .. }) => reason,
            other => panic!("expected a skipped tree, got {other:?}"),
        }
    }

    /// A directory named `irlume` somewhere else, as another account's
    /// checkout or data would be, with an envelope and an enrollment in it.
    fn outside_tree(base: &Path) -> PathBuf {
        let outside = base.join("bob/irlume");
        std::fs::create_dir_all(outside.join("keyring")).unwrap();
        std::fs::write(outside.join("keep.txt"), b"not irlume's").unwrap();
        std::fs::write(outside.join("dana.json"), b"{}").unwrap();
        std::fs::write(outside.join("keyring/dana.json"), PASSWORD_ENVELOPE).unwrap();
        std::fs::write(outside.join("keyring/bob.json"), b"not an envelope").unwrap();
        outside
    }

    fn outside_intact(outside: &Path) -> bool {
        [
            "keep.txt",
            "dana.json",
            "keyring/dana.json",
            "keyring/bob.json",
        ]
        .iter()
        .all(|name| outside.join(name).exists())
    }

    #[test]
    fn a_home_tree_reached_through_a_link_is_neither_read_nor_removed() {
        let base = std::env::temp_dir().join(format!("irlume-home-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let outside = outside_tree(&base);
        let default = base.join("default-state");
        // A link at each step below the home, to a place holding `irlume`.
        let cases: [(&str, &str, PathBuf); 3] = [
            (".local", ".local", base.join("bob").join("..").join("up")),
            (".local/share", ".local/share", base.join("bob")),
            (
                ".local/share/irlume",
                ".local/share/irlume",
                outside.clone(),
            ),
        ];
        std::fs::create_dir_all(base.join("up/share")).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("up/share/irlume")).unwrap();
        for (at, named, target) in cases {
            let dana = test_account(&base, "dana");
            let link = dana.home.join(at);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();

            let reason = skipped(resolve_home_tree(&dana));
            assert!(
                reason.contains(&format!("{named} is a symbolic link")),
                "{reason}"
            );
            let homes = home_trees(std::slice::from_ref(&dana), &default);
            let sweep = sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], 0)
                .expect("what is behind the link is not read");
            assert!(sweep.holders.is_empty());
            assert!(
                sweep.notes.len() == 1 && sweep.notes[0].starts_with("dana: "),
                "{:?}",
                sweep.notes
            );
            assert_eq!(disarm_home_trees_as(&homes, dana.uid), (0, Vec::new()));
            // A root-owned symlink stays in `data_left` (keeping the SRK); a
            // non-root user symlink is logged without poisoning `data_wiped`.
            let left_root = wipe_home_trees_as(&homes, dana.uid);
            assert!(
                left_root.len() == 1 && left_root[0].contains("not removed"),
                "{left_root:?}"
            );
            let left_non_root = wipe_home_trees_as(&homes, dana.uid.wrapping_add(1));
            assert!(
                left_non_root.is_empty(),
                "non-root symlink must not poison data_wiped: {left_non_root:?}"
            );
            assert!(outside_intact(&outside), "a link at {at} was followed");
            std::fs::remove_dir_all(&dana.home).unwrap();
        }
        // A link to nothing is no tree at all, and nothing is named.
        let dana = test_account(&base, "dana");
        std::fs::create_dir_all(dana.home.join(".local")).unwrap();
        std::os::unix::fs::symlink(base.join("nowhere"), dana.home.join(".local/share")).unwrap();
        assert!(resolve_home_tree(&dana).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_home_tree_another_account_owns_is_skipped() {
        let base = std::env::temp_dir().join(format!("irlume-home-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut alice = test_account(&base, "alice");
        std::fs::create_dir_all(home_state_path(&alice.home)).unwrap();
        if alice.uid != 0 {
            // The tree is this process's, which is now neither root nor alice.
            alice.uid += 1;
            let reason = skipped(resolve_home_tree(&alice));
            assert!(reason.contains("owned by uid"), "{reason}");
        }
        // Something that is not a directory in the tree's place is named.
        let bob = test_account(&base, "bob");
        std::fs::create_dir_all(bob.home.join(".local/share")).unwrap();
        std::fs::write(home_state_path(&bob.home), b"x").unwrap();
        assert!(skipped(resolve_home_tree(&bob)).contains("not a directory"));
        // A FIFO there, or on the way, is never opened for reading.
        use std::os::unix::ffi::OsStrExt as _;
        let carol = test_account(&base, "carol");
        std::fs::create_dir_all(carol.home.join(".local/share")).unwrap();
        for fifo in [home_state_path(&carol.home), bob.home.join(".local/share")] {
            let _ = std::fs::remove_file(&fifo);
            let _ = std::fs::remove_dir_all(&fifo);
            let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
            // SAFETY: `c_fifo` is a valid NUL-terminated path that outlives the call.
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        }
        let accounts = [bob, carol];
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(
                accounts
                    .iter()
                    .map(|account| resolve_home_tree(account).map(|tree| format!("{tree:?}")))
                    .collect::<Vec<_>>(),
            );
        });
        let found = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a FIFO in a home must not block the sweep");
        assert!(found[0].is_none(), "a FIFO on the way means no tree");
        assert!(
            found[1]
                .as_deref()
                .is_some_and(|tree| tree.contains("not a directory")),
            "{found:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_envelope_that_is_a_fifo_or_too_large_neither_hangs_nor_blocks() {
        use std::os::unix::ffi::OsStrExt as _;
        let base = std::env::temp_dir().join(format!("irlume-home-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let keyring = home_state_path(&alice.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        let fifo =
            std::ffi::CString::new(keyring.join("fifo.json").as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let large = irlume_core::envelope::MAX_ENVELOPE_BYTES as usize + 1;
        std::fs::write(keyring.join("large.json"), " ".repeat(large)).unwrap();
        let default = base.join("default-state");
        let sweep_as = |root_uid: u32| {
            let homes = home_trees(std::slice::from_ref(&alice), &default);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(sealed_token_holders_with(
                    Ok(Vec::new()),
                    &homes,
                    &[],
                    &[],
                    root_uid,
                ));
            });
            rx.recv_timeout(std::time::Duration::from_secs(10))
                .expect("reading the envelopes must not block")
        };
        // The account's own files are named, not a refusal.
        let sweep = sweep_as(0).expect("the account's own files do not refuse");
        assert!(sweep.holders.is_empty());
        assert_eq!(sweep.notes.len(), 2, "{:?}", sweep.notes);
        assert!(
            sweep.notes[0].contains("fifo.json") && sweep.notes[0].contains("not a regular file")
        );
        assert!(sweep.notes[1].contains("large.json") && sweep.notes[1].contains("larger than"));
        // Owned by root, the same files refuse, still at once.
        let err = sweep_as(alice.uid).unwrap_err();
        assert!(err.contains("keyring/fifo.json"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_malformed_envelope_the_account_owns_is_named_and_does_not_block() {
        let base =
            std::env::temp_dir().join(format!("irlume-home-malformed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let keyring = home_state_path(&alice.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        std::fs::write(keyring.join("x.json"), "{}").unwrap();
        let default = base.join("default-state");
        let sweep_as = |root_uid: u32| {
            let homes = home_trees(std::slice::from_ref(&alice), &default);
            sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], root_uid)
        };
        let sweep = sweep_as(0).expect("a malformed file the account owns does not refuse");
        assert!(sweep.holders.is_empty());
        assert!(
            sweep.notes.len() == 1
                && sweep.notes[0].starts_with("alice: ")
                && sweep.notes[0].contains(keyring.join("x.json").to_str().unwrap()),
            "{:?}",
            sweep.notes
        );
        // Owned by root it refuses, naming the file.
        let err = sweep_as(alice.uid).unwrap_err();
        assert!(
            err.contains(keyring.join("x.json").to_str().unwrap()),
            "{err}"
        );
        // A non-root token envelope in an account's own home must NOT count as
        // a live GNOME keyring token holder (preventing unprivileged DoS),
        // while a root-owned envelope in a root-owned keyring dir still refuses.
        std::fs::write(keyring.join("carol.json"), TOKEN_ENVELOPE).unwrap();
        let non_root_sweep = sweep_as(alice.uid.wrapping_add(1)).unwrap();
        assert!(
            non_root_sweep.holders.is_empty() && non_root_sweep.envelopes.is_empty(),
            "non-root user envelope must not block uninstall: {non_root_sweep:?}"
        );
        std::fs::remove_file(keyring.join("x.json")).unwrap();
        assert_eq!(
            sweep_as(alice.uid).unwrap().holders,
            vec!["carol".to_string()]
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A link at the keyring's name that leads to a directory root owns is
    /// that root store: its tokens count, and what in it cannot be read
    /// refuses. The wipe removes only the link. A link to anything else is
    /// named, not followed.
    #[test]
    fn a_keyring_link_to_a_root_store_counts_and_any_other_link_is_named() {
        use std::os::unix::fs::MetadataExt as _;
        let base =
            std::env::temp_dir().join(format!("irlume-home-keyring-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        std::fs::create_dir_all(&tree_path).unwrap();
        let store = base.join("srv/keyring");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join("carol.json"), TOKEN_ENVELOPE).unwrap();
        let link = tree_path.join("keyring");
        std::os::unix::fs::symlink(&store, &link).unwrap();
        let owner = std::fs::metadata(&store).unwrap().uid();
        let default = base.join("default-state");
        let sweep_as = |root_uid: u32| {
            let homes = home_trees(std::slice::from_ref(&alice), &default);
            sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], root_uid)
        };
        // This process stands in for root: the store is root's when the
        // injected root uid owns it.
        assert_eq!(sweep_as(owner).unwrap().holders, vec!["carol".to_string()]);
        std::fs::write(store.join("x.json"), "{}").unwrap();
        let err = sweep_as(owner).unwrap_err();
        assert!(err.contains("x.json"), "{err}");
        std::fs::remove_file(store.join("x.json")).unwrap();
        let sweep = sweep_as(owner.wrapping_add(1)).unwrap();
        assert!(sweep.holders.is_empty(), "{sweep:?}");
        assert!(
            sweep.notes.len() == 1
                && sweep.notes[0].contains("symbolic link to no directory root owns"),
            "{:?}",
            sweep.notes
        );
        // A link to nothing, or into a loop, is named too.
        for target in [base.join("nowhere"), link.clone()] {
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let sweep = sweep_as(owner).unwrap();
            assert!(
                sweep.holders.is_empty()
                    && sweep.notes.len() == 1
                    && sweep.notes[0].contains("symbolic link"),
                "{target:?}: {sweep:?}"
            );
        }
        // The login guards follow it to root's store too, and the wipe,
        // which removes only the link, reports that it did.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&store, &link).unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &default);
        let HomeTree::Verified(tree) = &homes[0] else {
            panic!("{homes:?}");
        };
        assert_eq!(tree.keeps_store_of(owner), Ok(true));
        assert_eq!(tree.keeps_store_of(owner.wrapping_add(1)), Ok(false));
        let left = wipe_home_trees_as(&homes, owner);
        assert!(
            left.len() == 1 && left[0].contains("1 symbolic link"),
            "{left:?}"
        );
        assert!(!tree_path.exists(), "the tree and its link are removed");
        assert!(store.join("carol.json").is_file(), "the store is not");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A keyring directory that cannot be opened is judged by its own owner:
    /// the account's is named, root's refuses, and one whose owner cannot be
    /// read refuses whoever owns the tree.
    #[test]
    fn an_unopenable_keyring_directory_is_judged_by_its_own_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        if is_root() {
            return; // root opens any mode
        }
        let base =
            std::env::temp_dir().join(format!("irlume-home-keyring-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        let keyring = tree_path.join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        let default = base.join("default-state");
        let homes = home_trees(std::slice::from_ref(&alice), &default);
        let sweep_as =
            |root_uid: u32| sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], root_uid);
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&keyring, 0o000);
        let (as_account, as_root) = (sweep_as(alice.uid + 1), sweep_as(alice.uid));
        mode(&keyring, 0o700);
        let sweep = as_account.expect("the account's own store does not refuse");
        assert!(
            sweep.notes.len() == 1 && sweep.notes[0].contains("could not be read"),
            "{:?}",
            sweep.notes
        );
        assert!(as_root.is_err_and(|e| e.contains("irlume/keyring")));
        // The tree cannot be searched: whose the store is is unknown.
        mode(&tree_path, 0o000);
        let unknown = sweep_as(alice.uid + 1);
        mode(&tree_path, 0o700);
        assert!(unknown.is_err_and(|e| e.contains("irlume/keyring")));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A unit root that is an account's verified tree is swept once, under
    /// the account-tree rules, as the teardown treats it; another unit root
    /// is still read strictly.
    #[test]
    fn a_unit_root_that_is_an_accounts_tree_is_swept_once() {
        let base =
            std::env::temp_dir().join(format!("irlume-home-unit-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        std::fs::create_dir_all(tree_path.join("keyring")).unwrap();
        std::fs::write(tree_path.join("keyring/x.json"), "{}").unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        let sweep = sealed_token_holders_with(
            Ok(Vec::new()),
            &homes,
            std::slice::from_ref(&tree_path),
            &[],
            alice.uid.wrapping_add(1),
        )
        .expect("what the account wrote in its own tree does not refuse");
        assert!(
            sweep.notes.len() == 1 && sweep.notes[0].contains("x.json"),
            "{:?}",
            sweep.notes
        );
        let other = base.join("srv/irlume");
        std::fs::create_dir_all(other.join("keyring")).unwrap();
        std::fs::write(other.join("keyring/x.json"), "{}").unwrap();
        let err = sealed_token_holders_with(
            Ok(Vec::new()),
            &homes,
            &[tree_path, other.clone()],
            &[],
            alice.uid.wrapping_add(1),
        )
        .unwrap_err();
        assert!(err.contains(other.to_str().unwrap()), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_unreadable_entry_whose_owner_is_unknown_refuses() {
        assert!(unreadable_refuses(None, 0));
        assert!(unreadable_refuses(Some(0), 0));
        assert!(!unreadable_refuses(Some(1000), 0));
    }

    /// A file name an account chose reaches the terminal with its control
    /// characters escaped.
    #[test]
    fn a_crafted_envelope_name_is_escaped_in_the_notes() {
        assert_eq!(terminal_safe("a\u{1b}[2Jb\nc"), "a\\u{1b}[2Jb\\nc");
        // Bidirectional overrides and isolates, and zero-width characters,
        // are escaped too; ordinary text, accents included, is left alone.
        assert_eq!(
            terminal_safe("x\u{202e}y\u{2066}z\u{200b}é"),
            "x\\u{202e}y\\u{2066}z\\u{200b}é"
        );
        let base = std::env::temp_dir().join(format!("irlume-home-escape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let keyring = home_state_path(&alice.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        std::fs::write(keyring.join("\u{1b}[31mforged\n.json"), "{}").unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        let sweep =
            sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], alice.uid.wrapping_add(1))
                .unwrap();
        assert_eq!(sweep.notes.len(), 1, "{:?}", sweep.notes);
        assert!(
            !sweep.notes[0].chars().any(char::is_control)
                && sweep.notes[0].contains("\\u{1b}[31mforged\\n.json"),
            "{:?}",
            sweep.notes
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An envelope root owns, linked into an account's keyring under an
    /// envelope's name, counts: the wipe removes only the link. A link to a
    /// root file that is no envelope, or to one root does not own, is only
    /// named.
    #[test]
    fn a_linked_root_envelope_counts_and_other_linked_entries_are_named() {
        use std::os::unix::fs::MetadataExt as _;
        let base =
            std::env::temp_dir().join(format!("irlume-home-linked-entry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let keyring = home_state_path(&alice.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        let outside = base.join("srv");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("token.json"), TOKEN_ENVELOPE).unwrap();
        std::fs::write(outside.join("other.txt"), "not an envelope").unwrap();
        std::os::unix::fs::symlink(outside.join("token.json"), keyring.join("carol.json")).unwrap();
        let owner = std::fs::metadata(&outside).unwrap().uid();
        let default = base.join("default-state");
        let sweep_as = |root_uid: u32| {
            let homes = home_trees(std::slice::from_ref(&alice), &default);
            sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], root_uid)
        };
        // This process stands in for root: the linked envelope is "root's",
        // and its token counts.
        assert_eq!(sweep_as(owner).unwrap().holders, vec!["carol".to_string()]);
        // Neither link leads to a file of root's here: both are only named.
        std::os::unix::fs::symlink(outside.join("other.txt"), keyring.join("dana.json")).unwrap();
        let sweep = sweep_as(owner.wrapping_add(1)).unwrap();
        assert!(sweep.holders.is_empty(), "{sweep:?}");
        assert_eq!(sweep.notes.len(), 2, "{:?}", sweep.notes);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A dangling link at an envelope's name in an account's keyring is the
    /// account's (its owner is read without following it), so it is only
    /// named and does not stop the uninstall.
    #[test]
    fn a_dangling_link_in_an_accounts_keyring_is_only_named() {
        let base =
            std::env::temp_dir().join(format!("irlume-home-dangling-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let keyring = home_state_path(&alice.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        std::os::unix::fs::symlink(base.join("nowhere.json"), keyring.join("foo.json")).unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        let sweep =
            sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], alice.uid.wrapping_add(1))
                .expect("a link the account owns does not refuse");
        assert!(
            sweep.holders.is_empty()
                && sweep.notes.len() == 1
                && sweep.notes[0].contains("foo.json"),
            "{sweep:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A tree whose removal takes a symbolic link is reported among what
    /// may still hold data, which keeps the SRK: the link is removed, never
    /// followed, and the account could point it anywhere until then. A tree
    /// without one is not.
    #[test]
    fn a_tree_whose_removal_takes_a_link_keeps_the_srk() {
        let base =
            std::env::temp_dir().join(format!("irlume-home-linked-left-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let store = base.join("srv/keyring");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join("alice.json"), PASSWORD_ENVELOPE).unwrap();
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        let wipe = |link: bool, root_uid: u32| {
            std::fs::create_dir_all(tree_path.join("runner")).unwrap();
            if link {
                std::os::unix::fs::symlink(&store, tree_path.join("keyring")).unwrap();
            }
            let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
            let left = wipe_home_trees_as(&homes, root_uid);
            assert!(!tree_path.exists(), "the tree is removed");
            left
        };
        assert!(wipe(false, alice.uid).is_empty(), "no link, nothing left");
        // Root-owned symlink retains the SRK.
        let left = wipe(true, alice.uid);
        assert!(
            left.len() == 1
                && left[0].contains("1 symbolic link")
                && left[0].contains("the TPM storage key is kept"),
            "{left:?}"
        );
        // Non-root user symlink is removed without following and must not
        // poison `data_wiped` or SRK retention.
        let non_root_left = wipe(true, alice.uid.wrapping_add(1));
        assert!(
            non_root_left.is_empty(),
            "non-root symlink must not poison data_wiped: {non_root_left:?}"
        );
        assert!(store.join("alice.json").is_file(), "what it led to stays");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn an_accounts_own_tree_is_found_disarmed_and_removed() {
        let base = std::env::temp_dir().join(format!("irlume-home-normal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        std::fs::create_dir_all(tree_path.join("keyring")).unwrap();
        std::fs::create_dir_all(tree_path.join("runner")).unwrap();
        std::fs::write(tree_path.join("alice.json"), b"{}").unwrap();
        std::fs::write(tree_path.join("runner/record"), b"x").unwrap();
        std::fs::write(tree_path.join("keyring/alice.json"), PASSWORD_ENVELOPE).unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        assert_eq!(homes.len(), 1);
        let sweep = sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], alice.uid).unwrap();
        assert!(
            sweep.holders.is_empty() && sweep.notes.is_empty(),
            "{sweep:?}"
        );
        assert_eq!(disarm_home_trees_as(&homes, alice.uid), (1, Vec::new()));
        assert!(!tree_path.join("keyring/alice.json").exists(), "disarmed");
        assert!(wipe_home_trees_as(&homes, alice.uid).is_empty());
        assert!(!tree_path.exists(), "the tree is removed");
        assert!(
            alice.home.join(".local/share").is_dir(),
            "and only the tree"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn nothing_a_link_inside_the_tree_points_at_is_disarmed_or_removed() {
        let base = std::env::temp_dir().join(format!("irlume-home-inner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let outside = outside_tree(&base);
        let dana = test_account(&base, "dana");
        let tree_path = home_state_path(&dana.home);
        std::fs::create_dir_all(&tree_path).unwrap();
        std::fs::write(tree_path.join("dana.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(outside.join("keyring"), tree_path.join("keyring")).unwrap();
        std::os::unix::fs::symlink(&outside, tree_path.join("elsewhere")).unwrap();
        let homes = home_trees(std::slice::from_ref(&dana), &base.join("default-state"));
        let sweep = sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], 0).unwrap();
        assert!(
            sweep.notes[0].contains("symbolic link"),
            "{:?}",
            sweep.notes
        );
        // --keep-data disarms, and must not reach through the link or claim a removal.
        assert_eq!(disarm_home_trees_as(&homes, dana.uid), (0, Vec::new()));
        let left = wipe_home_trees_as(&homes, dana.uid);
        assert!(
            left.len() == 1 && left[0].contains("2 symbolic link"),
            "{left:?}"
        );
        assert!(!tree_path.exists());
        assert!(outside_intact(&outside));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn keep_data_disarms_unenrolled_keyring_seals_and_reports_deletion_errors() {
        let _env_guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base =
            std::env::temp_dir().join(format!("irlume-unenrolled-disarm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // 1. Default keyring dir: unenrolled user's non-token seals are disarmed
        //    directly from the keyring dir, tokens are kept with an error, and
        //    unlink failures land in `data_left` without incrementing `cleared`.
        let default_state = base.join("default-state");
        let default_kr = default_state.join("keyring");
        std::fs::create_dir_all(&default_kr).unwrap();
        let old_state = std::env::var_os("IRLUME_STATE_DIR");
        let old_kr = std::env::var_os("IRLUME_KEYRING_DIR");
        std::env::set_var("IRLUME_STATE_DIR", &default_state);
        std::env::remove_var("IRLUME_KEYRING_DIR");

        // No enrollment files exist in `default_state`, only keyring envelopes.
        std::fs::write(default_kr.join("unenrolled_pw.json"), PASSWORD_ENVELOPE).unwrap();
        let kde_envelope =
            r#"{"version":1,"pcrs":[],"public":"","private":"","secret":"KdeWalletKey"}"#;
        std::fs::write(default_kr.join("unenrolled_kde.json"), kde_envelope).unwrap();
        assert!(irlume_core::storage::list_users().is_empty());

        // Simulated deletion error does not increment `cleared` and records `data_left`.
        let (cleared_err, left_err) = disarm_default_keyring_with(
            &default_kr,
            irlume_core::keyring::list_sealed_kinds(),
            |_| Err(irlume_common::Error::Io("read-only filesystem".into())),
        );
        assert_eq!(cleared_err, 0);
        assert_eq!(left_err.len(), 2, "{left_err:?}");
        assert!(default_kr.join("unenrolled_pw.json").exists());
        assert!(default_kr.join("unenrolled_kde.json").exists());

        // Real default disarm removes both unenrolled non-token envelopes.
        let (cleared, left) = disarm_default_keyring();
        assert_eq!(cleared, 2);
        assert!(left.is_empty(), "{left:?}");
        assert!(!default_kr.join("unenrolled_pw.json").exists());
        assert!(!default_kr.join("unenrolled_kde.json").exists());

        // GNOME token in default keyring dir is never removed and lands in `data_left`.
        std::fs::write(default_kr.join("token_user.json"), TOKEN_ENVELOPE).unwrap();
        let (cleared_tok, left_tok) = disarm_default_keyring();
        assert_eq!(cleared_tok, 0);
        assert_eq!(left_tok.len(), 1, "{left_tok:?}");
        assert!(
            left_tok[0].contains("token disarm is unavailable"),
            "{left_tok:?}"
        );
        assert!(default_kr.join("token_user.json").exists());

        match old_state {
            Some(v) => std::env::set_var("IRLUME_STATE_DIR", v),
            None => std::env::remove_var("IRLUME_STATE_DIR"),
        }
        match old_kr {
            Some(v) => std::env::set_var("IRLUME_KEYRING_DIR", v),
            None => std::env::remove_var("IRLUME_KEYRING_DIR"),
        }

        // 2. Verified home tree: unenrolled user's non-token seal is disarmed,
        //    deletion failure lands in `data_left` with `cleared == 0`, and a
        //    GNOME token is never deleted.
        let bob = test_account(&base, "bob");
        let tree_path = home_state_path(&bob.home);
        std::fs::create_dir_all(tree_path.join("keyring")).unwrap();
        // Deliberately NO `<tree>/bob.json` enrollment file.
        std::fs::write(tree_path.join("keyring/bob.json"), PASSWORD_ENVELOPE).unwrap();
        let homes = home_trees(std::slice::from_ref(&bob), &base.join("other-default"));
        assert_eq!(homes.len(), 1);

        let (home_cleared_err, home_left_err) = disarm_home_trees_with(&homes, bob.uid, |_| {
            Err(std::io::Error::from_raw_os_error(libc::EROFS))
        });
        assert_eq!(home_cleared_err, 0);
        assert_eq!(home_left_err.len(), 1, "{home_left_err:?}");
        assert!(tree_path.join("keyring/bob.json").exists());

        let (home_cleared, home_left) = disarm_home_trees_as(&homes, bob.uid);
        assert_eq!(home_cleared, 1);
        assert!(home_left.is_empty(), "{home_left:?}");
        assert!(!tree_path.join("keyring/bob.json").exists());

        std::fs::write(tree_path.join("keyring/carol.json"), TOKEN_ENVELOPE).unwrap();
        let (home_tok_cleared, home_tok_left) = disarm_home_trees_as(&homes, bob.uid);
        assert_eq!(home_tok_cleared, 0);
        assert_eq!(home_tok_left.len(), 1, "{home_tok_left:?}");
        assert!(tree_path.join("keyring/carol.json").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn disarm_home_trees_ignores_user_planted_junk_and_refuses_root_tokens() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!(
            "irlume-home-disarm-trust-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let my_uid = alice.uid;
        let other_uid = my_uid.wrapping_add(1);
        let keyring = home_state_path(&alice.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();

        // Plant user-controlled entries: forged GNOME token, corrupt JSON,
        // dangling symlink, and a regular non-token envelope.
        std::fs::write(keyring.join("forged.json"), TOKEN_ENVELOPE).unwrap();
        std::fs::write(keyring.join("corrupt.json"), b"{not valid json").unwrap();
        std::os::unix::fs::symlink(base.join("nowhere.json"), keyring.join("dangling.json"))
            .unwrap();
        std::fs::write(keyring.join("legit.json"), PASSWORD_ENVELOPE).unwrap();

        // 1. When root_uid != my_uid (all entries are user-owned), neither
        //    preflight sweep nor disarm_home_trees_as fails, poisons `left`,
        //    or deletes user files during --keep-data.
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        let sweep = sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], other_uid)
            .expect("user-owned junk must not abort preflight");
        assert!(sweep.holders.is_empty(), "{sweep:?}");
        let (cleared, left) = disarm_home_trees_as(&homes, other_uid);
        assert_eq!(cleared, 0);
        assert!(
            left.is_empty(),
            "user-planted entries must not poison left: {left:?}"
        );
        assert!(keyring.join("forged.json").is_file());
        assert!(keyring.join("corrupt.json").is_file());
        assert!(std::fs::symlink_metadata(keyring.join("dangling.json")).is_ok());
        assert!(keyring.join("legit.json").is_file());

        // 2. Mixed owners in the SAME user-owned `keyring/` dir:
        //    user-planted forged token, corrupt JSON, dangling symlink, AND a
        //    hardlinked (nlink == 2) entry are all ignored without poisoning
        //    `left` or being deleted, while the legitimate single-link
        //    `root_uid`-owned non-token envelope IS disarmed.
        let hard_src = keyring.join("hardlinked.json");
        let hard_alias = base.join("hard-alias.json");
        std::fs::write(&hard_src, PASSWORD_ENVELOPE).unwrap();
        std::fs::hard_link(&hard_src, &hard_alias).unwrap();
        let tree = match &homes[0] {
            HomeTree::Verified(tree) => tree,
            other => panic!("{other:?}"),
        };
        let owner_override = |name: &std::ffi::OsStr, actual: Option<u32>| {
            if name == "legit.json" || name == "hardlinked.json" {
                actual
            } else {
                Some(other_uid)
            }
        };
        let (mixed_cleared, mixed_left) = tree.disarm_inner(
            my_uid,
            Some(other_uid),
            Some(&owner_override),
            &mut |path| std::fs::remove_file(path),
        );
        assert_eq!(mixed_cleared, 1, "only legit.json should be disarmed");
        assert!(
            mixed_left.is_empty(),
            "user junk and untrusted hardlink must not poison left: {mixed_left:?}"
        );
        assert!(!keyring.join("legit.json").exists(), "legit.json disarmed");
        assert!(
            keyring.join("forged.json").is_file(),
            "user forged token left untouched"
        );
        assert!(
            keyring.join("corrupt.json").is_file(),
            "user corrupt json left untouched"
        );
        assert!(
            std::fs::symlink_metadata(keyring.join("dangling.json")).is_ok(),
            "user dangling symlink left untouched"
        );
        assert!(
            hard_src.is_file(),
            "hardlinked envelope in user-owned dir must not be unlinked"
        );
        std::fs::remove_file(&hard_alias).unwrap();
        std::fs::remove_file(&hard_src).unwrap();
        std::fs::remove_file(keyring.join("corrupt.json")).unwrap();
        std::fs::remove_file(keyring.join("dangling.json")).unwrap();

        // 3. A genuine `root_uid`-owned `GnomeKeyringToken` is NEVER deleted
        //    and IS refused in `left`.
        let (tok_cleared, tok_left) = disarm_home_trees_as(&homes, my_uid);
        assert_eq!(tok_cleared, 0);
        assert_eq!(tok_left.len(), 1, "{tok_left:?}");
        assert!(
            tok_left[0].contains("token disarm is unavailable"),
            "{tok_left:?}"
        );
        assert!(
            keyring.join("forged.json").is_file(),
            "root-owned GNOME token must never be deleted"
        );

        // 4. An unreadable user-owned `keyring/` directory (`chmod 000`) must
        //    not fail disarm for `other_uid` (non-root owner check).
        std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (chmod_cleared, chmod_left) = disarm_home_trees_as(&homes, other_uid);
        std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(chmod_cleared, 0);
        assert!(
            chmod_left.is_empty(),
            "user-owned chmod 000 keyring/ must not DoS uninstall: {chmod_left:?}"
        );

        // 5. Concurrent `NotFound` at unlink (envelope removed right before
        //    unlink) must neither increment `cleared` nor poison `left`.
        std::fs::remove_file(keyring.join("forged.json")).unwrap();
        std::fs::write(keyring.join("raced.json"), PASSWORD_ENVELOPE).unwrap();
        let (raced_cleared, raced_left) = tree.disarm_with(my_uid, &mut |path| {
            std::fs::remove_file(path)?;
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        });
        assert_eq!(raced_cleared, 0);
        assert!(
            raced_left.is_empty(),
            "concurrent NotFound at unlink must not abort uninstall: {raced_left:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The removal after the check goes through the directory held since
    /// it was verified: a tree renamed away and replaced then is still the
    /// one emptied, and a replacement that is not empty is left whole.
    #[test]
    fn a_tree_replaced_after_the_check_is_emptied_where_it_went_and_its_replacement_kept() {
        let base = std::env::temp_dir().join(format!("irlume-home-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        std::fs::create_dir_all(tree_path.join("keyring")).unwrap();
        std::fs::write(tree_path.join("alice.json"), b"{}").unwrap();
        std::fs::write(tree_path.join("keyring/alice.json"), PASSWORD_ENVELOPE).unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        let tree = match &homes[0] {
            HomeTree::Verified(tree) => tree,
            other => panic!("{other:?}"),
        };
        // Between the check and the removal the tree moves aside and a real
        // directory with someone's data takes its name.
        let moved = tree_path.with_file_name("moved");
        std::fs::rename(&tree_path, &moved).unwrap();
        std::fs::create_dir(&tree_path).unwrap();
        std::fs::write(tree_path.join("victim.txt"), b"not irlume's").unwrap();
        let owner = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(&moved).unwrap().uid()
        };
        assert!(tree.remove_held(&[owner]).is_err());
        assert!(
            tree_path.join("victim.txt").is_file(),
            "the replacement is kept"
        );
        assert_eq!(
            std::fs::read_dir(&moved).unwrap().count(),
            0,
            "the tree is emptied"
        );
        // An empty replacement is removed: it held nothing.
        std::fs::remove_file(tree_path.join("victim.txt")).unwrap();
        assert!(tree.remove_held(&[owner]).is_ok());
        assert!(!tree_path.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// What the given owners do not own is left in place and named, with
    /// everything below it; a link is removed, never what it points to.
    #[test]
    fn clearing_a_tree_leaves_what_another_account_owns() {
        use std::os::unix::fs::MetadataExt as _;
        let base = std::env::temp_dir().join(format!("irlume-home-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let tree = base.join("tree");
        std::fs::create_dir_all(tree.join("sub/deeper")).unwrap();
        std::fs::write(tree.join("file"), b"x").unwrap();
        std::fs::write(tree.join("sub/deeper/file"), b"x").unwrap();
        let outside = outside_tree(&base);
        std::os::unix::fs::symlink(&outside, tree.join("link")).unwrap();
        let uid = std::fs::metadata(&tree).unwrap().uid();
        let dir = open_dir(&tree).unwrap();
        let (mut kept, mut links) = (Vec::new(), 0);
        clear_dir(
            &dir,
            Path::new(""),
            &[uid.wrapping_add(1)],
            &mut kept,
            &mut links,
        )
        .unwrap();
        assert_eq!(links, 0, "a link another account owns is kept, not removed");
        kept.sort();
        assert_eq!(
            kept,
            vec![
                PathBuf::from("file"),
                PathBuf::from("link"),
                PathBuf::from("sub")
            ]
        );
        assert!(tree.join("sub/deeper/file").is_file() && tree.join("file").is_file());
        let (mut kept, mut links) = (Vec::new(), 0);
        clear_dir(&dir, Path::new(""), &[uid], &mut kept, &mut links).unwrap();
        assert_eq!(links, 1, "the removed link is counted");
        assert!(kept.is_empty(), "{kept:?}");
        assert_eq!(std::fs::read_dir(&tree).unwrap().count(), 0);
        assert!(
            outside_intact(&outside),
            "the link was removed, not followed"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_tree_replaced_after_it_was_checked_is_left_in_place() {
        let base = std::env::temp_dir().join(format!("irlume-home-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let outside = outside_tree(&base);
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        std::fs::create_dir_all(&tree_path).unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        // The tree moves aside and a link takes its name.
        std::fs::rename(&tree_path, tree_path.with_file_name("moved")).unwrap();
        std::os::unix::fs::symlink(&outside, &tree_path).unwrap();
        let left = wipe_home_trees(&homes);
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(outside_intact(&outside));
        // So does a fresh directory, which was never checked.
        std::fs::remove_file(&tree_path).unwrap();
        std::fs::create_dir(&tree_path).unwrap();
        assert_eq!(wipe_home_trees(&homes).len(), 1);
        assert!(tree_path.is_dir() && tree_path.with_file_name("moved").is_dir());
        // The parent moving away does not redirect the removal either: it is
        // made through the directory that was opened.
        let share = alice.home.join(".local/share");
        std::fs::remove_dir(&tree_path).unwrap();
        std::fs::rename(tree_path.with_file_name("moved"), &tree_path).unwrap();
        let homes = home_trees(std::slice::from_ref(&alice), &base.join("default-state"));
        std::fs::rename(&share, alice.home.join(".local/share-moved")).unwrap();
        std::os::unix::fs::symlink(base.join("bob"), &share).unwrap();
        assert!(wipe_home_trees(&homes).is_empty());
        assert!(!alice.home.join(".local/share-moved/irlume").exists());
        assert!(outside_intact(&outside));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn untrusted_home_symlinks_and_loops_cannot_poison_srk_retention() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let base = std::env::temp_dir().join(format!("irlume-retain-dos-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let retention_dir = base.join("var/lib");
        let default_root = retention_dir.join("irlume");
        let config_root = base.join("etc/irlume");
        std::fs::create_dir_all(&default_root).unwrap();
        std::fs::set_permissions(&retention_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir_all(&config_root).unwrap();

        let uid = std::fs::metadata(&retention_dir).unwrap().uid();
        let retention_path = retention_dir.join("irlume-uninstall-srk-retention");
        let mut retained = retention::Retention::begin(&retention_path, uid).unwrap();

        // Attacker 1: ~/.local/share/irlume -> retention parent (/var/lib).
        let alice = test_account(&base, "alice");
        let alice_share = alice.home.join(".local/share");
        std::fs::create_dir_all(&alice_share).unwrap();
        std::os::unix::fs::symlink(&retention_dir, alice_share.join("irlume")).unwrap();

        // Attacker 2: ~/.local/share/irlume -> self-referencing symlink loop (ELOOP).
        let bob = test_account(&base, "bob");
        let bob_share = bob.home.join(".local/share");
        std::fs::create_dir_all(&bob_share).unwrap();
        let bob_loop = bob_share.join("irlume");
        std::os::unix::fs::symlink(&bob_loop, &bob_loop).unwrap();

        // Attacker 3: ~/.local/share -> retention parent.
        let carol = test_account(&base, "carol");
        let carol_local = carol.home.join(".local");
        std::fs::create_dir_all(&carol_local).unwrap();
        std::os::unix::fs::symlink(&retention_dir, carol_local.join("share")).unwrap();

        // Legitimate user with a verified real directory.
        let dave = test_account(&base, "dave");
        std::fs::create_dir_all(home_state_path(&dave.home)).unwrap();

        let homes = home_trees(&[alice, bob, carol, dave], &default_root);
        let verified_count = homes
            .iter()
            .filter(|h| matches!(h, HomeTree::Verified(_)))
            .count();
        let skipped_count = homes
            .iter()
            .filter(|h| matches!(h, HomeTree::Skipped { .. }))
            .count();
        assert_eq!(verified_count, 1, "only dave's real directory is verified");
        assert!(
            skipped_count >= 2,
            "symlink-to-retention-parent and symlink-loop homes are skipped"
        );

        check_wipe_roots_preserve_retention(
            &[default_root.as_path(), config_root.as_path()],
            &[],
            &homes,
            &retention_path,
        )
        .expect("skipped untrusted home symlinks and loops must not abort uninstall");

        // Retention can complete cleanly rather than being poisoned to `retain`.
        retained.complete().expect("retention completes cleanly");
        assert_eq!(retained.state(), RetentionState::Clean);

        // Positive control: a real root covering the retention record MUST still refuse.
        let err = check_wipe_roots_preserve_retention(
            &[retention_dir.as_path(), config_root.as_path()],
            &[],
            &homes,
            &retention_path,
        )
        .expect_err("a wipe root covering the retention record must be refused");
        assert!(err.contains("retention record"), "{err}");

        // Positive control: a verified tree whose open dir covers retention MUST refuse.
        let overlapping_home = test_account(&base, "eve");
        let eve_irlume = home_state_path(&overlapping_home.home);
        std::fs::create_dir_all(&eve_irlume).unwrap();
        let nested_retention = eve_irlume.join("retention");
        std::fs::write(&nested_retention, b"test").unwrap();
        let eve_homes = home_trees(&[overlapping_home], &default_root);
        let err = check_wipe_roots_preserve_retention(
            &[default_root.as_path(), config_root.as_path()],
            &[],
            &eve_homes,
            &nested_retention,
        )
        .expect_err("a verified tree covering retention must be refused");
        assert!(err.contains("retention record"), "{err}");

        // Race control: unlinking a verified tree AND planting a symlink at
        // `<path> (deleted)` pointing at `retention_dir` must neither fail with
        // ENOENT nor falsely match retention via `/proc/self/fd/... (deleted)`.
        let frank = test_account(&base, "frank");
        let frank_irlume = home_state_path(&frank.home);
        std::fs::create_dir_all(&frank_irlume).unwrap();
        let frank_homes = home_trees(&[frank], &default_root);
        assert!(matches!(frank_homes.as_slice(), [HomeTree::Verified(_)]));
        std::fs::remove_dir(&frank_irlume).unwrap();
        let deleted_name = frank_irlume.parent().unwrap().join("irlume (deleted)");
        std::os::unix::fs::symlink(&retention_dir, &deleted_name).unwrap();
        check_wipe_roots_preserve_retention(
            &[default_root.as_path(), config_root.as_path()],
            &[],
            &frank_homes,
            &retention_path,
        )
        .expect("unlinked verified tree + planted (deleted) symlink must not poison retention");

        drop(retained);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unprivileged_keyring_symlink_does_not_dos_store_discovery_or_dirty_retention() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root_uid = std::fs::metadata("/").unwrap().uid();
        let base = std::env::temp_dir().join(format!(
            "irlume-sec2-01-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alice = test_account(&base, "alice");
        let tree_path = home_state_path(&alice.home);
        std::fs::create_dir_all(&tree_path).unwrap();
        // Plant an unprivileged symlink `keyring -> /etc` (a root-owned directory
        // containing arbitrary non-envelope files).
        std::os::unix::fs::symlink("/etc", tree_path.join("keyring")).unwrap();
        let tree = verified(resolve_home_tree(&alice));
        if alice.uid != root_uid {
            assert!(
                tree.linked_root_store(root_uid).unwrap().is_none(),
                "unprivileged symlink in VerifiedTree must not be opened as a trusted root store"
            );
            assert!(
                skipped_tree_keyring(&tree_path, root_uid)
                    .unwrap()
                    .is_none(),
                "unprivileged symlink in skipped tree must not be opened as a trusted root store"
            );
            // A non-root symlink 4+ levels above `keyring` must also be rejected
            // by the full component-by-component openat traversal.
            let deep_link = base.join("deep-link");
            std::os::unix::fs::symlink("/etc", &deep_link).unwrap();
            let deep_tree = deep_link.join("a/b/c/irlume");
            assert!(
                skipped_tree_keyring(&deep_tree, root_uid)
                    .unwrap()
                    .is_none(),
                "unprivileged ancestor symlink at depth > 3 must not be traversed"
            );
        }
        // Synthetic UID check works even when tests run as root: a symlink
        // owned by `my_uid` is rejected when `expected_root_uid != my_uid`.
        let my_uid = std::fs::metadata(&base).unwrap().uid();
        let synthetic_root = my_uid.wrapping_add(1);
        let deep_target = base.join("real-a/b/c/irlume/keyring");
        std::fs::create_dir_all(&deep_target).unwrap();
        let deep_ancestor_link = base.join("ancestor-link");
        std::os::unix::fs::symlink(base.join("real-a"), &deep_ancestor_link).unwrap();
        assert!(
            skipped_tree_keyring(&deep_ancestor_link.join("b/c/irlume"), synthetic_root)
                .unwrap()
                .is_none(),
            "non-root symlink at any ancestor depth must be rejected"
        );

        // Verify Retention::rollback_unmutated restores Clean state when
        // teardown aborts before mutating host state, while never erasing a
        // prior_uncertain marker.
        let ret_path = base.join("retention");
        let mut r1 = retention::Retention::begin(&ret_path, my_uid).unwrap();
        assert!(!r1.prior_uncertain);
        r1.rollback_unmutated().unwrap();
        assert_eq!(r1.state(), RetentionState::Clean);
        drop(r1);
        let r_check = retention::Retention::begin(&ret_path, my_uid).unwrap();
        assert!(
            !r_check.prior_uncertain,
            "unmutated preflight abort must leave retention clean for subsequent runs"
        );
        drop(r_check); // leaves DIRTY behind (simulating an interrupted teardown)

        // If a prior run left DIRTY retention, rollback_unmutated must preserve it.
        let mut r3 = retention::Retention::begin(&ret_path, my_uid).unwrap();
        assert!(r3.prior_uncertain);
        assert!(r3.rollback_unmutated().is_err());
        assert_eq!(r3.state(), RetentionState::Retained);
        drop(r3);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn source_targets_and_apparmor_profiles_include_usr_local_bin_irlumed() {
        let targets = source_file_targets();
        for expected in [
            "/etc/apparmor.d/usr.bin.irlumed",
            "/etc/apparmor.d/usr.local.bin.irlumed",
            "/lib64/security/pam_irlume.so",
            "/usr/lib/x86_64-linux-gnu/security/pam_irlume.so",
            "/usr/local/lib/security/pam_irlume.so",
            "/usr/local/lib64/security/pam_irlume.so",
        ] {
            assert!(
                targets.iter().any(|p| p == Path::new(expected)),
                "missing expected source target {expected} in {targets:?}"
            );
        }
        assert!(APPARMOR_PROFILES.contains(&"/etc/apparmor.d/usr.bin.irlumed"));
        assert!(APPARMOR_PROFILES.contains(&"/etc/apparmor.d/usr.local.bin.irlumed"));
    }

    #[test]
    fn remove_irlume_systemd_dropins_preserves_admin_dropins_and_respects_keep_data() {
        let root = std::env::temp_dir().join(format!(
            "irlume-dropin-preserve-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("etc/systemd/system/irlumed.service.d");
        std::fs::create_dir_all(&dir).unwrap();
        let debug = dir.join("50-irlume-debug.conf");
        let admin = dir.join("99-admin-override.conf");
        std::fs::write(&debug, "[Service]\nEnvironment=IRLUME_LOG=debug\n").unwrap();
        std::fs::write(&admin, "[Service]\nMemoryMax=512M\n").unwrap();

        // --keep-data preserves both debug and admin drop-ins.
        remove_irlume_systemd_dropins(&root, true);
        assert!(debug.is_file());
        assert!(admin.is_file());

        // Without --keep-data, only recognized irlume drop-ins are removed;
        // admin drop-ins and the non-empty directory stay intact.
        remove_irlume_systemd_dropins(&root, false);
        assert!(!debug.exists());
        assert!(admin.is_file());
        assert!(dir.is_dir());

        // Once no admin drop-ins remain, the empty directory is removed cleanly.
        std::fs::remove_file(&admin).unwrap();
        std::fs::write(&debug, "[Service]\nEnvironment=IRLUME_LOG=debug\n").unwrap();
        remove_irlume_systemd_dropins(&root, false);
        assert!(!debug.exists());
        assert!(!dir.exists());

        // Symlinked `50-irlume-debug.conf` must never be unlinked or followed.
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("secret.conf");
        std::fs::write(&outside_file, "[Service]\nEnvironment=SECRET=1\n").unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&outside_file, &debug).unwrap();
        remove_irlume_systemd_dropins(&root, false);
        assert!(std::fs::symlink_metadata(&debug)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(outside_file.is_file());
        assert!(dir.is_dir());
        std::fs::remove_file(&debug).unwrap();
        std::fs::remove_dir(&dir).unwrap();

        // Symlinked `irlumed.service.d` directory (even pointing to a dir with
        // a real `50-irlume-debug.conf`) must never be traversed or removed.
        let outside_dropin = outside.join("50-irlume-debug.conf");
        std::fs::write(&outside_dropin, "[Service]\nEnvironment=KEEP=1\n").unwrap();
        std::os::unix::fs::symlink(&outside, &dir).unwrap();
        remove_irlume_systemd_dropins(&root, false);
        assert!(std::fs::symlink_metadata(&dir)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(
            outside_dropin.is_file(),
            "symlinked drop-in directory target must remain untouched"
        );

        // Same symlink protection for `lightdm.service.d`.
        let lightdm_dir = root.join("etc/systemd/system/lightdm.service.d");
        let outside_lightdm = outside.join("50-irlume-pam.conf");
        std::fs::write(&outside_lightdm, "[Service]\n").unwrap();
        std::os::unix::fs::symlink(&outside, &lightdm_dir).unwrap();
        remove_known_systemd_dropins(&root, "lightdm.service.d", &["50-irlume-pam.conf"]);
        assert!(std::fs::symlink_metadata(&lightdm_dir)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(outside_lightdm.is_file());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn root_owned_envelope_inside_user_owned_keyring_dir_still_blocks_and_retains_srk() {
        let base = std::env::temp_dir().join(format!(
            "irlume-userdir-rootenv-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let alice = test_account(&base, "alice");
        let my_uid = alice.uid;
        let user_uid = my_uid.wrapping_add(1);
        let keyring = home_state_path(&alice.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();

        // Pure predicate checks for all combinations of (dir_owner, entry_owner, nlink).
        assert!(sweep_entry_trusted(
            Some(user_uid),
            Some(my_uid),
            Some(1),
            my_uid
        ));
        assert!(!sweep_entry_trusted(
            Some(user_uid),
            Some(my_uid),
            Some(2),
            my_uid
        ));
        assert!(!sweep_entry_trusted(
            Some(user_uid),
            Some(user_uid),
            Some(1),
            my_uid
        ));
        assert!(sweep_entry_trusted(
            Some(my_uid),
            Some(my_uid),
            Some(2),
            my_uid
        ));

        // End-to-end VerifiedTree::sweep_inner simulating a legacy user-owned
        // `keyring/` dir (`dir_owner_override = Some(user_uid)`) holding a
        // root-owned single-link `GnomeKeyringToken` (standing in `root_uid = my_uid`).
        let token_path = keyring.join("alice.json");
        std::fs::write(&token_path, TOKEN_ENVELOPE).unwrap();
        let tree = verified(resolve_home_tree(&alice));
        let mut sweep = TokenSweep::default();
        tree.sweep_inner(my_uid, Some(user_uid), &mut sweep)
            .unwrap();
        assert_eq!(
            sweep.holders,
            vec!["alice".to_string()],
            "root-owned single-link token inside user-owned keyring/ dir must still block uninstall"
        );
        assert_eq!(
            sweep.envelopes,
            vec!["alice".to_string()],
            "root-owned single-link token inside user-owned keyring/ dir must still retain SRK"
        );

        // Hardlinked (`nlink == 2`) envelope in a user-owned dir is rejected
        // (defends against `fs.protected_hardlinks=0` hardlink planting).
        let hard_other = base.join("hard-other.json");
        std::fs::hard_link(&token_path, &hard_other).unwrap();
        let mut hard_sweep = TokenSweep::default();
        tree.sweep_inner(my_uid, Some(user_uid), &mut hard_sweep)
            .unwrap();
        assert!(
            hard_sweep.holders.is_empty() && hard_sweep.envelopes.is_empty(),
            "hardlinked envelope inside user-owned dir must not be trusted: {hard_sweep:?}"
        );
        std::fs::remove_file(&hard_other).unwrap();

        // User-owned token in the same dir (`root_uid = user_uid` while file
        // is owned by `my_uid != user_uid`) is ignored and cannot DoS uninstall.
        let mut user_sweep = TokenSweep::default();
        tree.sweep_inner(user_uid, Some(my_uid), &mut user_sweep)
            .unwrap();
        assert!(
            user_sweep.holders.is_empty() && user_sweep.envelopes.is_empty(),
            "user-owned token must be ignored: {user_sweep:?}"
        );

        // `dir_has_owned_envelope` (used by `keeps_store_of` for
        // `root_sealed_token_holders`) detects single-link root envelopes and
        // ignores other-user or hardlinked entries.
        let kdir = open_dir(&keyring).unwrap();
        assert!(dir_has_owned_envelope(&kdir, my_uid).unwrap());
        assert!(!dir_has_owned_envelope(&kdir, user_uid).unwrap());
        std::fs::hard_link(&token_path, &hard_other).unwrap();
        assert!(!dir_has_owned_envelope(&kdir, my_uid).unwrap());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn remove_and_clean_skips_residuals_on_inconclusive_origin_or_failed_removal() {
        let mut cleaned = false;
        let mut removed_called = false;
        let err = remove_and_clean_with(
            Err("rpm database unreadable"),
            |_| {
                removed_called = true;
                Ok("removed".into())
            },
            |_| cleaned = true,
        )
        .expect_err("inconclusive origin must fail");
        assert!(err.contains("rpm database"), "{err}");
        assert!(
            !removed_called,
            "inconclusive origin must never run removal"
        );
        assert!(!cleaned, "inconclusive origin must never clean residuals");

        let origin = InstallOrigin::ArchPkg;
        let err = remove_and_clean_with(
            Ok(&origin),
            |_| Err("pacman exited with status 1".into()),
            |_| cleaned = true,
        )
        .expect_err("failed package removal must propagate");
        assert!(err.contains("pacman"), "{err}");
        assert!(
            !cleaned,
            "failed package removal must preserve runtime residuals and channel"
        );

        let ok = remove_and_clean_with(
            Ok(&origin),
            |_| Ok("removed the pacman package".into()),
            |_| cleaned = true,
        )
        .unwrap();
        assert!(ok.contains("pacman"));
        assert!(cleaned, "confirmed removal runs residual cleanup");
    }

    #[test]
    fn unprivileged_home_token_envelopes_and_symlinks_cannot_dos_uninstall_or_poison_srk() {
        use std::os::unix::fs::MetadataExt as _;
        let base = std::env::temp_dir().join(format!(
            "irlume-sec2-03-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let default = base.join("default-state");

        // 1. User-owned GNOME token envelope in ~/.local/share/irlume/keyring
        //    must NOT block uninstall or SRK eviction for root_uid != user_uid.
        let mallory = test_account(&base, "mallory");
        let my_uid = mallory.uid;
        let fake_root = my_uid.wrapping_add(1);
        let keyring = home_state_path(&mallory.home).join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        std::fs::write(keyring.join("victim.json"), TOKEN_ENVELOPE).unwrap();
        let homes = home_trees(std::slice::from_ref(&mallory), &default);
        let sweep = sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], fake_root).unwrap();
        assert!(
            sweep.holders.is_empty(),
            "user-owned token must not DoS uninstall: {sweep:?}"
        );
        assert!(
            sweep.srk_survivors().unwrap().is_empty(),
            "user-owned token must not block SRK eviction"
        );

        // Positive control: when owned by root_uid, it MUST still refuse.
        let root_sweep =
            sealed_token_holders_with(Ok(Vec::new()), &homes, &[], &[], my_uid).unwrap();
        assert_eq!(root_sweep.holders, vec!["victim".to_string()]);

        // 2. linked_root_envelope must reject a non-root symlink (and non-root
        //    ancestor symlink) to a target file, while following a root-owned
        //    symlink to a root-owned envelope without std::fs::canonicalize.
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let real_env = outside.join("real.json");
        std::fs::write(&real_env, TOKEN_ENVELOPE).unwrap();
        std::fs::remove_file(keyring.join("victim.json")).unwrap();
        std::os::unix::fs::symlink(&real_env, keyring.join("linked.json")).unwrap();
        let kdir = open_dir(&keyring).unwrap();
        assert_eq!(
            linked_root_envelope(&kdir, std::ffi::OsStr::new("linked.json"), fake_root),
            None,
            "non-root symlink must not be trusted by linked_root_envelope"
        );
        assert_eq!(
            linked_root_envelope(&kdir, std::ffi::OsStr::new("linked.json"), my_uid),
            Some(irlume_core::envelope::SecretKind::GnomeKeyringToken),
            "root-owned symlink to root-owned envelope must still count"
        );

        // 3. User-owned skipped home symlink (e.g. ~/.local/share/irlume -> /etc)
        //    must NOT add to data_left or fail srk_survivors().
        let bob = test_account(&base, "bob");
        let bob_share = bob.home.join(".local/share");
        std::fs::create_dir_all(&bob_share).unwrap();
        std::os::unix::fs::symlink(&outside, bob_share.join("irlume")).unwrap();
        let bob_homes = home_trees(std::slice::from_ref(&bob), &default);
        let bob_sweep =
            sealed_token_holders_with(Ok(Vec::new()), &bob_homes, &[], &[], fake_root).unwrap();
        assert!(
            !bob_sweep.notes.is_empty(),
            "skipped link should still be noted"
        );
        assert!(
            bob_sweep.srk_survivors().unwrap().is_empty(),
            "user-owned skipped symlink must not poison SRK retention"
        );
        assert!(
            wipe_home_trees_as(&bob_homes, fake_root).is_empty(),
            "user-owned skipped symlink must not poison data_wiped"
        );
        // Same symlink owned by root_uid MUST still block SRK and appear in data_left.
        let bob_root_sweep =
            sealed_token_holders_with(Ok(Vec::new()), &bob_homes, &[], &[], my_uid).unwrap();
        assert!(bob_root_sweep.srk_survivors().is_err());
        assert!(!wipe_home_trees_as(&bob_homes, my_uid).is_empty());
        assert_eq!(std::fs::metadata(&real_env).unwrap().uid(), my_uid);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn uninstall_preflight_refuses_nixos_before_any_mutation_and_keeps_unknown_arg_usage_exit() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let argv = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        // On NixOS (even with --yes), preflight refuses before running any
        // root check, token sweep, PAM unwire, TPM eviction, or state deletion.
        for args in [
            &["uninstall"][..],
            &["uninstall", "--yes"][..],
            &["uninstall", "-y", "--keep-data"][..],
        ] {
            let mutated = AtomicBool::new(false);
            let code = run_preflight(&argv(args), true, |_, _| {
                mutated.store(true, Ordering::SeqCst);
                ExitCode::SUCCESS
            });
            assert_eq!(code, ExitCode::FAILURE, "NixOS must refuse {args:?}");
            assert!(
                !mutated.load(Ordering::SeqCst),
                "NixOS refusal must perform zero mutations for {args:?}"
            );
        }
        let token_warning_pos = NIXOS_UNINSTALL_REFUSAL
            .find("preserve the token envelopes and working delivery path")
            .expect("NixOS refusal must require preserving retained GNOME keyring token envelopes");
        let disable_service_pos = NIXOS_UNINSTALL_REFUSAL
            .find("services.irlume.enable = false")
            .expect("NixOS refusal must mention services.irlume.enable = false");
        assert!(
            token_warning_pos < disable_service_pos,
            "token-envelope preservation warning must appear before service removal advice"
        );
        assert!(NIXOS_UNINSTALL_REFUSAL.contains("supported keyring migration"));
        assert!(NIXOS_UNINSTALL_REFUSAL.contains("nixos-rebuild switch"));
        assert!(NIXOS_UNINSTALL_REFUSAL.contains("/var/lib/irlume"));
        assert!(NIXOS_UNINSTALL_REFUSAL.contains("Nothing was changed."));

        // Unknown flags still fail fast with usage exit code 2 even on NixOS.
        let mutated = AtomicBool::new(false);
        let code = run_preflight(&argv(&["uninstall", "--keep-dat"]), true, |_, _| {
            mutated.store(true, Ordering::SeqCst);
            ExitCode::SUCCESS
        });
        assert_eq!(code, ExitCode::from(2));
        assert!(!mutated.load(Ordering::SeqCst));

        // Non-NixOS proceeds with parsed flags.
        let mut observed = None;
        let code = run_preflight(
            &argv(&["uninstall", "--yes", "--keep-data"]),
            false,
            |assume_yes, keep_data| {
                observed = Some((assume_yes, keep_data));
                ExitCode::SUCCESS
            },
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(observed, Some((true, true)));
    }

    #[test]
    fn immutable_uninstall_refusals_and_ostree_transactional_plans() {
        use irlume_common::platform::ImmutableKind;

        // 1. BootcImage refuses upfront with Containerfile guidance, never rpm-ostree uninstall.
        let bootc_refusal = immutable_uninstall_refusal(
            &InstallOrigin::BootcImage("ghcr.io/ublue-os/bluefin:stable".into()),
            Some(ImmutableKind::Ostree),
        )
        .expect("BootcImage must refuse upfront");
        assert!(bootc_refusal.contains("Containerfile"), "{bootc_refusal}");
        assert!(
            bootc_refusal.contains("sudo irlume login disable --apply"),
            "{bootc_refusal}"
        );
        assert!(
            bootc_refusal.contains("sudo bootc upgrade"),
            "{bootc_refusal}"
        );
        assert!(
            bootc_refusal.contains("Nothing was changed."),
            "{bootc_refusal}"
        );

        // 2. SystemdSysext refuses upfront with detected path (both persistent
        // /var/lib/extensions and runtime /run/extensions).
        let sysext_refusal = immutable_uninstall_refusal(
            &InstallOrigin::SystemdSysext("/var/lib/extensions/irlume.raw".into()),
            Some(ImmutableKind::ReadOnlyUsr),
        )
        .expect("SystemdSysext must refuse upfront");
        assert!(
            sysext_refusal.contains("remove `/var/lib/extensions/irlume.raw`"),
            "{sysext_refusal}"
        );
        assert!(
            sysext_refusal.contains("sudo systemd-sysext refresh"),
            "{sysext_refusal}"
        );
        assert!(
            sysext_refusal.contains("sudo irlume login disable --apply"),
            "{sysext_refusal}"
        );
        assert_eq!(
            removal_hint(
                &InstallOrigin::SystemdSysext("/var/lib/extensions/irlume.raw".into()),
                &[]
            ),
            "sudo rm -f /var/lib/extensions/irlume.raw && sudo systemd-sysext refresh"
        );

        let run_sysext_refusal = immutable_uninstall_refusal(
            &InstallOrigin::SystemdSysext("/run/extensions/irlume.raw".into()),
            Some(ImmutableKind::ReadOnlyUsr),
        )
        .expect("runtime SystemdSysext must refuse upfront");
        assert!(
            run_sysext_refusal.contains("remove `/run/extensions/irlume.raw`"),
            "{run_sysext_refusal}"
        );
        assert!(
            run_sysext_refusal.contains("sudo systemd-sysext refresh"),
            "{run_sysext_refusal}"
        );
        assert_eq!(
            removal_hint(
                &InstallOrigin::SystemdSysext("/run/extensions/irlume.raw".into()),
                &[]
            ),
            "sudo rm -f /run/extensions/irlume.raw && sudo systemd-sysext refresh"
        );
        assert_eq!(
            removal_hint(
                &InstallOrigin::SystemdSysext("/run/extensions/irlume".into()),
                &[]
            ),
            "sudo rm -rf /run/extensions/irlume && sudo systemd-sysext refresh"
        );

        // 3. Every immutable host with Source refuses cleanly before touching /usr.
        for (kind, needle) in [
            (ImmutableKind::Ostree, "ostree/bootc"),
            (ImmutableKind::TransactionalUpdate, "transactional-update"),
            (ImmutableKind::SteamOs, "steamos-readonly"),
            (ImmutableKind::AbRoot, "abroot"),
            (ImmutableKind::ReadOnlyUsr, "EROFS"),
        ] {
            let msg = immutable_uninstall_refusal(&InstallOrigin::Source, Some(kind))
                .expect("read-only immutable Source must refuse");
            assert!(msg.contains(needle), "{kind:?}: {msg}");
            assert!(
                msg.contains("sudo irlume login disable --apply"),
                "{kind:?}: {msg}"
            );
            assert!(msg.contains("Nothing was changed."), "{kind:?}: {msg}");
        }

        // 4. Layered rpm-ostree and transactional-update origins proceed (no refusal).
        for origin in [
            InstallOrigin::OstreeCopr,
            InstallOrigin::OstreeCoprNightly,
            InstallOrigin::OstreeLocalRpm("irlume-0.22.0-1.fc44.x86_64".into()),
        ] {
            assert_eq!(
                immutable_uninstall_refusal(&origin, Some(ImmutableKind::Ostree)),
                None
            );
            // Must never route through `dnf copr remove`.
            assert_eq!(install_channel_command(&origin), None);
            assert!(removal_hint(&origin, &[]).contains("rpm-ostree uninstall"));
        }
        assert_eq!(
            immutable_uninstall_refusal(
                &InstallOrigin::TransactionalRpm,
                Some(ImmutableKind::TransactionalUpdate)
            ),
            None
        );
        assert_eq!(
            install_channel_command(&InstallOrigin::TransactionalRpm),
            None
        );
        assert!(removal_hint(&InstallOrigin::TransactionalRpm, &[])
            .contains("transactional-update --non-interactive pkg rm irlume"));

        // 5. Layered rpm-ostree uninstall args include layered irlume* packages
        // (including arch-qualified requested package names like `irlume.x86_64`)
        // while excluding `irlume-bitwarden-polkit` (audit F6).
        assert_eq!(
            ostree_remove_args(&[
                "irlume.x86_64".into(),
                "irlume-kcm.x86_64".into(),
                "irlume-selinux".into(),
                "irlume-bitwarden-polkit".into(),
                "irlume-bitwarden-polkit-0.22.0-1.fc44.noarch".into(),
            ]),
            vec![
                "uninstall",
                "irlume.x86_64",
                "irlume-kcm.x86_64",
                "irlume-selinux",
            ]
        );
        assert_eq!(ostree_remove_args(&[]), vec!["uninstall", "irlume"]);

        // 5b. Pending deployment drives `rpm-ostree uninstall`:
        // - pending-only subpackage addition includes `irlume-kcm`
        // - staged local-RPM upgrade passes ONLY the pending NEVRA
        // - staged subpackage removal omits the already-removed subpackage
        // - already-staged full removal succeeds without invoking `rpm-ostree uninstall`.
        let pending_add = crate::immutable::parse_rpm_ostree_status_json(
            r#"{
                "deployments": [
                    {
                        "booted": false,
                        "staged": true,
                        "checksum": "new1",
                        "requested-packages": ["irlume", "irlume-kcm"],
                        "packages": ["irlume", "irlume-kcm"]
                    },
                    {
                        "booted": true,
                        "staged": false,
                        "checksum": "old0",
                        "requested-packages": ["irlume"],
                        "packages": ["irlume"]
                    }
                ]
            }"#,
        )
        .unwrap();
        let mut seen_args: Vec<String> = Vec::new();
        remove_ostree_with(&pending_add.uninstall_plan(), |args| {
            seen_args = args.iter().map(|s| (*s).to_owned()).collect();
            Ok("staged removal".into())
        })
        .unwrap();
        assert_eq!(seen_args, vec!["uninstall", "irlume", "irlume-kcm"]);

        let pending_upgrade = crate::immutable::parse_rpm_ostree_status_json(
            r#"{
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
            }"#,
        )
        .unwrap();
        remove_ostree_with(&pending_upgrade.uninstall_plan(), |args| {
            seen_args = args.iter().map(|s| (*s).to_owned()).collect();
            Ok("staged removal".into())
        })
        .unwrap();
        assert_eq!(seen_args, vec!["uninstall", "irlume-0.22.1-1.fc44.x86_64"]);

        let pending_subpkg_removed = crate::immutable::parse_rpm_ostree_status_json(
            r#"{
                "deployments": [
                    {
                        "booted": false,
                        "staged": true,
                        "checksum": "sub2",
                        "requested-packages": ["irlume"],
                        "packages": ["irlume"]
                    },
                    {
                        "booted": true,
                        "staged": false,
                        "checksum": "sub1",
                        "requested-packages": ["irlume", "irlume-kcm"],
                        "packages": ["irlume", "irlume-kcm"]
                    }
                ]
            }"#,
        )
        .unwrap();
        remove_ostree_with(&pending_subpkg_removed.uninstall_plan(), |args| {
            seen_args = args.iter().map(|s| (*s).to_owned()).collect();
            Ok("staged removal".into())
        })
        .unwrap();
        assert_eq!(seen_args, vec!["uninstall", "irlume"]);

        let already_staged_full_removal = crate::immutable::parse_rpm_ostree_status_json(
            r#"{
                "deployments": [
                    {
                        "booted": false,
                        "staged": true,
                        "checksum": "rm2",
                        "requested-packages": [],
                        "requested-local-packages": [],
                        "packages": []
                    },
                    {
                        "booted": true,
                        "staged": false,
                        "checksum": "rm1",
                        "requested-packages": ["irlume"],
                        "packages": ["irlume"]
                    }
                ]
            }"#,
        )
        .unwrap();
        let msg = remove_ostree_with(&already_staged_full_removal.uninstall_plan(), |args| {
            panic!("already-staged removal must not invoke rpm-ostree: {args:?}")
        })
        .unwrap();
        assert!(msg.contains("already staged"), "{msg}");
        assert!(msg.contains("systemctl reboot"), "{msg}");

        // 6. Dual Copr repo cleanup on ostree uninstall removes ONLY the
        // detected channel, leaves both untouched on OstreeLocalRpm (ambiguous),
        // and refuses combined multi-section files.
        let (dir, _guard) = crate::testenv::scratch("ostree-dual-copr-uninstall");
        let stable_repo = "\
[copr:copr.fedorainfracloud.org:archledger:irlume]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume/fedora-$releasever-$basearch/
enabled=1
";
        let nightly_repo = "\
[copr:copr.fedorainfracloud.org:archledger:irlume-nightly]
baseurl=https://download.copr.fedorainfracloud.org/results/archledger/irlume-nightly/fedora-$releasever-$basearch/
enabled=1
";
        let stable_path = dir.join("_copr:copr.fedorainfracloud.org:archledger:irlume.repo");
        let nightly_path =
            dir.join("_copr:copr.fedorainfracloud.org:archledger:irlume-nightly.repo");

        // OstreeLocalRpm (including ambiguous dual-repo fallback) leaves both files intact.
        std::fs::write(&stable_path, stable_repo).unwrap();
        std::fs::write(&nightly_path, nightly_repo).unwrap();
        remove_ostree_copr_channel_in(
            &dir,
            &InstallOrigin::OstreeLocalRpm("irlume-0.22.0-1.custom.fc44.x86_64".into()),
        )
        .unwrap();
        assert!(stable_path.exists());
        assert!(nightly_path.exists());

        // OstreeCoprNightly removes ONLY nightly, leaving stable untouched.
        remove_ostree_copr_channel_in(&dir, &InstallOrigin::OstreeCoprNightly).unwrap();
        assert!(stable_path.exists());
        assert!(!nightly_path.exists());

        // OstreeCopr removes ONLY stable, leaving nightly untouched.
        std::fs::write(&nightly_path, nightly_repo).unwrap();
        remove_ostree_copr_channel_in(&dir, &InstallOrigin::OstreeCopr).unwrap();
        assert!(!stable_path.exists());
        assert!(nightly_path.exists());

        // Combined multi-section file containing both channels is refused and kept.
        std::fs::remove_file(&nightly_path).unwrap();
        let combined = dir.join("both-irlume.repo");
        std::fs::write(&combined, format!("{stable_repo}\n{nightly_repo}")).unwrap();
        assert!(remove_ostree_copr_channel_in(&dir, &InstallOrigin::OstreeCopr).is_err());
        assert!(remove_ostree_copr_channel_in(&dir, &InstallOrigin::OstreeCoprNightly).is_err());
        assert!(combined.exists());
    }
}

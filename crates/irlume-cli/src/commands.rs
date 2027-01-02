// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Extra operational CLI commands layered over the existing daemon protocol:
//! observability (`status`, `detect`, `identify`), diagnostics (`diag`,
//! `selinux`, `deps`), the safe manual re-bind (`reseal`), and the guided
//! `setup` wizard. These are thin orchestration over `irlumed` + local probes;
//! the daemon stays the only component that touches the camera / TPM / store.

use crate::{daemon_request, user_arg};
use irlume_common::platform::SystemCommand;
use irlume_common::{Request, Response};
use std::process::ExitCode;

/// `irlume update`: origin-aware updater. Detects how this install got onto
/// the system and updates through that same channel, never a different one:
/// repo-backed installs (Fedora Copr, Launchpad PPA) are upgraded in place by
/// running the package manager; release-asset and source installs get the
/// matching manual steps, plus a pointer to the dedicated repo where one
/// exists for the family. `--check` reports without running anything. No
/// network library is bundled; we shell out to curl and degrade gracefully.
/// The upstream-version part of a package version string ("0.10.0-1.fc44" →
/// "0.10.0"), for comparing the running binary against the package. A nightly
/// snapshot (ADR-0037 §2) reads as the release it follows: the RPM caret
/// (`0.15.0^…`), the Debian `+git…`, and the AUR's `0.15.0.r139.g3c162b83`.
fn version_base(v: &str) -> &str {
    let v = v.split(['-', '+', '^', '~']).next().unwrap_or(v);
    match v
        .match_indices(".r")
        .find(|(i, _)| v[i + 2..].starts_with(|c: char| c.is_ascii_digit()))
    {
        Some((i, _)) => &v[..i],
        None => v,
    }
}

const SOURCE_UPDATE_BUILD_CMD: &str = "bash scripts/fetch-models.sh && cargo build --release && cargo build --release --package irlume-vision --example tflite_runtime_probe && sudo bash scripts/install-host.sh --ort <libonnxruntime.so>";

fn parse_update_args(args: &[String]) -> Result<bool, String> {
    let opts = if args.first().map(String::as_str) == Some("update") {
        &args[1..]
    } else {
        args
    };
    let mut check_only = false;
    for arg in opts {
        match arg.as_str() {
            "--check" | "-n" => check_only = true,
            other => {
                return Err(format!(
                    "[update] unknown option '{other}' (usage: irlume update [--check|-n])"
                ));
            }
        }
    }
    Ok(check_only)
}

/// Resolve a [`SystemCommand`] for execution in `commands`: when running as
/// root (`geteuid() == 0`), always require a fixed system prefix and never
/// consult `PATH`; when unprivileged, allow `PATH` lookup by basename.
fn system_command(cmd: SystemCommand) -> std::io::Result<std::process::Command> {
    if crate::is_root() {
        cmd.command()
    } else {
        Ok(std::process::Command::new(cmd.basename()))
    }
}

pub fn update(args: &[String]) -> ExitCode {
    let check_only = match parse_update_args(args) {
        Ok(check_only) => check_only,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let origin = install_origin();
    // The version the package manager actually has installed (the source of
    // truth for "is a newer one out?"), not just this binary's compiled version
    // (which can differ from the package on a dev/overlaid box).
    let current = installed_version(&origin);
    println!("[update] installed: {current}");
    println!("[update] install method: {}", origin.describe());
    // A nightly lane follows main, so the latest release is not its gate
    // (ADR-0037 §4); its versions start from the last tag, which the crate
    // version passes at release preparation, so the note below would mislead.
    if origin.is_nightly() {
        return nightly_update(&origin, check_only);
    }
    // A hand-installed/overlaid build (dev box) can run a binary newer than
    // the package. `installed:` above stays the package truth — it is what
    // the update replaces — but say so instead of letting the two versions
    // silently disagree (doctor's install-hygiene check has the detail).
    let bin = env!("CARGO_PKG_VERSION");
    if version_base(&current) != bin {
        println!(
            "[update] note: the running binary is {bin}, not the packaged {current}; the package version above is what updating replaces (see `irlume doctor`)"
        );
    }

    let release = latest_release();
    let latest = &release.tag;
    let newer = match latest {
        Some(tag) => {
            if version_gt(tag.trim_start_matches('v'), &current) {
                println!("[update] available: {tag}  →  a newer release is out.");
                true
            } else {
                println!("[update] up to date (latest release is {tag}).");
                false
            }
        }
        None => {
            println!("[update] couldn't reach the release feed (offline?). Not updating; the channel for this install:");
            false
        }
    };

    if !newer {
        // Nothing to run, but a release-asset install still gets the
        // switch-to-repo pointer so FUTURE updates are one command.
        match &origin {
            InstallOrigin::Copr => {
                println!("  updates come from the Copr: sudo dnf upgrade --refresh irlume")
            }
            InstallOrigin::OstreeCopr => {
                println!("  updates come from the Copr: sudo rpm-ostree upgrade (then reboot to activate)")
            }
            InstallOrigin::BootcImage(_) => {
                println!("  updates come with the OS image: sudo bootc upgrade (or rebuild your custom Containerfile)")
            }
            InstallOrigin::TransactionalRpm => {
                println!("  updates come via transactional-update: sudo transactional-update pkg up irlume (then reboot)")
            }
            InstallOrigin::SystemdSysext(path) => {
                let ext_dir = sysext_parent_dir(path);
                println!("  replace the extension image in {ext_dir} and run: sudo systemd-sysext refresh")
            }
            InstallOrigin::NixOs => {
                println!("  updates come from your NixOS flake: nix flake update && sudo nixos-rebuild switch (docs/user/NIXOS.md)")
            }
            InstallOrigin::Ppa => {
                println!("  updates come with the system: sudo apt update && sudo apt upgrade")
            }
            _ => {}
        }
        recommend_channel(&origin);
        return ExitCode::SUCCESS;
    }

    match &origin {
        InstallOrigin::Copr => {
            if check_only {
                println!("  would run: sudo dnf upgrade --refresh irlume");
            } else {
                println!("[update] updating from the Copr (the channel this was installed from):");
                return run_pkg_steps(&[(SystemCommand::Dnf, &["upgrade", "--refresh", "irlume"])]);
            }
        }
        InstallOrigin::OstreeCopr => {
            if check_only {
                for line in update_check_guidance(&origin) {
                    println!("{line}");
                }
            } else {
                println!(
                    "[update] updating from the Copr via rpm-ostree (the channel this was installed from):"
                );
                let code = run_pkg_steps(&[(SystemCommand::RpmOstree, &["upgrade"])]);
                if code == ExitCode::SUCCESS {
                    println!("[update] reboot to activate the new deployment: systemctl reboot");
                }
                return code;
            }
        }
        InstallOrigin::OstreeLocalRpm(_) => {
            for line in update_check_guidance(&origin) {
                println!("{line}");
            }
            recommend_channel(&origin);
        }
        InstallOrigin::BootcImage(_) => {
            for line in update_check_guidance(&origin) {
                println!("{line}");
            }
        }
        InstallOrigin::TransactionalRpm => {
            if check_only {
                for line in update_check_guidance(&origin) {
                    println!("{line}");
                }
            } else {
                println!("[update] updating via transactional-update:");
                let code = run_pkg_steps(&[(
                    SystemCommand::TransactionalUpdate,
                    &["pkg", "up", "irlume"],
                )]);
                if code == ExitCode::SUCCESS {
                    println!("[update] reboot to activate the new snapshot: systemctl reboot");
                }
                return code;
            }
        }
        InstallOrigin::SystemdSysext(_) | InstallOrigin::NixOs => {
            for line in update_check_guidance(&origin) {
                println!("{line}");
            }
        }
        InstallOrigin::Ppa => {
            if check_only {
                println!("  would run: sudo apt update && sudo apt install --only-upgrade irlume");
            } else {
                println!("[update] updating from the PPA (the channel this was installed from):");
                return run_pkg_steps(&[
                    (SystemCommand::Apt, &["update"]),
                    (SystemCommand::Apt, &["install", "--only-upgrade", "irlume"]),
                ]);
            }
        }
        InstallOrigin::LocalRpm(_) => {
            // A release may ship a standalone .rpm for direct download, but it's
            // Fedora-version-specific (fc44…) and its SELinux policy is a separate
            // Recommends that a local `dnf install ./x.rpm` won't auto-pull, so
            // the Copr stays the recommended Fedora channel (in-place upgrades +
            // the selinux subpackage pulled automatically). Point there.
            recommend_channel(&origin);
        }
        InstallOrigin::LocalDeb => {
            let ver = latest
                .as_deref()
                .unwrap_or("vVERSION")
                .trim_start_matches('v');
            let (deb_arch, _, _) = arch_names();
            println!("  Update the way it was installed (the new .deb from the release page):");
            release_asset_steps(
                &release.assets,
                ver,
                &format!("irlume_{ver}_{deb_arch}.deb"),
                "sudo apt install",
            );
            recommend_channel(&origin);
        }
        InstallOrigin::ArchPkg => {
            // The AUR package (aur.archlinux.org/packages/irlume, live since
            // 0.2.0) is the Arch channel; it builds from the signed release
            // tag. pacman cannot tell an AUR-helper install from a local
            // makepkg, so show both routes.
            println!("  Update from the AUR (builds the signed release tag):");
            println!("    yay -Syu irlume        # or: paru -Syu irlume");
            println!("  Without an AUR helper:");
            println!(
                "    git clone https://aur.archlinux.org/irlume.git && cd irlume && makepkg -si"
            );
            println!("  (local/source builds: makepkg -si  in packaging/arch/)");
        }
        InstallOrigin::CoprNightly
        | InstallOrigin::OstreeCoprNightly
        | InstallOrigin::PpaNightly
        | InstallOrigin::ArchGit => {
            unreachable!("nightly lanes update through nightly_update")
        }
        InstallOrigin::Source => {
            println!("  Source install. Update the checkout at the tag:");
            println!(
                "    git -C <clone> fetch --tags && git checkout {}",
                latest.as_deref().unwrap_or("<latest>")
            );
            println!("    {SOURCE_UPDATE_BUILD_CMD}");
        }
    }
    println!("  Release notes: https://github.com/archledger/irlume/releases");
    ExitCode::SUCCESS
}

fn sysext_parent_dir(path: &str) -> &'static str {
    if path.starts_with("/run/extensions/") {
        "/run/extensions/"
    } else {
        "/var/lib/extensions/"
    }
}

/// Pure, unit-testable `irlume update --check` guidance lines for immutable
/// and image-based install origins.
fn update_check_guidance(origin: &InstallOrigin) -> Vec<String> {
    match origin {
        InstallOrigin::OstreeCopr => vec![
            "  would run: sudo rpm-ostree upgrade".into(),
            "  (reboot afterward to activate the staged deployment)".into(),
        ],
        InstallOrigin::OstreeCoprNightly => vec![
            "  would run: sudo rpm-ostree upgrade".into(),
            "  (reboot afterward to activate the staged deployment)".into(),
            "  Back to releases: remove /etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume-nightly.repo".into(),
            "    install /etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume.repo".into(),
            "    then run: sudo rpm-ostree uninstall irlume && sudo rpm-ostree install irlume && sudo systemctl reboot".into(),
        ],
        InstallOrigin::OstreeLocalRpm(_) => vec![
            "  Local RPM layered with rpm-ostree. Switch to the signed Copr repo below".into(),
            "  (or run `IRLUME_FORCE=1 sh install.sh` to migrate to Copr), then reboot.".into(),
        ],
        InstallOrigin::BootcImage(img) => {
            let mut lines = vec![
                "  bootc OCI image install (irlume is baked into the base image):".into(),
                "    sudo bootc upgrade".into(),
                "  If you maintain a custom Containerfile, rebuild and push the image, then run `sudo bootc upgrade` and reboot.".into(),
            ];
            if !img.is_empty() {
                lines.push(format!("  Booted image: {img}"));
            }
            lines
        }
        InstallOrigin::TransactionalRpm => vec![
            "  would run: sudo transactional-update pkg up irlume".into(),
            "  (reboot afterward to activate the new snapshot)".into(),
        ],
        InstallOrigin::SystemdSysext(path) => {
            let ext_dir = sysext_parent_dir(path);
            let mut lines = vec![
                format!("  systemd-sysext install: replace the extension image in {ext_dir} and run:"),
                "    sudo systemd-sysext refresh && sudo systemctl restart irlumed".into(),
            ];
            if !path.is_empty() {
                lines.push(format!("  Detected extension: {path}"));
            }
            lines
        }
        InstallOrigin::NixOs => vec![
            "  NixOS declarative install: update your flake input and rebuild:".into(),
            "    nix flake update && sudo nixos-rebuild switch".into(),
            "  See docs/user/NIXOS.md.".into(),
        ],
        _ => Vec::new(),
    }
}

/// `irlume update` on a nightly lane (ADR-0037 §4): the lane's own upgrade
/// runs every time, since a nightly build is always at or past the latest
/// release. `--check` only says what it would run. Either way it then says
/// how to return to releases, and the upgrade's exit status is kept.
fn nightly_update(origin: &InstallOrigin, check_only: bool) -> ExitCode {
    println!("[update] nightly channel: builds of main, not releases (ADR-0037)");
    match origin {
        InstallOrigin::CoprNightly => {
            let status = if check_only {
                println!("  would run: sudo dnf upgrade --refresh irlume");
                ExitCode::SUCCESS
            } else {
                println!("[update] updating from the nightly Copr (the channel this was installed from):");
                run_pkg_steps(&[(SystemCommand::Dnf, &["upgrade", "--refresh", "irlume"])])
            };
            println!("  Back to releases: sudo dnf copr disable archledger/irlume-nightly");
            println!("    && sudo dnf copr enable archledger/irlume");
            // Each subpackage requires the exact irlume version and dnf
            // downgrades only the packages named, so they move together;
            // --skip-unavailable lets it name one that is not installed.
            println!(
                "    && sudo dnf distro-sync --skip-unavailable irlume irlume-selinux irlume-kcm"
            );
            status
        }
        InstallOrigin::OstreeCoprNightly => {
            let status = if check_only {
                println!("  would run: sudo rpm-ostree upgrade");
                println!("  (reboot afterward to activate the staged deployment)");
                ExitCode::SUCCESS
            } else {
                println!(
                    "[update] updating from the nightly Copr via rpm-ostree (the channel this was installed from):"
                );
                let code = run_pkg_steps(&[(SystemCommand::RpmOstree, &["upgrade"])]);
                if code == ExitCode::SUCCESS {
                    println!("[update] reboot to activate the new deployment: systemctl reboot");
                }
                code
            };
            println!(
                "  Back to releases: remove /etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume-nightly.repo"
            );
            println!(
                "    install /etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume.repo"
            );
            println!(
                "    && sudo rpm-ostree uninstall irlume && sudo rpm-ostree install irlume && sudo systemctl reboot"
            );
            status
        }
        InstallOrigin::PpaNightly => {
            let status = if check_only {
                println!("  would run: sudo apt update && sudo apt install --only-upgrade irlume");
                ExitCode::SUCCESS
            } else {
                println!(
                    "[update] updating from the nightly PPA (the channel this was installed from):"
                );
                run_pkg_steps(&[
                    (SystemCommand::Apt, &["update"]),
                    (SystemCommand::Apt, &["install", "--only-upgrade", "irlume"]),
                ])
            };
            // Where the nightly PPA shares a stanza with a repository that is
            // not ours, the removal command would take that repository with
            // it (verified on software-properties 0.99.49.4), so the switch
            // advice starts with the manual edit instead.
            let mixed_ppa = ppa_sources_mixing_foreign_uris_in(std::path::Path::new("/etc/apt"));
            if let Some((file, _)) = mixed_ppa.first() {
                println!(
                    "  Back to releases: {} mixes the nightly PPA with another repository;\n \
                     remove only the irlume-nightly URI value by hand first:\n    sudoedit {}",
                    file.display(),
                    file.display()
                );
                println!("  then: sudo add-apt-repository ppa:archledger/irlume");
            } else {
                println!("  Back to releases: sudo add-apt-repository --remove ppa:archledger/irlume-nightly");
                println!("    && sudo add-apt-repository ppa:archledger/irlume");
            }
            // irlume-kcm depends on the exact irlume version, so it moves too.
            println!("    && sudo apt install --allow-downgrades irlume/<your Ubuntu codename>");
            println!("       (add irlume-kcm/<your Ubuntu codename> when irlume-kcm is installed)");
            status
        }
        InstallOrigin::ArchGit => {
            // An AUR helper does not run as root, so, as for the AUR release
            // package, these are the steps rather than a run.
            println!("  Rebuild irlume-git from main through the AUR:");
            println!("    yay -Syu --devel        # or: paru -Syu --devel");
            println!("  Without an AUR helper:");
            println!(
                "    git clone https://aur.archlinux.org/irlume-git.git && cd irlume-git && makepkg -si"
            );
            // Each release package replaces only its own nightly counterpart.
            println!("  Back to releases: yay -S irlume  (replaces irlume-git; add irlume-kcm");
            println!("    in the same command when irlume-kcm-git is installed)");
            ExitCode::SUCCESS
        }
        _ => unreachable!("only the nightly lanes update here"),
    }
}

/// How this irlume install got onto the system; decides the update channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOrigin {
    /// Fedora Copr repo, the recommended Fedora channel.
    Copr,
    /// The nightly Copr, `archledger/irlume-nightly` (ADR-0037).
    CoprNightly,
    /// rpm-owned but not from the Copr (hand-built / local rpm). Carries
    /// dnf's `from_repo` string for display (may be empty or a history hash).
    LocalRpm(String),
    /// Fedora Atomic / Universal Blue `rpm-ostree` layered from stable Copr.
    OstreeCopr,
    /// Fedora Atomic / Universal Blue `rpm-ostree` layered from nightly Copr.
    OstreeCoprNightly,
    /// `rpm-ostree` layered from a local RPM or non-Copr repository.
    OstreeLocalRpm(String),
    /// Baked directly into a `bootc` / ostree OCI base image (not layered).
    BootcImage(String),
    /// openSUSE MicroOS / Aeon / Kalpa `transactional-update` RPM install.
    TransactionalRpm,
    /// `systemd-sysext` extension image (carries detected extension path).
    SystemdSysext(String),
    /// NixOS declarative flake module (`nixosModules.irlume`).
    NixOs,
    /// Launchpad PPA, the recommended Ubuntu channel.
    Ppa,
    /// The nightly PPA, `ppa:archledger/irlume-nightly` (ADR-0037).
    PpaNightly,
    /// dpkg-owned with no recognized PPA source behind it (local or release-asset .deb).
    LocalDeb,
    /// pacman-owned (AUR or local makepkg).
    ArchPkg,
    /// The AUR's `irlume-git`, built from main (ADR-0037).
    ArchGit,
    /// Not owned by any package manager (source / dev install).
    Source,
}

impl InstallOrigin {
    /// A nightly lane (ADR-0037): it follows main, not releases.
    pub fn is_nightly(&self) -> bool {
        matches!(
            self,
            InstallOrigin::CoprNightly
                | InstallOrigin::OstreeCoprNightly
                | InstallOrigin::PpaNightly
                | InstallOrigin::ArchGit
        )
    }

    pub fn describe(&self) -> String {
        match self {
            InstallOrigin::Copr => "Fedora Copr (archledger/irlume)".into(),
            InstallOrigin::CoprNightly => "Fedora Copr nightly (archledger/irlume-nightly)".into(),
            InstallOrigin::OstreeCopr => "rpm-ostree Copr (archledger/irlume)".into(),
            InstallOrigin::OstreeCoprNightly => {
                "rpm-ostree Copr nightly (archledger/irlume-nightly)".into()
            }
            InstallOrigin::OstreeLocalRpm(detail) if detail.is_empty() => {
                "rpm-ostree local RPM (not from the Copr)".into()
            }
            InstallOrigin::OstreeLocalRpm(detail) => format!("rpm-ostree local RPM ({detail})"),
            InstallOrigin::BootcImage(img) if img.is_empty() => {
                "bootc OCI image (baked into base image)".into()
            }
            InstallOrigin::BootcImage(img) => format!("bootc OCI image ({img})"),
            InstallOrigin::TransactionalRpm => "openSUSE transactional-update RPM".into(),
            InstallOrigin::SystemdSysext(path) if path.is_empty() => {
                "systemd-sysext extension image".into()
            }
            InstallOrigin::SystemdSysext(path) => format!("systemd-sysext extension ({path})"),
            InstallOrigin::NixOs => "NixOS declarative package (nixosModules.irlume)".into(),
            InstallOrigin::PpaNightly => {
                "Launchpad PPA nightly (ppa:archledger/irlume-nightly)".into()
            }
            InstallOrigin::ArchGit => "AUR irlume-git (nightly, builds main)".into(),
            InstallOrigin::LocalRpm(repo) if repo.is_empty() || repo.len() == 32 => {
                "local RPM (not from the Copr)".into()
            }
            InstallOrigin::LocalRpm(repo) => format!("RPM from repo `{repo}` (not the Copr)"),
            InstallOrigin::Ppa => "Launchpad PPA (ppa:archledger/irlume)".into(),
            InstallOrigin::LocalDeb => "local .deb (source unverified)".into(),
            InstallOrigin::ArchPkg => "pacman package (AUR / makepkg)".into(),
            InstallOrigin::Source => "source / dev install (no package manager owns it)".into(),
        }
    }
}

/// Outcome of querying the distro package manager for `irlume`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PkgQueryOutcome {
    /// Query succeeded (exit 0) and confirmed `irlume` is installed.
    Installed(String),
    /// Package manager cleanly confirmed `irlume` is not installed.
    Absent,
    /// Query failed (missing binary, exec error, corrupt DB, or unexpected status).
    Failed(String),
}

/// Classify raw `(exit_code, stdout, stderr)` from a `LC_ALL=C` package-manager
/// query into installed, conclusively absent, or query failure so transient DB
/// or command errors are never mistaken for a source installation.
pub(crate) fn classify_pkg_query(
    family: irlume_common::platform::DistroFamily,
    raw: Result<(Option<i32>, String, String), String>,
) -> PkgQueryOutcome {
    use irlume_common::platform::DistroFamily;
    let (code, stdout, stderr) = match raw {
        Ok(parts) => parts,
        Err(err) => return PkgQueryOutcome::Failed(err),
    };
    let detail = |tool: &str| {
        let err_msg = stderr.trim();
        let out_msg = stdout.trim();
        let msg = if !err_msg.is_empty() {
            err_msg
        } else if !out_msg.is_empty() {
            out_msg
        } else {
            "no diagnostic output"
        };
        match code {
            Some(c) => format!("{tool} exited with status {c} ({msg})"),
            None => format!("{tool} terminated by signal ({msg})"),
        }
    };
    match family {
        DistroFamily::Fedora => {
            if code == Some(0) {
                PkgQueryOutcome::Installed(stdout)
            } else if code == Some(1)
                && stdout.contains("package irlume is not installed")
                && !stderr.to_ascii_lowercase().contains("error:")
            {
                PkgQueryOutcome::Absent
            } else {
                PkgQueryOutcome::Failed(detail("rpm -q irlume"))
            }
        }
        DistroFamily::Debian => {
            if code == Some(0) {
                let fields: Vec<&str> = stdout.split_whitespace().collect();
                match fields.as_slice() {
                    [_, "ok", "installed"] => PkgQueryOutcome::Installed(stdout),
                    [_, "ok", "not-installed" | "config-files"] => PkgQueryOutcome::Absent,
                    _ => PkgQueryOutcome::Failed(format!(
                        "dpkg-query reported non-clean package state '{}'",
                        stdout.trim()
                    )),
                }
            } else if code == Some(1) {
                let lines: Vec<&str> = stderr
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                let has_not_found = lines
                    .iter()
                    .any(|l| l.contains("no packages found matching irlume"));
                let has_other_error = lines.iter().any(|l| {
                    l.starts_with("dpkg-query: error:")
                        || l.to_ascii_lowercase().contains("parsing file")
                });
                if has_not_found && !has_other_error {
                    PkgQueryOutcome::Absent
                } else {
                    PkgQueryOutcome::Failed(detail("dpkg-query"))
                }
            } else {
                PkgQueryOutcome::Failed(detail("dpkg-query"))
            }
        }
        DistroFamily::Arch => {
            if code == Some(0) && !stdout.trim().is_empty() {
                PkgQueryOutcome::Installed(stdout)
            } else if code == Some(1) {
                let lines: Vec<&str> = stderr
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                let has_not_found = lines.contains(&"error: package 'irlume' was not found");
                let has_other_error = lines.iter().any(|l| {
                    l.starts_with("error:") && *l != "error: package 'irlume' was not found"
                });
                if has_not_found && !has_other_error {
                    PkgQueryOutcome::Absent
                } else {
                    PkgQueryOutcome::Failed(detail("pacman -Qq irlume"))
                }
            } else {
                PkgQueryOutcome::Failed(detail("pacman -Qq irlume"))
            }
        }
        DistroFamily::Other => PkgQueryOutcome::Absent,
    }
}

/// Run a package-manager query under `LC_ALL=C` and capture exit status,
/// stdout, and stderr without discarding failures.
fn cmd_query_output(
    prog: SystemCommand,
    args: &[&str],
) -> Result<(Option<i32>, String, String), String> {
    let mut cmd =
        system_command(prog).map_err(|e| format!("could not resolve {}: {e}", prog.basename()))?;
    let out = cmd
        .args(args)
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("could not run {}: {e}", prog.basename()))?;
    Ok((
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Detect the install origin conclusively, returning `Err` when the distro's
/// package manager cannot be queried or reports an error instead of silently
/// misclassifying the install as [`InstallOrigin::Source`].
pub(crate) fn detect_install_origin() -> Result<InstallOrigin, String> {
    use irlume_common::platform::distro_family;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    detect_install_origin_for(
        distro_family(),
        crate::immutable::host_immutable_kind(),
        cmd_query_output,
        cmd_stdout,
        || crate::immutable::query_ostree_status_until(deadline),
        || crate::immutable::detect_copr_repo_in(std::path::Path::new("/etc/yum.repos.d")),
        || crate::immutable::detect_sysext_in(std::path::Path::new("/")),
    )
}

#[cfg(test)]
pub(crate) fn detect_install_origin_with<Q, S>(
    family: irlume_common::platform::DistroFamily,
    query: Q,
    probe_stdout: S,
) -> Result<InstallOrigin, String>
where
    Q: FnMut(SystemCommand, &[&str]) -> Result<(Option<i32>, String, String), String>,
    S: FnMut(SystemCommand, &[&str]) -> Option<String>,
{
    detect_install_origin_for(
        family,
        None,
        query,
        probe_stdout,
        || Err("not an ostree host".to_owned()),
        || None,
        || None,
    )
}

fn classify_ostree_copr_or_local(
    nevra: &str,
    copr_repo: impl FnOnce() -> Option<crate::immutable::CoprRepoConfig>,
) -> InstallOrigin {
    use crate::immutable::{classify_rpm_nevra_channel, CoprChannel, CoprRepoConfig};
    match (copr_repo(), classify_rpm_nevra_channel(nevra)) {
        // An installed nightly RPM always stays on the nightly lane when a Copr
        // repo is enabled (even if the user swapped `.repo` files before
        // upgrading or switching back to releases).
        (Some(_), Some(CoprChannel::Nightly)) => InstallOrigin::OstreeCoprNightly,
        (Some(CoprRepoConfig::Nightly), _) => InstallOrigin::OstreeCoprNightly,
        (Some(CoprRepoConfig::Stable), _) => InstallOrigin::OstreeCopr,
        (Some(CoprRepoConfig::Both), Some(CoprChannel::Stable)) => InstallOrigin::OstreeCopr,
        (Some(CoprRepoConfig::Both), None) | (None, _) => {
            InstallOrigin::OstreeLocalRpm(nevra.trim().to_owned())
        }
    }
}

fn classify_ostree_installed_origin(
    nevra: &str,
    status: &crate::immutable::OstreeStatus,
    copr_repo: impl FnOnce() -> Option<crate::immutable::CoprRepoConfig>,
) -> InstallOrigin {
    if status.has_layered_base_irlume() {
        if let Some(local) = status.layered_local_base_irlume() {
            InstallOrigin::OstreeLocalRpm(local.to_owned())
        } else {
            classify_ostree_copr_or_local(nevra, copr_repo)
        }
    } else if let Some(img) = status
        .container_image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        InstallOrigin::BootcImage(img.to_owned())
    } else if let Some(local) = status.staged_local_base_irlume() {
        // Classic non-OCI OSTree (e.g. Silverblue after `rpm-ostree install
        // --apply-live ./irlume.rpm`): never mislabel as `BootcImage("")`.
        InstallOrigin::OstreeLocalRpm(local.to_owned())
    } else {
        classify_ostree_copr_or_local(nevra, copr_repo)
    }
}

/// Classify a staged pending `rpm-ostree install irlume` before reboot when
/// `rpm -q irlume` is still absent on the booted deployment.
fn classify_ostree_staged_origin(
    status: &crate::immutable::OstreeStatus,
    copr_repo: impl FnOnce() -> Option<crate::immutable::CoprRepoConfig>,
) -> Option<InstallOrigin> {
    use crate::immutable::CoprRepoConfig;
    if !status.has_staged_base_irlume() {
        return None;
    }
    if let Some(local) = status.staged_local_base_irlume() {
        return Some(InstallOrigin::OstreeLocalRpm(local.to_owned()));
    }
    Some(match copr_repo() {
        Some(CoprRepoConfig::Stable) => InstallOrigin::OstreeCopr,
        Some(CoprRepoConfig::Nightly) => InstallOrigin::OstreeCoprNightly,
        Some(CoprRepoConfig::Both) | None => InstallOrigin::OstreeLocalRpm(String::new()),
    })
}

pub(crate) fn detect_install_origin_for<Q, S, O, C, E>(
    family: irlume_common::platform::DistroFamily,
    immutable: Option<irlume_common::platform::ImmutableKind>,
    mut query: Q,
    mut probe_stdout: S,
    ostree_status: O,
    copr_repo: C,
    sysext: E,
) -> Result<InstallOrigin, String>
where
    Q: FnMut(SystemCommand, &[&str]) -> Result<(Option<i32>, String, String), String>,
    S: FnMut(SystemCommand, &[&str]) -> Option<String>,
    O: FnOnce() -> Result<crate::immutable::OstreeStatus, String>,
    C: FnOnce() -> Option<crate::immutable::CoprRepoConfig>,
    E: FnOnce() -> Option<String>,
{
    use irlume_common::platform::{DistroFamily, ImmutableKind};
    match immutable {
        Some(ImmutableKind::NixOs) => return Ok(InstallOrigin::NixOs),
        Some(ImmutableKind::Ostree) => {
            let nevra = match classify_pkg_query(
                DistroFamily::Fedora,
                query(SystemCommand::Rpm, &["-q", "irlume"]),
            ) {
                PkgQueryOutcome::Absent => {
                    if let Ok(status) = ostree_status() {
                        if let Some(staged_origin) =
                            classify_ostree_staged_origin(&status, copr_repo)
                        {
                            return Ok(staged_origin);
                        }
                    }
                    return Ok(sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext));
                }
                PkgQueryOutcome::Failed(reason) => return Err(reason),
                PkgQueryOutcome::Installed(nevra) => nevra,
            };
            let status = ostree_status()
                .map_err(|reason| format!("could not query rpm-ostree/bootc status: {reason}"))?;
            return Ok(classify_ostree_installed_origin(&nevra, &status, copr_repo));
        }
        Some(ImmutableKind::TransactionalUpdate) => {
            return match classify_pkg_query(
                DistroFamily::Fedora,
                query(SystemCommand::Rpm, &["-q", "irlume"]),
            ) {
                PkgQueryOutcome::Installed(_) => Ok(InstallOrigin::TransactionalRpm),
                PkgQueryOutcome::Absent => {
                    Ok(sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext))
                }
                PkgQueryOutcome::Failed(reason) => {
                    if let Some(ext) = sysext() {
                        Ok(InstallOrigin::SystemdSysext(ext))
                    } else {
                        Err(reason)
                    }
                }
            };
        }
        Some(ImmutableKind::SteamOs | ImmutableKind::AbRoot | ImmutableKind::ReadOnlyUsr) => {
            return Ok(sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext));
        }
        None => {}
    }

    match family {
        DistroFamily::Fedora => {
            match classify_pkg_query(family, query(SystemCommand::Rpm, &["-q", "irlume"])) {
                PkgQueryOutcome::Absent => {
                    return Ok(sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext));
                }
                PkgQueryOutcome::Failed(reason) => return Err(reason),
                PkgQueryOutcome::Installed(_) => {}
            }
            let repo = probe_stdout(
                SystemCommand::Dnf,
                &[
                    "repoquery",
                    "--installed",
                    "--qf",
                    "%{from_repo}\n",
                    "irlume",
                ],
            )
            .unwrap_or_default()
            .trim()
            .to_string();
            Ok(if is_copr_repo(&repo) {
                InstallOrigin::Copr
            } else if is_nightly_copr_repo(&repo) {
                InstallOrigin::CoprNightly
            } else {
                InstallOrigin::LocalRpm(repo)
            })
        }
        DistroFamily::Debian => {
            match classify_pkg_query(
                family,
                query(
                    SystemCommand::DpkgQuery,
                    &["-W", "-f", "${Status}", "irlume"],
                ),
            ) {
                PkgQueryOutcome::Absent => {
                    return Ok(sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext));
                }
                PkgQueryOutcome::Failed(reason) => return Err(reason),
                PkgQueryOutcome::Installed(_) => {}
            }
            let policy =
                probe_stdout(SystemCommand::AptCache, &["policy", "irlume"]).unwrap_or_default();
            Ok(match ppa_lane(&policy) {
                Some(PpaLane::Release) => InstallOrigin::Ppa,
                Some(PpaLane::Nightly) => InstallOrigin::PpaNightly,
                None => InstallOrigin::LocalDeb,
            })
        }
        // `-Qq` resolves what a package provides and prints its own name, so
        // the AUR's irlume-git answers as itself (ADR-0037 §4).
        DistroFamily::Arch => {
            match classify_pkg_query(family, query(SystemCommand::Pacman, &["-Qq", "irlume"])) {
                PkgQueryOutcome::Installed(name) => Ok(arch_origin(&name)),
                PkgQueryOutcome::Absent => {
                    Ok(sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext))
                }
                PkgQueryOutcome::Failed(reason) => Err(reason),
            }
        }
        DistroFamily::Other => {
            Ok(sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext))
        }
    }
}

/// Detect the install origin. Cheap local probes only: the owning package
/// manager, and for owned packages the repo it came from (dnf's `from_repo`,
/// apt's policy table). Best-effort wrapper for non-destructive informational
/// callers; destructive paths (such as `uninstall`) call
/// [`detect_install_origin`] directly and refuse on query failure.
pub fn install_origin() -> InstallOrigin {
    detect_install_origin().unwrap_or(InstallOrigin::Source)
}

/// Per-helper subprocess cap for bounded install-origin queries (R2-DIAG-BUG-009).
pub(crate) const INSTALL_ORIGIN_HELPER_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(1_500);

/// Confidence-preserving install-origin observation for diagnostic and support
/// reporting paths (R2-DIAG-BUG-009). Keeps package-manager query failure or
/// timeout distinct from a confirmed [`InstallOrigin::Source`] build without
/// changing `uninstall`'s stricter [`detect_install_origin`] path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InstallOriginObservation {
    /// Package ownership and any repo-origin query succeeded.
    Confirmed(InstallOrigin),
    /// Package ownership was confirmed, but the secondary repo-origin lookup
    /// failed or timed out, leaving the local-package classification partial.
    InstalledRepoUnverified(InstallOrigin),
    /// Package ownership query failed, timed out, or could not run.
    Unverified(String),
}

fn cmd_query_output_until(
    prog: SystemCommand,
    args: &[&str],
    deadline: std::time::Instant,
) -> Result<(Option<i32>, String, String), String> {
    let now = std::time::Instant::now();
    if now >= deadline {
        return Err(format!("timed out before running {}", prog.basename()));
    }
    let mut cmd =
        system_command(prog).map_err(|e| format!("could not resolve {}: {e}", prog.basename()))?;
    cmd.args(args).env("LC_ALL", "C").env_remove("LANGUAGE");
    let step_deadline = deadline.min(now + INSTALL_ORIGIN_HELPER_TIMEOUT);
    let out = irlume_common::process::output_until(&mut cmd, step_deadline)
        .map_err(|e| format!("{} query failed ({}): {e}", prog.basename(), e.kind()))?;
    Ok((
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn cmd_stdout_until(
    prog: SystemCommand,
    args: &[&str],
    deadline: std::time::Instant,
) -> Result<String, String> {
    let (code, stdout, stderr) = cmd_query_output_until(prog, args, deadline)?;
    if code == Some(0) {
        Ok(stdout)
    } else {
        let detail = stderr.trim();
        Err(if detail.is_empty() {
            format!("{} exited {:?}", prog.basename(), code)
        } else {
            format!("{} exited {:?}: {detail}", prog.basename(), code)
        })
    }
}

/// Bounded install-origin observation sharing a caller-supplied monotonic
/// deadline (at most [`INSTALL_ORIGIN_HELPER_TIMEOUT`] per helper). Uses the
/// real host os-release (ignoring `IRLUME_OS_RELEASE`), suitable for
/// `support-report`.
pub(crate) fn observe_install_origin_until(
    deadline: std::time::Instant,
) -> InstallOriginObservation {
    use irlume_common::platform::{detect_immutable_host, distro_family};
    observe_install_origin_for(
        distro_family(),
        detect_immutable_host(),
        |prog, args| cmd_query_output_until(prog, args, deadline),
        |prog, args| cmd_stdout_until(prog, args, deadline),
        || crate::immutable::query_ostree_status_until(deadline),
        || crate::immutable::detect_copr_repo_in(std::path::Path::new("/etc/yum.repos.d")),
        || crate::immutable::detect_sysext_in(std::path::Path::new("/")),
    )
    .0
}

/// Bounded install-origin observation plus `pending_reboot_for_irlume` flag
/// from a single bounded `rpm-ostree status --json` query, for `doctor`.
pub(crate) fn observe_install_origin_with_ostree_until(
    deadline: std::time::Instant,
) -> (InstallOriginObservation, bool) {
    use irlume_common::platform::distro_family;
    observe_install_origin_for(
        distro_family(),
        crate::immutable::host_immutable_kind(),
        |prog, args| cmd_query_output_until(prog, args, deadline),
        |prog, args| cmd_stdout_until(prog, args, deadline),
        || crate::immutable::query_ostree_status_until(deadline),
        || crate::immutable::detect_copr_repo_in(std::path::Path::new("/etc/yum.repos.d")),
        || crate::immutable::detect_sysext_in(std::path::Path::new("/")),
    )
}

#[cfg(test)]
pub(crate) fn observe_install_origin_with<Q, S>(
    family: irlume_common::platform::DistroFamily,
    query: Q,
    probe_stdout: S,
) -> InstallOriginObservation
where
    Q: FnMut(SystemCommand, &[&str]) -> Result<(Option<i32>, String, String), String>,
    S: FnMut(SystemCommand, &[&str]) -> Result<String, String>,
{
    observe_install_origin_for(
        family,
        None,
        query,
        probe_stdout,
        || Err("not an ostree host".to_owned()),
        || None,
        || None,
    )
    .0
}

pub(crate) fn observe_install_origin_for<Q, S, O, C, E>(
    family: irlume_common::platform::DistroFamily,
    immutable: Option<irlume_common::platform::ImmutableKind>,
    mut query: Q,
    mut probe_stdout: S,
    ostree_status: O,
    copr_repo: C,
    sysext: E,
) -> (InstallOriginObservation, bool)
where
    Q: FnMut(SystemCommand, &[&str]) -> Result<(Option<i32>, String, String), String>,
    S: FnMut(SystemCommand, &[&str]) -> Result<String, String>,
    O: FnOnce() -> Result<crate::immutable::OstreeStatus, String>,
    C: FnOnce() -> Option<crate::immutable::CoprRepoConfig>,
    E: FnOnce() -> Option<String>,
{
    use irlume_common::platform::{DistroFamily, ImmutableKind};
    match immutable {
        Some(ImmutableKind::NixOs) => {
            return (
                InstallOriginObservation::Confirmed(InstallOrigin::NixOs),
                false,
            );
        }
        Some(ImmutableKind::Ostree) => {
            let nevra = match classify_pkg_query(
                DistroFamily::Fedora,
                query(SystemCommand::Rpm, &["-q", "irlume"]),
            ) {
                PkgQueryOutcome::Absent => {
                    let status = ostree_status().ok();
                    let pending = status.as_ref().is_some_and(|s| s.pending_reboot_for_irlume);
                    let origin = status
                        .as_ref()
                        .and_then(|s| classify_ostree_staged_origin(s, copr_repo))
                        .unwrap_or_else(|| {
                            sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext)
                        });
                    return (InstallOriginObservation::Confirmed(origin), pending);
                }
                PkgQueryOutcome::Failed(reason) => {
                    return (InstallOriginObservation::Unverified(reason), false);
                }
                PkgQueryOutcome::Installed(nevra) => nevra,
            };
            return match ostree_status() {
                Ok(status) => {
                    let origin = classify_ostree_installed_origin(&nevra, &status, copr_repo);
                    let pending = status.pending_reboot_for_irlume
                        || (matches!(origin, InstallOrigin::BootcImage(_))
                            && status.pending_base_image_update);
                    (InstallOriginObservation::Confirmed(origin), pending)
                }
                Err(_) => (
                    InstallOriginObservation::InstalledRepoUnverified(
                        InstallOrigin::OstreeLocalRpm(nevra.trim().to_owned()),
                    ),
                    false,
                ),
            };
        }
        Some(ImmutableKind::TransactionalUpdate) => {
            let obs = match classify_pkg_query(
                DistroFamily::Fedora,
                query(SystemCommand::Rpm, &["-q", "irlume"]),
            ) {
                PkgQueryOutcome::Installed(_) => {
                    InstallOriginObservation::Confirmed(InstallOrigin::TransactionalRpm)
                }
                PkgQueryOutcome::Absent => InstallOriginObservation::Confirmed(
                    sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext),
                ),
                PkgQueryOutcome::Failed(reason) => {
                    if let Some(ext) = sysext() {
                        InstallOriginObservation::Confirmed(InstallOrigin::SystemdSysext(ext))
                    } else {
                        InstallOriginObservation::Unverified(reason)
                    }
                }
            };
            return (obs, false);
        }
        Some(ImmutableKind::SteamOs | ImmutableKind::AbRoot | ImmutableKind::ReadOnlyUsr) => {
            let origin = sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext);
            return (InstallOriginObservation::Confirmed(origin), false);
        }
        None => {}
    }

    let obs = match family {
        DistroFamily::Fedora => {
            match classify_pkg_query(family, query(SystemCommand::Rpm, &["-q", "irlume"])) {
                PkgQueryOutcome::Absent => {
                    return (
                        InstallOriginObservation::Confirmed(
                            sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext),
                        ),
                        false,
                    );
                }
                PkgQueryOutcome::Failed(reason) => {
                    return (InstallOriginObservation::Unverified(reason), false);
                }
                PkgQueryOutcome::Installed(_) => {}
            }
            match probe_stdout(
                SystemCommand::Dnf,
                &[
                    "repoquery",
                    "--installed",
                    "--qf",
                    "%{from_repo}\n",
                    "irlume",
                ],
            ) {
                Ok(raw) => {
                    let repo = raw.trim().to_string();
                    let origin = if is_copr_repo(&repo) {
                        InstallOrigin::Copr
                    } else if is_nightly_copr_repo(&repo) {
                        InstallOrigin::CoprNightly
                    } else {
                        InstallOrigin::LocalRpm(repo)
                    };
                    InstallOriginObservation::Confirmed(origin)
                }
                Err(_) => InstallOriginObservation::InstalledRepoUnverified(
                    InstallOrigin::LocalRpm(String::new()),
                ),
            }
        }
        DistroFamily::Debian => {
            match classify_pkg_query(
                family,
                query(
                    SystemCommand::DpkgQuery,
                    &["-W", "-f", "${Status}", "irlume"],
                ),
            ) {
                PkgQueryOutcome::Absent => {
                    return (
                        InstallOriginObservation::Confirmed(
                            sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext),
                        ),
                        false,
                    );
                }
                PkgQueryOutcome::Failed(reason) => {
                    return (InstallOriginObservation::Unverified(reason), false);
                }
                PkgQueryOutcome::Installed(_) => {}
            }
            match probe_stdout(SystemCommand::AptCache, &["policy", "irlume"]) {
                Ok(policy) => {
                    let origin = match ppa_lane(&policy) {
                        Some(PpaLane::Release) => InstallOrigin::Ppa,
                        Some(PpaLane::Nightly) => InstallOrigin::PpaNightly,
                        None => InstallOrigin::LocalDeb,
                    };
                    InstallOriginObservation::Confirmed(origin)
                }
                Err(_) => {
                    InstallOriginObservation::InstalledRepoUnverified(InstallOrigin::LocalDeb)
                }
            }
        }
        DistroFamily::Arch => {
            match classify_pkg_query(family, query(SystemCommand::Pacman, &["-Qq", "irlume"])) {
                PkgQueryOutcome::Installed(name) => {
                    InstallOriginObservation::Confirmed(arch_origin(&name))
                }
                PkgQueryOutcome::Absent => InstallOriginObservation::Confirmed(
                    sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext),
                ),
                PkgQueryOutcome::Failed(reason) => InstallOriginObservation::Unverified(reason),
            }
        }
        DistroFamily::Other => InstallOriginObservation::Confirmed(
            sysext().map_or(InstallOrigin::Source, InstallOrigin::SystemdSysext),
        ),
    };
    (obs, false)
}

/// Bounded install-origin detail helper so nightly package-version queries
/// share the caller's deadline instead of running unbounded subprocesses.
pub(crate) fn origin_detail_until(origin: &InstallOrigin, deadline: std::time::Instant) -> String {
    if !origin.is_nightly() {
        return origin.describe();
    }
    let version = match origin {
        InstallOrigin::CoprNightly | InstallOrigin::OstreeCoprNightly => cmd_stdout_until(
            SystemCommand::Rpm,
            &["-q", "--qf", "%{VERSION}-%{RELEASE}", "irlume"],
            deadline,
        )
        .ok(),
        InstallOrigin::PpaNightly => cmd_stdout_until(
            SystemCommand::DpkgQuery,
            &["-W", "-f", "${Version}", "irlume"],
            deadline,
        )
        .ok(),
        InstallOrigin::ArchGit => {
            cmd_stdout_until(SystemCommand::Pacman, &["-Q", "irlume"], deadline)
                .ok()
                .and_then(|s| s.split_whitespace().nth(1).map(str::to_string))
        }
        _ => None,
    }
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    format!("{}, {version}", origin.describe())
}

/// Tri-state fingerprint reader observation (R2-PARITY-032). Friendly reader
/// names are optional metadata; a failed D-Bus query or timeout stays
/// [`FingerprintObservation::Unknown`] instead of collapsing to absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FingerprintObservation {
    Present { names: Vec<String> },
    Absent,
    Unknown,
}

pub(crate) const FINGERPRINT_OBSERVE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(1_500);

pub(crate) fn observe_fingerprint_until(deadline: std::time::Instant) -> FingerprintObservation {
    observe_fingerprint_with(
        irlume_fingerprint::available_until(deadline),
        irlume_fingerprint::device_names,
    )
}

pub(crate) fn observe_fingerprint_with<F>(
    available: Option<bool>,
    names_fn: F,
) -> FingerprintObservation
where
    F: FnOnce() -> Vec<String>,
{
    match available {
        Some(true) => {
            let names = names_fn()
                .into_iter()
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .collect();
            FingerprintObservation::Present { names }
        }
        Some(false) => FingerprintObservation::Absent,
        None => FingerprintObservation::Unknown,
    }
}

pub(crate) fn format_status_fingerprint_line(obs: &FingerprintObservation) -> String {
    match obs {
        FingerprintObservation::Present { names } if !names.is_empty() => {
            format!("{} {OK}", names.join(" + "))
        }
        FingerprintObservation::Present { .. } => format!("present {OK}"),
        FingerprintObservation::Absent => "none".into(),
        FingerprintObservation::Unknown => {
            format!("unknown {WARN} (could not query fprintd over D-Bus)")
        }
    }
}

/// dnf5 `from_repo` for a Copr install looks like
/// `copr:copr.fedorainfracloud.org:archledger:irlume`.
fn is_copr_repo(repo: &str) -> bool {
    repo.starts_with("copr:") && repo.ends_with(":archledger:irlume")
}

/// The nightly Copr's `from_repo`: `...:archledger:irlume-nightly`.
fn is_nightly_copr_repo(repo: &str) -> bool {
    repo.starts_with("copr:") && repo.ends_with(":archledger:irlume-nightly")
}

/// Which of irlume's PPAs an apt origin line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PpaLane {
    Release,
    Nightly,
}

const RELEASE_PPA: &str = "ppa.launchpadcontent.net/archledger/irlume/ubuntu";
const NIGHTLY_PPA: &str = "ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu";

/// Which of irlume's PPAs this machine's apt is told to use.
pub(crate) fn configured_ppa_lanes() -> Vec<PpaLane> {
    configured_ppa_lanes_in(std::path::Path::new("/etc/apt"))
}

/// [`configured_ppa_lanes`] over a directory: the active entries decide, never
/// a file's name, and only the files apt itself reads are looked at. Each file
/// is parsed in its own format (sources.list(5)): one-line-style `.list` (and
/// the main `sources.list`), deb822 `.sources`, where only a stanza apt would
/// load counts, a comment never does, and only the URIs an entry actually
/// names count.
pub(crate) fn configured_ppa_lanes_in(apt: &std::path::Path) -> Vec<PpaLane> {
    let mut release = false;
    let mut nightly = false;
    for path in sources_list_files(apt) {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let deb822 = path.extension().is_some_and(|suffix| suffix == "sources");
        let uris: Box<dyn Iterator<Item = &str>> = if deb822 {
            Box::new(deb822_active_uris(&text))
        } else {
            Box::new(one_line_style_uris(&text))
        };
        for uri in uris {
            match ppa_lane_of_uri(uri) {
                Some(PpaLane::Release) => release = true,
                Some(PpaLane::Nightly) => nightly = true,
                None => {}
            }
        }
    }
    let mut lanes = Vec::new();
    if release {
        lanes.push(PpaLane::Release);
    }
    if nightly {
        lanes.push(PpaLane::Nightly);
    }
    lanes
}

/// `.sources` files whose content mixes one of our PPA URIs with a
/// repository that is not ours, as `(file, foreign URIs)`.
///
/// This is the SAFETY domain of `add-apt-repository --remove`, not apt's:
/// on software-properties with deb822 PPA handling (verified on 0.99.49.4
/// over python3-apt 2.7.7) the tool loads every `sources.list.d` entry
/// whose name ends `.sources` - hidden names, spaced names, any characters -
/// parses stanzas python-deb822 accepts regardless of what apt would refuse
/// (an unknown `Types` word, CR-only line endings), reads repeated fields
/// last-wins like apt, matches a stanza by superset over
/// types/comps/suites/uris with the same enabled state, and then removes
/// the WHOLE stanza, deleting the file when nothing remains. A successful
/// run also rewrites every sources file it loaded, which can normalize
/// formatting in files it did not otherwise touch (observed: a folded
/// `Signed-By:` value written back on one line).
///
/// So the scanner deliberately sees MORE than apt: every `.sources` entry
/// the directory lists (a read failure skips the file the same way the
/// vendor's loader does), CR characters treated as line breaks the way
/// Python's universal newlines do, and every `URIs` field occurrence,
/// folded continuations included, stanza validity irrelevant. A stanza
/// disabled by `Enabled: no` is reported too: the vendor matcher happens to
/// skip it, but the refusal costs one manual edit and the parser difference
/// is exactly the kind of subtlety this guard does not bet a user's
/// repository on. Over-refusal is the safe direction.
///
/// One-line `.list` files are not reported: the deb822 removal loop skips
/// them (verified), and the legacy one-line path disables single lines and
/// never deletes a stanza.
pub(crate) fn ppa_sources_mixing_foreign_uris_in(
    apt: &std::path::Path,
) -> Vec<(std::path::PathBuf, Vec<String>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(apt.join("sources.list.d")) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // The vendor's loader is os.listdir + endswith(".sources"): any
        // bytes, hidden names, a bare ".sources", non-UTF-8 names (Python
        // listdir surrogate-escapes them and still opens the file, matrix2
        // R12), so the suffix is compared on the raw Unix name bytes.
        use std::os::unix::ffi::OsStrExt;
        if !entry.file_name().as_bytes().ends_with(b".sources") {
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            // Unreadable here is unreadable to the vendor's loader too,
            // which warns and skips the file: not in the removal domain.
            Err(_) => continue,
        };
        // Python's universal newlines: \r\n and a lone \r both become one
        // \n (matrix2 R10: the vendor reads a CRLF-folded stanza the Rust
        // reader would otherwise mis-split). CRLF must collapse to a single
        // newline BEFORE a lone CR is treated as one, or every CRLF becomes
        // two and the empty line cuts a folded field in half.
        let text = String::from_utf8_lossy(&bytes)
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        let mut foreign: Vec<String> = Vec::new();
        let mut ours = false;
        let mut in_uris_field = false;
        for line in text.lines() {
            // A comment line does not end the field it sits in: the
            // vendor's deb822 reader drops comments and keeps the
            // continuation (matrix3 R13a/R13b), so the scanner skips them
            // without touching the field state.
            if line.starts_with('#') {
                continue;
            }
            let value = if line.starts_with([' ', '\t']) {
                if !in_uris_field {
                    continue;
                }
                line.trim_start()
            } else {
                in_uris_field = false;
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                if !name.trim_end().eq_ignore_ascii_case("URIs") {
                    continue;
                }
                in_uris_field = true;
                value
            };
            for word in value.split_whitespace() {
                if ppa_lane_of_uri(word).is_some() {
                    ours = true;
                } else {
                    // Any other URI word is potential collateral: the vendor
                    // deletes the whole stanza whatever the word looks like,
                    // scheme or no scheme (matrix2 R11: file:/srv/mirror).
                    foreign.push(word.to_string());
                }
            }
        }
        if ours && !foreign.is_empty() {
            foreign.sort();
            foreign.dedup();
            out.push((path, foreign));
        }
    }
    out
}

/// `sources.list` first, then apt's parts directory, which apt walks as
/// `GetListOfFilesInDir` does: a regular file (a symlink to one included)
/// whose name is not hidden and sticks to the run-parts characters before
/// the `.list`/`.sources` suffix, so a `.irlume.list` rename or an
/// `irlume copy.sources` backup is a file apt never reads and stays out of
/// the lanes.
fn sources_list_files(apt: &std::path::Path) -> impl Iterator<Item = std::path::PathBuf> {
    let list_d = std::fs::read_dir(apt.join("sources.list.d"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            std::fs::metadata(entry.path())
                .map(|m| m.is_file())
                .unwrap_or(false)
        })
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(apt_reads_source_file_name)
        });
    std::iter::once(apt.join("sources.list")).chain(list_d)
}

/// apt's own file-name contract for the parts directory
/// (`GetListOfFilesInDir`): hidden files are skipped, the extension must be
/// exactly `.list` or `.sources`, and only the run-parts characters are
/// allowed. Anything else (a space, a `+`, a leading dot) is a file apt
/// silently ignores, so its bytes must not become a lane. A name that is
/// not valid UTF-8 is ignored with them: apt's C-locale `isalpha` rejects
/// those bytes too.
fn apt_reads_source_file_name(name: &str) -> bool {
    !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
        && matches!(
            std::path::Path::new(name)
                .extension()
                .and_then(|e| e.to_str()),
            Some("list") | Some("sources")
        )
}

/// Which PPA a URI names, the way apt compares sources: a scheme separator
/// `FixupURI` can find, then host and path to the archive root exactly, with
/// the trailing slash it appends aside, so neither PPA is taken for the
/// other and a URI that merely contains the archive's text, or extends its
/// path, is foreign.
fn ppa_lane_of_uri(uri: &str) -> Option<PpaLane> {
    let (_, uri) = uri.split_once("://")?;
    let uri = uri.trim_end_matches('/');
    if uri == RELEASE_PPA {
        Some(PpaLane::Release)
    } else if uri == NIGHTLY_PPA {
        Some(PpaLane::Nightly)
    } else {
        None
    }
}

/// The URIs of one-line-style entry lines (sources.list(5)): a `#` comments
/// out the rest of the line, anywhere on it (inside an options group aside,
/// as apt's `ParseFileOldStyle` keeps it), the type is `deb` or `deb-src`,
/// the URI is the first word after the type and its `[options]` group, and a
/// suite follows (with components, unless the suite is an absolute path). A
/// line apt would refuse (unknown type, a missing word, a suite/components
/// mismatch, a URI without even a colon) stops the file, which then
/// contributes nothing, as in the deb822 reader.
fn one_line_style_uris(text: &str) -> impl Iterator<Item = &str> {
    let mut uris = Vec::new();
    for line in text.lines() {
        match one_line_style_uri(line) {
            LineLanes::Active(uri) => uris.push(uri),
            LineLanes::NoOp => {}
            LineLanes::Refused => {
                uris.clear();
                break;
            }
        }
    }
    uris.into_iter()
}

/// What one one-line-style line means for the lanes.
enum LineLanes<'a> {
    /// The entry's URI word, in a line apt will load.
    Active(&'a str),
    /// Blank after its comment: no entry, file unharmed.
    NoOp,
    /// Apt refuses the file at this line.
    Refused,
}

/// One line of a one-line-style file, read the way `ParseFileOldStyle` and
/// `ParseLine` read it.
fn one_line_style_uri(line: &str) -> LineLanes<'_> {
    let line = strip_one_line_comment(line).trim();
    if line.is_empty() {
        return LineLanes::NoOp;
    }
    let mut words = line.split_ascii_whitespace();
    let Some(entry_type) = words.next() else {
        return LineLanes::NoOp;
    };
    if entry_type != "deb" && entry_type != "deb-src" {
        return LineLanes::Refused;
    }
    let Some(mut word) = words.next() else {
        return LineLanes::Refused;
    };
    if word.starts_with('[') {
        // The group can be one word or several; the last one carries the `]`
        // (apt's ParseLine accepts it glued to the final option).
        while !word.ends_with(']') {
            let Some(next) = words.next() else {
                return LineLanes::Refused;
            };
            word = next;
        }
        let Some(next) = words.next() else {
            return LineLanes::Refused;
        };
        word = next;
    }
    let uri = match dequote_word(word) {
        Some(uri) => uri,
        None => return LineLanes::Refused,
    };
    // FixupURI wants a scheme's colon; a suite and, for a suite that is not
    // an absolute path, components must follow it.
    if !uri.contains(':') {
        return LineLanes::Refused;
    }
    let suite_word = match words.next() {
        Some(suite) => suite,
        None => return LineLanes::Refused,
    };
    // The suite dequotes before its absolute-path shape is judged.
    let suite = match dequote_word(suite_word) {
        Some(suite) => suite,
        None => return LineLanes::Refused,
    };
    // An absolute suite (a trailing slash) takes no components; any other
    // suite takes them.
    if suite.ends_with('/') == words.next().is_some() {
        return LineLanes::Refused;
    }
    LineLanes::Active(uri)
}

/// A whole word with its double quotes read the way ParseQuoteWord reads
/// them: a balanced pair around the word comes off, a word without quotes
/// passes through, and anything else (an unterminated quote, quotes inside
/// the word, an empty pair) is a malformed entry, because trimming a lone
/// quote could turn a broken word into an active PPA. Apt also decodes
/// percent escapes and dequotes interior pairs; those forms stay written as
/// they are and so never name one of ours, the conservative direction.
fn dequote_word(word: &str) -> Option<&str> {
    if word.len() >= 2 && word.starts_with('"') && word.ends_with('"') {
        let inner = &word[1..word.len() - 1];
        return (!inner.is_empty() && !inner.contains('"')).then_some(inner);
    }
    (!word.contains('"')).then_some(word)
}

/// The line up to its comment: the first `#` not inside an unclosed `[`
/// options group starts it (apt's ParseFileOldStyle).
fn strip_one_line_comment(line: &str) -> &str {
    let mut brackets = 0usize;
    for (index, character) in line.char_indices() {
        match character {
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            '#' if brackets == 0 => return &line[..index],
            _ => {}
        }
    }
    line
}

/// The URIs of a deb822 `.sources` text's active stanzas: a stanza ends only
/// at a truly empty line (a whitespace-only line continues the field), a `#`
/// as a line's first character is a comment that never ends a stanza, a
/// field's value folds onto lines that start with a space or tab, a repeated
/// field is last-wins with its continuations, and `URIs` holds
/// whitespace-separated values. A stanza disabled by a false `Enabled` value
/// is skipped; a stanza or line apt refuses stops the file, which then
/// contributes nothing, because this machine's apt would load none of it.
fn deb822_active_uris(text: &str) -> impl Iterator<Item = &str> {
    let mut uris = Vec::new();
    for stanza in deb822_stanzas(text) {
        match deb822_stanza_lanes(&stanza) {
            StanzaLanes::Active(found) => uris.extend(found),
            StanzaLanes::Skipped => {}
            StanzaLanes::Refused => {
                uris.clear();
                break;
            }
        }
    }
    uris.into_iter()
}

/// Stanzas as lines: comment lines are dropped and only a truly empty line
/// separates stanzas, as apt's record scanner reads a file.
fn deb822_stanzas(text: &str) -> impl Iterator<Item = Vec<&str>> {
    let mut stanzas: Vec<Vec<&str>> = Vec::new();
    let mut stanza: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !stanza.is_empty() {
                stanzas.push(std::mem::take(&mut stanza));
            }
        } else {
            stanza.push(line);
        }
    }
    if !stanza.is_empty() {
        stanzas.push(stanza);
    }
    stanzas.into_iter()
}

/// What one deb822 stanza means for the lanes.
enum StanzaLanes<'a> {
    /// The stanza's URIs, in a stanza apt will load.
    Active(Vec<&'a str>),
    /// Not an entry: disabled by `Enabled:`, a zero-tag record of only
    /// continuation lines, or an empty `Types` list, whose per-type loop
    /// runs zero times.
    Skipped,
    /// Apt refuses the file: a field line with no colon, no `Types` field,
    /// an unknown type, or an enabled stanza missing a required field or
    /// naming a URI `FixupURI` rejects.
    Refused,
}

/// One stanza read the way ParseFileDeb822 and ParseStanza read it: field
/// names are case-insensitive with their pre-colon whitespace trimmed, a
/// continuation line extends the field it follows, and a repeated field is
/// last-wins. `Types` must exist and name a type apt knows before `Enabled`
/// is even read; an enabled stanza must then carry URIs, suites and the
/// components a non-absolute suite needs, and every URI a colon.
fn deb822_stanza_lanes<'a>(stanza: &[&'a str]) -> StanzaLanes<'a> {
    let mut types: Vec<&str> = Vec::new();
    let mut types_present = false;
    let mut uris: Vec<&str> = Vec::new();
    let mut suites: Vec<&str> = Vec::new();
    let mut components: Vec<&str> = Vec::new();
    let mut enabled: Vec<&str> = Vec::new();
    let mut field = "";
    let mut saw_field = false;
    for line in stanza {
        let (name, value, replaces) = if line.starts_with([' ', '\t']) {
            (field, line.trim_start(), false)
        } else {
            let Some((name, value)) = line.split_once(':') else {
                return StanzaLanes::Refused;
            };
            let name = name.trim_end();
            // The field the continuation lines after this one extend.
            field = name;
            saw_field = true;
            (name, value, true)
        };
        if name.eq_ignore_ascii_case("URIs") {
            set_words(&mut uris, value, replaces);
        } else if name.eq_ignore_ascii_case("Suites") {
            set_words(&mut suites, value, replaces);
        } else if name.eq_ignore_ascii_case("Components") {
            set_words(&mut components, value, replaces);
        } else if name.eq_ignore_ascii_case("Types") {
            types_present = true;
            set_words(&mut types, value, replaces);
        } else if name.eq_ignore_ascii_case("Enabled") {
            if replaces {
                enabled.clear();
            }
            enabled.push(value);
        }
    }
    if !saw_field {
        // A record of only continuation lines has no fields to read: apt's
        // scanner skips a zero-tag record and keeps going.
        return StanzaLanes::Skipped;
    }
    if !types_present {
        return StanzaLanes::Refused;
    }
    if types.is_empty() {
        // `Types:` present but empty: the per-type loop runs zero times, so
        // the stanza is simply not an entry.
        return StanzaLanes::Skipped;
    }
    if types.iter().any(|t| *t != "deb" && *t != "deb-src") {
        return StanzaLanes::Refused;
    }
    // Enabled joins its folded lines and trims, as the tag value does.
    if apt_bool_is_false(&enabled.join("\n")) {
        return StanzaLanes::Skipped;
    }
    if uris.is_empty() || suites.is_empty() || uris.iter().any(|u| !u.contains(':')) {
        return StanzaLanes::Refused;
    }
    // An absolute suite (a trailing slash) takes no components; any other
    // suite takes them.
    for suite in &suites {
        if suite.ends_with('/') != components.is_empty() {
            return StanzaLanes::Refused;
        }
    }
    StanzaLanes::Active(uris)
}

/// Replace a multivalue field's words, or extend them when the line
/// continues the field: the value is its whitespace-separated words.
fn set_words<'a>(words: &mut Vec<&'a str>, value: &'a str, replaces: bool) {
    if replaces {
        words.clear();
    }
    words.extend(value.split_ascii_whitespace());
}

/// Apt's `StringToBool`: a false value is one of its false words, or a
/// number strtol with base 0 reads whole and as zero, which for an optional
/// sign and 0x/0X hex or leading-zero octal spelling means every digit is a
/// zero. Anything else, including an unrecognized word, is not false and
/// leaves the stanza on (apt's -1 default).
fn apt_bool_is_false(value: &str) -> bool {
    let value = value.trim();
    if matches!(
        value.to_ascii_lowercase().as_str(),
        "no" | "false" | "without" | "off" | "disable"
    ) {
        return true;
    }
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    let (radix, digits) = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => (16, hex),
        None if digits.len() > 1 && digits.starts_with('0') => (8, &digits[1..]),
        None => (10, digits),
    };
    !digits.is_empty()
        && digits.chars().all(|d| d.is_digit(radix))
        && digits.chars().all(|d| d == '0')
}

/// What to say when the release PPA serves this series nothing and apt still
/// lists it, as an older `scripts/install.sh` left it: it added the PPA on every
/// Ubuntu release and fell back to the .deb. Where the PPA has no Release file
/// for the series, every `apt update` then fails.
fn stray_ppa_note(
    codename: &str,
    configured: &[PpaLane],
    mixed: &[(std::path::PathBuf, Vec<String>)],
) -> Option<String> {
    if !configured.contains(&PpaLane::Release) {
        return None;
    }
    // Where the PPA shares a stanza with a repository that is not ours, the
    // same removal command would take that repository with it (verified on
    // software-properties 0.99.49.4), so the note must not recommend it.
    if let Some((file, foreign)) = mixed.first() {
        let foreign = foreign.join(" ");
        return Some(format!(
            "  apt still lists that PPA, which has nothing for `{codename}`, mixed with \
             another repository ({foreign}) in {}. add-apt-repository would remove \
             the whole stanza; remove only the irlume URI value, keeping the URIs \
             field, the other values and every other field:\n    sudoedit {}",
            file.display(),
            file.display()
        ));
    }
    Some(format!(
        "  apt still lists that PPA, which has nothing for `{codename}`, and where it has no \
         Release file `apt update` fails on it. To remove it:\n    \
         sudo add-apt-repository --remove ppa:archledger/irlume"
    ))
}

/// The PPA `apt-cache policy irlume` shows the installed version came from:
/// the origins listed under the version table's `***` line, matched by whole
/// path so neither PPA is taken for the other (ADR-0037 §4). An installed
/// nightly version no origin lists any more (the PPA removed it after newer
/// nightlies) reads as the nightly PPA while that PPA is configured. Any
/// other installed version no PPA lists (a release-asset .deb) falls back to
/// any origin the policy names, as before, the release PPA first.
fn ppa_lane(policy: &str) -> Option<PpaLane> {
    let lane = |text: &str| {
        if text.contains(NIGHTLY_PPA) {
            Some(PpaLane::Nightly)
        } else if text.contains(RELEASE_PPA) {
            Some(PpaLane::Release)
        } else {
            None
        }
    };
    let mut lines = policy
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("*** "));
    if let Some(installed) = lines.next() {
        // The installed version's origins are indented under its line; the
        // next version line is indented less.
        let origins: Vec<&str> = lines
            .take_while(|l| l.len() - l.trim_start().len() > 6)
            .collect();
        if let Some(found) = origins.iter().find_map(|l| lane(l)) {
            return Some(found);
        }
        let version = installed.trim_start().trim_start_matches("*** ");
        if is_nightly_deb_version(version) && policy.contains(NIGHTLY_PPA) {
            return Some(PpaLane::Nightly);
        }
    }
    if policy.contains(RELEASE_PPA) {
        Some(PpaLane::Release)
    } else {
        lane(policy)
    }
}

/// A nightly PPA version, `<tag>+git<commits>.g<hash>-…` (ADR-0037 §2).
fn is_nightly_deb_version(version: &str) -> bool {
    let upstream = version.split(char::is_whitespace).next().unwrap_or("");
    upstream.split_once("+git").is_some_and(|(_, rest)| {
        rest.split_once(".g").is_some_and(|(commits, _)| {
            !commits.is_empty() && commits.chars().all(|c| c.is_ascii_digit())
        })
    })
}

/// The Arch origin from the name `pacman -Qq irlume` printed.
fn arch_origin(name: &str) -> InstallOrigin {
    match name.split_whitespace().next() {
        Some("irlume-git") => InstallOrigin::ArchGit,
        _ => InstallOrigin::ArchPkg,
    }
}

/// doctor's `install-origin` detail: how irlume was installed and, on a
/// nightly lane, the package version, which names the build (ADR-0037 §4).
#[cfg(test)]
pub fn origin_detail(origin: &InstallOrigin) -> String {
    if origin.is_nightly() {
        format!("{}, {}", origin.describe(), installed_version(origin))
    } else {
        origin.describe()
    }
}

/// Pure, unit-testable migration guidance when `irlume` is layered as a local
/// release RPM on an `rpm-ostree` host. Plain `rpm-ostree upgrade` stays pinned
/// to the local RPM, so migrating to Copr requires replacing the local RPM with
/// the repo-backed `irlume` package and rebooting.
fn ostree_local_rpm_recommend_lines(local: &str) -> Vec<String> {
    let local_spec = if crate::immutable::is_safe_irlume_pkg_token(local) {
        local
    } else {
        "<local-irlume-pkg>"
    };
    vec![
        "  Recommended: Fedora Atomic's release channel is the signed Copr .repo:".into(),
        "    install /etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume.repo".into(),
        "    then replace the local RPM with the Copr package and reboot:".into(),
        format!("      sudo rpm-ostree install --uninstall {local_spec} irlume && sudo systemctl reboot"),
        "    (or run `IRLUME_FORCE=1 sh install.sh` to install the .repo and migrate to Copr, then reboot;".into(),
        "     future updates then arrive via `sudo rpm-ostree upgrade`; see docs/user/PLATFORMS.md)".into(),
    ]
}

/// Point release-asset installs at the dedicated repo for their family (when
/// one covers this system), so future updates arrive with the normal system
/// upgrade instead of a manual download.
fn recommend_channel(origin: &InstallOrigin) {
    match origin {
        InstallOrigin::LocalRpm(_) => {
            println!("  Recommended: Fedora's release channel is the Copr; switch once and");
            println!("  future updates arrive with plain `dnf upgrade`:");
            println!("    sudo dnf copr enable archledger/irlume");
            println!("    sudo dnf install irlume");
        }
        InstallOrigin::OstreeLocalRpm(local) => {
            for line in ostree_local_rpm_recommend_lines(local) {
                println!("{line}");
            }
        }
        InstallOrigin::LocalDeb => {
            let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
            let Some(codename) = ubuntu_codename(&os) else {
                return; // Debian proper: the release .deb IS the channel.
            };
            match ppa_serves(&codename) {
                Some(true) => {
                    println!("  Recommended: Ubuntu's release channel is the PPA; switch once and");
                    println!("  future updates arrive with plain `apt upgrade`:");
                    println!("    sudo add-apt-repository ppa:archledger/irlume");
                    println!("    sudo apt install irlume");
                }
                Some(false) => {
                    println!("  The PPA carries only the current Ubuntu LTS; for `{codename}` the release");
                    println!("  .deb IS your update channel; re-run `irlume update` when a new one is out.");
                    if let Some(note) = stray_ppa_note(
                        &codename,
                        &configured_ppa_lanes(),
                        &ppa_sources_mixing_foreign_uris_in(std::path::Path::new("/etc/apt")),
                    ) {
                        println!("{note}");
                    }
                }
                None => {
                    println!("  If the PPA serves your Ubuntu series, switching makes future updates automatic:");
                    println!("    sudo add-apt-repository ppa:archledger/irlume && sudo apt install irlume");
                }
            }
        }
        _ => {}
    }
}

/// `VERSION_CODENAME` if this is Ubuntu (or an Ubuntu derivative that can use
/// PPAs), else None.
fn ubuntu_codename(os_release: &str) -> Option<String> {
    let field = |key: &str| -> String {
        os_release
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().trim_matches('"').to_lowercase())
            .unwrap_or_default()
    };
    let ubuntu = field("ID=") == "ubuntu" || field("ID_LIKE=").contains("ubuntu");
    if !ubuntu {
        return None;
    }
    let code = field("UBUNTU_CODENAME=");
    let code = if code.is_empty() {
        field("VERSION_CODENAME=")
    } else {
        code
    };
    (!code.is_empty()).then_some(code)
}

/// Does the PPA publish for this Ubuntu series? HTTP 200 on the series
/// Release file means yes. None = couldn't check (offline / no curl).
fn ppa_serves(codename: &str) -> Option<bool> {
    ppa_serves_via(system_command(SystemCommand::Curl).ok()?, codename)
}

/// [`ppa_serves`] with the curl COMMAND injected. The seam exists for #194,
/// and it takes a `Command`, not a path, on purpose: tests once steered this
/// code through PATH + FAKE_CURL_MODE (racy: `set_var` is unsafe with any
/// concurrent env reader), and the first replacement wrote fake tool SCRIPTS
/// to disk, which raced every other test's fork on the write-open fd (exec
/// fails ETXTBSY while any inherited copy exists) and needed an unbounded
/// warm-up wait to paper over it. A `Command` is a value: tests hand in
/// `/bin/sh -c '...'`, nothing is written, nothing is ever exec'd that a
/// test created, so the whole class is unreachable rather than waited out.
fn ppa_serves_via(mut curl: std::process::Command, codename: &str) -> Option<bool> {
    // Whether the PPA has an actually-INSTALLABLE irlume for this Ubuntu series,
    // checked against the binary Packages index, NOT just a `Release` file. A
    // Release file lingers for a series long after its packages are deleted
    // (e.g. noble, whose builds were removed once its toolchain proved too old
    // to compile irlume), so probing Release alone would wrongly steer a
    // derivative user to a PPA that can't serve them. By design the PPA carries
    // only the current Ubuntu LTS; every older derivative uses the universal
    // .deb from the release page. Shells out (no bundled zlib): 404/empty →
    // false, an `irlume` entry present → true.
    let (_, _, ppa_arch) = arch_names();
    let url = format!(
        "https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/dists/{codename}/main/binary-{ppa_arch}/Packages.gz"
    );
    // Distinguish the PPA's own 404 answer that a series is absent from
    // everything else, so a 429/500/503 outage (also curl -f exit 22) never
    // turns into "not served" advice to remove a source that is fine. The
    // same contract install.sh's ppa_serves holds: an outage is not proof
    // of absence.
    // `-w` appends "\n%{http_code}" after the body, so the last line of
    // stdout is the code curl reports for the transfer.
    let out = curl
        .args(["-fsS", "--max-time", "8", "-w", "\n%{http_code}", &url])
        .output()
        .ok()?;
    let last_nl = out.stdout.iter().rposition(|&b| b == b'\n')?;
    let (body, code) = (&out.stdout[..last_nl], &out.stdout[last_nl + 1..]);
    match (out.status.code(), code) {
        (Some(0), _) => gz_lists_irlume(body),
        (Some(22), b"404") => Some(false),
        _ => None,
    }
}

/// Does a gzipped Debian `Packages` index list our package? Decompresses via
/// `gzip -dc` (no bundled zlib) and looks for a `Package: irlume` line. The
/// index is tiny (one package), so writing it to gzip's stdin can't deadlock.
fn gz_lists_irlume(gz: &[u8]) -> Option<bool> {
    use std::io::Write;
    let mut child = SystemCommand::Gzip
        .command()
        .ok()?
        .arg("-dc")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    // A failed or partial write is NOT "the package is absent": gzip would
    // decompress a truncated index and the answer would read as "the PPA does
    // not serve you", steering a current-LTS user away from their own archive.
    // Observed as a recurring CI failure on a loaded runner before this
    // distinction existed.
    let mut si = child.stdin.take()?;
    let wrote = si.write_all(gz).and_then(|()| si.flush());
    drop(si); // EOF to gzip
    let out = child.wait_with_output().ok()?;
    wrote.ok()?;
    if !out.status.success() {
        return None; // decompression failed; we cannot tell what it lists
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l == "Package: irlume"),
    )
}

/// Resolve the package-manager executable handed to `sudo`: prefer the fixed
/// system prefix via [`SystemCommand::path`] so hosts without `sudoers`
/// `secure_path` do not search a caller's `PATH`, falling back to the basename
/// only when the tool is absent from every fixed prefix.
fn pkg_step_sudo_program(tool: SystemCommand) -> std::path::PathBuf {
    tool.path()
        .unwrap_or_else(|| std::path::PathBuf::from(tool.basename()))
}

/// Run each package-manager step with root: directly via fixed-prefix
/// [`SystemCommand`] if we already are root, else through interactive sudo so
/// dnf/apt keep their own transaction prompt (the user still confirms the
/// actual change). Stops at the first failure.
fn run_pkg_steps(steps: &[(SystemCommand, &[&str])]) -> ExitCode {
    let root = crate::is_root();
    for (tool, args) in steps {
        let display = if args.is_empty() {
            tool.basename().to_string()
        } else {
            format!("{} {}", tool.basename(), args.join(" "))
        };
        println!("  $ {}{display}", if root { "" } else { "sudo " });
        let status = if root {
            tool.command().and_then(|mut cmd| cmd.args(*args).status())
        } else {
            let target = pkg_step_sudo_program(*tool);
            system_command(SystemCommand::Sudo)
                .and_then(|mut cmd| cmd.arg(&target).args(*args).status())
        };
        match status {
            Ok(s) if s.success() => {}
            Ok(s) => {
                eprintln!("[update] `{display}` exited with {s}; stopping.");
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("[update] couldn't run `{display}`: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    println!("[update] done.");
    ExitCode::SUCCESS
}

/// The version actually installed, from the owning package manager, the source
/// of truth for "is a newer one out?". Falls back to this binary's own compiled
/// version for source/dev installs (no package owns them). Package versions
/// carry distro suffixes (`…-1.fc44`, `…-0ppa1~resolute1`, `…-1`); `version_gt`
/// compares the numeric upstream prefix, so they still compare against a tag.
fn installed_version(origin: &InstallOrigin) -> String {
    installed_version_opt(
        origin,
        system_command(SystemCommand::Rpm).ok(),
        system_command(SystemCommand::DpkgQuery).ok(),
        system_command(SystemCommand::Pacman).ok(),
    )
}

/// [`installed_version`] with the package-manager commands injected, the same
/// #194 seam as [`ppa_serves_via`]: values, not paths to files a test wrote.
#[cfg(test)]
fn installed_version_via(
    origin: &InstallOrigin,
    rpm: std::process::Command,
    dpkg_query: std::process::Command,
    pacman: std::process::Command,
) -> String {
    installed_version_opt(origin, Some(rpm), Some(dpkg_query), Some(pacman))
}

fn installed_version_opt(
    origin: &InstallOrigin,
    rpm: Option<std::process::Command>,
    dpkg_query: Option<std::process::Command>,
    pacman: Option<std::process::Command>,
) -> String {
    let pkg = match origin {
        InstallOrigin::Copr
        | InstallOrigin::LocalRpm(_)
        | InstallOrigin::OstreeCopr
        | InstallOrigin::OstreeLocalRpm(_)
        | InstallOrigin::BootcImage(_)
        | InstallOrigin::TransactionalRpm => {
            rpm.and_then(|c| cmd_output(c, &["-q", "--qf", "%{VERSION}", "irlume"]))
        }
        // A nightly RPM keeps the release's Version; Packit's Release suffix
        // is what names the build (ADR-0037 §2).
        InstallOrigin::CoprNightly | InstallOrigin::OstreeCoprNightly => {
            rpm.and_then(|c| cmd_output(c, &["-q", "--qf", "%{VERSION}-%{RELEASE}", "irlume"]))
        }
        InstallOrigin::Ppa | InstallOrigin::PpaNightly | InstallOrigin::LocalDeb => {
            dpkg_query.and_then(|c| cmd_output(c, &["-W", "-f", "${Version}", "irlume"]))
        }
        InstallOrigin::ArchPkg | InstallOrigin::ArchGit => {
            // `pacman -Q irlume` → "irlume 0.1.3-1" (or, through what it
            // provides, "irlume-git 0.15.0.r139.g3c162b83-1"); the version.
            pacman
                .and_then(|c| cmd_output(c, &["-Q", "irlume"]))
                .and_then(|s| s.split_whitespace().nth(1).map(str::to_string))
        }
        InstallOrigin::Source | InstallOrigin::SystemdSysext(_) | InstallOrigin::NixOs => None,
    };
    pkg.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

/// [`cmd_stdout`] over an already-built `Command` (the #194 injection seam).
fn cmd_output(mut c: std::process::Command, args: &[&str]) -> Option<String> {
    let out = c
        .args(args)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn cmd_stdout(prog: SystemCommand, args: &[&str]) -> Option<String> {
    let mut cmd = system_command(prog).ok()?;
    let out = cmd
        .args(args)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Architecture names for (Debian `.deb`, pacman/tarball, PPA binary index),
/// derived from the arch THIS binary runs on: a native binary's compile-time
/// target arch is the machine's arch. Keeps the updater correct on arm64 etc.,
/// not just x86_64.
fn arch_names() -> (&'static str, &'static str, &'static str) {
    match std::env::consts::ARCH {
        "x86_64" => ("amd64", "x86_64", "amd64"),
        "aarch64" => ("arm64", "aarch64", "arm64"),
        "arm" => ("armhf", "armv7h", "armhf"),
        other => (other, other, other), // best effort for the unusual
    }
}

/// The latest GitHub release, fetched once: tag plus the file names of its
/// package assets (`.deb`/`.rpm`/pacman packages).
struct LatestRelease {
    /// e.g. "v0.5.0". None if curl is missing, offline, or the response can't
    /// be parsed; the caller degrades to just printing the update method.
    tag: Option<String>,
    /// Empty when offline or on an API hiccup; callers treat "empty" as
    /// "couldn't tell" and fall back to a best-effort URL rather than a false
    /// negative.
    assets: Vec<String>,
}

/// Best-effort fetch of the releases/latest API via curl, parsed for both the
/// tag and the asset names, so one call serves the whole `update` run.
fn latest_release() -> LatestRelease {
    match system_command(SystemCommand::Curl) {
        Ok(curl) => latest_release_via(curl),
        Err(_) => LatestRelease {
            tag: None,
            assets: Vec::new(),
        },
    }
}

/// [`latest_release`] with curl injected, the #194 seam again.
fn latest_release_via(mut curl: std::process::Command) -> LatestRelease {
    let offline = LatestRelease {
        tag: None,
        assets: Vec::new(),
    };
    let Ok(out) = curl
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "https://api.github.com/repos/archledger/irlume/releases/latest",
        ])
        .output()
    else {
        return offline;
    };
    if !out.status.success() {
        return offline;
    }
    let body = String::from_utf8_lossy(&out.stdout);
    LatestRelease {
        tag: parse_release_tag(&body),
        assets: parse_package_assets(&body),
    }
}

/// Tiny scan for `"tag_name": "vX.Y.Z"`; avoids a JSON dependency for one field.
fn parse_release_tag(body: &str) -> Option<String> {
    let key = "\"tag_name\"";
    let i = body.find(key)?;
    let after = &body[i + key.len()..];
    let colon = after.find(':')?;
    let q1 = after[colon..].find('"')? + colon + 1;
    let q2 = after[q1..].find('"')? + q1;
    Some(after[q1..q2].to_string())
}

/// Scan every `"name": "…"` and keep the package-file-looking ones (the release
/// title is also a "name" but doesn't end in a package extension).
fn parse_package_assets(body: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest: &str = body;
    while let Some(i) = rest.find("\"name\":") {
        rest = &rest[i + 7..];
        let Some(q1) = rest.find('"') else { break };
        let after = &rest[q1 + 1..];
        let Some(q2) = after.find('"') else { break };
        let n = &after[..q2];
        if n.ends_with(".deb") || n.ends_with(".rpm") || n.ends_with(".pkg.tar.zst") {
            names.push(n.to_string());
        }
        rest = &after[q2..];
    }
    names
}

/// Print download+install steps for a release asset, but only if the running
/// architecture's asset actually exists on the release; else say so honestly
/// instead of printing a dead link.
fn release_asset_steps(assets: &[String], ver: &str, asset: &str, install_cmd: &str) {
    if assets.is_empty() || assets.iter().any(|a| a == asset) {
        println!(
            "    curl -fLO https://github.com/archledger/irlume/releases/download/v{ver}/{asset}"
        );
        println!("    {install_cmd} ./{asset}");
    } else {
        println!(
            "  No prebuilt package for this architecture ({}) on release v{ver}.",
            std::env::consts::ARCH
        );
        println!("  Build from source, or watch https://github.com/archledger/irlume/releases");
    }
}

/// True if dotted version `a` is strictly greater than `b` (numeric per field,
/// missing fields = 0). Pre-release and snapshot suffixes are ignored
/// (compared as the base, [`version_base`]).
fn version_gt(a: &str, b: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        version_base(s)
            .split('.')
            .take_while(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty())
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    let (va, vb) = (parse(a), parse(b));
    for i in 0..va.len().max(vb.len()) {
        let (x, y) = (
            va.get(i).copied().unwrap_or(0),
            vb.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

const OK: &str = "\u{2705}";
const WARN: &str = "\u{26a0}";
const NO: &str = "\u{2717}";

/// Reachability: a Ping that returns true iff `irlumed` answered.
/// What a `Ping` established about the daemon.
///
/// This used to be a bare bool, and that lost the one distinction that matters:
/// a user whose uid could not open the socket was told "NOT reachable
/// (systemctl status irlumed)" and sent to inspect a service that was running
/// normally. EACCES and "nothing is listening" are different answers and get
/// different words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DaemonReach {
    Running,
    /// Answering, but the engine is still loading models. The accept loop
    /// runs from the moment systemd hands over the socket and Ping gets
    /// `Response::Ok("starting")` until the engine is ready, so for a few
    /// seconds after every (re)start the daemon is neither up nor down.
    /// Reporting this as "down" sent users to restart a daemon that was
    /// seconds from ready, reopening the same window.
    Starting,
    /// The socket is there but this uid may not connect. Carries no information
    /// about whether the daemon is healthy, so never report it as "down".
    AccessDenied,
    /// Nothing is listening, or the reply was unusable.
    Down,
}

/// Classify one Ping outcome. Split from [`daemon_reach`] so the TUI can feed
/// it the short-budget `request_poll` its refresh thread requires while the
/// CLI keeps the full-budget `request`; both must read the answer the same
/// way or the two surfaces disagree about the same daemon.
pub(crate) fn classify_reach(r: std::io::Result<Response>) -> DaemonReach {
    match r {
        Ok(Response::Pong) => DaemonReach::Running,
        // Any non-Pong Ok means something speaking our protocol answered but
        // is not ready; today that is only the startup accept loop.
        Ok(Response::Ok(_)) => DaemonReach::Starting,
        Ok(_) => DaemonReach::Down,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => DaemonReach::AccessDenied,
        Err(_) => DaemonReach::Down,
    }
}

/// Probe the daemon. Goes through the shared client directly rather than
/// `daemon_request`, because the errno kind is the point here and the string
/// conversion throws it away.
pub(crate) fn daemon_reach() -> DaemonReach {
    classify_reach(irlume_common::client::request(&Request::Ping))
}

/// `irlume status`: one-shot health dashboard. Always exits 0 (it reports state,
/// it doesn't gate anything); use `irlume detect` for script-friendly exit codes.
/// How many enrolled scans the CURRENTLY LOADED recognizer could match, summed
/// over every profile, or `None` when the daemon did not say.
///
/// A template only matches the recognizer that produced it. Reporting the raw
/// scan count as health lets a profile whose templates all belong to a model
/// that is no longer loaded read as ready while no face can authenticate.
/// `None` is deliberately not zero: a daemon older than the per-recognizer
/// counts sends an empty map, and treating that as "nothing usable" would tell
/// a healthy install to re-enroll.
fn usable_scans(profiles: &[irlume_common::ProfileSummary]) -> Option<usize> {
    profiles
        .iter()
        .map(
            |p| match (&p.live_recognizer, p.scans_by_recognizer.is_empty()) {
                (Some(live), false) => Some(p.scans_by_recognizer.get(live).copied().unwrap_or(0)),
                _ => None,
            },
        )
        .try_fold(0usize, |acc, n| n.map(|n| acc + n))
}

fn daemon_status_line(reach: DaemonReach, socket_path: &std::path::Path) -> String {
    match reach {
        DaemonReach::Running => format!("running {OK}"),
        DaemonReach::Starting => format!("starting (loading models) {WARN}; retry shortly"),
        DaemonReach::AccessDenied => format!(
            "socket access denied; readiness unknown {WARN} (EACCES on {})",
            socket_path.display()
        ),
        DaemonReach::Down => format!("NOT reachable {NO} (systemctl status irlumed)"),
    }
}

pub fn status(args: &[String]) -> ExitCode {
    let user = user_arg(args);
    println!("irlume status for '{user}'");
    println!("  face sensors  : {}", crate::sensor_policy::status_line());
    println!(
        "  split pairs   : {}",
        crate::split::experimental_status_line()
    );

    // Daemon + method.
    let ping_reply = irlume_common::client::request(&Request::Ping);
    let ping_absent = ping_reply
        .as_ref()
        .err()
        .is_some_and(irlume_common::client::proves_daemon_absent);
    let reach = classify_reach(ping_reply);
    let socket_path = irlume_common::client::socket_path();
    println!(
        "  daemon        : {}",
        daemon_status_line(reach, &socket_path)
    );
    let daemon_debug = match reach {
        DaemonReach::Running => crate::logs::observe_daemon_debug(),
        DaemonReach::AccessDenied => crate::logs::DaemonDebugObservation::AccessDenied,
        DaemonReach::Starting => crate::logs::DaemonDebugObservation::Unobserved,
        DaemonReach::Down if ping_absent => crate::logs::DaemonDebugObservation::NotRunning,
        DaemonReach::Down => crate::logs::DaemonDebugObservation::Unobserved,
    };
    if let Some(line) =
        crate::logs::status_debug_tracing_line(crate::logs::debug_state(), daemon_debug)
    {
        println!("  debug tracing : {line}");
    }
    let method = irlume_core::policy::method();
    println!(
        "  auth method   : {:?}{}",
        method,
        if method.face_disabled() {
            " (face disabled)"
        } else {
            ""
        }
    );

    if reach == DaemonReach::AccessDenied {
        // Socket access was already refused on Ping: skip follow-up daemon
        // RPCs that cannot observe anything, and reuse the same cause across
        // dependent observations.
        println!("  enrollment    : unknown (socket access denied)");
        println!("  keyring unlock: unknown (socket access denied)");
        let preferences = irlume_common::PreferencesState::observe();
        println!("  preferences   : local observation; daemon socket access denied");
        println!(
            "  hands-free    : {}",
            crate::preferences::toggle_label(
                preferences
                    .privileged_face_consent
                    .map(|required| !required)
            )
        );
        println!(
            "  biopolicy     : {}",
            match preferences.enforce_biopolicy {
                Some(true) => format!("ENFORCING {OK} (operation-class gate)"),
                Some(false) => "off (default)".into(),
                None => "unknown: root-only setting, re-run with sudo".into(),
            }
        );
        println!(
            "  external cams : {}",
            match status_forbid_external_cameras(&preferences) {
                Some(true) => format!("FORBIDDEN {OK} (internal cameras only)"),
                Some(false) => "allowed (default)".to_string(),
                None => "unknown: root-only setting, re-run with sudo".to_string(),
            }
        );
        match irlume_camera::configured_pair_no_probe() {
            Some((rgb, ir)) => println!(
                "  cameras       : rgb={rgb} ir={ir} (configured; daemon socket access denied)"
            ),
            None => println!("  cameras       : unknown (socket access denied)"),
        }
        let fp = format_status_fingerprint_line(&observe_fingerprint_until(
            std::time::Instant::now() + FINGERPRINT_OBSERVE_TIMEOUT,
        ));
        println!("  fingerprint   : {fp}");
        return ExitCode::SUCCESS;
    }

    // Enrollment.
    let list_profiles_req = Request::ListProfiles {
        user: user.clone(),
        // Human output: keep the daemon's prose, it is written to be read.
        structured_errors: false,
        handles: false,
        report_backend_generation: false,
    };
    let enrolled_profiles = match irlume_common::client::request_with_timeout(
        &list_profiles_req,
        std::time::Duration::from_secs(crate::daemon_client::request_timeout_secs(
            &list_profiles_req,
        )),
    ) {
        Ok(Response::Enrollment {
            profiles,
            require_eyes_open,
            ..
        }) => {
            let count = profiles.len();
            if profiles.is_empty() {
                println!("  enrollment    : none {WARN} (run `irlume enroll`)");
            } else {
                let scans: usize = profiles.iter().map(|p| p.scans.len()).sum();
                println!(
                    "  enrollment    : {} profile(s), {scans} scan(s) {}",
                    profiles.len(),
                    if require_eyes_open { WARN } else { OK }
                );
                for p in &profiles {
                    println!("                  - {} ({} scan(s))", p.name, p.scans.len());
                }
                // A scan can only match the recognizer it was captured with, which is
                // what `scans_by_recognizer`'s own doc says: "how many scans" has no
                // single answer worth reporting on its own. The line above reports
                // exactly that number with a tick, so a profile whose templates all
                // belong to a recognizer that is no longer loaded (a third-party model
                // disabled, or swapped) read as healthy while no face could match.
                //
                // Silent when the daemon sent no counts at all: that is an older
                // daemon, and unknown is not zero.
                let usable = usable_scans(&profiles);
                if let Some(0) = usable {
                    if scans > 0 {
                        println!(
                            "                  {WARN} none of those scans belong to the recognizer \
                             that is loaded now, so no face can match: re-enable the model it was \
                             enrolled with, or run `irlume enroll` again"
                        );
                    }
                }
            }
            if require_eyes_open {
                println!(
                    "                  legacy policy blocks authentication; run: sudo irlume profiles eyes-open off --user {}",
                    crate::shell_single_quote(&user)
                );
            }
            Some(count)
        }
        Ok(Response::Error(e)) => {
            println!("  enrollment    : error: {e}");
            None
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            println!("  enrollment    : unknown (socket access denied)");
            None
        }
        _ => {
            println!("  enrollment    : unknown (daemon unreachable)");
            None
        }
    };

    // Keyring (TPM-sealed wallet unlock) + template encryption / recovery.
    // KeyringInfo adds the seal tier, kind, and drift; an older daemon answers
    // it with an unsupported-request error, so fall back to the plain armed bit
    // with an explicit neutral "PCRs unchecked" note (R2-DIAG-BUG-002).
    match daemon_request(&Request::KeyringInfo { user: user.clone() }) {
        Ok(Response::KeyringInfo {
            armed,
            policy,
            drifted,
            kind,
            ..
        }) => {
            println!(
                "  keyring unlock: {}",
                crate::keyring_cmd::format_status_keyring_line(
                    armed,
                    policy.as_deref(),
                    drifted,
                    kind,
                )
            );
        }
        Ok(Response::Error(ref e)) if crate::is_legacy_unknown_request(e) => {
            match daemon_request(&Request::HasSealedPassword { user: user.clone() }) {
                Ok(Response::HasPassword(armed)) => println!(
                    "  keyring unlock: {}",
                    crate::keyring_cmd::format_status_keyring_legacy_line(armed)
                ),
                _ => println!("  keyring unlock: unknown"),
            }
        }
        _ => println!("  keyring unlock: unknown"),
    }
    if let Ok(Response::RecoveryStatus {
        encrypted,
        recovery_set,
        key_present,
        tpm_present,
    }) = daemon_request(&Request::RecoveryStatus { user: user.clone() })
    {
        let assessment = crate::recovery::assess_template_recovery(
            &user,
            encrypted,
            recovery_set,
            key_present,
            tpm_present,
            enrolled_profiles,
        );
        println!("  templates     : {}", assessment.status_templates_line);
        println!("  recovery pass : {}", assessment.status_recovery_line);
    }

    // The daemon can observe root-only preferences for ordinary CLI users.
    let (preferences, preference_source) = crate::preferences::observed();
    println!("  preferences   : {preference_source}");
    println!(
        "  hands-free    : {}",
        crate::preferences::toggle_label(
            preferences
                .privileged_face_consent
                .map(|required| !required)
        )
    );
    // Biopolicy enforcement (opt-in).
    println!(
        "  biopolicy     : {}",
        match preferences.enforce_biopolicy {
            Some(true) => format!("ENFORCING {OK} (operation-class gate)"),
            Some(false) => "off (default)".into(),
            None => "unknown: root-only setting, re-run with sudo".into(),
        }
    );
    // External-camera prohibition (opt-in): only `removable: fixed` cameras
    // may authenticate when on. Prefer the daemon's `PreferencesState`
    // observation (matching `privileged_face_consent` and `enforce_biopolicy`),
    // falling back to local observation for older daemons that omit the field.
    println!(
        "  external cams : {}",
        match status_forbid_external_cameras(&preferences) {
            Some(true) => format!("FORBIDDEN {OK} (internal cameras only)"),
            Some(false) => "allowed (default)".to_string(),
            None => "unknown: root-only setting, re-run with sudo".to_string(),
        }
    );

    // Cameras. Ask the DAEMON first: it already holds these nodes and reports
    // the pair it selected, and classifying a node locally means OPENING it.
    // On a UVC module that answers EBUSY to a second open, `irlume status` run
    // during an enrollment fails that enrollment. That is #187, and the #300
    // fix covered the TUI but left this path enumerating: measured with strace,
    // `status` opened /dev/video0 through video3 with the daemon running.
    // Falling back to a local probe when the daemon is down is safe for the
    // same reason it is in the TUI: nothing else holds the cameras then, and it
    // is the only source of an answer.
    let ((rgb, ir), blocked) = crate::camera_pair_status();
    println!("  cameras       : rgb={rgb} ir={ir}");
    if blocked == Some(true) {
        println!(
            "  capture       : {WARN} {}",
            crate::CAPTURE_BLOCKED_PRECAUTION
        );
    }

    // Fingerprint.
    let fp = format_status_fingerprint_line(&observe_fingerprint_until(
        std::time::Instant::now() + FINGERPRINT_OBSERVE_TIMEOUT,
    ));
    println!("  fingerprint   : {fp}");

    ExitCode::SUCCESS
}

/// `irlume detect`: script-friendly install-state probe. Exit codes:
///   0  = ready    (daemon reachable AND the user is enrolled)
///   10 = partial  (installed but not ready: daemon down or not enrolled)
///   20 = absent   (irlumed is not installed)
/// Is the daemon binary on this machine, wherever the distro keeps it?
///
/// The FHS paths first, then `PATH`, which is how a Nix profile
/// (/run/current-system/sw/bin) and a home-manager install are found. Checked
/// only when the socket says nothing: a reachable daemon has already answered
/// the question.
fn irlumed_binary_present() -> bool {
    irlumed_binary_in(std::env::var_os("PATH").as_deref())
}

/// [`irlumed_binary_present`] with the search path passed in.
///
/// Split out so a test can hand it a directory instead of setting `PATH` for the
/// whole process. The harness runs tests in parallel, and a process-wide `PATH`
/// change breaks any concurrent test that spawns a program: this reached CI as a
/// package-origin test unwrapping a NotFound under the sanitizer's slower
/// interleaving, having passed locally on timing alone.
fn irlumed_binary_in(path: Option<&std::ffi::OsStr>) -> bool {
    const FHS: &[&str] = &[
        "/usr/local/bin/irlumed",
        "/usr/bin/irlumed",
        "/run/current-system/sw/bin/irlumed",
    ];
    if FHS.iter().any(|p| std::path::Path::new(p).exists()) {
        return true;
    }
    path.is_some_and(|paths| std::env::split_paths(paths).any(|d| d.join("irlumed").exists()))
}

pub fn detect(args: &[String]) -> ExitCode {
    let user = user_arg(args);
    // A REACHABLE daemon is the strongest possible evidence of an install, so ask
    // that before looking for files. Two hardcoded paths decided this before, and
    // NixOS puts the binary in /nix/store with a link from
    // /run/current-system/sw/bin: a packaged, documented, fully working install
    // reported "absent: irlumed is not installed" and exit 20, the code that
    // tells an installer irlume is not on the machine at all.
    let reach = daemon_reach();
    let installed = reach != DaemonReach::Down || irlumed_binary_present();
    if !installed {
        println!("absent: irlumed is not installed");
        return ExitCode::from(20);
    }
    // Without socket access neither readiness nor enrollment is knowable, and
    // claiming "not enrolled" would be a guess. Report the real obstacle and
    // stay at 10 (partial): 0 would assert a readiness we cannot see.
    if reach == DaemonReach::AccessDenied {
        println!(
            "partial: cannot determine readiness; not permitted to connect to {} (EACCES). \
             The daemon may be running fine.",
            irlume_common::client::socket_path().display()
        );
        return ExitCode::from(10);
    }
    let enrolled = if reach == DaemonReach::Running {
        match daemon_request(&Request::ListProfiles {
            user,
            structured_errors: false,
            handles: false,
            report_backend_generation: false,
        }) {
            Ok(Response::Enrollment { profiles, .. }) => Some(!profiles.is_empty()),
            _ => None,
        }
    } else {
        None
    };
    if reach == DaemonReach::Running && enrolled == Some(true) {
        println!("ready: daemon running and a face is enrolled");
        ExitCode::SUCCESS
    } else {
        let daemon_label = match reach {
            DaemonReach::Running => "daemon up",
            DaemonReach::Starting => "daemon starting",
            DaemonReach::Down => "daemon down",
            DaemonReach::AccessDenied => unreachable!("handled above"),
        };
        let enrollment_label = match enrolled {
            Some(true) => ", enrolled",
            Some(false) => ", not enrolled",
            None => ", enrollment unknown",
        };
        println!("partial: installed but not ready ({daemon_label}{enrollment_label})");
        ExitCode::from(10)
    }
}

/// `irlume identify`: 1:N "who is this?" over a live capture (no claimed user).
pub fn identify(_args: &[String]) -> ExitCode {
    eprintln!("[identify] look at the camera…");
    match daemon_request(&Request::Identify) {
        Ok(Response::Identified {
            user: Some(u),
            profile,
            score,
            ..
        }) => {
            println!(
                "[identify] {u} (profile '{}', score {score:.3}) {OK}",
                profile.unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        // A refusal or failure that is not a verdict about a face (throttled,
        // camera unavailable, shutter, cancelled, setup…) says so.
        Ok(Response::Identified {
            user: None,
            cause: Some(cause),
            reason,
            ..
        }) if cause.is_operational() => {
            println!("[identify] not run: {reason}");
            ExitCode::from(1)
        }
        Ok(Response::Identified {
            user: None,
            live,
            reason,
            ..
        }) => {
            println!(
                "[identify] no match: {} ({reason})",
                if live {
                    "live face, not enrolled"
                } else {
                    "no live face"
                }
            );
            ExitCode::from(1)
        }
        Ok(Response::Error(e)) => {
            eprintln!("[identify] error: {e}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("[identify] unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("[identify] {e}");
            ExitCode::FAILURE
        }
    }
}

/// Print one root-readable TPM seal and its PCR-drift diagnosis. Missing and
/// permission-denied paths return false so the caller can use a daemon summary;
/// malformed or other unreadable files are reported here and return true.
fn print_seal_diagnostics(
    label: &str,
    path: &std::path::Path,
    healthy: &str,
    drift_fix: &str,
    corrupt_fix: &str,
) -> bool {
    let serialized = match std::fs::read_to_string(path) {
        Ok(serialized) => serialized,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return false;
        }
        Err(error) => {
            println!(
                "  {label:<14}: UNREADABLE {NO} (I/O error {:?}; seal health is unknown)",
                error.kind()
            );
            return true;
        }
    };
    let env = match serde_json::from_str::<irlume_core::envelope::SealedEnvelope>(&serialized) {
        Ok(env) => env,
        Err(_) => {
            println!("  {label:<14}: CORRUPT {NO} (envelope JSON is malformed; {corrupt_fix})");
            return true;
        }
    };
    println!("  {label:<14}: {} {OK}", path.display());
    println!(
        "    policy      : {}, bound PCRs {:?}",
        env.policy.describe(),
        env.pcrs
    );
    if env.pcr_values.is_empty() {
        println!(
            "    PCR drift   : unknown {WARN} (envelope has no recorded PCR snapshot; unseal was not tested)"
        );
        return true;
    }
    match irlume_core::tpm::diagnose_pcrs(&env) {
        Ok(drifted) if drifted.is_empty() => {
            println!("    PCR drift   : none {OK} ({healthy})");
        }
        Ok(drifted) => {
            println!(
                "    PCR drift   : DRIFTED at {drifted:?} {WARN}; unseal will FAIL; {drift_fix}"
            );
        }
        Err(error) => {
            println!(
                "    PCR drift   : could not replay PCRs ({error}); need TPM access (tss group / root)"
            );
        }
    }
    true
}

/// `irlume diag`'s TPM line. A device node reads as it always has; without
/// one the line says what irlumed answered, and an unanswered question is
/// unknown, not an absence.
fn diag_tpm_text(presence: &crate::tpm_presence::TpmPresence) -> String {
    use crate::tpm_presence::TpmPresence;
    match presence {
        TpmPresence::DeviceNode(d) => format!("{d} {OK}"),
        TpmPresence::ReadByDaemon => format!(
            "read by irlumed, with no device node here (irlumed reaches it another way, \
             an IRLUME_TCTI transport for example) {OK}"
        ),
        TpmPresence::Unreadable(reason) => {
            format!("no device node here, and irlumed could not read its TPM ({reason}) {NO}")
        }
        TpmPresence::Absent => {
            format!("none {NO} (no device node, and irlumed has no TPM configured)")
        }
        TpmPresence::ConfiguredUnverified => format!(
            "irlumed has a TPM configured (an IRLUME_TCTI transport, for example), with no \
             device node here; not verified here {WARN} (run `sudo irlume diag`)"
        ),
        TpmPresence::Unanswered(reason) => {
            format!("unknown: no device node here, and irlumed gave no TPM answer ({reason})")
        }
    }
}

/// `irlume diag`: TPM seal / PCR-drift diagnostics (the dbx/firmware debugger).
/// The keyring credential and face-template key are independent seals and are
/// always reported separately. Needs root + TPM access to read their root-only
/// envelopes and replay PCRs; falls back to daemon summaries otherwise.
pub fn diag(args: &[String]) -> ExitCode {
    use irlume_common::secureboot;
    let user = user_arg(args);
    println!("irlume diag for '{user}'");

    // Trust anchors. irlumed's TPM, as the doctor's `tpm` check reads it
    // (#1460): without a device node here it may still have one (an
    // IRLUME_TCTI transport, for example). A host-wide fact, so its
    // RecoveryStatus fallback names the invoking account, which irlumed
    // answers, not `--user`, which it refuses for another non-root caller.
    println!(
        "  TPM           : {}",
        diag_tpm_text(&crate::tpm_presence::of_this_host(&user_arg(&[])))
    );
    println!(
        "  boot mode     : {}",
        secureboot::detect_boot_mode().as_str()
    );
    if secureboot::is_secure_boot_enabled() {
        println!("  secure boot   : enabled {OK}");
    } else if secureboot::is_setup_mode() {
        println!("  secure boot   : SETUP MODE {WARN}");
    } else if secureboot::secure_boot_present() {
        println!("  secure boot   : disabled {WARN}");
    } else {
        println!("  secure boot   : not a UEFI boot");
    }
    println!(
        "  signed policy : {}",
        if irlume_core::pcrsig::signed_policy_available() {
            "PCR-11 signature present (Tier 1: not used for new seals, it binds only what the booted OS measures; an older Tier 1 seal still unseals and moves on its next reseal)"
        } else {
            "none (no Tier 1 on this boot chain)"
        }
    );
    match (
        irlume_core::tpm::pcrlock_provisioned(),
        irlume_core::tpm::pcrlock_for_sealing(),
    ) {
        (Some(nv), Some(_)) => println!(
            "  pcrlock       : provisioned, NV 0x{nv:x} (Tier 2 candidate: an arm uses it only if it unseals on this boot, else falls back to literal PCR 7)"
        ),
        (Some(nv), None) => println!(
            "  pcrlock       : NV 0x{nv:x} reported, not eligible for new seals (invalid policy or no firmware-measured PCR (0 to 7)); seals use the configured literal PCR policy"
        ),
        (None, _) => println!(
            "  pcrlock       : not provisioned (optional; `systemd-pcrlock make-policy` enables Tier 2, else seals use literal PCR 7)"
        ),
    }

    // These envelopes protect different things and can drift independently. A
    // healthy keyring seal says nothing about the template key that face auth
    // must unseal, which is the misleading single-row diagnosis #472 exposed.
    let keyring_path = irlume_core::keyring::envelope_path(&user);
    if !print_seal_diagnostics(
        "keyring seal",
        &keyring_path,
        "the keyring credential can unseal",
        "check `irlume keyring status` for the sealed secret kind (for a GNOME keyring token, sign in once with your typed password on a wired login stack without deleting the envelope; for a login password or KDE wallet key, run `irlume reseal` or `irlume keyring arm`)",
        "preserve the file and do not force-forget it",
    ) {
        match daemon_request(&Request::HasSealedPassword { user: user.clone() }) {
            Ok(Response::HasPassword(true)) => println!(
                "  keyring seal  : armed, but not readable here; run `sudo irlume diag` for PCR-drift detail"
            ),
            Ok(Response::HasPassword(false)) => {
                println!("  keyring seal  : not armed (run `irlume keyring arm`)")
            }
            Ok(_) => println!(
                "  keyring seal  : unknown (daemon returned an unexpected response)"
            ),
            Err(_) => println!("  keyring seal  : unknown (daemon unreachable)"),
        }
    }

    let template_path = irlume_core::template_key::key_path(&user);
    if !crate::profile_backend_record_absent() || !print_seal_diagnostics(
        "template seal",
        &template_path,
        "the face-template key can unseal",
        "run `irlume recovery restore`; without a recovery passphrase, re-enroll",
        "preserve the file; run `irlume recovery restore` if a recovery passphrase was set, otherwise re-enroll",
    ) {
        match daemon_request(&Request::RecoveryStatus { user: user.clone() }) {
            Ok(Response::RecoveryStatus {
                encrypted: true,
                key_present: false,
                recovery_set: true,
                ..
            }) => println!(
                "  template seal : MISSING {WARN} (recoverable: run `irlume recovery restore`)"
            ),
            Ok(Response::RecoveryStatus {
                encrypted: true,
                key_present: false,
                recovery_set: false,
                ..
            }) => println!(
                "  template seal : MISSING {NO} (encrypted templates cannot be opened; re-enroll)"
            ),
            Ok(Response::RecoveryStatus {
                encrypted: true,
                recovery_set,
                ..
            }) => println!(
                "  template seal : sealed, but not readable here; recovery passphrase {}; run `sudo irlume diag` for PCR-drift detail",
                if recovery_set { "set" } else { "NOT SET" }
            ),
            Ok(Response::RecoveryStatus {
                encrypted: false,
                recovery_set,
                key_present,
                tpm_present,
            }) => {
                let enrolled_profiles = crate::recovery::query_enrolled_profile_count(&user);
                let assessment = crate::recovery::assess_template_recovery(
                    &user,
                    false,
                    recovery_set,
                    key_present,
                    tpm_present,
                    enrolled_profiles,
                );
                println!(
                    "  template seal : not present ({})",
                    assessment.doctor_templates_check.1
                );
            }
            Ok(_) => println!(
                "  template seal : unknown (daemon returned an unexpected response)"
            ),
            Err(_) => println!("  template seal : unknown (daemon unreachable)"),
        }
    }
    ExitCode::SUCCESS
}

/// True when this system plausibly runs SELinux: the policy mountpoint
/// exists or the tooling is installed. Neither being true (plain Arch, most
/// minimal containers) means the module questions have no meaningful answer.
pub(crate) fn selinux_present() -> bool {
    if std::path::Path::new("/sys/fs/selinux").exists() {
        return true;
    }
    SystemCommand::Semodule.path().is_some()
}

/// Candidate paths searched by `irlume selinux load` when `IRLUME_SELINUX_PP`
/// is unset. Release builds search only installed system locations so packaged
/// binaries never embed the builder's absolute source path; debug builds keep
/// the compile-time source-tree fallback instead of a CWD-relative path.
fn selinux_policy_candidates() -> &'static [&'static str] {
    &[
        // The irlume-selinux rpm's install location; without it a
        // packaged install could not re-load after `login disable`.
        "/usr/share/selinux/packages/irlume.pp",
        "/usr/share/irlume/selinux/irlume.pp",
        // Debug builds only: the repo's own build output, resolved at compile
        // time. Kept out of release builds so packaged binaries never embed
        // the builder's absolute path (#1509). Never use a bare relative path
        // ("packaging/selinux/irlume.pp"), which would let `sudo irlume
        // selinux load` install an attacker's file from the caller's cwd.
        #[cfg(debug_assertions)]
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/selinux/irlume.pp"
        ),
    ]
}

/// What `irlume selinux load` says when no module is where it looks. A list
/// with the source tree in it can say "build it"; a release build's list has
/// installed paths only, so its message says how to install the module or
/// name one (#1509).
fn selinux_policy_missing_hint(candidates: &[&str]) -> &'static str {
    if candidates
        .iter()
        .any(|p| p.ends_with("/packaging/selinux/irlume.pp"))
    {
        "[selinux] irlume.pp not found; build it: make -f /usr/share/selinux/devel/Makefile -C packaging/selinux irlume.pp"
    } else {
        "[selinux] irlume.pp not found; install the irlume-selinux package, or pass one you built yourself: sudo env IRLUME_SELINUX_PP=/absolute/path/irlume.pp irlume selinux load"
    }
}

/// `irlume selinux <status|load>`: manage the policy module that lets the
/// confined greeter (`xdm_t`) reach the daemon socket at login.
pub fn selinux(sub: Option<&str>, _args: &[String]) -> ExitCode {
    // Arch and most non-Fedora distros ship no SELinux at all: there is no
    // policy store and no semodule. On those hosts the old output ("unknown,
    // semodule needs root" plus a bare `ls -Z` filename with no label) read
    // like a broken setup instead of an inapplicable feature.
    if !selinux_present() {
        match sub {
            None | Some("status") => {
                println!("[selinux] SELinux is not present on this system; nothing to manage.");
                return ExitCode::SUCCESS;
            }
            Some("load") => {
                eprintln!(
                    "[selinux] SELinux is not present on this system; there is no policy to load."
                );
                return ExitCode::FAILURE;
            }
            _ => {}
        }
    }
    match sub {
        None | Some("status") => {
            // `semodule -l` needs root; as a normal user it returns nothing, so
            // an empty list ≠ "not loaded". The live socket label is a reliable
            // positive signal either way (only our type_transition sets it).
            let out = SystemCommand::Semodule.path().and_then(|semodule| {
                std::process::Command::new(semodule)
                    .args(["-l"])
                    .output()
                    .ok()
            });
            let listed = out
                .as_ref()
                .map(|o| o.status.success() && !o.stdout.is_empty())
                .unwrap_or(false);
            let in_list = out
                .as_ref()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .any(|l| l.trim() == "irlume")
                })
                .unwrap_or(false);
            let label = SystemCommand::Ls
                .command()
                .ok()
                .and_then(|mut cmd| cmd.args(["-Z", irlume_common::SOCKET_PATH]).output().ok())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            let labeled = label.contains("irlume_runtime_t");
            let state = if in_list || labeled {
                format!("loaded {OK}")
            } else if !listed {
                format!("unknown {WARN} (run `sudo irlume selinux status`; semodule needs root)")
            } else {
                format!("not loaded {WARN} (run `sudo irlume selinux load`)")
            };
            println!("[selinux] module 'irlume': {state}");
            // `ls -Z` on a non-SELinux coreutils prints just the filename
            // (or "? path"); only a real label (contains ':') is information.
            if label.contains(':') {
                print!("[selinux] socket label: {label}");
            }
            ExitCode::SUCCESS
        }
        Some("load") => {
            // An explicit override wins outright, and a set-but-missing
            // override is an error rather than a silent fallback (this also
            // keeps the lookup testable on hosts where the packaged .pp
            // really exists).
            let pp = match std::env::var("IRLUME_SELINUX_PP") {
                Ok(p) => std::path::Path::new(&p).exists().then_some(p),
                Err(_) => selinux_policy_candidates()
                    .iter()
                    .copied()
                    .find(|p| std::path::Path::new(p).exists())
                    .map(String::from),
            };
            let Some(pp) = pp else {
                eprintln!(
                    "{}",
                    selinux_policy_missing_hint(selinux_policy_candidates())
                );
                return ExitCode::FAILURE;
            };
            eprintln!("[selinux] semodule -i {pp} (needs root)…");
            let st = SystemCommand::Semodule
                .path()
                .map(|semodule| {
                    std::process::Command::new(semodule)
                        .args(["-i", &pp])
                        .status()
                })
                .unwrap_or_else(|| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "trusted semodule executable not found",
                    ))
                });
            match st {
                Ok(s) if s.success() => {
                    // Loading the module is half the job: the bound socket
                    // keeps its old label until the daemon rebinds, and under
                    // socket activation not even a restart relabels it. The
                    // shared sequence restarts and restorecons so the check
                    // that sent the user here passes afterwards; a failed
                    // half is reported as exactly that, not as done.
                    match crate::pamwire::relabel_daemon_socket() {
                        Ok(()) => {
                            println!(
                                "[selinux] loaded {OK}; irlumed restarted and the socket relabeled"
                            );
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!(
                                "[selinux] module loaded, but the socket relabel FAILED: {e}; \
                                 the greeter stays blocked until it succeeds"
                            );
                            ExitCode::FAILURE
                        }
                    }
                }
                Ok(s) => {
                    eprintln!("[selinux] semodule exited {s}");
                    ExitCode::FAILURE
                }
                Err(e) => {
                    eprintln!("[selinux] could not run semodule: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(other) => {
            eprintln!("[selinux] unknown subcommand '{other}' (use: status | load)");
            // Usage error, not a runtime failure; see the note in logs::view.
            ExitCode::from(2)
        }
    }
}

/// `irlume deps`: verify the runtime dependencies are present.
/// Resolve a bundled model the way the daemon does: an explicit env path, the
/// packaged /usr/share/irlume/models, then a repo-relative models/ (dev). This is
/// why `doctor`/`deps` must NOT probe cwd-relative `models/` alone; a user runs
/// them from their home dir, where that path never resolves.
pub(crate) fn resolve_model(filename: &str, env_var: &str) -> Option<std::path::PathBuf> {
    resolve_model_candidate(filename, env_var)
        .filter(|c| c.readable)
        .map(|c| c.path)
}

/// The model file this process's search order lands on, for one stage.
///
/// A CANDIDATE, not a claim about the daemon: the daemon's service unit (and
/// any drop-in an administrator added) sets its own environment, which a shell
/// invocation of the CLI cannot observe. This is the same search order the
/// packaged configuration uses, so on a stock install the answer coincides
/// with what the daemon loads; the reporting layers say "candidate" and mean
/// it.
pub(crate) struct ModelCandidate {
    pub path: std::path::PathBuf,
    /// `"caller-env"` when this process's env var chose the path, `"shipped"`
    /// for the packaged/repo locations.
    pub origin: &'static str,
    /// Whether the candidate OPENED as a regular file. `Path::exists()` would
    /// accept a directory or an unreadable file that the daemon's actual
    /// `fs::read` would refuse, so presence is established the way the loader
    /// establishes it.
    pub readable: bool,
}

pub(crate) fn resolve_model_candidate(filename: &str, env_var: &str) -> Option<ModelCandidate> {
    let env = std::env::var_os(env_var)
        .map(|p| (std::path::PathBuf::from(p), "caller-env"))
        .into_iter();
    let bases = [
        "/usr/share/irlume/models",
        "/usr/lib/irlume/models",
        "/usr/local/share/irlume/models",
        "models",
    ]
    .into_iter()
    .map(|base| (std::path::Path::new(base).join(filename), "shipped"));
    for (path, origin) in env.chain(bases) {
        let readable = match std::fs::File::open(&path) {
            // open() succeeds on a directory; the loader's fs::read would not.
            Ok(f) => f.metadata().map(|m| m.is_file()).unwrap_or(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            // Present but unreadable: this IS the path the search selects, so
            // report it with readable=false rather than falling through to a
            // later candidate the daemon would never reach.
            Err(_) => false,
        };
        return Some(ModelCandidate {
            path,
            origin,
            readable,
        });
    }
    None
}

/// `Some(true)` when the daemon reports models loaded (authoritative; it exits
/// at startup if they can't load); `None` when the daemon is unreachable.
pub(crate) fn daemon_models_loaded() -> Option<bool> {
    matches!(
        daemon_request(&Request::Health),
        Ok(Response::Health { .. })
    )
    .then_some(true)
}

/// The two required models as (filename, daemon-env-var) pairs.
pub(crate) const REQUIRED_MODELS: [(&str, &str); 2] = [
    ("glintr100.onnx", "IRLUME_MODEL"),
    ("face_detection_yunet_2023mar.onnx", "IRLUME_DET_MODEL"),
];

/// Whether onnxruntime is on disk anywhere irlume or a distro puts it. Pure over
/// `exists` so the path set is testable without a filesystem, matching
/// `configured_ort` in irlume-vision.
///
/// The distro paths alone are not enough: the irlume packages bundle their own
/// copy and hand `ORT_DYLIB_PATH` to the daemon through a unit drop-in, which a
/// bare CLI run never sees. Probing only /usr/lib* made `deps` report the
/// runtime missing on a machine where the package had installed it.
fn ort_on_disk(exists: impl Fn(&str) -> bool) -> bool {
    const DISTRO_ORTS: &[&str] = &[
        "/usr/lib64/libonnxruntime.so",
        "/usr/lib/libonnxruntime.so",
        "/usr/lib/x86_64-linux-gnu/libonnxruntime.so",
    ];
    const SOURCE_ORTS: &[&str] = &["/usr/local/share/irlume/onnxruntime/libonnxruntime.so"];
    DISTRO_ORTS
        .iter()
        .chain(irlume_common::PACKAGED_ORT_PATHS.iter())
        .chain(SOURCE_ORTS.iter())
        .any(|p| exists(p))
}

/// One `irlume deps` row.
#[derive(Debug, PartialEq, Eq)]
enum DepsRow {
    Present,
    /// Asset is unused by the confirmed active backend (for example, Hybrid
    /// ONNX fallback files while LiteRT is confirmed active): neither present
    /// nor failing.
    NotRequired(String),
    /// Missing, failing `deps`, with its hint.
    Missing(String),
    /// Present-or-configured state could not be verified from this shell: not
    /// missing, and not "all present".
    Unverified(String),
}

/// Passive `/dev/video<N>` directory listing result (never opens devices).
#[derive(Debug, PartialEq, Eq)]
enum VideoNodePresence {
    Present(usize),
    Empty,
    ListingFailed(String),
}

/// Enumerate numeric `/dev/video<N>` nodes passively using the same directory
/// listing rule as `irlume-camera` without opening any device node.
fn list_video_nodes_in(dir: &std::path::Path) -> VideoNodePresence {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => return VideoNodePresence::ListingFailed(error.to_string()),
    };
    let mut count = 0usize;
    let mut entry_error: Option<String> = None;
    for entry in entries {
        match entry {
            Ok(entry) => {
                let name = entry.file_name();
                if let Some(rest) = name.to_str().and_then(|s| s.strip_prefix("video")) {
                    if !rest.is_empty()
                        && rest.bytes().all(|b| b.is_ascii_digit())
                        && rest.parse::<u32>().is_ok()
                    {
                        count += 1;
                    }
                }
            }
            Err(error) => {
                if entry_error.is_none() {
                    entry_error = Some(error.to_string());
                }
            }
        }
    }
    if count > 0 {
        VideoNodePresence::Present(count)
    } else if let Some(error) = entry_error {
        VideoNodePresence::ListingFailed(error)
    } else {
        VideoNodePresence::Empty
    }
}

fn deps_video_row(presence: &VideoNodePresence) -> DepsRow {
    match presence {
        VideoNodePresence::Present(_) => DepsRow::Present,
        VideoNodePresence::Empty => {
            DepsRow::Missing("no /dev/video* nodes present (node-presence check)".to_owned())
        }
        VideoNodePresence::ListingFailed(why) => DepsRow::Unverified(format!(
            "could not list /dev video nodes ({why}); node presence unknown"
        )),
    }
}

/// Build the runtime and Hybrid ONNX model rows for `irlume deps` without
/// treating a bare `Health` reply as proof that ONNX Runtime or `.onnx` files
/// exist when LiteRT is active or the active backend is unconfirmed.
fn deps_asset_rows(
    active_backend: Option<irlume_common::backend::Backend>,
    daemon_healthy: bool,
    ort_found_locally: bool,
    local_models: [(&'static str, bool); 2],
) -> Vec<(&'static str, DepsRow)> {
    use irlume_common::backend::Backend;
    const LITERT_FALLBACK_NOTE: &str =
        "not installed locally; unused while LiteRT is active (Hybrid fallback only)";
    const UNCONFIRMED_HEALTH_NOTE: &str =
        "not found in this shell; daemon answered Health, but active backend is unconfirmed (Hybrid vs LiteRT)";

    let mut rows = Vec::new();
    match active_backend {
        Some(Backend::LiteRt) => {
            rows.push(("litert backend", DepsRow::Present));
            rows.push((
                "onnxruntime",
                if ort_found_locally {
                    DepsRow::Present
                } else {
                    DepsRow::NotRequired(LITERT_FALLBACK_NOTE.to_owned())
                },
            ));
            for (model, found) in local_models {
                rows.push((
                    model,
                    if found {
                        DepsRow::Present
                    } else {
                        DepsRow::NotRequired(LITERT_FALLBACK_NOTE.to_owned())
                    },
                ));
            }
        }
        Some(Backend::Hybrid) => {
            const HYBRID_UNVERIFIED_HEALTH_NOTE: &str =
                "not found in this shell; Hybrid backend is confirmed active, but daemon health could not be verified here";
            rows.push((
                "onnxruntime",
                if ort_found_locally || daemon_healthy {
                    DepsRow::Present
                } else {
                    DepsRow::Unverified(HYBRID_UNVERIFIED_HEALTH_NOTE.to_owned())
                },
            ));
            for (model, found) in local_models {
                rows.push((
                    model,
                    if found || daemon_healthy {
                        DepsRow::Present
                    } else {
                        DepsRow::Unverified(HYBRID_UNVERIFIED_HEALTH_NOTE.to_owned())
                    },
                ));
            }
        }
        None if daemon_healthy => {
            rows.push((
                "onnxruntime",
                if ort_found_locally {
                    DepsRow::Present
                } else {
                    DepsRow::Unverified(UNCONFIRMED_HEALTH_NOTE.to_owned())
                },
            ));
            for (model, found) in local_models {
                rows.push((
                    model,
                    if found {
                        DepsRow::Present
                    } else {
                        DepsRow::Unverified(UNCONFIRMED_HEALTH_NOTE.to_owned())
                    },
                ));
            }
        }
        None => {
            rows.push((
                "onnxruntime",
                if ort_found_locally {
                    DepsRow::Present
                } else {
                    DepsRow::Missing("install onnxruntime or set ORT_DYLIB_PATH".to_owned())
                },
            ));
            for (model, found) in local_models {
                rows.push((
                    model,
                    if found {
                        DepsRow::Present
                    } else {
                        DepsRow::Missing(
                            "install the irlume package (or run from the repo)".to_owned(),
                        )
                    },
                ));
            }
        }
    }
    rows
}

/// `irlume deps`' TPM row. The row is the TPM irlumed seals with, not the
/// tpm2-tss package (this binary links it, so a run proves it is present).
/// A device node or irlumed's read is present; irlumed reporting none, or a
/// TPM it could not read, is missing. With no device node and no TPM answer
/// from irlumed the row falls back to the local probe and stays missing,
/// as the onnxruntime and model rows do without a daemon, and says that a
/// TPM irlumed reaches another way is not ruled out.
fn deps_tpm_row(presence: &crate::tpm_presence::TpmPresence) -> DepsRow {
    use crate::tpm_presence::TpmPresence;
    match presence {
        TpmPresence::DeviceNode(_) | TpmPresence::ReadByDaemon => DepsRow::Present,
        TpmPresence::Unreadable(reason) => DepsRow::Missing(format!(
            "irlumed could not read its TPM ({reason}); sealing unavailable"
        )),
        TpmPresence::Absent => DepsRow::Missing(
            "no /dev/tpmrm0, and irlumed has no TPM configured (sealing unavailable)".to_owned(),
        ),
        TpmPresence::ConfiguredUnverified => DepsRow::Unverified(
            "irlumed has a TPM configured (an IRLUME_TCTI transport, for example), with no \
             device node here; not verified here (root can)"
                .to_owned(),
        ),
        TpmPresence::Unanswered(reason) => DepsRow::Missing(format!(
            "no /dev/tpmrm0 on this host, and irlumed gave no TPM answer ({reason}); a TPM \
             irlumed reaches another way (an IRLUME_TCTI transport, for example) is not ruled out"
        )),
    }
}

/// `irlume deps`' output and exit code from its rows. Any missing row fails
/// (exit 1); an unverified row alone neither fails nor reads "all present".
fn deps_report(rows: &[(&str, DepsRow)]) -> (String, u8) {
    let mut text = String::new();
    let mut missing = false;
    let mut not_required = false;
    let mut unverified_tpm = false;
    let mut unverified_other = false;
    for (label, row) in rows {
        let state = match row {
            DepsRow::Present => OK.to_owned(),
            DepsRow::NotRequired(note) => {
                not_required = true;
                format!("not required ({note})")
            }
            DepsRow::Missing(hint) => {
                missing = true;
                format!("{NO} {hint}")
            }
            DepsRow::Unverified(note) => {
                if *label == "TPM" {
                    unverified_tpm = true;
                } else {
                    unverified_other = true;
                }
                format!("{WARN} {note}")
            }
        };
        text.push_str(&format!("  {label:<14}: {state}\n"));
    }
    let summary = match (missing, unverified_tpm, unverified_other, not_required) {
        (true, _, _, _) => format!("missing dependencies {WARN}"),
        (false, true, false, _) => {
            format!("none missing; irlumed's TPM not verified here {WARN}")
        }
        (false, _, true, _) => {
            format!("none missing; some dependencies could not be verified here {WARN}")
        }
        (false, false, false, true) => format!("all required dependencies present {OK}"),
        (false, false, false, false) => format!("all present {OK}"),
    };
    text.push_str(&format!("deps: {summary}\n"));
    (text, u8::from(missing))
}

fn deps_rows(daemon_healthy: bool) -> Vec<(&'static str, DepsRow)> {
    let backend_obs = crate::backend_control::read_backend_observation();
    let active_backend = backend_obs.active.map(|selection| selection.backend);
    let ort_env = std::env::var("ORT_DYLIB_PATH")
        .ok()
        .filter(|p| std::path::Path::new(p).exists());
    let ort_sys = ort_on_disk(|p| std::path::Path::new(p).exists());
    let local_models = [
        (
            REQUIRED_MODELS[0].0,
            resolve_model(REQUIRED_MODELS[0].0, REQUIRED_MODELS[0].1).is_some(),
        ),
        (
            REQUIRED_MODELS[1].0,
            resolve_model(REQUIRED_MODELS[1].0, REQUIRED_MODELS[1].1).is_some(),
        ),
    ];
    let mut rows = deps_asset_rows(
        active_backend,
        daemon_healthy,
        ort_env.is_some() || ort_sys,
        local_models,
    );
    // irlumed's TPM, as the doctor's `tpm` check reads it (#1460).
    rows.push((
        "TPM",
        deps_tpm_row(&crate::tpm_presence::of_this_host(&user_arg(&[]))),
    ));
    let video_presence = list_video_nodes_in(std::path::Path::new("/dev"));
    rows.push(("camera (v4l)", deps_video_row(&video_presence)));
    rows
}

pub fn deps(_args: &[String]) -> ExitCode {
    let rows = deps_rows(daemon_models_loaded() == Some(true));
    let (text, code) = deps_report(&rows);
    print!("{text}");
    ExitCode::from(code)
}

fn status_forbid_external_cameras(preferences: &irlume_common::PreferencesState) -> Option<bool> {
    preferences
        .forbid_external_cameras
        .or_else(irlume_common::config::forbid_external_cameras_visible)
}

fn biopolicy_env_override_active() -> bool {
    irlume_common::settings::active_env_var(irlume_common::settings::SettingKey::EnforceBiopolicy)
        .is_some()
}

fn write_biopolicy_locked(val: &str) -> std::io::Result<()> {
    let _lock = irlume_common::config::lock_exclusive("settings.conf")?;
    if let irlume_common::config::KvObservation::Unknown(error) =
        irlume_common::config::observe_kv("settings.conf", "enforce_biopolicy")
    {
        return Err(error);
    }
    crate::config_cmd::check_strict_security_bool_locked(
        irlume_common::settings::SettingKey::EnforceBiopolicy,
    )?;
    irlume_common::config::write_kv("settings.conf", "enforce_biopolicy", val)
}

/// `irlume biopolicy <on|off|status>`: toggle the opt-in operation-class gate
/// (`enforce_biopolicy` in settings.conf). The daemon reads it live per request,
/// so no restart is needed. Reversible; the password is always the fallback,
/// so enabling it can restrict which services a face may satisfy but never
/// locks anyone out.
pub fn biopolicy(sub: Option<&str>, _args: &[String]) -> ExitCode {
    match sub {
        None | Some("status") => {
            let (state, source) = crate::preferences::observed();
            println!(
                "[biopolicy] operation-class gate: {} ({source})",
                match state.enforce_biopolicy {
                    Some(true) => "ENFORCING",
                    Some(false) => "off (default)",
                    None => "unknown: settings unavailable",
                }
            );
            if state.biopolicy_overridden {
                println!("Observed policy includes an environment override; the saved setting may differ.");
            }
            ExitCode::SUCCESS
        }
        Some(v @ ("on" | "off")) => {
            if biopolicy_env_override_active() {
                eprintln!(
                    "[biopolicy] remove the environment override before changing the saved setting"
                );
                return ExitCode::FAILURE;
            }
            let settings_path = irlume_common::config::config_path("settings.conf");
            if let Err(reason) = crate::config_cmd::check_settings_writable(&settings_path) {
                eprintln!("[biopolicy] {reason}");
                return ExitCode::FAILURE;
            }
            if !crate::is_root() {
                eprintln!("[biopolicy] needs root: sudo irlume biopolicy {v}");
                return ExitCode::FAILURE;
            }
            let val = if v == "on" { "1" } else { "0" };
            match write_biopolicy_locked(val) {
                Ok(()) => {
                    println!(
                        "[biopolicy] operation-class gate {} (takes effect on the next face auth; \
                         the password is always available).",
                        if v == "on" { "ENABLED" } else { "disabled" }
                    );
                    crate::config_cmd::warn_legacy_writer_daemon_override(
                        "[biopolicy]",
                        irlume_common::settings::SettingKey::EnforceBiopolicy,
                        val,
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("[biopolicy] could not update settings.conf: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(other) => {
            eprintln!("[biopolicy] usage: irlume biopolicy <on|off|status> (got '{other}')");
            ExitCode::from(2)
        }
    }
}

struct ResealHooks<'a> {
    seal_kind: &'a mut dyn FnMut(&str) -> Result<crate::nixos::SealKind, String>,
    request_fields: &'a mut dyn FnMut(
        crate::nixos::SealKind,
        &str,
    ) -> std::io::Result<crate::nixos::SealFields>,
    prompt: &'a mut dyn FnMut() -> Result<zeroize::Zeroizing<String>, ExitCode>,
    print_storage_note: &'a mut dyn FnMut(&str),
}

/// `irlume reseal`: safely re-bind the TPM-sealed login password to the CURRENT
/// PCR state (after a firmware / Secure Boot / kernel update that moved PCR 7).
/// This is the manual, verified path: you re-enter your login password, so a
/// stale seal can never be silently overwritten with a typo (the daemon's
/// automatic reseal only runs in the post-auth session phase for the same
/// reason). Functionally a re-arm against today's PCRs.
pub fn reseal(args: &[String]) -> ExitCode {
    if let Err(err) = crate::validate_user_only_args(args, "reseal", None, false) {
        eprintln!("[reseal] {err}");
        return ExitCode::from(2);
    }
    let user = user_arg(args);
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let mut seal_kind = crate::nixos::seal_kind;
    let mut request_fields = |seal: crate::nixos::SealKind, u: &str| seal.request_fields(u);
    let mut prompt = prompt_login_password_for_reseal;
    let mut print_storage_note = crate::print_seal_storage_note;
    let mut hooks = ResealHooks {
        seal_kind: &mut seal_kind,
        request_fields: &mut request_fields,
        prompt: &mut prompt,
        print_storage_note: &mut print_storage_note,
    };
    reseal_with(&user, daemon_request, &mut hooks, &mut stdout, &mut stderr)
}

fn reseal_with(
    user: &str,
    mut send: impl FnMut(&Request) -> Result<Response, String>,
    hooks: &mut ResealHooks<'_>,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> ExitCode {
    // On NixOS the token early return below would promise a session line the
    // module does not write, so the NixOS decision comes first.
    let seal = match (hooks.seal_kind)(user) {
        Ok(seal) => seal,
        Err(refusal) => {
            let _ = writeln!(err, "[reseal] {refusal}");
            return ExitCode::FAILURE;
        }
    };
    // Only meaningful if already armed (we never auto-arm from here). Query
    // cheap KeyringMetadata first (envelope-only, no TPM probe), falling back
    // to legacy KeyringInfo only on exact legacy unknown-request replies. Any
    // transport/daemon/authorization/NSS failure or unidentified armed envelope
    // (whether from KeyringMetadata or fallback KeyringInfo) aborts before
    // prompting or sealing so an older daemon or unreadable envelope can never
    // fall back to `kind: None`, overwrite a GNOME keyring token, or mint a
    // stranded token.
    let (armed_reply, _from_metadata) = crate::keyring_metadata_with(user, &mut send);
    let armed = match armed_reply {
        Ok(Response::KeyringInfo { armed: false, .. }) => {
            let _ = writeln!(
                err,
                "[reseal] '{user}' has no sealed secret; nothing to re-bind. Run `irlume keyring arm` to set one up."
            );
            return ExitCode::from(2);
        }
        Ok(Response::KeyringInfo {
            armed: true,
            kind: None,
            ..
        }) => {
            let _ = writeln!(
                err,
                "[reseal] refusing: '{user}' has a sealed secret irlumed cannot read or identify, \
                 and it may hold the only copy of a GNOME keyring token, so irlume does not reseal \
                 over it. Nothing was sealed. Keep {} as it is: update irlumed (an older one does \
                 not report the kind), or if a newer irlume wrote it, that version can still read it.",
                irlume_core::keyring::envelope_path(user).display()
            );
            return ExitCode::FAILURE;
        }
        Ok(Response::KeyringInfo {
            armed: true,
            kind: Some(kind),
            ..
        }) => kind,
        Ok(Response::Error(e)) => {
            let _ = writeln!(err, "[reseal] failed to inspect armed secret: {e}");
            return ExitCode::FAILURE;
        }
        Ok(other) => {
            let _ = writeln!(
                err,
                "[reseal] failed to inspect armed secret: unexpected response: {other:?}"
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            let _ = writeln!(err, "[reseal] failed to inspect armed secret: {e}");
            return ExitCode::FAILURE;
        }
    };
    // A token envelope (#250) heals itself: the session-phase reseal re-seals
    // it from its password wrap on the next typed-password login. Re-arming it
    // here would mint a NEW token and hand it back for a keyring re-key this
    // command does not perform, stranding the keyring on the old one.
    if armed == irlume_common::KeyringSecretKind::GnomeKeyringToken {
        let _ = writeln!(
            out,
            "[reseal] '{user}' is armed with a GNOME keyring token; it re-binds itself on \
             your next password login. GNOME token disarm is currently unavailable, so \
             `irlume keyring forget` cannot remove it; keep its envelope."
        );
        return ExitCode::SUCCESS;
    }
    let (kind, mut wallet_salt) = match (hooks.request_fields)(seal, user) {
        Ok(fields) => fields,
        Err(e) => {
            let _ = writeln!(err, "[reseal] failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    // The kind that is armed is the one resealed: on NixOS the module's
    // rules decide (a login password), and elsewhere irlumed says what it
    // holds. Letting irlumed judge afresh, as a first arm does, can pick
    // another kind: a GNOME-only home armed with its login password got a
    // new GNOME keyring token, sealed and never keyed into the keyring. A
    // KDE wallet key is derived again with the wallet's salt, and no other
    // kind carries one. Because unidentified armed envelopes were refused
    // above, `kind` is always concrete here.
    let kind = kind.unwrap_or(armed);
    if kind == irlume_common::KeyringSecretKind::KdeWalletKey && wallet_salt.is_none() {
        let _ = writeln!(
            err,
            "[reseal] '{user}' is armed with a KDE wallet key, but the wallet's salt file \
             cannot be found, so the key cannot be derived again. Nothing was sealed. Run \
             `irlume keyring forget`, then `irlume keyring arm`."
        );
        return ExitCode::FAILURE;
    }
    if kind != irlume_common::KeyringSecretKind::KdeWalletKey {
        wallet_salt = None;
    }
    let _ = writeln!(
        out,
        "[reseal] Re-binding '{user}'s sealed secret to the current TPM/PCR state."
    );
    let pw = match (hooks.prompt)() {
        Ok(pw) => pw,
        Err(code) => return code,
    };
    let reply = send(&Request::SealPassword {
        kind: Some(kind),
        user: user.to_string(),
        // Copy the bytes out rather than moving the `String`: `Zeroizing`
        // owns the buffer and wipes it on drop, and `SecretBytes` wipes
        // the copy.
        password: irlume_common::SecretBytes::new(pw.as_bytes().to_vec()),
        wallet_salt,
        wallet_salt_checked: true,
    });
    match reply {
        Ok(Response::PasswordSealed) => {
            let _ = writeln!(
                out,
                "[reseal] re-bound to current PCRs {OK}; face unlock will release it again."
            );
            (hooks.print_storage_note)(user);
            ExitCode::SUCCESS
        }
        Ok(Response::TokenSealed { minted, .. }) => {
            let what = if minted {
                "unexpectedly minted and sealed a new GNOME keyring token"
            } else {
                "returned a sealed GNOME keyring token"
            };
            let _ = writeln!(
                err,
                "[reseal] failed: irlumed {what}, and `irlume reseal` does not re-key \
                 gnome-keyring, so it refuses to ignore the token. The sealed token envelope \
                 was left in place; keep {} and run `irlume keyring status`. To finish re-keying \
                 your login keyring inside your graphical session, run `irlume keyring arm`.",
                irlume_core::keyring::envelope_path(user).display()
            );
            ExitCode::FAILURE
        }
        Ok(Response::Error(e)) => {
            let _ = writeln!(err, "[reseal] failed: {e}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            let _ = writeln!(err, "[reseal] unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            let _ = writeln!(err, "[reseal] failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Why [`prompt_login_password_checked`] did not produce a password.
pub(crate) enum PasswordPromptError {
    Read(String),
    Mismatch,
    Empty,
}

/// Shared no-echo login-password prompt with a confirm step on terminals
/// (catches typos that would silently break wallet unlock), falling back to a
/// single piped stdin line for scripts/tests. Keeps every copy inside
/// `Zeroizing` until dropped.
pub(crate) fn prompt_login_password_checked(
) -> Result<zeroize::Zeroizing<String>, PasswordPromptError> {
    // Sampled once, and used only to decide whether a confirm prompt makes
    // sense; `read_password` makes the same terminal/pipe split itself.
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
    prompt_login_password_checked_with(interactive, crate::read_password)
}

fn prompt_login_password_checked_with(
    interactive: bool,
    mut read: impl FnMut(&str) -> Result<zeroize::Zeroizing<String>, String>,
) -> Result<zeroize::Zeroizing<String>, PasswordPromptError> {
    let pw = read("Login password: ").map_err(PasswordPromptError::Read)?;
    // Confirm only on a terminal. On a pipe there is nothing to retype: a
    // second read would consume the NEXT line of the script's stdin and
    // compare the password against whatever happened to follow it.
    if interactive {
        let again = read("Confirm login password: ").map_err(PasswordPromptError::Read)?;
        if pw != again {
            return Err(PasswordPromptError::Mismatch);
        }
    }
    if pw.is_empty() {
        return Err(PasswordPromptError::Empty);
    }
    Ok(pw)
}

#[cfg(test)]
mod reseal_tests {
    use super::*;
    use irlume_common::{KeyringSecretKind, SecretBytes};

    fn run_reseal_case_result(
        send: impl FnMut(&Request) -> Result<Response, String>,
        password: Result<&str, ExitCode>,
    ) -> (ExitCode, String, String, bool) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut prompted = false;
        let mut seal_kind = |_: &str| Ok(crate::nixos::SealKind::DaemonDecides);
        let mut request_fields = |_: crate::nixos::SealKind, _: &str| Ok((None, None));
        let mut prompt = || {
            prompted = true;
            password.map(|p| zeroize::Zeroizing::new(p.to_string()))
        };
        let mut print_storage_note = |_: &str| {};
        let mut hooks = ResealHooks {
            seal_kind: &mut seal_kind,
            request_fields: &mut request_fields,
            prompt: &mut prompt,
            print_storage_note: &mut print_storage_note,
        };
        let code = reseal_with("alice", send, &mut hooks, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
            prompted,
        )
    }

    fn run_reseal_case(
        send: impl FnMut(&Request) -> Result<Response, String>,
        password: Option<&str>,
    ) -> (ExitCode, String, String, bool) {
        run_reseal_case_result(send, password.ok_or_else(|| ExitCode::from(2)))
    }

    #[test]
    fn reseal_refuses_unidentified_armed_envelope_on_legacy_keyring_info_fallback() {
        for legacy_err in ["bad request", "no such request"] {
            let mut seen = Vec::new();
            let (code, out, err, prompted) = run_reseal_case(
                |req| {
                    seen.push(req.clone());
                    Ok(match req {
                        Request::KeyringMetadata { .. } => Response::Error(legacy_err.into()),
                        Request::KeyringInfo { .. } => Response::KeyringInfo {
                            armed: true,
                            policy: None,
                            pcrs: Vec::new(),
                            drifted: None,
                            kind: None,
                        },
                        Request::SealPassword { .. } => Response::PasswordSealed,
                        _ => Response::Error("unexpected request".into()),
                    })
                },
                Some("pw"),
            );
            assert_eq!(code, ExitCode::FAILURE, "{legacy_err}: {out}\n{err}");
            assert!(
                !prompted,
                "{legacy_err}: must not prompt on unidentified envelope"
            );
            assert!(
                !seen
                    .iter()
                    .any(|r| matches!(r, Request::SealPassword { .. })),
                "{legacy_err}: must never send SealPassword: {seen:?}"
            );
            assert!(
                err.contains("sealed secret irlumed cannot read")
                    && err.contains("GNOME keyring token")
                    && err.contains("Nothing was sealed")
                    && err.contains(
                        &irlume_core::keyring::envelope_path("alice")
                            .display()
                            .to_string()
                    ),
                "{legacy_err}: {err}"
            );
        }
    }

    #[test]
    fn reseal_refuses_unidentified_armed_envelope_on_keyring_metadata() {
        let mut seen = Vec::new();
        let (code, out, err, prompted) = run_reseal_case(
            |req| {
                seen.push(req.clone());
                Ok(match req {
                    Request::KeyringMetadata { .. } => Response::KeyringInfo {
                        armed: true,
                        policy: None,
                        pcrs: Vec::new(),
                        drifted: None,
                        kind: None,
                    },
                    _ => Response::Error("unexpected request".into()),
                })
            },
            Some("pw"),
        );
        assert_eq!(code, ExitCode::FAILURE, "{out}\n{err}");
        assert!(!prompted, "must not prompt on unreadable KeyringMetadata");
        assert!(
            !seen.iter().any(|r| matches!(
                r,
                Request::KeyringInfo { .. } | Request::SealPassword { .. }
            )),
            "must not fall back or seal: {seen:?}"
        );
        assert!(
            err.contains("sealed secret irlumed cannot read") && err.contains("Nothing was sealed"),
            "{err}"
        );
    }

    #[test]
    fn reseal_reports_explicit_error_on_token_sealed_without_leaking_token() {
        let secret = "top-secret-minted-keyring-token-9876";
        for minted in [true, false] {
            let (code, out, err, prompted) = run_reseal_case(
                |req| {
                    Ok(match req {
                        Request::KeyringMetadata { .. } => Response::KeyringInfo {
                            armed: true,
                            policy: None,
                            pcrs: Vec::new(),
                            drifted: None,
                            kind: Some(KeyringSecretKind::LoginPassword),
                        },
                        Request::SealPassword { .. } => Response::TokenSealed {
                            token: SecretBytes::new(secret.as_bytes().to_vec()),
                            minted,
                        },
                        _ => Response::Error("unexpected request".into()),
                    })
                },
                Some("pw"),
            );
            assert_eq!(code, ExitCode::FAILURE, "minted={minted}: {out}\n{err}");
            assert!(prompted, "minted={minted}: should reach SealPassword");
            assert!(
                !err.contains("unexpected response"),
                "minted={minted}: must handle TokenSealed explicitly, not generic fallback: {err}"
            );
            assert!(
                err.contains("gnome-keyring")
                    && err.contains("refuses to ignore the token")
                    && err.contains("irlume keyring arm")
                    && err.contains(
                        &irlume_core::keyring::envelope_path("alice")
                            .display()
                            .to_string()
                    ),
                "minted={minted}: {err}"
            );
            if minted {
                assert!(err.contains("minted"), "{err}");
            }
            assert!(
                !out.contains(secret) && !err.contains(secret),
                "minted={minted}: must never leak token bytes"
            );
        }
    }

    #[test]
    fn reseal_rebinds_known_kind_via_legacy_keyring_info_fallback() {
        let mut sealed_kind = None;
        let (code, out, err, prompted) = run_reseal_case(
            |req| {
                Ok(match req {
                    Request::KeyringMetadata { .. } => Response::Error("bad request".into()),
                    Request::KeyringInfo { .. } => Response::KeyringInfo {
                        armed: true,
                        policy: None,
                        pcrs: Vec::new(),
                        drifted: None,
                        kind: Some(KeyringSecretKind::LoginPassword),
                    },
                    Request::SealPassword { kind, .. } => {
                        sealed_kind = *kind;
                        Response::PasswordSealed
                    }
                    _ => Response::Error("unexpected request".into()),
                })
            },
            Some("pw"),
        );
        assert_eq!(code, ExitCode::SUCCESS, "{out}\n{err}");
        assert!(prompted);
        assert_eq!(sealed_kind, Some(KeyringSecretKind::LoginPassword));
        assert!(out.contains("re-bound to current PCRs"), "{out}");
    }

    #[test]
    fn reseal_skips_has_sealed_password_and_surfaces_auth_and_nss_errors() {
        for msg in [
            "not authorized to inspect bob",
            "could not resolve user 'bob'",
        ] {
            let mut seen = Vec::new();
            let (code, out, err, prompted) = run_reseal_case(
                |req| {
                    seen.push(req.clone());
                    Ok(match req {
                        Request::KeyringMetadata { .. } => Response::Error(msg.into()),
                        _ => Response::Error("unexpected request".into()),
                    })
                },
                Some("pw"),
            );
            assert_eq!(code, ExitCode::FAILURE, "{msg}: {out}\n{err}");
            assert!(!prompted, "{msg}: must not prompt on error");
            assert!(
                matches!(seen.as_slice(), [Request::KeyringMetadata { .. }]),
                "{msg}: must query KeyringMetadata directly without HasSealedPassword: {seen:?}"
            );
            assert!(
                err.contains(msg) && !err.contains("daemon unreachable"),
                "{msg}: must preserve daemon error without claiming daemon unreachable: {err}"
            );
        }

        // Unarmed metadata reports usage exit code 2 without extra probes.
        let mut seen = Vec::new();
        let (code, _out, err, prompted) = run_reseal_case(
            |req| {
                seen.push(req.clone());
                Ok(Response::KeyringInfo {
                    armed: false,
                    policy: None,
                    pcrs: Vec::new(),
                    drifted: None,
                    kind: None,
                })
            },
            Some("pw"),
        );
        assert_eq!(code, ExitCode::from(2));
        assert!(!prompted);
        assert!(matches!(seen.as_slice(), [Request::KeyringMetadata { .. }]));
        assert!(err.contains("has no sealed secret"), "{err}");

        // Prompt read I/O failure propagates exit code 1; invalid input propagates exit code 2.
        for (prompt_err, want_code) in [
            (ExitCode::FAILURE, ExitCode::FAILURE),
            (ExitCode::from(2), ExitCode::from(2)),
        ] {
            let (code, _out, _err, prompted) = run_reseal_case_result(
                |req| {
                    Ok(match req {
                        Request::KeyringMetadata { .. } => Response::KeyringInfo {
                            armed: true,
                            policy: None,
                            pcrs: Vec::new(),
                            drifted: None,
                            kind: Some(KeyringSecretKind::LoginPassword),
                        },
                        _ => Response::Error("unexpected request".into()),
                    })
                },
                Err(prompt_err),
            );
            assert!(prompted);
            assert_eq!(code, want_code);
        }
    }

    #[test]
    fn prompt_login_password_with_distinguishes_io_error_from_input_error() {
        let mut err = Vec::new();
        let res = prompt_login_password_with(
            true,
            |_| Err("could not read password: broken tty".into()),
            &mut err,
        );
        assert_eq!(res.unwrap_err(), ExitCode::FAILURE);
        assert!(String::from_utf8(err).unwrap().contains("broken tty"));

        let mut err = Vec::new();
        let mut replies = [
            Ok(zeroize::Zeroizing::new("secret".to_string())),
            Err("could not read password: eof".into()),
        ]
        .into_iter();
        let res = prompt_login_password_with(true, |_| replies.next().unwrap(), &mut err);
        assert_eq!(res.unwrap_err(), ExitCode::FAILURE);
        assert!(String::from_utf8(err).unwrap().contains("eof"));

        let mut err = Vec::new();
        let mut replies = [
            Ok(zeroize::Zeroizing::new("one".to_string())),
            Ok(zeroize::Zeroizing::new("two".to_string())),
        ]
        .into_iter();
        let res = prompt_login_password_with(true, |_| replies.next().unwrap(), &mut err);
        assert_eq!(res.unwrap_err(), ExitCode::from(2));
        assert!(String::from_utf8(err).unwrap().contains("do not match"));

        let mut err = Vec::new();
        let res = prompt_login_password_with(
            false,
            |_| Ok(zeroize::Zeroizing::new(String::new())),
            &mut err,
        );
        assert_eq!(res.unwrap_err(), ExitCode::from(2));
        assert!(String::from_utf8(err).unwrap().contains("empty password"));

        let mut err = Vec::new();
        let res = prompt_login_password_with(
            false,
            |_| Ok(zeroize::Zeroizing::new("okpw".to_string())),
            &mut err,
        );
        assert_eq!(res.unwrap().as_str(), "okpw");
        assert!(err.is_empty());
    }
}

/// Shared no-echo login-password prompt with a confirm step (catches typos that
/// would silently break wallet unlock). Falls back to a single piped stdin line
/// for scripts/tests. Returns `ExitCode::FAILURE` on a read I/O error and
/// `ExitCode::from(2)` on mismatch or empty input.
///
/// Reads through [`crate::read_password`], so the password and its confirm copy
/// are both wiped on drop. Callers must keep the value inside the wrapper:
/// anything that leaves it, such as `to_string()` or `format!`, produces a
/// plain `String` that nothing wipes.
fn prompt_login_password_for_reseal() -> Result<zeroize::Zeroizing<String>, ExitCode> {
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let mut stderr = std::io::stderr();
    prompt_login_password_with(interactive, crate::read_password, &mut stderr)
}

fn prompt_login_password_with(
    interactive: bool,
    read: impl FnMut(&str) -> Result<zeroize::Zeroizing<String>, String>,
    err: &mut dyn std::io::Write,
) -> Result<zeroize::Zeroizing<String>, ExitCode> {
    match prompt_login_password_checked_with(interactive, read) {
        Ok(pw) => Ok(pw),
        Err(PasswordPromptError::Read(e)) => {
            let _ = writeln!(err, "{e}");
            Err(ExitCode::FAILURE)
        }
        Err(PasswordPromptError::Mismatch) => {
            let _ = writeln!(err, "passwords do not match; aborted (nothing changed).");
            Err(ExitCode::from(2))
        }
        Err(PasswordPromptError::Empty) => {
            let _ = writeln!(err, "empty password; aborted.");
            Err(ExitCode::from(2))
        }
    }
}

/// Convenience wrapper over [`prompt_login_password_for_reseal`] for flows that
/// collapse all prompt aborts to `None`.
pub(crate) fn prompt_login_password() -> Option<zeroize::Zeroizing<String>> {
    prompt_login_password_for_reseal().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupStepOutcome {
    Succeeded,
    Failed,
    Skipped,
    Manual,
}

fn setup_daemon_reach_error(reach: DaemonReach) -> Option<&'static str> {
    match reach {
        DaemonReach::Running => None,
        DaemonReach::Starting => Some(
            "daemon is still starting (loading models); wait a few seconds and retry `irlume setup`.",
        ),
        DaemonReach::AccessDenied => Some(
            "could not establish access to the daemon socket (permission denied); verify socket access or run from an authorized account.",
        ),
        DaemonReach::Down => Some(
            "daemon not reachable; start it first (check `systemctl status irlumed`, or run `sudo systemctl enable --now irlumed`).",
        ),
    }
}

/// Summarize dependency observations by applicability for `irlume setup`
/// (R2-DIAG-BUG-024, R2-OVL-012): missing optional TPM does not block face
/// setup, while missing required runtime/model assets fail preflight.
fn setup_deps_step(rows: &[(&str, DepsRow)]) -> (SetupStepOutcome, String) {
    let mut missing_required: Vec<&str> = Vec::new();
    let mut missing_optional_tpm = false;
    let mut missing_video = false;
    let mut unverified: Vec<&str> = Vec::new();
    for (label, row) in rows {
        match row {
            DepsRow::Present | DepsRow::NotRequired(_) => {}
            DepsRow::Missing(_) if *label == "TPM" => missing_optional_tpm = true,
            DepsRow::Missing(_) if *label == "camera (v4l)" => missing_video = true,
            DepsRow::Missing(_) => missing_required.push(*label),
            DepsRow::Unverified(_) => unverified.push(*label),
        }
    }
    if !missing_required.is_empty() {
        return (
            SetupStepOutcome::Failed,
            format!(
                "missing required dependencies: {}; check `irlume deps`",
                missing_required.join(", ")
            ),
        );
    }
    let mut notes = Vec::new();
    if missing_optional_tpm {
        notes.push(
            "optional TPM absent (template encryption and keyring sealing unavailable)".to_owned(),
        );
    }
    if missing_video {
        notes.push("no /dev/video* nodes visible locally".to_owned());
    }
    if !unverified.is_empty() {
        notes.push(format!(
            "unverified in this shell: {}",
            unverified.join(", ")
        ));
    }
    if notes.is_empty() {
        (
            SetupStepOutcome::Succeeded,
            "all required dependencies present".into(),
        )
    } else {
        (SetupStepOutcome::Manual, notes.join("; "))
    }
}

struct SetupHealthObservation {
    answered: bool,
    tier: Option<String>,
    rgb: String,
    ir: String,
    capture_blocked: bool,
}

fn observe_setup_health() -> SetupHealthObservation {
    match daemon_request(&Request::Health) {
        Ok(Response::Health {
            tier,
            rgb_dev,
            ir_dev,
            capture_blocked,
            ..
        }) => SetupHealthObservation {
            answered: true,
            tier: Some(tier),
            rgb: rgb_dev.unwrap_or_else(|| "none".into()),
            ir: ir_dev.unwrap_or_else(|| "none".into()),
            capture_blocked: capture_blocked == Some(true),
        },
        _ => SetupHealthObservation {
            answered: false,
            tier: None,
            rgb: "unknown".into(),
            ir: "unknown".into(),
            capture_blocked: false,
        },
    }
}

fn setup_camera_step(
    health: &SetupHealthObservation,
    face_disabled: bool,
) -> (SetupStepOutcome, String) {
    if face_disabled {
        return (
            SetupStepOutcome::Skipped,
            "not applicable (face authentication is disabled by auth method policy)".into(),
        );
    }
    if health.capture_blocked {
        return (
            SetupStepOutcome::Failed,
            "capture blocked after a camera stop fault; clear the fault before enrolling".into(),
        );
    }
    if health.tier.as_deref() == Some("none") {
        return (
            SetupStepOutcome::Failed,
            "no usable face camera reported by daemon; check `irlume doctor`".into(),
        );
    }
    if health.tier.as_deref() == Some("convenience") {
        return (
            SetupStepOutcome::Succeeded,
            format!(
                "RGB-only lock tier (rgb={} ir={}; eligible live-session lock screens only)",
                health.rgb, health.ir
            ),
        );
    }
    if health.answered {
        if health.rgb != "none" || health.ir != "none" {
            (
                SetupStepOutcome::Succeeded,
                format!("rgb={} ir={}", health.rgb, health.ir),
            )
        } else {
            (
                SetupStepOutcome::Manual,
                "daemon reported no active camera pair paths right now; verify with `irlume doctor`"
                    .into(),
            )
        }
    } else {
        (
            SetupStepOutcome::Manual,
            "camera readiness unknown (daemon Health unavailable)".into(),
        )
    }
}

/// Evaluate recovery prerequisites for `irlume setup` step 4 (R2-PARITY-011).
fn setup_recovery_step(
    recovery_status: Option<(bool, bool, bool, bool)>,
    enrolled_profiles: Option<usize>,
    user: &str,
) -> (String, SetupStepOutcome, String) {
    let recovery_setup_cmd = setup_scoped_cmd("irlume recovery setup", user);
    let recovery_restore_cmd = setup_scoped_cmd("irlume recovery restore", user);
    let recovery_status_cmd = setup_scoped_cmd("irlume recovery status", user);
    let profiles_list_cmd = setup_scoped_cmd("irlume profiles list", user);
    let enroll_reset_cmd = setup_scoped_cmd("irlume enroll --reset", user);
    match recovery_status {
        Some((encrypted, true, key_present, _tpm_present)) => {
            if encrypted && !key_present {
                (
                    format!(
                        "template key is missing, but a recovery backup is set; run `{recovery_restore_cmd}` to recover it."
                    ),
                    SetupStepOutcome::Manual,
                    format!("run `{recovery_restore_cmd}`"),
                )
            } else {
                (
                    "recovery passphrase is already set.".into(),
                    SetupStepOutcome::Skipped,
                    "already set".into(),
                )
            }
        }
        Some((true, false, false, _tpm_present)) => (
            format!(
                "templates are encrypted, but the template key is missing and no recovery backup is set; re-enroll with `{enroll_reset_cmd}`."
            ),
            SetupStepOutcome::Manual,
            format!("template key missing; re-enroll with `{enroll_reset_cmd}`"),
        ),
        Some((_encrypted, false, _key_present, false)) => (
            "irlume finds no TPM on this host to seal a template key; recovery passphrase setup is unavailable."
                .into(),
            SetupStepOutcome::Skipped,
            "no TPM detected; recovery setup unavailable".into(),
        ),
        Some((false, false, _key_present, true)) if enrolled_profiles == Some(0) => (
            format!(
                "no enrollment stored yet; enroll your face first, then run `{recovery_setup_cmd}`."
            ),
            SetupStepOutcome::Manual,
            format!("enroll first, then run `{recovery_setup_cmd}`"),
        ),
        Some((false, false, _key_present, true)) if enrolled_profiles.is_none() => (
            format!(
                "enrollment status is unknown; check `{profiles_list_cmd}` and `{recovery_status_cmd}` before running `{recovery_setup_cmd}`."
            ),
            SetupStepOutcome::Manual,
            format!("verify enrollment, then check `{recovery_status_cmd}`"),
        ),
        Some(_) => (
            format!(
                "this command does not set the passphrase directly; run `{recovery_setup_cmd}` after enrollment (prompts for a separate recovery passphrase; requires a TPM)."
            ),
            SetupStepOutcome::Manual,
            format!("run `{recovery_setup_cmd}`"),
        ),
        None if enrolled_profiles == Some(0) => (
            format!(
                "no enrollment stored yet; enroll your face first, then run `{recovery_setup_cmd}` (requires a TPM)."
            ),
            SetupStepOutcome::Manual,
            format!("enroll first, then run `{recovery_setup_cmd}`"),
        ),
        None => (
            format!(
                "this command does not set the passphrase directly; run `{recovery_setup_cmd}` after enrollment (prompts for a separate recovery passphrase; requires a TPM)."
            ),
            SetupStepOutcome::Manual,
            format!("run `{recovery_setup_cmd}`"),
        ),
    }
}

/// Format step 5 (fingerprint) from a tri-state observation (R2-PARITY-032).
fn setup_fingerprint_step(
    obs: &FingerprintObservation,
    user: &str,
) -> (String, SetupStepOutcome, String) {
    let fp_add_cmd = setup_scoped_cmd("irlume fingerprint add", user);
    let fp_enable_cmd = setup_scoped_cmd("sudo irlume fingerprint enable", user);
    let fp_status_cmd = setup_scoped_cmd("irlume fingerprint status", user);
    match obs {
        FingerprintObservation::Present { names } if !names.is_empty() => (
            format!(
                "reader '{}' present; manage manually with `{fp_add_cmd}` / `{fp_enable_cmd}`",
                names.join(" + ")
            ),
            SetupStepOutcome::Manual,
            format!("run `{fp_add_cmd}` / `{fp_enable_cmd}`"),
        ),
        FingerprintObservation::Present { .. } => (
            format!(
                "reader present (unnamed); manage manually with `{fp_add_cmd}` / `{fp_enable_cmd}`"
            ),
            SetupStepOutcome::Manual,
            format!("run `{fp_add_cmd}` / `{fp_enable_cmd}`"),
        ),
        FingerprintObservation::Absent => (
            "no fingerprint reader detected; skipping".into(),
            SetupStepOutcome::Skipped,
            "no fingerprint reader detected".into(),
        ),
        FingerprintObservation::Unknown => (
            format!(
                "could not check fingerprint reader (fprintd/D-Bus unavailable or timed out); run `{fp_status_cmd}` to verify"
            ),
            SetupStepOutcome::Manual,
            format!("check with `{fp_status_cmd}`"),
        ),
    }
}

/// Shared step-6 and final-summary PAM login guidance driven by one
/// [`crate::pamwire::ActiveSurfaceDecision`] (R2-DIAG-BUG-005, R2-PARITY-014,
/// R2-DIAG-IMP-003).
fn setup_login_guidance(decision: &crate::pamwire::ActiveSurfaceDecision) -> (Vec<String>, String) {
    use crate::pamwire::{trigger_hint_for_surface, ActiveLoginWiring, SurfaceReadState};

    let mut lines = Vec::new();
    let summary: String;

    if decision.face_disabled_method {
        lines.push(
            "face unlock is currently disabled by policy (`irlume method` is fingerprint/password only); \
             run `irlume login status` to inspect PAM surfaces."
                .into(),
        );
        summary = "face disabled by policy; inspect `irlume login status`".into();
        return (lines, summary);
    }

    if decision.nixos {
        lines.push(
            "on NixOS the system configuration owns PAM: list the services under \
             `services.irlume.pam.services` and rebuild (docs/user/NIXOS.md)."
                .into(),
        );
        summary = "configure `services.irlume.pam.services` and rebuild".into();
    } else if let Some((dm, why)) = &decision.remote_seat_blocked {
        lines.push(format!(
            "active display manager '{dm}' is excluded from face login ({why}); face login cannot be wired for it \
             (password sign-in stays active)."
        ));
        summary = format!("active greeter '{dm}' excluded; inspect `irlume login status`");
    } else if decision.rgb_only_tier {
        let lock_unreadable = decision
            .lock_surface
            .as_ref()
            .is_some_and(|l| l.read_state != SurfaceReadState::Readable);
        let lock_wired = decision.lock_surface.as_ref().is_some_and(|l| {
            l.present
                && l.read_state == SurfaceReadState::Readable
                && matches!(l.mode, Some("face-first" | "on-demand" | "verify"))
        });
        if lock_unreadable {
            lines.push(
                "RGB-only cameras apply to eligible live-session lock screens only, and the lock PAM file \
                 is unreadable; inspect with `sudo irlume login status` before changing PAM."
                    .into(),
            );
            summary = "inspect unreadable lock PAM stack with `sudo irlume login status`".into();
        } else if lock_wired {
            lines.push(
                "RGB-only cameras apply to eligible live-session lock screens only (cold login uses password, \
                 or fingerprint if configured); your lock surface is already wired."
                    .into(),
            );
            summary = "RGB-only lock already wired; verify with `irlume login status`".into();
        } else if decision.apply_permitted {
            lines.push(
                "RGB-only cameras apply to eligible live-session lock screens only (cold login uses password, \
                 or fingerprint if configured). Preview lock wiring with `irlume login enable` (dry-run), \
                 then apply with `sudo irlume login enable --apply`."
                    .into(),
            );
            summary = "run `irlume login enable` then `sudo irlume login enable --apply` for eligible lock screen".into();
        } else {
            lines.push(
                "RGB-only cameras apply to eligible live-session lock screens only (cold login uses password, \
                 or fingerprint if configured); inspect `irlume login status` before changing PAM."
                    .into(),
            );
            summary = "inspect `irlume login status`".into();
        }
    } else {
        match &decision.active_greeter {
            ActiveLoginWiring::UnrecognizedManager { dm } => {
                lines.push(format!(
                    "active display manager '{dm}' has no PAM wiring recipe; face login cannot be wired for it."
                ));
                summary = format!(
                    "active display manager '{dm}' unsupported; inspect `irlume login status`"
                );
            }
            ActiveLoginWiring::Unreadable {
                service,
                read_state,
            } => {
                let kind = match read_state {
                    SurfaceReadState::NonUtf8 => "non-UTF-8",
                    _ => "unreadable",
                };
                lines.push(format!(
                    "active greeter PAM file '{service}' is {kind}; inspect permissions and encoding with \
                     `sudo irlume login status` before changing PAM."
                ));
                summary = "inspect unreadable PAM stack with `sudo irlume login status`".into();
            }
            ActiveLoginWiring::NoActiveManager {
                any_greeter_face_wired: None,
                ..
            } => {
                lines.push(
                    "at least one greeter PAM file is unreadable; inspect with `sudo irlume login status` \
                     before changing PAM."
                        .into(),
                );
                summary = "inspect unreadable PAM stack with `sudo irlume login status`".into();
            }
            ActiveLoginWiring::Wired { service, mode } => {
                lines.push(format!(
                    "active greeter '{service}' is already wired ({mode})."
                ));
                summary = "already wired; verify with `irlume login status`".into();
            }
            ActiveLoginWiring::NotWired { .. } | ActiveLoginWiring::NoActiveManager { .. } => {
                lines.push(
                    "preview the changes with `irlume login enable` (dry-run), then apply with \
                     `sudo irlume login enable --apply` to wire greeters and lock screen."
                        .into(),
                );
                summary =
                    "run `irlume login enable` then `sudo irlume login enable --apply`".into();
            }
        }
    }

    if decision.rgb_only_tier {
        if let Some(lock) = &decision.lock_surface {
            if lock.present && lock.read_state == SurfaceReadState::Readable {
                lines.push(format!(
                    "lock surface '{}': {}.",
                    lock.id,
                    trigger_hint_for_surface(&lock.id, "lock-screen", lock.mode)
                ));
            }
        }
        lines.push(
            "cold login uses your password (or a configured fingerprint reader); RGB-only face unlock \
             does not unlock cold login or login keyrings."
                .into(),
        );
    } else if decision.remote_seat_blocked.is_none()
        && !matches!(
            decision.active_greeter,
            ActiveLoginWiring::UnrecognizedManager { .. } | ActiveLoginWiring::Unreadable { .. }
        )
    {
        if decision.active_is_cosmic {
            match &decision.active_greeter {
                ActiveLoginWiring::Wired {
                    mode: "face-first", ..
                } => lines.push(
                    "COSMIC (`cosmic-greeter`) is in face-first mode (scans automatically at the \
                     prompt without extra input; typing your password falls back to password sign-in)."
                        .into(),
                ),
                _ => lines.push(
                    "on COSMIC (`cosmic-greeter`), type `yes` at the password prompt to start face \
                     authentication (empty Enter does not trigger face there; typing your password \
                     uses password sign-in)."
                        .into(),
                ),
            }
        } else {
            match &decision.active_greeter {
                ActiveLoginWiring::Wired {
                    mode: "face-first", ..
                } => lines.push(
                    "your active login surface is in face-first mode (scans automatically at the \
                     prompt without extra input; typing your password falls back to password sign-in)."
                        .into(),
                ),
                ActiveLoginWiring::Wired { .. } | ActiveLoginWiring::NotWired { .. } => {
                    lines.push(
                        "on standard on-demand greeters/lock screens, leave the password empty and press \
                         Enter to use your face (typing a password never starts the camera)."
                            .into(),
                    );
                }
                ActiveLoginWiring::NoActiveManager { .. } => {
                    lines.push(
                        "login triggers depend on your desktop and PAM mode (standard on-demand greeters \
                         use empty Enter; COSMIC expects `yes`; face-first scans immediately; typing a \
                         password uses password sign-in)."
                            .into(),
                    );
                }
                ActiveLoginWiring::UnrecognizedManager { .. }
                | ActiveLoginWiring::Unreadable { .. } => {}
            }
        }
    }

    lines.push("run `irlume login status` to confirm the active trigger mode per surface.".into());
    (lines, summary)
}

enum SetupKeyringPreflight {
    Ready {
        kind: Option<irlume_common::KeyringSecretKind>,
        wallet_salt: Option<irlume_common::WalletSalt>,
    },
    DeferNonGnomeSession(String),
    DeferForWiring(String),
    Failed(String),
}

fn classify_setup_token_refusal(why: String) -> SetupKeyringPreflight {
    if why.contains(crate::gkr_session::NOT_A_GNOME_SESSION) {
        SetupKeyringPreflight::DeferNonGnomeSession(why)
    } else {
        SetupKeyringPreflight::DeferForWiring(why)
    }
}

/// Evaluate keyring arming prerequisites BEFORE asking yes/no or collecting a
/// login password (R2-PARITY-033).
fn evaluate_setup_keyring_preflight(
    user: &str,
    seal: crate::nixos::SealKind,
) -> SetupKeyringPreflight {
    let (kind, wallet_salt) = match seal.request_fields(user) {
        Ok(fields) => fields,
        Err(e) => return SetupKeyringPreflight::Failed(e.to_string()),
    };
    let kind = match kind {
        Some(kind) => Some(kind),
        None => match crate::secrets::arm_kind_hint(user, wallet_salt.as_ref()) {
            Ok(hint) => hint,
            Err(e) => return SetupKeyringPreflight::Failed(e),
        },
    };
    if kind.is_none() {
        if let Some(why) = crate::gkr_session::token_arm_refusal(user, wallet_salt.as_ref()) {
            return classify_setup_token_refusal(why);
        }
    }
    SetupKeyringPreflight::Ready { kind, wallet_salt }
}

fn finish_setup_summary(
    steps: &[(&'static str, SetupStepOutcome, String)],
    user: &str,
) -> ExitCode {
    println!("\nSetup summary:");
    let mut failed_count = 0usize;
    for (name, outcome, note) in steps {
        let tag = match outcome {
            SetupStepOutcome::Succeeded => "ok",
            SetupStepOutcome::Failed => {
                failed_count += 1;
                "failed"
            }
            SetupStepOutcome::Skipped => "skipped",
            SetupStepOutcome::Manual => "manual",
        };
        println!("  [{tag}] {name}: {note}");
    }

    let status_cmd = setup_scoped_cmd("irlume status", user);
    if failed_count > 0 {
        eprintln!(
            "\n=== setup incomplete: {failed_count} step(s) failed. Follow the recovery notes above and check `{status_cmd}`. ==="
        );
        return ExitCode::FAILURE;
    }

    println!(
        "\n=== setup complete (manual follow-up steps listed above). Check `{status_cmd}` and `irlume login status` any time. Troubleshoot with `irlume logs`. ==="
    );
    ExitCode::SUCCESS
}

/// Normalize duplicated daemon camera error prefixes such as
/// `hardware: hardware: : no camera found` (R2-VM-BACK-002).
fn format_enroll_error(err: &str) -> String {
    let mut s = err.trim();
    if let Some(rest) = s.strip_prefix("hardware: hardware:") {
        s = rest.trim_start();
        if let Some(after_colon) = s.strip_prefix(':') {
            return format!("hardware: {}", after_colon.trim());
        }
        return format!("hardware: {s}");
    }
    if let Some(rest) = s.strip_prefix("hardware: :") {
        return format!("hardware: {}", rest.trim());
    }
    s.to_owned()
}

/// Format a per-user CLI follow-up command inside `irlume setup` with a
/// shell-single-quoted `--user` argument so copy-pasted recovery and manual
/// steps target the same account that `setup` is configuring.
fn setup_scoped_cmd(command: &str, user: &str) -> String {
    format!("{command} --user {}", crate::shell_single_quote(user))
}

/// `irlume setup`: guided onboarding that ties the existing pieces together:
/// preflight, face enrollment, keyring unlock, and manual follow-up steps for
/// recovery, fingerprint, and PAM login wiring. Interactive prompts default on
/// empty input; with piped stdin each prompt takes its documented default so
/// scripted onboarding completes without stalling. Returns non-zero if
/// preflight cannot reach a ready daemon or if any requested action fails.
pub fn setup(args: &[String]) -> ExitCode {
    let user = user_arg(args);
    println!("=== irlume setup for '{user}' ===\n");

    let mut steps: Vec<(&'static str, SetupStepOutcome, String)> = Vec::new();

    // 1. Preflight.
    println!("[1/6] Preflight");
    let reach = daemon_reach();
    if let Some(err) = setup_daemon_reach_error(reach) {
        eprintln!("  {err}");
        steps.push((
            "Daemon connection",
            SetupStepOutcome::Failed,
            err.to_owned(),
        ));
        steps.push((
            "Remaining setup steps",
            SetupStepOutcome::Skipped,
            "not run because the daemon is not ready".into(),
        ));
        return finish_setup_summary(&steps, &user);
    }
    println!("  daemon running {OK}");
    steps.push((
        "Daemon connection",
        SetupStepOutcome::Succeeded,
        "daemon running".into(),
    ));

    let health = observe_setup_health();
    let rows = deps_rows(health.answered);
    let (deps_text, _deps_code) = deps_report(&rows);
    print!("{deps_text}");
    let (deps_outcome, deps_note) = setup_deps_step(&rows);
    steps.push(("Dependencies", deps_outcome, deps_note));

    let method = irlume_core::policy::method();
    println!("  cameras: rgb={} ir={}", health.rgb, health.ir);
    if method.face_disabled() {
        println!(
            "  face camera readiness skipped (face authentication is disabled by auth method policy)"
        );
    } else if health.capture_blocked {
        println!("  {WARN} {}", crate::CAPTURE_BLOCKED_PRECAUTION);
    } else if health.tier.as_deref() == Some("none") {
        println!("  {WARN} daemon reports no usable face camera right now (tier=none)");
    } else if health.tier.as_deref() == Some("convenience") {
        println!(
            "  sensor tier: RGB-only (eligible live-session lock screens only; cold login uses password or fingerprint)"
        );
    }
    let (cam_outcome, cam_note) = setup_camera_step(&health, method.face_disabled());
    steps.push(("Camera readiness", cam_outcome, cam_note));

    let rgb_only_tier = health.tier.as_deref() == Some("convenience");
    let no_usable_camera = health.tier.as_deref() == Some("none");
    let fp_obs = observe_fingerprint_until(std::time::Instant::now() + FINGERPRINT_OBSERVE_TIMEOUT);

    // 2. Enroll (reset if already enrolled and the user wants a clean start).
    println!("\n[2/6] Face enrollment");
    enum EnrollmentCheck {
        Enrolled(usize),
        NotEnrolled,
        Unknown(String),
    }
    let enrollment_check = match daemon_request(&Request::ListProfiles {
        user: user.clone(),
        structured_errors: false,
        handles: false,
        report_backend_generation: false,
    }) {
        Ok(Response::Enrollment { ref profiles, .. }) if !profiles.is_empty() => {
            EnrollmentCheck::Enrolled(profiles.len())
        }
        Ok(Response::Enrollment { .. }) => EnrollmentCheck::NotEnrolled,
        Ok(Response::Error(e)) => EnrollmentCheck::Unknown(e),
        Ok(other) => EnrollmentCheck::Unknown(format!("unexpected response: {other:?}")),
        Err(e) => EnrollmentCheck::Unknown(e),
    };
    let mut enrolled_profiles_after_step2 = match &enrollment_check {
        EnrollmentCheck::Enrolled(n) => Some(*n),
        EnrollmentCheck::NotEnrolled => Some(0),
        EnrollmentCheck::Unknown(_) => None,
    };
    let enroll_cmd = setup_scoped_cmd("irlume enroll", &user);
    let enroll_reset_cmd = setup_scoped_cmd("irlume enroll --reset", &user);
    let profiles_cmd = setup_scoped_cmd("irlume profiles list", &user);

    if health.capture_blocked {
        println!("  camera capture is blocked after a stop fault; skipping enrollment proposals.");
        steps.push((
            "Face enrollment",
            SetupStepOutcome::Skipped,
            "capture blocked after a camera stop fault; resolve before enrolling".into(),
        ));
    } else if method.face_disabled() {
        println!(
            "  face authentication is disabled by auth method policy; skipping face enrollment."
        );
        steps.push((
            "Face enrollment",
            SetupStepOutcome::Skipped,
            "face disabled by auth method policy".into(),
        ));
    } else if no_usable_camera {
        match enrollment_check {
            EnrollmentCheck::Enrolled(_) => {
                println!("  already enrolled, and no usable camera is ready right now; keeping existing profiles.");
                steps.push((
                    "Face enrollment",
                    SetupStepOutcome::Skipped,
                    "already enrolled (no usable camera ready for re-enrollment)".into(),
                ));
            }
            EnrollmentCheck::NotEnrolled => {
                println!(
                    "  no usable camera is ready right now; skipping face capture. Connect a camera and run `{enroll_cmd}`."
                );
                steps.push((
                    "Face enrollment",
                    SetupStepOutcome::Skipped,
                    format!(
                        "no usable camera ready; run `{enroll_cmd}` once a camera is available"
                    ),
                ));
            }
            EnrollmentCheck::Unknown(reason) => {
                eprintln!("  could not check enrollment status: {reason}");
                println!(
                    "  enrollment status is unknown; skipping automatic enrollment. \
                     Check `{profiles_cmd}` and run `{enroll_cmd}` if needed."
                );
                steps.push((
                    "Face enrollment",
                    SetupStepOutcome::Failed,
                    format!("could not check enrollment status (unknown); run `{profiles_cmd}`"),
                ));
            }
        }
    } else {
        match enrollment_check {
            EnrollmentCheck::Enrolled(_) => {
                println!("  already enrolled.");
                if yes_no(
                    "  Re-enroll from scratch (wipes existing profiles)?",
                    /* default_yes: */ false,
                ) {
                    if run_enroll(&user, true) {
                        enrolled_profiles_after_step2 = Some(1);
                        steps.push((
                            "Face enrollment",
                            SetupStepOutcome::Succeeded,
                            "re-enrolled".into(),
                        ));
                    } else {
                        steps.push((
                            "Face enrollment",
                            SetupStepOutcome::Failed,
                            format!("re-enrollment failed; retry with `{enroll_reset_cmd}`"),
                        ));
                    }
                } else {
                    steps.push((
                        "Face enrollment",
                        SetupStepOutcome::Skipped,
                        "already enrolled (kept existing profiles)".into(),
                    ));
                }
            }
            EnrollmentCheck::NotEnrolled => {
                if yes_no("  Enroll your face now?", /* default_yes: */ true) {
                    if run_enroll(&user, false) {
                        enrolled_profiles_after_step2 = Some(1);
                        steps.push((
                            "Face enrollment",
                            SetupStepOutcome::Succeeded,
                            "enrolled".into(),
                        ));
                    } else {
                        steps.push((
                            "Face enrollment",
                            SetupStepOutcome::Failed,
                            format!("enrollment failed; retry with `{enroll_cmd}`"),
                        ));
                    }
                } else {
                    steps.push((
                        "Face enrollment",
                        SetupStepOutcome::Skipped,
                        "declined".into(),
                    ));
                }
            }
            EnrollmentCheck::Unknown(reason) => {
                eprintln!("  could not check enrollment status: {reason}");
                println!(
                    "  enrollment status is unknown; skipping automatic enrollment. \
                     Check `{profiles_cmd}` and run `{enroll_cmd}` if needed."
                );
                steps.push((
                    "Face enrollment",
                    SetupStepOutcome::Failed,
                    format!("could not check enrollment status (unknown); run `{profiles_cmd}`"),
                ));
            }
        }
    }

    // 3. Keyring unlock.
    // Anti-spoof coverage is shipped and default-on since ADR-0013 (ViT RGB
    // PAD + FLIR IR PAD in models-v1), so no opt-in model step exists.
    let keyring_arm_cmd = setup_scoped_cmd("irlume keyring arm", &user);
    let keyring_status_cmd = setup_scoped_cmd("irlume keyring status", &user);
    if rgb_only_tier && !method.face_disabled() {
        println!("\n[3/6] Keyring unlock (not used for RGB-only live-session lock)");
        println!(
            "  RGB-only cameras are limited to eligible live-session lock screens, where your wallet \
             is already open. Cold login still uses your password (or a fingerprint reader if configured)."
        );
        if matches!(fp_obs, FingerprintObservation::Present { .. }) {
            println!(
                "  a fingerprint reader is present: if you configure fingerprint login later, run `{keyring_arm_cmd}`."
            );
        }
        steps.push((
            "Keyring unlock",
            SetupStepOutcome::Skipped,
            "not needed for RGB-only live-session lock (cold login uses password or fingerprint)"
                .into(),
        ));
    } else {
        println!(
            "\n[3/6] Keyring unlock ({})",
            if method.face_disabled() {
                "fingerprint login opens your wallet"
            } else {
                "face login opens your wallet"
            }
        );
        // On NixOS an account that has or would get a kind other than the login
        // password skips this step before anything is asked. For GNOME keyring
        // tokens, check the wired-login delivery prerequisite BEFORE prompting
        // for any password (R2-PARITY-033).
        match crate::nixos::seal_kind(&user) {
            Ok(seal) => match evaluate_setup_keyring_preflight(&user, seal) {
                SetupKeyringPreflight::DeferNonGnomeSession(why) => {
                    println!(
                        "  GNOME keyring token arming must run inside an active GNOME session."
                    );
                    println!("  {why}. Nothing was changed.");
                    steps.push((
                        "Keyring unlock",
                        SetupStepOutcome::Manual,
                        format!("run `{keyring_arm_cmd}` from a GNOME session"),
                    ));
                }
                SetupKeyringPreflight::DeferForWiring(why) => {
                    println!(
                        "  GNOME keyring token arming requires a wired login stack first so PAM can deliver the token."
                    );
                    println!("  {why}. Nothing was changed.");
                    println!(
                        "  complete login wiring in step [6/6] (verify with `irlume login status`), then run `{keyring_arm_cmd}`."
                    );
                    steps.push((
                        "Keyring unlock",
                        SetupStepOutcome::Manual,
                        format!("wire login screen first, then run `{keyring_arm_cmd}`"),
                    ));
                }
                SetupKeyringPreflight::Failed(e) => {
                    eprintln!("  arm failed: {e}");
                    steps.push((
                        "Keyring unlock",
                        SetupStepOutcome::Failed,
                        format!("arm failed; retry with `{keyring_arm_cmd}`"),
                    ));
                }
                SetupKeyringPreflight::Ready { kind, wallet_salt } => {
                    let wants_arm = yes_no(
                        "  Arm keyring unlock now (you'll enter your login password; a GNOME keyring \
                         token arm cannot be undone in this release)?",
                        /* default_yes: */ true,
                    );
                    if !wants_arm {
                        steps.push((
                            "Keyring unlock",
                            SetupStepOutcome::Skipped,
                            "declined".into(),
                        ));
                    } else if let Some(pw) = prompt_login_password() {
                        let reply = daemon_request(&Request::SealPassword {
                            kind,
                            user: user.clone(),
                            // `pw` has to outlive this request for the token branch
                            // below, so the bytes are copied rather than moved. The
                            // old `.clone()` here left a whole second password on
                            // the heap unwiped.
                            password: irlume_common::SecretBytes::new(pw.as_bytes().to_vec()),
                            wallet_salt,
                            wallet_salt_checked: true,
                        });
                        match reply {
                            Ok(Response::PasswordSealed) => {
                                println!("  armed {OK}");
                                crate::print_seal_storage_note(&user);
                                steps.push((
                                    "Keyring unlock",
                                    SetupStepOutcome::Succeeded,
                                    "armed".into(),
                                ));
                            }
                            // GNOME token arm: the wizard runs in the user's session, so
                            // it can finish the re-key exactly like `keyring arm`.
                            Ok(Response::TokenSealed { token, minted }) => {
                                match crate::finish_token_arm(
                                    &user,
                                    pw.as_bytes(),
                                    token.expose(),
                                    minted,
                                ) {
                                    Ok(()) => {
                                        println!("  armed with a keyring token {OK}");
                                        crate::print_token_upgrade_notice(&user);
                                        crate::print_seal_storage_note(&user);
                                        steps.push((
                                            "Keyring unlock",
                                            SetupStepOutcome::Succeeded,
                                            "armed with a keyring token".into(),
                                        ));
                                    }
                                    Err(e) => {
                                        eprintln!("  arm failed: {e}");
                                        steps.push((
                                            "Keyring unlock",
                                            SetupStepOutcome::Failed,
                                            format!(
                                                "token arm failed; inspect `{keyring_status_cmd}`"
                                            ),
                                        ));
                                    }
                                }
                            }
                            // The daemon's refusals say what to do next, so show the
                            // text, not the reply's debug form.
                            Ok(Response::Error(e)) | Err(e) => {
                                eprintln!("  arm failed: {e}");
                                steps.push((
                                    "Keyring unlock",
                                    SetupStepOutcome::Failed,
                                    format!("arm failed; retry with `{keyring_arm_cmd}`"),
                                ));
                            }
                            Ok(other) => {
                                eprintln!("  arm failed: unexpected response: {other:?}");
                                steps.push((
                                    "Keyring unlock",
                                    SetupStepOutcome::Failed,
                                    format!("arm failed; retry with `{keyring_arm_cmd}`"),
                                ));
                            }
                        }
                    } else {
                        steps.push((
                            "Keyring unlock",
                            SetupStepOutcome::Failed,
                            format!(
                                "aborted (password entry failed or empty); retry with `{keyring_arm_cmd}`"
                            ),
                        ));
                    }
                }
            },
            Err(refusal) => {
                eprintln!("  {refusal}");
                if refusal.contains("on NixOS irlume seals only the login password") {
                    steps.push((
                        "Keyring unlock",
                        SetupStepOutcome::Skipped,
                        "not applicable on NixOS for this wallet kind (see docs/user/NIXOS.md)"
                            .into(),
                    ));
                } else {
                    steps.push((
                        "Keyring unlock",
                        SetupStepOutcome::Failed,
                        format!(
                            "could not prepare keyring unlock; inspect the error above and retry with \
                             `{keyring_arm_cmd}`"
                        ),
                    ));
                }
            }
        }
    }

    // 4. Recovery passphrase (manual follow-up, gated by observed prerequisites).
    println!(
        "\n[4/6] Recovery passphrase (manual step; encrypts templates as a TPM/firmware backstop)"
    );
    let recovery_status = match daemon_request(&Request::RecoveryStatus { user: user.clone() }) {
        Ok(Response::RecoveryStatus {
            encrypted,
            recovery_set,
            key_present,
            tpm_present,
        }) => Some((encrypted, recovery_set, key_present, tpm_present)),
        _ => None,
    };
    let (rec_msg, rec_outcome, rec_note) =
        setup_recovery_step(recovery_status, enrolled_profiles_after_step2, &user);
    println!("  {rec_msg}");
    steps.push(("Recovery passphrase", rec_outcome, rec_note));

    // 5. Fingerprint (optional manual companion factor, tri-state).
    println!("\n[5/6] Fingerprint (optional companion factor; manual step)");
    let (fp_msg, fp_outcome, fp_note) = setup_fingerprint_step(&fp_obs, &user);
    println!("  {fp_msg}");
    steps.push(("Fingerprint", fp_outcome, fp_note));

    // 6. Login wiring (manual follow-up, shared active-surface decision).
    println!("\n[6/6] PAM login wiring (manual step)");
    let nixos = crate::nixos::host_is_nixos();
    let manager = crate::pamwire::login_manager_fact();
    let raw_surfaces = crate::pamwire::surface_facts();
    let remote_blocked = crate::pamwire::active_dm_face_blocked();
    let decision = crate::pamwire::active_surface_decision(
        nixos,
        &manager,
        &raw_surfaces,
        remote_blocked,
        rgb_only_tier,
        method.face_disabled(),
    );
    let (login_lines, login_summary) = setup_login_guidance(&decision);
    for line in login_lines {
        println!("  {line}");
    }
    steps.push(("PAM login wiring", SetupStepOutcome::Manual, login_summary));

    finish_setup_summary(&steps, &user)
}

/// Enroll via the daemon (capture happens daemon-side; no camera contention).
fn run_enroll(user: &str, reset: bool) -> bool {
    eprintln!("  capturing: stay in frame, look at the camera…");
    // Same notice as `irlume enroll`: the daemon's one-time capture-mode
    // probe (#340) can hold this step for up to a minute before the scans.
    eprintln!(
        "  (a camera pair with no measured capture mode is measured first: one time, \
         up to a minute, the IR emitter fires)"
    );
    match daemon_request(&Request::Enroll {
        user: user.into(),
        profile: None,
        scans: None,
        reset,
    }) {
        Ok(Response::Enrolled {
            profile,
            created,
            total,
            ambient_lit,
            ..
        }) => {
            if let Some(n) = ambient_lit.filter(|&n| n > 0) {
                println!(
                    "  {n} scan(s) were lit mainly by the room, not provably by the IR \
                     emitter; dark-room login is unverified. Check it with the lights \
                     off: irlume identify"
                );
            }
            if created {
                println!("  enrolled '{profile}' with {total} scans {OK}");
            } else {
                println!(
                    "  this face is already enrolled as '{profile}'; added scans to it \
                     ({total} total) {OK}"
                );
            }
            true
        }
        Ok(Response::Error(e)) | Err(e) => {
            eprintln!("  enroll failed: {}", format_enroll_error(&e));
            false
        }
        Ok(other) => {
            eprintln!("  enroll failed: unexpected response: {other:?}");
            false
        }
    }
}

/// Minimal y/N prompt (default applied on empty input or a non-tty).
/// What `setup` should do about the third-party PAD cue on this machine.
///
fn yes_no(q: &str, default_yes: bool) -> bool {
    use std::io::{IsTerminal, Write};
    // No terminal takes the documented default. That is deliberate and covered
    // by `setup_walks_every_step_noninteractively`: `setup` is the SCRIPTED
    // onboarding path, so a piped run is expected to complete rather than stall
    // on a prompt nobody can answer. Commands where the default would be
    // destructive refuse instead: `models enable` refuses outright.
    if !std::io::stdin().is_terminal() {
        return default_yes;
    }
    print!("{q} [{}] ", if default_yes { "Y/n" } else { "y/N" });
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    use std::io::BufRead;
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return default_yes;
    }
    match line.trim().to_ascii_lowercase().as_str() {
        "" => default_yes,
        "y" | "yes" => true,
        _ => false,
    }
}

/// `irlume help` / no args: top-level command listing.
pub fn help() -> ExitCode {
    println!("{}", include_str!("cli-help.txt"));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod reach_tests {
    use super::{classify_reach, DaemonReach};
    use irlume_common::Response;

    /// The four Ping outcomes, each to its own state. The two that were
    /// collapsed before: `Ok("starting")` (the accept loop answers while
    /// models load) read as Down and earned a restart that reopened the
    /// window, and EACCES read as "not reachable" about a daemon that was
    /// running fine.
    #[test]
    fn ping_outcomes_classify_to_four_distinct_states() {
        assert_eq!(classify_reach(Ok(Response::Pong)), DaemonReach::Running);
        assert_eq!(
            classify_reach(Ok(Response::Ok("starting".into()))),
            DaemonReach::Starting
        );
        assert_eq!(
            classify_reach(Err(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied
            ))),
            DaemonReach::AccessDenied
        );
        assert_eq!(
            classify_reach(Err(std::io::Error::from(std::io::ErrorKind::TimedOut))),
            DaemonReach::Down
        );
        // A reply that is neither Pong nor Ok is an unusable answer, not a
        // starting daemon.
        assert_eq!(
            classify_reach(Ok(Response::Error("x".into()))),
            DaemonReach::Down
        );
    }
}

#[cfg(test)]
mod tpm_line_tests {
    use super::{
        daemon_status_line, deps_asset_rows, deps_report, deps_tpm_row, deps_video_row,
        diag_tpm_text, list_video_nodes_in, DaemonReach, DepsRow, VideoNodePresence, NO, OK, WARN,
    };
    use crate::tpm_presence::TpmPresence;

    const REFUSED: &str = "irlumed: not authorized to query 'synthetic-account'";

    /// #1460: `irlume diag`'s TPM line takes irlumed's answer when there is
    /// no device node here, claims no particular way irlumed reaches its
    /// TPM, and an unanswered question reads unknown, not none.
    #[test]
    fn diag_names_what_irlumed_answered_about_its_tpm() {
        assert_eq!(
            diag_tpm_text(&TpmPresence::DeviceNode("/dev/tpmrm0")),
            format!("/dev/tpmrm0 {OK}")
        );
        assert_eq!(
            diag_tpm_text(&TpmPresence::ReadByDaemon),
            format!(
                "read by irlumed, with no device node here (irlumed reaches it another way, \
                 an IRLUME_TCTI transport for example) {OK}"
            )
        );
        assert_eq!(
            diag_tpm_text(&TpmPresence::Unreadable("synthetic".into())),
            format!("no device node here, and irlumed could not read its TPM (synthetic) {NO}")
        );
        assert_eq!(
            diag_tpm_text(&TpmPresence::Absent),
            format!("none {NO} (no device node, and irlumed has no TPM configured)")
        );
        assert_eq!(
            diag_tpm_text(&TpmPresence::ConfiguredUnverified),
            format!(
                "irlumed has a TPM configured (an IRLUME_TCTI transport, for example), with no \
                 device node here; not verified here {WARN} (run `sudo irlume diag`)"
            )
        );
        for reason in ["irlumed is not running", REFUSED] {
            let unknown = diag_tpm_text(&TpmPresence::Unanswered(reason.into()));
            assert_eq!(
                unknown,
                format!("unknown: no device node here, and irlumed gave no TPM answer ({reason})")
            );
            assert!(!unknown.contains(NO) && !unknown.starts_with("none"));
        }
        for presence in [TpmPresence::ReadByDaemon, TpmPresence::ConfiguredUnverified] {
            let text = diag_tpm_text(&presence);
            assert!(!text.contains("IRLUME_TCTI is set"), "{text}");
            assert!(text.contains("for example"), "{text}");
        }
    }

    /// #1460: `irlume deps`' TPM row is irlumed's TPM. A configured,
    /// unverified TPM is not missing; no TPM answer from irlumed keeps the
    /// local probe's verdict (missing, as before) and says so.
    #[test]
    fn deps_tpm_row_is_irlumeds_tpm_and_names_its_fallback() {
        assert_eq!(
            deps_tpm_row(&TpmPresence::DeviceNode("/dev/tpm0")),
            DepsRow::Present
        );
        assert_eq!(deps_tpm_row(&TpmPresence::ReadByDaemon), DepsRow::Present);
        assert_eq!(
            deps_tpm_row(&TpmPresence::Unreadable("synthetic".into())),
            DepsRow::Missing(
                "irlumed could not read its TPM (synthetic); sealing unavailable".into()
            )
        );
        assert_eq!(
            deps_tpm_row(&TpmPresence::Absent),
            DepsRow::Missing(
                "no /dev/tpmrm0, and irlumed has no TPM configured (sealing unavailable)".into()
            )
        );
        assert_eq!(
            deps_tpm_row(&TpmPresence::ConfiguredUnverified),
            DepsRow::Unverified(
                "irlumed has a TPM configured (an IRLUME_TCTI transport, for example), with no \
                 device node here; not verified here (root can)"
                    .into()
            )
        );
        assert_eq!(
            deps_tpm_row(&TpmPresence::Unanswered(REFUSED.into())),
            DepsRow::Missing(format!(
                "no /dev/tpmrm0 on this host, and irlumed gave no TPM answer ({REFUSED}); a TPM \
                 irlumed reaches another way (an IRLUME_TCTI transport, for example) is not \
                 ruled out"
            ))
        );
    }

    /// #1460: the rows, summary and exit code `deps` prints together. An
    /// unverified TPM with every other row present exits 0 without "all
    /// present"; any missing row exits 1, the TPM's included; all present
    /// exits 0. The black-box tests cannot show this: bubblewrap's `/dev`
    /// has no camera node, so `deps` fails there on that row.
    #[test]
    fn deps_report_composes_rows_summary_and_exit() {
        let present = |tpm: DepsRow| {
            vec![
                ("onnxruntime", DepsRow::Present),
                ("TPM", tpm),
                ("camera (v4l)", DepsRow::Present),
            ]
        };
        assert_eq!(
            deps_report(&present(DepsRow::Present)),
            (
                format!(
                    "  onnxruntime   : {OK}\n  TPM           : {OK}\n  camera (v4l)  : {OK}\n\
                     deps: all present {OK}\n"
                ),
                0
            )
        );
        assert_eq!(
            deps_report(&present(DepsRow::Unverified("note".into()))),
            (
                format!(
                    "  onnxruntime   : {OK}\n  TPM           : {WARN} note\n  camera (v4l)  : {OK}\n\
                     deps: none missing; irlumed's TPM not verified here {WARN}\n"
                ),
                0
            )
        );
        assert_eq!(
            deps_report(&present(DepsRow::Missing("hint".into()))),
            (
                format!(
                    "  onnxruntime   : {OK}\n  TPM           : {NO} hint\n  camera (v4l)  : {OK}\n\
                     deps: missing dependencies {WARN}\n"
                ),
                1
            )
        );
        // An unverified TPM does not hide another missing row.
        let (text, code) = deps_report(&[
            ("TPM", DepsRow::Unverified("note".into())),
            (
                "camera (v4l)",
                DepsRow::Missing("no /dev/video* nodes".into()),
            ),
        ]);
        assert_eq!(code, 1);
        assert!(
            text.ends_with(&format!("deps: missing dependencies {WARN}\n")),
            "{text}"
        );
    }

    #[test]
    fn deps_asset_rows_distinguish_active_litert_hybrid_and_unconfirmed_health() {
        use irlume_common::backend::Backend;
        let absent_models = [
            ("glintr100.onnx", false),
            ("face_detection_yunet_2023mar.onnx", false),
        ];
        let present_models = [
            ("glintr100.onnx", true),
            ("face_detection_yunet_2023mar.onnx", true),
        ];

        // Confirmed active LiteRT with absent local ONNX assets: never fakes Present
        // and never fails deps because Hybrid fallback files are unused.
        let litert_rows = deps_asset_rows(Some(Backend::LiteRt), true, false, absent_models);
        assert_eq!(litert_rows[0], ("litert backend", DepsRow::Present));
        for (_, row) in &litert_rows[1..] {
            assert!(
                matches!(row, DepsRow::NotRequired(note) if note.contains("LiteRT")),
                "{row:?}"
            );
        }
        let (text, code) = deps_report(&litert_rows);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("all required dependencies present"), "{text}");

        // Confirmed active LiteRT with locally installed Hybrid fallback files: marks them Present.
        let litert_with_fallback =
            deps_asset_rows(Some(Backend::LiteRt), true, true, present_models);
        assert!(litert_with_fallback
            .iter()
            .all(|(_, row)| *row == DepsRow::Present));

        // Confirmed active Hybrid: healthy daemon confirms ONNX assets even without shell env;
        // if Health was not verified (e.g. EACCES on /run/irlume.sock while backend-status
        // confirmed Ready(Hybrid)), report Unverified rather than falsely claiming Missing.
        let hybrid_rows = deps_asset_rows(Some(Backend::Hybrid), true, false, absent_models);
        assert_eq!(hybrid_rows.len(), 3);
        assert!(hybrid_rows.iter().all(|(_, row)| *row == DepsRow::Present));

        let hybrid_unverified_rows =
            deps_asset_rows(Some(Backend::Hybrid), false, false, absent_models);
        assert_eq!(hybrid_unverified_rows.len(), 3);
        for (_, row) in &hybrid_unverified_rows {
            assert!(
                matches!(row, DepsRow::Unverified(note) if note.contains("Hybrid backend is confirmed active")),
                "{row:?}"
            );
        }

        // Unconfirmed active backend (older daemon or changed selection) answering Health:
        // never infers ONNX files as Present from generic Health alone.
        let unconfirmed_rows = deps_asset_rows(None, true, false, absent_models);
        for (_, row) in &unconfirmed_rows {
            assert!(
                matches!(row, DepsRow::Unverified(note) if note.contains("active backend is unconfirmed")),
                "{row:?}"
            );
        }
        let (text, code) = deps_report(&unconfirmed_rows);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("some dependencies could not be verified here"),
            "{text}"
        );

        // Daemon down + absent files: fails with Missing.
        let down_rows = deps_asset_rows(None, false, false, absent_models);
        assert!(down_rows
            .iter()
            .all(|(_, row)| matches!(row, DepsRow::Missing(_))));
        let (_, code) = deps_report(&down_rows);
        assert_eq!(code, 1);
    }

    #[test]
    fn list_video_nodes_in_enumerates_high_numbers_ignores_nonnumeric_and_reports_errors() {
        let base =
            std::env::temp_dir().join(format!("irlume-deps-video-nodes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // Empty directory.
        assert_eq!(list_video_nodes_in(&base), VideoNodePresence::Empty);
        assert!(matches!(
            deps_video_row(&VideoNodePresence::Empty),
            DepsRow::Missing(ref msg) if msg.contains("node-presence check")
        ));

        // Non-numeric names only must not count.
        for name in ["video", "video-ir", "video12a", "video+1", "notvideo0"] {
            std::fs::write(base.join(name), b"").unwrap();
        }
        assert_eq!(list_video_nodes_in(&base), VideoNodePresence::Empty);

        // Numeric nodes 0, 12, 100 are all detected passively without opening devices.
        for name in ["video12", "video100", "video0"] {
            let sub = base.join(format!("only-{name}"));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(name), b"").unwrap();
            assert_eq!(
                list_video_nodes_in(&sub),
                VideoNodePresence::Present(1),
                "{name}"
            );
            assert_eq!(
                deps_video_row(&VideoNodePresence::Present(1)),
                DepsRow::Present
            );
        }

        // Listing failure (nonexistent directory) reports ListingFailed -> Unverified, not Missing.
        let missing_dir = base.join("does-not-exist");
        let failed = list_video_nodes_in(&missing_dir);
        assert!(
            matches!(failed, VideoNodePresence::ListingFailed(_)),
            "{failed:?}"
        );
        assert!(matches!(
            deps_video_row(&failed),
            DepsRow::Unverified(ref msg) if msg.contains("node presence unknown")
        ));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn daemon_status_line_never_claims_running_on_access_denied() {
        let sock = std::path::Path::new("/run/irlume.sock");
        let denied = daemon_status_line(DaemonReach::AccessDenied, sock);
        assert!(
            denied.contains("socket access denied; readiness unknown"),
            "{denied}"
        );
        assert!(!denied.contains("running"), "{denied}");
        assert!(daemon_status_line(DaemonReach::Running, sock).contains("running"));
        assert!(daemon_status_line(DaemonReach::Down, sock).contains("NOT reachable"));
    }
}

#[cfg(test)]
mod origin_tests {
    use super::ort_on_disk;
    use super::version_base;

    /// A packaged install puts onnxruntime somewhere no distro path covers and
    /// exports ORT_DYLIB_PATH to the daemon only, so with irlumed stopped `deps`
    /// used to print "install onnxruntime" on a machine that already had it.
    /// That is the exact moment a user runs `deps`, so the advice has to be right.
    #[test]
    fn deps_finds_onnxruntime_where_the_packages_put_it() {
        for packaged in irlume_common::PACKAGED_ORT_PATHS {
            assert!(
                ort_on_disk(|p| p == *packaged),
                "a package-installed runtime at {packaged} must count as present"
            );
        }
        assert!(
            ort_on_disk(|p| p == "/usr/lib64/libonnxruntime.so"),
            "a distro-installed runtime must still count"
        );
        assert!(
            !ort_on_disk(|_| false),
            "nothing on disk anywhere is still absent"
        );
    }

    /// What apt is told to use decides, read from the entries: a file name proves
    /// nothing, a commented line is off, and neither PPA is taken for the other.
    #[test]
    fn configured_ppas_are_read_from_the_entries_not_the_file_names() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let lanes = || configured_ppa_lanes_in(&dir);
        assert_eq!(lanes(), Vec::<PpaLane>::new(), "nothing there");

        std::fs::write(
            list_d.join("archledger-ubuntu-irlume-jammy.list"),
            "# deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/ jammy main\n",
        )
        .unwrap();
        std::fs::write(
            list_d.join("archledger-ubuntu-irlume-noble.sources"),
            "Types: deb\n",
        )
        .unwrap();
        assert_eq!(
            lanes(),
            Vec::<PpaLane>::new(),
            "a comment and a name say nothing"
        );

        std::fs::write(
            list_d.join("anything.list"),
            "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/ jammy main\n",
        )
        .unwrap();
        assert_eq!(lanes(), vec![PpaLane::Release], "the old one-line format");

        std::fs::remove_file(list_d.join("anything.list")).unwrap();
        std::fs::write(
            list_d.join("nightly.sources"),
            "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu/\nSuites: noble\nComponents: main\n",
        )
        .unwrap();
        assert_eq!(lanes(), vec![PpaLane::Nightly], "deb822, the other PPA");

        std::fs::write(
            dir.join("sources.list"),
            "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/ noble main\n",
        )
        .unwrap();
        assert_eq!(
            lanes(),
            vec![PpaLane::Release, PpaLane::Nightly],
            "the main file too, and each lane once"
        );
        std::fs::write(
            list_d.join("not-a-source.save"),
            "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/ jammy main\n",
        )
        .unwrap();
        std::fs::remove_file(dir.join("sources.list")).unwrap();
        assert_eq!(lanes(), vec![PpaLane::Nightly], "apt reads no other suffix");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// apt walks the parts directory with `GetListOfFilesInDir`: a source
    /// file's name is not hidden and carries only the run-parts characters
    /// (letters, digits, `_`, `-`, `:`, `.`) before the `.list`/`.sources`
    /// suffix. A `.irlume.list` disable-by-rename or an
    /// `irlume copy.sources` desktop backup is a file apt silently ignores,
    /// so its bytes must never become a lane. Verified against apt 2.4.14
    /// and 3.3.3 in network-less pinned containers: the same names are read
    /// and skipped (colon included, space/plus/at/quote/non-ASCII skipped).
    #[test]
    fn apt_ignored_file_names_never_make_lanes() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let release = "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/ jammy main\n";
        std::fs::write(list_d.join(".irlume.list"), release).unwrap();
        std::fs::write(
            list_d.join("irlume copy.sources"),
            "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/\nSuites: jammy\nComponents: main\n",
        )
        .unwrap();
        std::fs::write(list_d.join("plus+x.list"), release).unwrap();
        std::fs::write(list_d.join("at@host.list"), release).unwrap();
        assert_eq!(
            configured_ppa_lanes_in(&dir),
            Vec::<PpaLane>::new(),
            "names apt never reads are not lanes"
        );
        std::fs::write(list_d.join("lap:port.list"), release).unwrap();
        assert_eq!(
            configured_ppa_lanes_in(&dir),
            vec![PpaLane::Release],
            "a run-parts name with a colon is a lane"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The safety scanner must see at least what `add-apt-repository
    /// --remove` sees, which is wider than apt (verified on
    /// software-properties 0.99.49.4 over python3-apt 2.7.7, transcript in
    /// the review evidence): every directory entry named `*.sources` - a
    /// hidden `.backup.sources`, a spaced `irlume copy.sources` - parsed by
    /// python-deb822 whatever apt would refuse (an unknown `Types` word,
    /// CR-only line endings), with repeated `URIs` fields last-wins but
    /// every occurrence reported here to stay conservative. A real disabled
    /// mixed stanza is reported too: the vendor matcher happens to skip it,
    /// but the refusal costs one manual edit and the parser difference is
    /// not something to bet a user's repository on. Not reported: one
    /// stanza naming only our two PPAs, foreign-only files, and one-line
    /// `.list` files, which the deb822 remover skips entirely.
    #[test]
    fn the_vendor_removal_domain_decides_what_may_not_be_removed_automatically() {
        use super::{configured_ppa_lanes_in, ppa_sources_mixing_foreign_uris_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-vendor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let ppa = "https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/";
        let nightly = "https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu/";
        let foreign = "https://example.test/ubuntu";
        let mixed =
            |uris: &str| format!("Types: deb\nURIs: {uris}\nSuites: noble\nComponents: main\n");

        // apt ignores both names; the vendor remover loads and deletes both.
        std::fs::write(
            list_d.join(".backup.sources"),
            mixed(&format!("{ppa}\n      {foreign}")),
        )
        .unwrap();
        std::fs::write(
            list_d.join("irlume copy.sources"),
            mixed(&format!("{ppa}\n      {foreign}")),
        )
        .unwrap();
        // An unknown Types word: apt refuses the file, the vendor matches.
        std::fs::write(
            list_d.join("typed.sources"),
            mixed(&format!("{ppa}\n      {foreign}")).replace("Types: deb", "Types: deb rpm"),
        )
        .unwrap();
        // CR-only line endings: apt's reader sees one line, the vendor's
        // universal newlines see a stanza (transcript R5).
        std::fs::write(
            list_d.join("cr.sources"),
            mixed(&format!("{ppa}\n      {foreign}")).replace('\n', "\r"),
        )
        .unwrap();
        // A real disabled mixed stanza (Enabled inside the stanza).
        std::fs::write(
            list_d.join("off.sources"),
            format!("{}Enabled: no\n", mixed(&format!("{ppa}\n      {foreign}"))),
        )
        .unwrap();
        // A shadowed first URIs field: last-wins for both readers, but the
        // safety scanner reports every occurrence.
        std::fs::write(
            list_d.join("dup.sources"),
            format!("Types: deb\nURIs: {foreign}\nSuites: noble\nComponents: main\nURIs: {ppa}\n"),
        )
        .unwrap();
        // CRLF line endings: Python's universal newlines collapse \r\n to one
        // newline, so the vendor reads the folded stanza and deletes it
        // (matrix2 R10a/R10b); the scanner must read it the same way, in
        // either URIs ordering.
        for name in ["crlf-ours-first.sources", "crlf-foreign-first.sources"] {
            let (first, second) = if name.starts_with("crlf-ours") {
                (ppa, foreign)
            } else {
                (foreign, ppa)
            };
            let crlf = format!(
                "Types: deb\r\nURIs: {first}\r\n {second}\r\nSuites: noble\r\nComponents: main\r\n"
            );
            std::fs::write(list_d.join(name), crlf).unwrap();
        }
        // A URI word without a scheme separator is still a repository the
        // vendor would delete with the stanza (matrix2 R11: file:/srv/mirror).
        std::fs::write(
            list_d.join("filetoken.sources"),
            format!(
                "Types: deb\nURIs: {ppa}\n file:/srv/mirror\nSuites: noble\nComponents: main\n"
            ),
        )
        .unwrap();
        // A non-UTF-8 filename is loaded and deleted by the vendor
        // (matrix2 R12, surrogate-escaped listdir name), and the bare hidden
        // name `.sources` is in the vendor's domain too.
        use std::os::unix::ffi::OsStrExt;
        let bad_name = std::ffi::OsStr::from_bytes(b"bad\xff.sources");
        std::fs::write(
            list_d.join(bad_name),
            format!("Types: deb\nURIs: {ppa}\n {foreign}\nSuites: noble\nComponents: main\n"),
        )
        .unwrap();
        std::fs::write(
            list_d.join(".sources"),
            format!("Types: deb\nURIs: {ppa}\n {foreign}\nSuites: noble\nComponents: main\n"),
        )
        .unwrap();
        // Comment lines inside a folded URIs field do not end the field for
        // the vendor (matrix3 R13a/R13b: the entry carries every URI and the
        // stanza is matched), so the scanner must skip them without losing
        // the continuation state.
        std::fs::write(
            list_d.join("commented.sources"),
            format!("Types: deb\nURIs: {ppa}\n# a comment line\n {foreign}\nSuites: noble\nComponents: main\n"),
        )
        .unwrap();
        std::fs::write(
            list_d.join("commented2.sources"),
            format!("Types: deb\nURIs: {ppa}\n {foreign}\n# mid comment\n https://third.test/ubuntu\nSuites: noble\nComponents: main\n"),
        )
        .unwrap();
        let mut reported = ppa_sources_mixing_foreign_uris_in(&dir);
        reported.sort();
        let mut expected: Vec<_> = [
            ".backup.sources",
            "irlume copy.sources",
            "typed.sources",
            "cr.sources",
            "off.sources",
            "dup.sources",
            "crlf-ours-first.sources",
            "crlf-foreign-first.sources",
            ".sources",
            "commented.sources",
        ]
        .iter()
        .map(|n| (list_d.join(n), vec![foreign.to_string()]))
        .collect();
        expected.push((list_d.join(bad_name), vec![foreign.to_string()]));
        expected.push((
            list_d.join("filetoken.sources"),
            vec!["file:/srv/mirror".to_string()],
        ));
        expected.push((
            list_d.join("commented2.sources"),
            vec![foreign.to_string(), "https://third.test/ubuntu".to_string()],
        ));
        expected.sort();
        assert_eq!(reported, expected, "the whole vendor domain is reported");
        assert_eq!(
            configured_ppa_lanes_in(&dir),
            vec![PpaLane::Release],
            "sanity: apt itself only sees the active valid-name stanzas"
        );

        // One stanza naming only our two PPAs is a clean removal.
        std::fs::write(
            list_d.join("ours.sources"),
            mixed(&format!("{ppa}\n      {nightly}")),
        )
        .unwrap();
        // A foreign-only .sources file and a one-line .list with both a PPA
        // line and a foreign line: never reasons to refuse.
        std::fs::write(list_d.join("theirs.sources"), mixed(foreign)).unwrap();
        std::fs::write(
            list_d.join("lines.list"),
            format!("deb {ppa} noble main\ndeb {foreign} noble main\n"),
        )
        .unwrap();
        for n in [
            ".backup.sources",
            "irlume copy.sources",
            "typed.sources",
            "cr.sources",
            "off.sources",
            "dup.sources",
            "crlf-ours-first.sources",
            "crlf-foreign-first.sources",
            ".sources",
        ] {
            std::fs::remove_file(list_d.join(n)).unwrap();
        }
        std::fs::remove_file(list_d.join(bad_name)).unwrap();
        std::fs::remove_file(list_d.join("filetoken.sources")).unwrap();
        std::fs::remove_file(list_d.join("commented.sources")).unwrap();
        std::fs::remove_file(list_d.join("commented2.sources")).unwrap();
        assert_eq!(
            ppa_sources_mixing_foreign_uris_in(&dir),
            Vec::<(std::path::PathBuf, Vec<String>)>::new(),
            "ours-only, foreign-only and one-line shapes stay unreported"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Where the PPA shares a stanza with a repository that is not ours, the
    /// update advice must not recommend the removal command that would take
    /// that repository with it; it says how to remove only the irlume URI
    /// value. Without mixing, the plain advice stands.
    #[test]
    fn stray_note_for_a_mixed_source_recommends_an_edit_not_the_removal() {
        use super::stray_ppa_note;
        use crate::commands::PpaLane;
        let mixed = vec![(
            std::path::PathBuf::from("/etc/apt/sources.list.d/mixed.sources"),
            vec!["https://example.test/ubuntu".to_string()],
        )];
        let note = stray_ppa_note("jammy", &[PpaLane::Release], &mixed).expect("listed");
        assert!(
            note.contains("mixed.sources")
                && note.contains("sudoedit")
                && note.contains("URI value")
                && !note.contains("sudo add-apt-repository"),
            "no removal command recommended for a mixed source: {note}"
        );
        let plain = stray_ppa_note("jammy", &[PpaLane::Release], &[]).expect("listed");
        assert!(
            plain.contains("add-apt-repository --remove"),
            "the plain case keeps its advice: {plain}"
        );
    }

    /// A deb822 `Enabled:` naming a false value switches its whole stanza off,
    /// on either side of the URIs: apt's `ParseStanza` skips such a stanza
    /// entirely (sources.list(5)), so the PPA is not something apt is told to
    /// use, it must not reach the uninstaller's removal list, and it must not
    /// draw the update stray note. Any other value is not false (apt's
    /// `StringToBool` answers its -1 default, which is not false), so the
    /// stanza stays on exactly as apt reads it.
    #[test]
    fn deb822_enabled_false_disables_a_ppa_stanza_in_any_field_order() {
        use super::{configured_ppa_lanes_in, stray_ppa_note, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-deb822-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let lanes = || configured_ppa_lanes_in(&dir);
        let stanza = |enabled: &str, after_uris: bool| {
            let body = "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\n";
            if after_uris {
                format!("{body}Enabled: {enabled}\n")
            } else {
                format!("Enabled: {enabled}\n{body}")
            }
        };
        for off in ["no", "false", "0", "off", "disable", "without"] {
            std::fs::write(list_d.join("before.sources"), stanza(off, false)).unwrap();
            std::fs::write(list_d.join("after.sources"), stanza(off, true)).unwrap();
            assert_eq!(
                lanes(),
                Vec::<PpaLane>::new(),
                "Enabled: {off} is off on either side of the URIs"
            );
        }
        assert_eq!(
            stray_ppa_note("jammy", &lanes(), &[]),
            None,
            "no active-stray advice for a disabled PPA"
        );
        for on in ["yes", "1", "true", "maybe"] {
            std::fs::write(list_d.join("before.sources"), stanza(on, false)).unwrap();
            std::fs::write(list_d.join("after.sources"), stanza(on, true)).unwrap();
            assert_eq!(
                lanes(),
                vec![PpaLane::Release],
                "Enabled: {on} keeps the stanza on"
            );
        }
        std::fs::remove_file(list_d.join("before.sources")).unwrap();
        std::fs::remove_file(list_d.join("after.sources")).unwrap();
        assert_eq!(lanes(), Vec::<PpaLane>::new(), "clean again");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Stanzas are read the way apt reads them: a comment line never acts and
    /// never ends a stanza, a field's value folds onto lines that start with a
    /// space, one `URIs` field can name several archives, and only the URIs
    /// field makes a lane: a URI mentioned in another field's value is data,
    /// not configuration. A disabled stanza among enabled ones switches only
    /// itself off, and a foreign owner's PPA is not ours.
    #[test]
    fn deb822_lanes_follow_stanzas_folding_and_the_uris_field_only() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-stanzas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let lanes = || configured_ppa_lanes_in(&dir);
        let disabled_nightly = r#"Types: deb
URIs: https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu
Suites: noble
Components: main
Enabled: false
"#;
        std::fs::write(
            list_d.join("mixed.sources"),
            format!(
                r#"# moved from https://ppa.launchpadcontent.net/archledger/irlume/ubuntu
Types: deb
URIs: https://example.org/ubuntu https://ppa.launchpadcontent.net/archledger/irlume/ubuntu
Suites: noble
Components: main
Description: former home of https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu

{disabled_nightly}
Types: deb
URIs: https://ppa.launchpadcontent.net/someoneelse/elsewhere/ubuntu
Suites: noble
Components: main
"#
            ),
        )
        .unwrap();
        assert_eq!(
            lanes(),
            vec![PpaLane::Release],
            "one-line multivalue URIs count; comments, Description and foreign owners do not"
        );
        let enabled_nightly = disabled_nightly.replace("Enabled: false\n", "");
        std::fs::write(
            list_d.join("mixed.sources"),
            format!(
                r#"Types: deb
URIs: https://example.org/ubuntu
      https://ppa.launchpadcontent.net/archledger/irlume/ubuntu
Suites: noble
Components: main

{enabled_nightly}
Types: deb
URIs: https://ppa.launchpadcontent.net/someoneelse/elsewhere/ubuntu
Suites: noble
Components: main
"#
            ),
        )
        .unwrap();
        assert_eq!(
            lanes(),
            vec![PpaLane::Release, PpaLane::Nightly],
            "a folded URIs continuation counts, and nightly on means nightly"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A one-line entry yields a lane only through its URI token: an options
    /// group keeps its place between the type and the URI, `deb-src` counts
    /// like `deb`, http matches https and a missing trailing slash is nothing,
    /// while a URI mentioned in an inline comment, a longer path under ours,
    /// and a URI that merely contains the archive's text stay foreign.
    #[test]
    fn one_line_entries_name_lanes_only_through_their_uri_token() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-tokens-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let cases: &[(&str, Vec<PpaLane>)] = &[
            (
                "deb [arch=amd64 signed-by=/etc/apt/keyrings/irlume.gpg] https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/ noble main\n",
                vec![PpaLane::Release],
            ),
            (
                "deb-src http://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu noble main\n",
                vec![PpaLane::Nightly],
            ),
            (
                "deb https://example.org/ubuntu noble main # now at https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\n",
                Vec::new(),
            ),
            (
                "deb https://ppa.launchpadcontent.net/archledger/irlume-extra/ubuntu noble main\n",
                Vec::new(),
            ),
            (
                "deb https://evil.example/mirror/ppa.launchpadcontent.net/archledger/irlume/ubuntu noble main\n",
                Vec::new(),
            ),
        ];
        for (index, (content, expected)) in cases.iter().enumerate() {
            std::fs::write(list_d.join(format!("case-{index}.list")), content).unwrap();
            assert_eq!(
                configured_ppa_lanes_in(&dir),
                *expected,
                "case {index}: {content}"
            );
            std::fs::remove_file(list_d.join(format!("case-{index}.list"))).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A whitespace-only line continues the stanza's open field instead of
    /// ending the stanza: apt's tag scanner ends a record only at a truly
    /// empty line, so hand-edited files with trailing-space lines keep
    /// `Enabled: no` attached to the URIs it disables, in either field order.
    #[test]
    fn a_whitespace_only_line_continues_a_stanza_it_does_not_end_it() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-wsline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let lanes = || configured_ppa_lanes_in(&dir);
        let stanza = |enabled_first: bool| {
            let ppa = "URIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\n";
            let enabled = "Enabled: no\n";
            let rest = "Types: deb\nSuites: noble\nComponents: main\n";
            if enabled_first {
                format!("{enabled}{ppa}   \n{rest}")
            } else {
                format!("Types: deb\n{ppa}   \n{enabled}Suites: noble\nComponents: main\n")
            }
        };
        std::fs::write(list_d.join("first.sources"), stanza(false)).unwrap();
        std::fs::write(list_d.join("second.sources"), stanza(true)).unwrap();
        assert_eq!(
            lanes(),
            Vec::<PpaLane>::new(),
            "the spaces-only line keeps Enabled with the URIs it disables"
        );
        // With the field on, folding across a spaces-only line still names
        // the archive: continuation, not boundary, is not a refusal.
        std::fs::write(
            list_d.join("first.sources"),
            "Types: deb\nURIs: https://example.org/ubuntu\n   \n      https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\n",
        )
        .unwrap();
        std::fs::remove_file(list_d.join("second.sources")).unwrap();
        assert_eq!(
            lanes(),
            vec![PpaLane::Release],
            "a spaces-only line inside a folded value is still one field"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A repeated field is last-wins, with continuation lines extending the
    /// field they follow: apt's tag lookup reads the newest store of a field,
    /// so a second `URIs` replaces the first and a second `Enabled` replaces
    /// the first, however the file got that way.
    #[test]
    fn repeated_deb822_fields_are_last_wins_with_their_continuations() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-repeat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let lanes = || configured_ppa_lanes_in(&dir);
        let write = |uris: &str| {
            std::fs::write(
                list_d.join("one.sources"),
                format!("Types: deb\n{uris}Suites: noble\nComponents: main\n"),
            )
            .unwrap();
        };
        let ppa = "URIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\n";
        let foreign = "URIs: https://example.org/ubuntu\n";
        write(&format!("{ppa}{foreign}"));
        assert_eq!(
            lanes(),
            Vec::<PpaLane>::new(),
            "the last URIs field is the one apt reads"
        );
        write(&format!("{foreign}{ppa}"));
        assert_eq!(lanes(), vec![PpaLane::Release], "also when it names ours");
        write(&format!(
            "{ppa}{foreign}\n  https://mirror.example.org/ubuntu\n"
        ));
        assert_eq!(
            lanes(),
            Vec::<PpaLane>::new(),
            "a continuation extends the field it follows, the replaced one stays replaced"
        );
        // Enabled repeats the same way, in either order.
        for (first, second, expected) in [
            ("yes", "no", Vec::<PpaLane>::new()),
            ("no", "yes", vec![PpaLane::Release]),
        ] {
            std::fs::write(
                list_d.join("one.sources"),
                format!(
                    "Types: deb\nEnabled: {first}\n{ppa}Enabled: {second}\nSuites: noble\nComponents: main\n"
                ),
            )
            .unwrap();
            assert_eq!(lanes(), expected, "Enabled: {first} then Enabled: {second}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The zero spellings strtol reads whole are false in apt's StringToBool,
    /// not just the bare `0`: `00` (octal), `0x0` (hex) and a signed `0` all
    /// disable the stanza, while nonzero numbers and anything unrecognized
    /// leave it on.
    #[test]
    fn apt_zero_spellings_of_enabled_disable_the_stanza() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-zeros-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let stanza = |enabled: &str| {
            format!(
                "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\nEnabled: {enabled}\n"
            )
        };
        for zero in ["0", "00", "0x0", "0X0", "-0", "+0", "000"] {
            std::fs::write(list_d.join("zero.sources"), stanza(zero)).unwrap();
            assert_eq!(
                configured_ppa_lanes_in(&dir),
                Vec::<PpaLane>::new(),
                "Enabled: {zero} is a strtol zero, so off"
            );
        }
        for on in ["1", "01", "0x1", "2", "0x2"] {
            std::fs::write(list_d.join("zero.sources"), stanza(on)).unwrap();
            assert_eq!(
                configured_ppa_lanes_in(&dir),
                vec![PpaLane::Release],
                "Enabled: {on} is not a zero, so on"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A URI without a scheme separator is nothing apt loads: `FixupURI`
    /// rejects it, so neither format's bare host-and-path spelling is an
    /// active lane, however exactly it spells ours.
    #[test]
    fn a_scheme_less_uri_is_not_an_active_lane() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-scheme-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        std::fs::write(
            list_d.join("bare.sources"),
            "Types: deb\nURIs: ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\n",
        )
        .unwrap();
        std::fs::write(
            list_d.join("bare.list"),
            "deb ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu noble main\n",
        )
        .unwrap();
        assert_eq!(
            configured_ppa_lanes_in(&dir),
            Vec::<PpaLane>::new(),
            "no scheme, no archive apt will read"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A file apt refuses contributes no lanes at all: apt stops at a stanza
    /// with no `Types` field, an unknown type, a missing required field, or a
    /// scheme-less URI, so a perfectly valid own PPA stanza beside any of
    /// those is not something this machine's apt lists either. An absolute
    /// suite (trailing slash) needs no components and stays a valid entry.
    #[test]
    fn a_file_apt_refuses_contributes_no_lanes() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-refuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let lanes = || configured_ppa_lanes_in(&dir);
        let ours = "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\n";
        let refused = [
            // No Types at all.
            "URIs: https://example.org/ubuntu\nSuites: noble\nComponents: main\n",
            // A type apt does not know.
            "Types: rpm\nURIs: https://example.org/ubuntu\nSuites: noble\nComponents: main\n",
            // Required fields missing on a stanza that is on.
            "Types: deb\nURIs: https://example.org/ubuntu\nComponents: main\n",
            "Types: deb\nURIs: https://example.org/ubuntu\nSuites: noble\n",
            // A suite that is not an absolute path wants components.
            "Types: deb\nURIs: https://example.org/ubuntu\nSuites: noble\n",
            // FixupURI: a URI without even a colon.
            "Types: deb\nURIs: example.org/ubuntu\nSuites: noble\nComponents: main\n",
            // A field line with no colon.
            "Types: deb\nURIs: https://example.org/ubuntu\nSuites noble\n",
        ];
        for (index, bad) in refused.iter().enumerate() {
            std::fs::write(list_d.join("one.sources"), format!("{ours}\n{bad}")).unwrap();
            assert_eq!(
                lanes(),
                Vec::<PpaLane>::new(),
                "refused case {index}: {bad}"
            );
        }
        // An absolute suite (a path ending in /) needs no components.
        std::fs::write(
            list_d.join("one.sources"),
            "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble/pond/main/\n",
        )
        .unwrap();
        assert_eq!(
            lanes(),
            vec![PpaLane::Release],
            "an absolute suite is a valid entry without components"
        );
        // And a disabled stanza skips the required-field checks that follow
        // its `Enabled`: only the Types gate comes before Enabled, so a
        // stanza disabled first is skipped however incomplete after that.
        std::fs::write(
            list_d.join("one.sources"),
            format!("{ours}\nTypes: deb\nEnabled: no\nURIs: https://example.org/ubuntu\n"),
        )
        .unwrap();
        assert_eq!(
            lanes(),
            vec![PpaLane::Release],
            "a disabled stanza is skipped, not a refusal"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One-line `.list` files get apt's refusals too: a content line whose
    /// type word is unknown, a missing URI or suite word, a suite that is
    /// not an absolute path without components, an absolute suite with them,
    /// or a URI without even a colon makes apt stop reading the file, so a
    /// valid PPA line in it is not something this machine's apt lists
    /// either. Blank and comment lines stay no-ops, and the valid shapes
    /// still count.
    #[test]
    fn a_one_line_file_apt_refuses_contributes_no_lanes() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir =
            std::env::temp_dir().join(format!("irlume-apt-list-refuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let ppa = "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu noble main\n";
        let refused = [
            // A type word apt does not know, before the valid entry.
            format!("garbage line here\n{ppa}"),
            // No suite after the URI.
            "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\n".to_owned(),
            // No components for a suite that is not an absolute path.
            "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu noble\n".to_owned(),
            // An absolute suite with a component.
            "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu dists/noble/main/ extra\n".to_owned(),
            // FixupURI: a URI without even a colon.
            "deb ppa.launchpadcontent.net/archledger/irlume/ubuntu noble main\n".to_owned(),
        ];
        for (index, content) in refused.iter().enumerate() {
            std::fs::write(list_d.join("one.list"), format!("{content}\n{ppa}")).unwrap();
            assert_eq!(
                configured_ppa_lanes_in(&dir),
                Vec::<PpaLane>::new(),
                "refused case {index}: {content}"
            );
        }
        // The valid shapes still count: an options group, deb-src with
        // several components, an absolute suite without components.
        let valid: [(String, Vec<PpaLane>); 3] = [
            (
                "deb [arch=amd64 signed-by=/etc/apt/keyrings/irlume.gpg] https://ppa.launchpadcontent.net/archledger/irlume/ubuntu/ noble main\n".to_owned(),
                vec![PpaLane::Release],
            ),
            (
                "deb-src https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu noble main universe\n".to_owned(),
                vec![PpaLane::Nightly],
            ),
            (
                "deb https://ppa.launchpadcontent.net/archledger/irlume/ubuntu dists/noble/main/\n".to_owned(),
                vec![PpaLane::Release],
            ),
        ];
        for (index, (content, expected)) in valid.iter().enumerate() {
            std::fs::write(list_d.join("one.list"), content).unwrap();
            assert_eq!(
                configured_ppa_lanes_in(&dir),
                *expected,
                "valid case {index}: {content}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A record of only continuation lines carries no field apt would read:
    /// its scanner skips a zero-tag record (a trailing spaces-only leftover,
    /// or one sitting between valid stanzas) and keeps the surrounding
    /// entries. A field line with no colon still refuses the file.
    #[test]
    fn a_zero_tag_record_is_skipped_not_a_refusal() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-zerotag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let release = "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\n";
        let nightly = "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu\nSuites: noble\nComponents: main\n";
        std::fs::write(
            list_d.join("trailing.sources"),
            format!("{release}\n   \n   \n"),
        )
        .unwrap();
        assert_eq!(
            configured_ppa_lanes_in(&dir),
            vec![PpaLane::Release],
            "a trailing spaces-only record is no entry at all"
        );
        std::fs::write(
            list_d.join("between.sources"),
            format!("{release}\n\n   \n\n{nightly}"),
        )
        .unwrap();
        assert_eq!(
            configured_ppa_lanes_in(&dir),
            vec![PpaLane::Release, PpaLane::Nightly],
            "a spaces-only record between stanzas is skipped, not a refusal"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `Types:` present but empty is a no-op in apt, not an error: the
    /// per-type loop runs zero times, so the stanza is simply not an entry
    /// and valid stanzas around it keep their lanes. The field absent still
    /// refuses the file (a_file_apt_refuses_contributes_no_lanes).
    #[test]
    fn an_empty_types_list_is_a_no_op_not_a_refusal() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-notypes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let ours = "Types: deb\nURIs: https://ppa.launchpadcontent.net/archledger/irlume/ubuntu\nSuites: noble\nComponents: main\n";
        for empty in ["", "Enabled: no\n"] {
            std::fs::write(
                list_d.join("one.sources"),
                format!("{ours}\nTypes:\n{empty}URIs: https://example.org/ubuntu\nSuites: noble\nComponents: main\n"),
            )
            .unwrap();
            assert_eq!(
                configured_ppa_lanes_in(&dir),
                vec![PpaLane::Release],
                "an empty Types list ({empty:?} beside it) is a no-op"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A whole word in quotes reads the same in the suite position as in the
    /// URI position: the balanced pair comes off before the word is judged,
    /// so a quoted absolute suite without components is a valid entry and one
    /// with a component refuses, while a plain quoted non-absolute suite
    /// keeps needing its components. An unbalanced quote anywhere is a
    /// malformed entry that refuses the file rather than trimming its way
    /// into an active PPA.
    #[test]
    fn quoted_words_dequote_before_their_shape_is_judged() {
        use super::{configured_ppa_lanes_in, PpaLane};
        let dir = std::env::temp_dir().join(format!("irlume-apt-quoted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let list_d = dir.join("sources.list.d");
        std::fs::create_dir_all(&list_d).unwrap();
        let ppa = "https://ppa.launchpadcontent.net/archledger/irlume/ubuntu";
        let cases: [(&str, Vec<PpaLane>); 7] = [
            // A quoted absolute suite without components is valid (apt
            // dequotes the word before its trailing-slash check).
            (
                &format!("deb {ppa} \"dists/noble/main/\"\n"),
                vec![PpaLane::Release],
            ),
            // ... and with a component it refuses, quoted or not.
            (
                &format!("deb {ppa} \"dists/noble/main/\" extra\n"),
                Vec::new(),
            ),
            // An unterminated quote on the URI is a malformed entry.
            (&format!("deb \"{ppa} noble main\n"), Vec::new()),
            // A plain quoted non-absolute suite: components still required.
            (
                &format!("deb {ppa} \"noble\" main\n"),
                vec![PpaLane::Release],
            ),
            (&format!("deb {ppa} \"noble\"\n"), Vec::new()),
            // An unterminated quote on the suite likewise refuses.
            (&format!("deb {ppa} \"noble main\n"), Vec::new()),
            // A balanced pair on the URI still reads through.
            (
                &format!("deb \"{ppa}\" noble main\n"),
                vec![PpaLane::Release],
            ),
        ];
        for (index, (content, expected)) in cases.iter().enumerate() {
            std::fs::write(list_d.join("one.list"), content).unwrap();
            assert_eq!(
                configured_ppa_lanes_in(&dir),
                *expected,
                "case {index}: {content}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_ppa_that_serves_nothing_here_gets_a_note_only_when_apt_lists_it() {
        use super::{stray_ppa_note, PpaLane};
        let note = stray_ppa_note("jammy", &[PpaLane::Release], &[]).expect("apt lists it");
        assert!(note.contains("jammy"), "{note}");
        assert!(
            note.contains("sudo add-apt-repository --remove ppa:archledger/irlume"),
            "{note}"
        );
        assert_eq!(stray_ppa_note("jammy", &[], &[]), None);
        // The note is about the release PPA, the one this check found serves nothing.
        assert_eq!(stray_ppa_note("jammy", &[PpaLane::Nightly], &[]), None);
    }

    use super::{
        arch_names, arch_origin, gz_lists_irlume, installed_version_via, is_copr_repo,
        is_nightly_copr_repo, latest_release_via, ppa_lane, ppa_serves_via, ubuntu_codename,
        version_gt, InstallOrigin, PpaLane,
    };

    #[test]
    fn copr_from_repo_matches_only_our_project() {
        assert!(is_copr_repo(
            "copr:copr.fedorainfracloud.org:archledger:irlume"
        ));
        assert!(!is_copr_repo(
            "copr:copr.fedorainfracloud.org:archledger:linhello"
        ));
        assert!(!is_copr_repo("fedora"));
        assert!(!is_copr_repo("@commandline"));
        assert!(!is_copr_repo("")); // no dnf history record
        assert!(!is_copr_repo("6ecc2dfaa0dc41e5ad51e007707a786b")); // history hash
                                                                    // The nightly Copr is its own lane, never the release one (ADR-0037).
        assert!(!is_copr_repo(
            "copr:copr.fedorainfracloud.org:archledger:irlume-nightly"
        ));
        assert!(is_nightly_copr_repo(
            "copr:copr.fedorainfracloud.org:archledger:irlume-nightly"
        ));
        assert!(!is_nightly_copr_repo(
            "copr:copr.fedorainfracloud.org:archledger:irlume"
        ));
        assert!(!is_nightly_copr_repo("irlume-nightly"));
    }

    /// ADR-0037 §4: the installed version's own origins decide the PPA, so the
    /// nightly PPA is never read as the release one, nor the reverse, also
    /// when both are configured.
    #[test]
    fn the_installed_versions_origin_names_the_ppa() {
        let table = |installed_from_nightly: bool| {
            let (nightly, release) = (
                "0.15.0+git139.g3c162b83-0ppa1~resolute1",
                "0.15.0-0ppa1~resolute1",
            );
            let (first, second) = if installed_from_nightly {
                (format!(" *** {nightly} 500"), format!("     {release} 500"))
            } else {
                (format!("     {nightly} 500"), format!(" *** {release} 500"))
            };
            let nightly_origin = "        500 https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu resolute/main amd64 Packages";
            let release_origin = "        500 https://ppa.launchpadcontent.net/archledger/irlume/ubuntu resolute/main amd64 Packages";
            let status = "        100 /var/lib/dpkg/status";
            let (first_origins, second_origins) = if installed_from_nightly {
                (
                    format!("{nightly_origin}\n{status}"),
                    release_origin.to_owned(),
                )
            } else {
                (
                    nightly_origin.to_owned(),
                    format!("{release_origin}\n{status}"),
                )
            };
            format!(
                "irlume:\n  Installed: x\n  Candidate: x\n  Version table:\n{first}\n{first_origins}\n{second}\n{second_origins}\n"
            )
        };
        assert_eq!(ppa_lane(&table(true)), Some(PpaLane::Nightly));
        assert_eq!(ppa_lane(&table(false)), Some(PpaLane::Release));

        let only = |origin: &str| {
            format!(
                "irlume:\n  Version table:\n *** 1.0 500\n        500 https://ppa.launchpadcontent.net/archledger/{origin}/ubuntu resolute/main amd64 Packages\n        100 /var/lib/dpkg/status\n"
            )
        };
        assert_eq!(ppa_lane(&only("irlume-nightly")), Some(PpaLane::Nightly));
        assert_eq!(ppa_lane(&only("irlume")), Some(PpaLane::Release));
        assert_eq!(ppa_lane(&only("irlumeish")), None);

        // A nightly the PPA has since removed, listed only at dpkg status,
        // beside a newer nightly candidate and the release PPA's version:
        // still the nightly PPA.
        let stale = "irlume:\n  Version table:\n     0.15.0+git150.gaaaa-0ppa1~resolute1 500\n        500 https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu resolute/main amd64 Packages\n *** 0.15.0+git139.g3c162b83-0ppa1~resolute1 100\n        100 /var/lib/dpkg/status\n     0.15.0-0ppa1~resolute1 500\n        500 https://ppa.launchpadcontent.net/archledger/irlume/ubuntu resolute/main amd64 Packages\n";
        assert_eq!(ppa_lane(stale), Some(PpaLane::Nightly));
        // Without the nightly PPA configured, it is a local package as before.
        let unconfigured = "irlume:\n  Version table:\n *** 0.15.0+git139.g3c162b83-0ppa1~resolute1 100\n        100 /var/lib/dpkg/status\n";
        assert_eq!(ppa_lane(unconfigured), None);
        // A release-asset .deb beside a configured PPA reads as before: the
        // policy's PPA, the release one first.
        let local = "irlume:\n  Version table:\n *** 1.1 100\n        100 /var/lib/dpkg/status\n     1.0 500\n        500 https://ppa.launchpadcontent.net/archledger/irlume/ubuntu resolute/main amd64 Packages\n";
        assert_eq!(ppa_lane(local), Some(PpaLane::Release));
        // A policy without a version table (as a test fake prints it).
        assert_eq!(
            ppa_lane("     500 https://ppa.launchpadcontent.net/archledger/irlume/ubuntu resolute/main amd64 Packages\n"),
            Some(PpaLane::Release)
        );
        assert_eq!(
            ppa_lane("irlume:\n  Version table:\n *** 1.1 100\n        100 /var/lib/dpkg/status\n"),
            None
        );
    }

    #[test]
    fn pacmans_package_name_tells_the_aur_lanes_apart() {
        assert!(matches!(arch_origin("irlume\n"), InstallOrigin::ArchPkg));
        assert!(matches!(
            arch_origin("irlume-git\n"),
            InstallOrigin::ArchGit
        ));
        // A fake that prints the -Q form still reads by its first word.
        assert!(matches!(
            arch_origin("irlume 0.0.1-1\n"),
            InstallOrigin::ArchPkg
        ));
        for nightly in [
            InstallOrigin::CoprNightly,
            InstallOrigin::PpaNightly,
            InstallOrigin::ArchGit,
        ] {
            assert!(nightly.is_nightly());
            assert!(
                nightly.describe().contains("nightly"),
                "{}",
                nightly.describe()
            );
        }
        for release in [
            InstallOrigin::Copr,
            InstallOrigin::Ppa,
            InstallOrigin::ArchPkg,
        ] {
            assert!(!release.is_nightly());
            assert!(!release.describe().contains("nightly"));
        }
    }

    #[test]
    fn ubuntu_codename_from_os_release() {
        let ubuntu = "ID=ubuntu\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n";
        assert_eq!(ubuntu_codename(ubuntu).as_deref(), Some("resolute"));
        // Derivative: ID_LIKE carries ubuntu, UBUNTU_CODENAME names the base series.
        let mint = "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_CODENAME=xia\nUBUNTU_CODENAME=noble\n";
        assert_eq!(ubuntu_codename(mint).as_deref(), Some("noble"));
        // Debian proper: PPAs don't apply.
        let debian = "ID=debian\nVERSION_CODENAME=trixie\n";
        assert_eq!(ubuntu_codename(debian), None);
    }

    /// gzip-compress `data` with the system gzip (the same tool the probe
    /// decompresses with, so the round trip is faithful).
    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut child = std::process::Command::new("gzip")
            .arg("-c")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap().stdout
    }

    // Regression: e429106. ppa_serves probed the lingering dists Release file,
    // which returns 200 long after a series' packages are deleted; the probe
    // must key on an actual `Package: irlume` entry in the Packages index.
    #[test]
    fn gz_lists_irlume_needs_an_actual_package_entry() {
        assert_eq!(
            gz_lists_irlume(&gzip_bytes(
                b"Package: irlume\nVersion: 0.2.1\nArchitecture: amd64\n"
            )),
            Some(true)
        );
        assert_eq!(
            gz_lists_irlume(&gzip_bytes(b"")),
            Some(false),
            "an empty index is not served"
        );
        assert_eq!(
            gz_lists_irlume(&gzip_bytes(b"Package: linhello\nVersion: 1.0\n")),
            Some(false)
        );
        // A partial-name line must not count either (exact-line match).
        assert_eq!(
            gz_lists_irlume(&gzip_bytes(b"Package: irlume-selinux\n")),
            Some(false)
        );
        // Undecompressable input is "cannot tell", NOT "not served": reading
        // it as absence tells a current-LTS user their own archive does not
        // serve them, and it is what made this probe fail intermittently on a
        // loaded CI runner.
        assert_eq!(gz_lists_irlume(b"definitely not gzip data"), None);
    }

    /// A fake tool as a `Command`, not a file: `/bin/sh -c <script>`.
    ///
    /// This is what actually ends the #194 flake, and why the seams take
    /// `Command` values. The first fix wrote fake tool scripts to disk and
    /// exec'd them, which races every OTHER test's fork: a child forked while
    /// the script is write-open inherits that fd until its own exec closes it
    /// (CLOEXEC), and exec of the script fails ETXTBSY while any such copy
    /// exists (every captured flake payload was the spawn-Err fallback, never
    /// wrong content). A warm-up wait shrinks the window; only never writing
    /// an executable at all removes it. /bin/sh predates the test run, so
    /// nothing here can hold it write-open. The probes' appended production
    /// arguments land as the script's unused positional parameters.
    fn fake(script: &str) -> std::process::Command {
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", script]);
        c
    }

    /// A tool whose spawn fails (the offline / not-installed shape).
    fn no_tool() -> std::process::Command {
        std::process::Command::new("/nonexistent-irlume-test-tool")
    }

    // Regression: 0a7ab5c + e429106 + ee54b23. One test so the PATH override
    // is mutated in a single place: (a) installed_version must report the
    // package manager's version, not this binary's compile-time one, on an
    // overlaid install; (b) ppa_serves must be true only when the Packages
    // index lists irlume, false on an empty index or HTTP 404; (c) a network
    // failure must be None (unknown), never "not served".
    #[test]
    fn version_base_strips_release_suffixes() {
        assert_eq!(version_base("0.10.0"), "0.10.0");
        assert_eq!(version_base("0.10.0-1.fc44"), "0.10.0");
        assert_eq!(version_base("0.10.0-0ppa1~resolute1"), "0.10.0");
        assert_eq!(version_base("0.7.0-2"), "0.7.0");
        // A distro "+" revision suffix also strips, so a 0.10.0+r1 local
        // package does not read as skewing from a 0.10.0 binary.
        assert_eq!(version_base("0.10.0+g1"), "0.10.0");
        // Nightly snapshots read as the release they follow (ADR-0037 §2).
        assert_eq!(version_base("0.15.0^20261017git3c162b8"), "0.15.0");
        assert_eq!(
            version_base("0.15.0+git139.g3c162b83-0ppa1~resolute1"),
            "0.15.0"
        );
        assert_eq!(version_base("0.15.0.r139.g3c162b83-1"), "0.15.0");
        assert_eq!(
            version_base("0.15.0-1.20261017193000.main.139.g3c162b83.fc44"),
            "0.15.0"
        );
        // Only `.r` followed by a digit starts the AUR's revision count.
        assert_eq!(version_base("1.2.rc"), "1.2.rc");
    }

    #[test]
    fn update_probes_query_the_package_manager_and_the_ppa_index() {
        // No PATH mutation, no FAKE_CURL_MODE, no ENV_LOCK, and no files: each
        // probe takes its tool as a Command PARAMETER (#194), and the fakes
        // are `/bin/sh -c`, so nothing executable is ever written. One fake
        // per behaviour replaces the mode variable.

        // (a) 0a7ab5c: the rpm-owned origins ask rpm, and its answer wins over
        // the running binary's own version.
        assert_eq!(
            installed_version_via(
                &InstallOrigin::Copr,
                fake("printf '9.9.9'"),
                no_tool(),
                no_tool()
            ),
            "9.9.9"
        );
        assert_ne!(env!("CARGO_PKG_VERSION"), "9.9.9");
        assert_eq!(
            installed_version_via(
                &InstallOrigin::LocalRpm(String::new()),
                fake("printf '9.9.9'"),
                no_tool(),
                no_tool()
            ),
            "9.9.9"
        );
        // The nightly Copr asks for the Release too, which names the build
        // (ADR-0037 §2); the fake answers with the query format it was given
        // (`sh -c` numbers the arguments from $0).
        assert_eq!(
            installed_version_via(
                &InstallOrigin::CoprNightly,
                fake(r#"printf '%s' "$2""#),
                no_tool(),
                no_tool()
            ),
            "%{VERSION}-%{RELEASE}"
        );
        assert_eq!(
            installed_version_via(
                &InstallOrigin::ArchGit,
                no_tool(),
                no_tool(),
                fake("printf 'irlume-git 0.15.0.r139.g3c162b83-1\\n'")
            ),
            "0.15.0.r139.g3c162b83-1"
        );
        // Source installs have no owning package; the binary's version is the
        // documented fallback.
        assert_eq!(
            installed_version_via(
                &InstallOrigin::Source,
                fake("printf '9.9.9'"),
                no_tool(),
                no_tool()
            ),
            env!("CARGO_PKG_VERSION")
        );

        // (b) e429106: an index that lists irlume is served; a 200 with an
        // empty index (the lingering-Release case) is NOT.
        assert_eq!(
            ppa_serves_via(
                fake("printf 'Package: irlume\nVersion: 9.9.9\n' | gzip -c; printf '\\n200'"),
                "resolute"
            ),
            Some(true)
        );
        assert_eq!(
            ppa_serves_via(fake("printf '' | gzip -c; printf '\\n200'"), "noble"),
            Some(false)
        );
        // (b) a genuine HTTP 404 (curl -f exit 22, code reported) is "not served".
        assert_eq!(
            ppa_serves_via(fake("printf '\\n404'; exit 22"), "trusty"),
            Some(false)
        );
        // (c) ee54b23: offline / connect failure is unknown, never false.
        assert_eq!(ppa_serves_via(no_tool(), "resolute"), None);
    }

    /// A transient PPA outage (curl -f exit 22 carrying 429/500/503) is not
    /// a verdict: `update` must not tell the user the PPA has nothing for
    /// their series (which also arms the stray/removal note), while the
    /// PPA's own 404 answer stays a real "not served". Mirrors install.sh's
    /// ppa_serves: an outage is not proof of absence. An exit 22 that
    /// reports no code at all proves nothing either way, so it reads as
    /// cannot-tell as well.
    #[test]
    fn ppa_outages_are_not_verdicts_on_the_series() {
        use super::ppa_serves_via;
        for code in ["429", "500", "503"] {
            assert_eq!(
                ppa_serves_via(fake(&format!("printf '\\n{code}'; exit 22")), "resolute"),
                None,
                "an outage ({code}) must read as cannot-tell"
            );
        }
        assert_eq!(
            ppa_serves_via(fake("exit 22"), "resolute"),
            None,
            "an HTTP error with no code reported is cannot-tell"
        );
        assert_eq!(
            ppa_serves_via(fake("printf '\\n404'; exit 22"), "resolute"),
            Some(false),
            "the PPA's own 404 answer stays authoritative"
        );
    }

    #[test]
    fn version_gt_compares_numeric_fields_and_ignores_distro_suffixes() {
        assert!(version_gt("0.3.0", "0.2.9"));
        assert!(version_gt("0.10.0", "0.9.9"), "numeric, not lexicographic");
        assert!(version_gt("1.0", "0.9.9.9"));
        assert!(version_gt("0.2.1", "0.2"), "missing fields count as 0");
        assert!(!version_gt("0.2", "0.2.0"));
        assert!(!version_gt("0.2.1", "0.2.1"));
        // The real call is version_gt(release_tag, installed_version), where the
        // installed side may carry a distro suffix (dpkg "0.2.1-0ppa1~resolute1",
        // pacman "0.1.3-1"): a same-upstream tag must not read as newer, and the
        // next upstream tag must.
        assert!(!version_gt("0.2.1", "0.2.1-0ppa1~resolute1"));
        assert!(version_gt("0.2.2", "0.2.1-0ppa1~resolute1"));
        assert!(!version_gt("0.1.3", "0.1.3-1"));
        assert!(version_gt("0.1.4", "0.1.3-1"));
        // Pre-release tags compare as their base version.
        assert!(!version_gt("1.0.0-rc1", "1.0.0"));
        assert!(!version_gt("1.0.0", "1.0.0-rc1"));
        // A nightly keeps its patch field: not older than its own release's
        // tag, older than the next (ADR-0037 §4).
        for nightly in [
            "0.15.0^20261017git3c162b8",
            "0.15.0+git139.g3c162b83-0ppa1~resolute1",
            "0.15.0.r139.g3c162b83-1",
        ] {
            assert!(!version_gt("0.15.0", nightly), "{nightly}");
            assert!(version_gt("0.15.1", nightly), "{nightly}");
            assert!(!version_gt("0.14.9", nightly), "{nightly}");
        }
        // A nonzero patch field survives the suffix: a 0.15.1 snapshot is not
        // older than v0.15.1, newer than v0.15.0, older than v0.15.2.
        for nightly in [
            "0.15.1+git3.g3c162b83-0ppa1~resolute1",
            "0.15.1^20261017git3c162b8",
            "0.15.1.r3.g3c162b83-1",
        ] {
            assert!(!version_gt("0.15.1", nightly), "{nightly}");
            assert!(version_gt(nightly, "0.15.0"), "{nightly}");
            assert!(version_gt("0.15.2", nightly), "{nightly}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn arch_names_map_x86_64_to_the_per_ecosystem_spellings() {
        assert_eq!(arch_names(), ("amd64", "x86_64", "amd64"));
    }

    #[test]
    fn ubuntu_codename_falls_back_to_version_codename() {
        // Older/derivative os-release files may lack UBUNTU_CODENAME entirely.
        let os = "ID=ubuntu\nVERSION_CODENAME=resolute\n";
        assert_eq!(ubuntu_codename(os).as_deref(), Some("resolute"));
    }

    // The release feed is scraped without a JSON dependency; pin what the
    // scanner keeps (package files) and what it must skip (the release title,
    // checksum files) plus the offline degradation to None/empty.
    #[test]
    fn release_feed_parsing_keeps_only_package_assets() {
        // Env-free and file-free like update_probes above (#194): the feed
        // fetcher takes its curl as a Command parameter.
        let body = r#"{"tag_name": "v9.9.9", "name": "irlume 9.9.9", "assets": [{"name": "irlume_9.9.9_amd64.deb"}, {"name": "irlume-9.9.9-1.fc44.x86_64.rpm"}, {"name": "irlume-9.9.9-1-x86_64.pkg.tar.zst"}, {"name": "SHA256SUMS"}]}"#;
        let rel = latest_release_via(fake(&format!("printf '%s' '{body}'")));
        assert_eq!(rel.tag.as_deref(), Some("v9.9.9"));
        assert_eq!(
            rel.assets,
            vec![
                "irlume_9.9.9_amd64.deb".to_string(),
                "irlume-9.9.9-1.fc44.x86_64.rpm".to_string(),
                "irlume-9.9.9-1-x86_64.pkg.tar.zst".to_string(),
            ],
            "the release title and SHA256SUMS are not package assets"
        );

        // Offline (curl connect failure): unknown, never a false answer.
        let rel = latest_release_via(fake("exit 7"));
        assert_eq!(rel.tag, None);
        assert!(rel.assets.is_empty());
    }

    // Regression: 40f0a4d. The pacman update arm pointed at the retired
    // irlume-VERSION-1-arch.pkg.tar.zst release asset, which no release since
    // 0.1.x attaches; the Arch channel is the AUR. The arm is println-only, so
    // this pins the source text: the needles are assembled at runtime so the
    // test's own source never satisfies (or trips) the checks.
    #[test]
    fn pacman_update_path_points_at_the_aur_not_the_retired_asset() {
        let src = include_str!("commands.rs");
        let aur_clone = format!("{}{}", "aur.archlinux.org/", "irlume.git");
        assert!(
            src.contains(&aur_clone),
            "the AUR clone URL must be offered"
        );
        let aur_helper = format!("{} {}", "yay", "-Syu irlume");
        assert!(
            src.contains(&aur_helper),
            "the AUR helper route must be offered"
        );
        let retired_asset = format!("irlume-{}-1-{}", "{ver}", "{pkg_arch}");
        assert!(
            !src.contains(&retired_asset),
            "the retired .pkg.tar.zst release asset must not be referenced"
        );
        let pacman_u = format!("{} {}", "pacman", "-U");
        assert!(
            !src.contains(&pacman_u),
            "no pacman local-file install of a downloaded asset"
        );
    }
}

/// The scan count irlume prints as health must be the count that can
/// actually match, and "the daemon did not say" must not read as zero.
#[test]
fn usable_scans_counts_only_the_loaded_recognizer() {
    let prof = |live: Option<&str>, counts: &[(&str, usize)], scans: usize| {
        irlume_common::ProfileSummary {
            name: "P".into(),
            scans: (0..scans).map(|i| format!("scan{i}")).collect(),
            scans_by_recognizer: counts.iter().map(|(k, v)| ((*k).to_string(), *v)).collect(),
            live_recognizer: live.map(str::to_string),
            ir: None,
            scan_captured_at: Vec::new(),
            coverage: None,
        }
    };

    // Every template belongs to the loaded space.
    assert_eq!(
        usable_scans(&[prof(Some("embed:a"), &[("embed:a", 11)], 11)]),
        Some(11)
    );
    // The templates belong to a recognizer that is no longer loaded: the
    // profile looks full and can match nothing. This is the case that used to
    // print "11 scan(s) ✅".
    assert_eq!(
        usable_scans(&[prof(Some("embed:b"), &[("embed:a", 11)], 11)]),
        Some(0)
    );
    // Summed across profiles, only the loaded space counting.
    assert_eq!(
        usable_scans(&[
            prof(Some("embed:a"), &[("embed:a", 3)], 3),
            prof(Some("embed:a"), &[("embed:a", 4), ("embed:b", 9)], 13),
        ]),
        Some(7)
    );
    // An older daemon sends no counts: unknown, not zero.
    assert_eq!(usable_scans(&[prof(Some("embed:a"), &[], 11)]), None);
    assert_eq!(usable_scans(&[prof(None, &[("embed:a", 11)], 11)]), None);
    // One silent profile makes the total unknown rather than an undercount.
    assert_eq!(
        usable_scans(&[
            prof(Some("embed:a"), &[("embed:a", 3)], 3),
            prof(None, &[], 5),
        ]),
        None
    );
}

/// `detect` must not decide "not installed" from a list of FHS paths.
///
/// NixOS keeps the binary in /nix/store and links it from
/// /run/current-system/sw/bin, so a packaged and documented install reported
/// `absent: irlumed is not installed` and exit 20, the code an installer
/// reads as "irlume is not on this machine".
#[test]
fn the_daemon_binary_is_found_wherever_the_distro_keeps_it() {
    // The search path is passed IN, never set on the process: the harness runs
    // tests in parallel, and a global PATH change breaks any concurrent test that
    // spawns a program. That is how this first failed in CI, as a package-origin
    // test unwrapping a NotFound under the sanitizer's slower interleaving.
    let dir = std::env::temp_dir().join(format!("irlume-detect-path-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // An empty search path leaves only the FHS answer, and this machine may
    // legitimately have one, so compare against that fact rather than assume.
    let fhs_present = [
        "/usr/local/bin/irlumed",
        "/usr/bin/irlumed",
        "/run/current-system/sw/bin/irlumed",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).exists());
    assert_eq!(irlumed_binary_in(Some(dir.as_os_str())), fhs_present);
    assert_eq!(irlumed_binary_in(None), fhs_present);

    // The Nix-shaped case: nowhere in FHS, but on the search path.
    std::fs::write(dir.join("irlumed"), b"#!/bin/sh\n").unwrap();
    assert!(
        irlumed_binary_in(Some(dir.as_os_str())),
        "a daemon on PATH (a Nix profile link) is installed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(test)]
mod selinux_tests {
    use super::{selinux_policy_candidates, selinux_policy_missing_hint};
    use std::path::Path;

    /// A build that searches the source tree can say "build it"; one that
    /// searches installed paths only cannot, and has to say how to install
    /// or name the module (#1509).
    #[test]
    fn the_missing_module_hint_matches_the_places_the_build_searches() {
        const SOURCE_TREE: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/selinux/irlume.pp"
        );
        const INSTALLED: [&str; 2] = [
            "/usr/share/selinux/packages/irlume.pp",
            "/usr/share/irlume/selinux/irlume.pp",
        ];
        let from_tree = selinux_policy_missing_hint(&[INSTALLED[0], SOURCE_TREE]);
        assert!(from_tree.contains("build it"), "{from_tree}");
        let installed_only = selinux_policy_missing_hint(&INSTALLED);
        assert!(
            installed_only.contains("irlume-selinux"),
            "{installed_only}"
        );
        assert!(
            installed_only.contains("IRLUME_SELINUX_PP"),
            "{installed_only}"
        );
        assert!(!installed_only.contains("build it"), "{installed_only}");
        for hint in [from_tree, installed_only] {
            assert!(hint.starts_with("[selinux] irlume.pp not found"), "{hint}");
        }
        // This build's own hint agrees with its own list.
        let candidates = selinux_policy_candidates();
        let searches_tree = candidates.contains(&SOURCE_TREE);
        assert_eq!(
            selinux_policy_missing_hint(candidates).contains("build it"),
            searches_tree
        );
    }

    /// #1509: release binaries must never embed the build tree's absolute path
    /// (`CARGO_MANIFEST_DIR`), while never falling back to a CWD-relative path
    /// that `sudo irlume selinux load` could resolve inside an attacker's dir.
    #[test]
    fn selinux_policy_candidates_keep_installed_order_and_omit_build_path_in_release() {
        let candidates = selinux_policy_candidates();
        assert!(
            candidates.starts_with(&[
                "/usr/share/selinux/packages/irlume.pp",
                "/usr/share/irlume/selinux/irlume.pp",
            ]),
            "installed system policy paths must come first in priority order: {candidates:?}"
        );
        for path in candidates {
            assert!(
                Path::new(path).is_absolute(),
                "every SELinux policy candidate must be absolute, never cwd-relative: {path}"
            );
        }

        #[cfg(debug_assertions)]
        {
            assert_eq!(candidates.len(), 3, "{candidates:?}");
            assert_eq!(
                candidates[2],
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../packaging/selinux/irlume.pp"
                )
            );
        }

        #[cfg(not(debug_assertions))]
        {
            assert_eq!(
                candidates,
                &[
                    "/usr/share/selinux/packages/irlume.pp",
                    "/usr/share/irlume/selinux/irlume.pp",
                ]
            );
            let manifest_dir = env!("CARGO_MANIFEST_DIR");
            for path in candidates {
                assert!(
                    !path.contains(manifest_dir),
                    "release candidates must not embed CARGO_MANIFEST_DIR: {path}"
                );
            }
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::{
        biopolicy_env_override_active, status_forbid_external_cameras, write_biopolicy_locked,
    };

    #[test]
    fn status_forbid_external_cameras_prefers_daemon_preferences_with_local_fallback() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (dir, _scratch) = crate::testenv::scratch("status-extcam");
        let prev_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
        let prev_forbid = std::env::var_os("IRLUME_FORBID_EXTERNAL_CAMERAS");
        let prev_fixed = std::env::var_os("IRLUME_CAMERA_REQUIRE_FIXED");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");

        let base = irlume_common::PreferencesState {
            face_sensor_policy: irlume_common::config::FaceSensorPolicyObservation::DefaultDual,
            privileged_face_consent: Some(true),
            enforce_biopolicy: Some(false),
            consent_overridden: false,
            biopolicy_overridden: false,
            forbid_external_cameras: None,
        };

        // Daemon value wins over local file state in both directions.
        assert_eq!(
            status_forbid_external_cameras(&irlume_common::PreferencesState {
                forbid_external_cameras: Some(true),
                ..base
            }),
            Some(true)
        );
        std::fs::write(dir.join("settings.conf"), "forbid_external_cameras=1\n").unwrap();
        assert_eq!(
            status_forbid_external_cameras(&irlume_common::PreferencesState {
                forbid_external_cameras: Some(false),
                ..base
            }),
            Some(false)
        );

        // Older daemon omitting forbid_external_cameras (None) falls back to local
        // observation, including the legacy IRLUME_CAMERA_REQUIRE_FIXED=1 gate.
        assert_eq!(status_forbid_external_cameras(&base), Some(true));
        std::fs::remove_file(dir.join("settings.conf")).unwrap();
        std::fs::create_dir(dir.join("settings.conf")).unwrap();
        assert_eq!(status_forbid_external_cameras(&base), None);
        std::env::set_var("IRLUME_CAMERA_REQUIRE_FIXED", "1");
        assert_eq!(status_forbid_external_cameras(&base), Some(true));

        for (var, prev) in [
            ("IRLUME_CONFIG_DIR", prev_cfg),
            ("IRLUME_FORBID_EXTERNAL_CAMERAS", prev_forbid),
            ("IRLUME_CAMERA_REQUIRE_FIXED", prev_fixed),
        ] {
            match prev {
                Some(v) => std::env::set_var(var, v),
                None => std::env::remove_var(var),
            }
        }
    }

    #[test]
    fn biopolicy_ignores_empty_env_and_refuses_malformed_or_duplicate_settings() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (dir, _scratch) = crate::testenv::scratch("biopolicy-strict");
        let prev_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
        let prev_bio = std::env::var_os("IRLUME_ENFORCE_BIOPOLICY");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);

        // Empty/whitespace IRLUME_ENFORCE_BIOPOLICY must not falsely block writes,
        // while explicit values and typos do block.
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
        assert!(!biopolicy_env_override_active());
        for empty in ["", "   "] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", empty);
            assert!(
                !biopolicy_env_override_active(),
                "empty env {empty:?} must not block biopolicy writes"
            );
        }
        for active in ["0", "1", "enabled"] {
            std::env::set_var("IRLUME_ENFORCE_BIOPOLICY", active);
            assert!(
                biopolicy_env_override_active(),
                "active env {active:?} must block biopolicy writes"
            );
        }
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");

        // Pre-write strict guard refuses malformed and duplicate lines without
        // modifying settings.conf.
        let path = dir.join("settings.conf");
        for bad in [
            "enforce_biopolicy: 0\n",
            "enforce_biopolicy=0\nenforce_biopolicy=1\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            let err = write_biopolicy_locked("0")
                .expect_err("malformed or duplicate enforce_biopolicy must be refused");
            assert!(err.to_string().contains("enforce_biopolicy"), "{err}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        }

        // Valid file updates cleanly.
        std::fs::write(&path, "enforce_biopolicy=1\n").unwrap();
        write_biopolicy_locked("0").expect("valid enforce_biopolicy updates");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "enforce_biopolicy=0\n"
        );

        for (var, prev) in [
            ("IRLUME_CONFIG_DIR", prev_cfg),
            ("IRLUME_ENFORCE_BIOPOLICY", prev_bio),
        ] {
            match prev {
                Some(v) => std::env::set_var(var, v),
                None => std::env::remove_var(var),
            }
        }
    }

    #[test]
    fn parse_update_args_accepts_only_known_preview_flags() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(super::parse_update_args(&s(&[])), Ok(false));
        assert_eq!(super::parse_update_args(&s(&["update"])), Ok(false));
        assert_eq!(
            super::parse_update_args(&s(&["update", "--check"])),
            Ok(true)
        );
        assert_eq!(super::parse_update_args(&s(&["update", "-n"])), Ok(true));
        for bad in [
            &["update", "--dryrun"][..],
            &["update", "--check-only"][..],
            &["update", "--check=1"][..],
            &["update", "extra"][..],
        ] {
            let err = super::parse_update_args(&s(bad))
                .expect_err("unknown update flag must be rejected");
            assert!(err.contains("unknown option"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn source_update_instructions_build_tflite_runtime_probe_example() {
        assert!(
            super::SOURCE_UPDATE_BUILD_CMD.contains(
                "cargo build --release --package irlume-vision --example tflite_runtime_probe"
            ),
            "source update command must include mandatory tflite_runtime_probe build: {}",
            super::SOURCE_UPDATE_BUILD_CMD
        );
    }

    #[test]
    fn pkg_step_sudo_program_prefers_fixed_prefix_path_when_present() {
        use irlume_common::platform::SystemCommand;
        for tool in [SystemCommand::Ls, SystemCommand::Dnf, SystemCommand::Apt] {
            let resolved = super::pkg_step_sudo_program(tool);
            match tool.path() {
                Some(fixed) => {
                    assert_eq!(resolved, fixed);
                    assert!(resolved.is_absolute());
                }
                None => assert_eq!(resolved, std::path::PathBuf::from(tool.basename())),
            }
        }
    }

    #[test]
    fn source_install_ort_path_is_recognized_by_ort_on_disk() {
        assert!(super::ort_on_disk(|p| {
            p == "/usr/local/share/irlume/onnxruntime/libonnxruntime.so"
        }));
    }

    #[test]
    fn detect_install_origin_distinguishes_confirmed_absence_from_query_failures() {
        use super::{detect_install_origin_with, InstallOrigin};
        use irlume_common::platform::{DistroFamily, SystemCommand};

        let no_stdout = |_cmd: SystemCommand, _args: &[&str]| None;

        // Fedora: confirmed absent -> Source; rpmdb/exec failure -> Err.
        assert_eq!(
            detect_install_origin_with(
                DistroFamily::Fedora,
                |_, _| Ok((
                    Some(1),
                    "package irlume is not installed\n".into(),
                    String::new()
                )),
                no_stdout,
            ),
            Ok(InstallOrigin::Source)
        );
        assert!(detect_install_origin_with(
            DistroFamily::Fedora,
            |_, _| Ok((
                Some(1),
                String::new(),
                "error: cannot open Packages index using sqlite\n".into()
            )),
            no_stdout,
        )
        .is_err());
        assert!(detect_install_origin_with(
            DistroFamily::Fedora,
            |_, _| Err("could not run rpm: ENOENT".into()),
            no_stdout,
        )
        .is_err());

        // Debian: confirmed absent -> Source; half-installed / dpkg error -> Err.
        assert_eq!(
            detect_install_origin_with(
                DistroFamily::Debian,
                |_, _| Ok((
                    Some(1),
                    String::new(),
                    "dpkg-query: no packages found matching irlume\n".into()
                )),
                no_stdout,
            ),
            Ok(InstallOrigin::Source)
        );
        assert_eq!(
            detect_install_origin_with(
                DistroFamily::Debian,
                |_, _| Ok((Some(0), "unknown ok not-installed".into(), String::new())),
                no_stdout,
            ),
            Ok(InstallOrigin::Source)
        );
        assert_eq!(
            detect_install_origin_with(
                DistroFamily::Debian,
                |_, _| Ok((Some(0), "deinstall ok config-files".into(), String::new())),
                no_stdout,
            ),
            Ok(InstallOrigin::Source)
        );
        assert_eq!(
            detect_install_origin_with(
                DistroFamily::Debian,
                |_, _| Ok((Some(0), "install ok installed".into(), String::new())),
                no_stdout,
            ),
            Ok(InstallOrigin::LocalDeb)
        );
        assert!(detect_install_origin_with(
            DistroFamily::Debian,
            |_, _| Ok((
                Some(0),
                "deinstall reinstreq config-files".into(),
                String::new()
            )),
            no_stdout,
        )
        .is_err());
        assert!(detect_install_origin_with(
            DistroFamily::Debian,
            |_, _| Ok((Some(0), "install ok half-installed".into(), String::new())),
            no_stdout,
        )
        .is_err());
        assert!(detect_install_origin_with(
            DistroFamily::Debian,
            |_, _| Ok((Some(0), "install ok unpacked".into(), String::new())),
            no_stdout,
        )
        .is_err());
        assert!(detect_install_origin_with(
            DistroFamily::Debian,
            |_, _| Ok((
                Some(2),
                String::new(),
                "dpkg-query: error: parsing file '/var/lib/dpkg/status'".into()
            )),
            no_stdout,
        )
        .is_err());

        // Arch: confirmed absent (including benign warning) -> Source; alpm error -> Err.
        assert_eq!(
            detect_install_origin_with(
                DistroFamily::Arch,
                |_, _| {
                    Ok((
                    Some(1),
                    String::new(),
                    "warning: config file /etc/pacman.conf, line 1\nerror: package 'irlume' was not found\n".into()
                ))
                },
                no_stdout,
            ),
            Ok(InstallOrigin::Source)
        );
        assert_eq!(
            detect_install_origin_with(
                DistroFamily::Arch,
                |_, _| Ok((Some(0), "irlume-git\n".into(), String::new())),
                no_stdout,
            ),
            Ok(InstallOrigin::ArchGit)
        );
        assert!(detect_install_origin_with(
            DistroFamily::Arch,
            |_, _| Ok((
                Some(1),
                String::new(),
                "error: failed to initialize alpm library\n".into()
            )),
            no_stdout,
        )
        .is_err());
    }

    #[test]
    fn local_deb_reports_unverified_source_while_ppa_lanes_stay_distinct() {
        use super::{detect_install_origin_with, origin_detail, InstallOrigin, SystemCommand};
        use irlume_common::platform::DistroFamily;

        assert_eq!(
            InstallOrigin::LocalDeb.describe(),
            "local .deb (source unverified)"
        );
        assert_eq!(
            origin_detail(&InstallOrigin::LocalDeb),
            "local .deb (source unverified)"
        );
        assert!(!InstallOrigin::LocalDeb
            .describe()
            .contains("GitHub release asset"));

        let installed = |_: SystemCommand, _: &[&str]| {
            Ok((Some(0), "install ok installed".into(), String::new()))
        };

        // Local rebuild: apt-cache lists only dpkg status -> LocalDeb.
        let local_policy = "\
irlume:
  Installed: 0.21.0
  Candidate: 0.21.0
  Version table:
 *** 0.21.0 100
        100 /var/lib/dpkg/status
";
        let origin = detect_install_origin_with(DistroFamily::Debian, installed, |_, _| {
            Some(local_policy.into())
        })
        .unwrap();
        assert_eq!(origin, InstallOrigin::LocalDeb);
        assert_eq!(origin_detail(&origin), "local .deb (source unverified)");

        // Absent apt metadata -> LocalDeb.
        let origin =
            detect_install_origin_with(DistroFamily::Debian, installed, |_, _| None).unwrap();
        assert_eq!(origin, InstallOrigin::LocalDeb);
        assert_eq!(origin_detail(&origin), "local .deb (source unverified)");

        // Release PPA lane.
        let release_policy = "\
irlume:
  Installed: 0.21.0-1~ubuntu24.04.1
  Candidate: 0.21.0-1~ubuntu24.04.1
  Version table:
 *** 0.21.0-1~ubuntu24.04.1 500
        500 https://ppa.launchpadcontent.net/archledger/irlume/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
";
        let origin = detect_install_origin_with(DistroFamily::Debian, installed, |_, _| {
            Some(release_policy.into())
        })
        .unwrap();
        assert_eq!(origin, InstallOrigin::Ppa);
        assert_eq!(
            origin_detail(&origin),
            "Launchpad PPA (ppa:archledger/irlume)"
        );

        // Nightly PPA lane.
        let nightly_policy = "\
irlume:
  Installed: 0.21.0+git4.gabcdef0-1~ubuntu24.04.1
  Candidate: 0.21.0+git4.gabcdef0-1~ubuntu24.04.1
  Version table:
 *** 0.21.0+git4.gabcdef0-1~ubuntu24.04.1 500
        500 https://ppa.launchpadcontent.net/archledger/irlume-nightly/ubuntu noble/main amd64 Packages
        100 /var/lib/dpkg/status
";
        let origin = detect_install_origin_with(DistroFamily::Debian, installed, |_, _| {
            Some(nightly_policy.into())
        })
        .unwrap();
        assert_eq!(origin, InstallOrigin::PpaNightly);
        assert!(origin
            .describe()
            .contains("Launchpad PPA nightly (ppa:archledger/irlume-nightly)"));
    }

    #[test]
    fn setup_daemon_reach_error_distinguishes_all_four_states() {
        use super::{setup_daemon_reach_error, DaemonReach};
        assert_eq!(setup_daemon_reach_error(DaemonReach::Running), None);

        let starting = setup_daemon_reach_error(DaemonReach::Starting).unwrap();
        assert!(
            starting.contains("still starting") && !starting.contains("systemctl enable --now"),
            "starting daemon must not tell user to enable service: {starting}"
        );

        let denied = setup_daemon_reach_error(DaemonReach::AccessDenied).unwrap();
        assert!(
            denied.contains("access") && !denied.contains("systemctl enable --now"),
            "access-denied socket must not tell user to enable service: {denied}"
        );

        let down = setup_daemon_reach_error(DaemonReach::Down).unwrap();
        assert!(
            down.contains("daemon not reachable") && down.contains("systemctl status irlumed"),
            "{down}"
        );
    }

    #[test]
    fn setup_login_guidance_adapts_to_desktop_mode_exclusions_and_nixos() {
        use super::setup_login_guidance;
        use crate::pamwire::{
            ActiveLoginWiring, ActiveSurfaceDecision, LockSurfaceState, SurfaceReadState,
        };

        let make_decision = |active_dm: Option<&str>,
                             active_greeter: ActiveLoginWiring,
                             lock_surface: Option<LockSurfaceState>,
                             remote_seat_blocked: Option<(&str, &str)>,
                             nixos: bool,
                             rgb_only_tier: bool,
                             active_is_cosmic: bool| {
            let lock_unreadable = lock_surface
                .as_ref()
                .is_some_and(|l| l.read_state != SurfaceReadState::Readable);
            let greeter_uncertain = matches!(
                active_greeter,
                ActiveLoginWiring::UnrecognizedManager { .. }
                    | ActiveLoginWiring::Unreadable { .. }
                    | ActiveLoginWiring::NoActiveManager {
                        any_greeter_face_wired: None,
                        ..
                    }
            );
            let apply_permitted = !(nixos
                || remote_seat_blocked.is_some()
                || greeter_uncertain
                || (rgb_only_tier && lock_unreadable));
            ActiveSurfaceDecision {
                active_dm: active_dm.map(str::to_owned),
                active_greeter,
                lock_surface,
                remote_seat_blocked: remote_seat_blocked
                    .map(|(dm, why)| (dm.to_owned(), why.to_owned())),
                nixos,
                rgb_only_tier,
                face_disabled_method: false,
                apply_permitted,
                active_is_cosmic,
            }
        };

        // 1. COSMIC: must instruct `yes`, never empty Enter.
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("cosmic-greeter"),
            ActiveLoginWiring::Wired {
                service: "cosmic-greeter".into(),
                mode: "on-demand",
            },
            None,
            None,
            false,
            false,
            true,
        ));
        let cosmic = lines.join("\n");
        assert!(
            cosmic.contains("type `yes`") && cosmic.contains("irlume login status"),
            "{cosmic}"
        );
        assert!(
            !cosmic.contains("leave the password empty and press Enter"),
            "COSMIC guidance must not advise empty Enter: {cosmic}"
        );
        assert!(!summary.contains("login enable --apply"), "{summary}");

        // 2. Standard on-demand (plasmalogin unwired).
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("plasmalogin"),
            ActiveLoginWiring::NotWired {
                service: "plasmalogin".into(),
                present: true,
                mode: None,
            },
            None,
            None,
            false,
            false,
            false,
        ));
        let plasma = lines.join("\n");
        assert!(
            plasma.contains("leave the password empty and press Enter")
                && plasma.contains("sudo irlume login enable --apply")
                && summary.contains("sudo irlume login enable --apply"),
            "{plasma} / {summary}"
        );

        // 3. Face-first wired stack: must not prescribe empty Enter or redundant --apply.
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("sddm"),
            ActiveLoginWiring::Wired {
                service: "sddm".into(),
                mode: "face-first",
            },
            None,
            None,
            false,
            false,
            false,
        ));
        let face_first = lines.join("\n");
        assert!(
            face_first.contains("face-first mode")
                && face_first.contains("irlume login status")
                && !face_first.contains("leave the password empty and press Enter")
                && !face_first.contains("login enable --apply")
                && !summary.contains("login enable --apply"),
            "{face_first} / {summary}"
        );

        // 4. NixOS: directs to declarative module config, never `login enable --apply`.
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("gdm"),
            ActiveLoginWiring::NotWired {
                service: "gdm-password".into(),
                present: true,
                mode: None,
            },
            None,
            None,
            true,
            false,
            false,
        ));
        let nixos = lines.join("\n");
        assert!(
            nixos.contains("services.irlume.pam.services")
                && !nixos.contains("login enable --apply")
                && !summary.contains("login enable --apply"),
            "{nixos} / {summary}"
        );

        // 5. Active SDDM with dormant cosmic-greeter installed on disk: must NOT
        // print COSMIC `yes` trigger hint (R2-DIAG-BUG-005).
        let (lines, _) = setup_login_guidance(&make_decision(
            Some("sddm"),
            ActiveLoginWiring::NotWired {
                service: "sddm".into(),
                present: true,
                mode: None,
            },
            None,
            None,
            false,
            false,
            false,
        ));
        let sddm_with_dormant_cosmic = lines.join("\n");
        assert!(
            !sddm_with_dormant_cosmic.contains("type `yes`")
                && sddm_with_dormant_cosmic.contains("leave the password empty and press Enter"),
            "{sddm_with_dormant_cosmic}"
        );

        // 6. Remote-seat LightDM exclusion: NO apply advice in step 6 or summary.
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("lightdm"),
            ActiveLoginWiring::NotWired {
                service: "lightdm".into(),
                present: true,
                mode: None,
            },
            None,
            Some(("lightdm", "XDMCP enabled")),
            false,
            false,
            false,
        ));
        let remote = lines.join("\n");
        assert!(
            remote.contains("excluded")
                && !remote.contains("login enable --apply")
                && !summary.contains("login enable --apply"),
            "{remote} / {summary}"
        );

        // 7. Unrecognized display manager: NO apply advice in step 6 or summary.
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("unmapped"),
            ActiveLoginWiring::UnrecognizedManager {
                dm: "unmapped".into(),
            },
            None,
            None,
            false,
            false,
            false,
        ));
        let unmapped = lines.join("\n");
        assert!(
            unmapped.contains("no PAM wiring recipe")
                && !unmapped.contains("login enable --apply")
                && !summary.contains("login enable --apply"),
            "{unmapped} / {summary}"
        );

        // 8. Unreadable active greeter: NO apply advice in step 6 or summary.
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("gdm"),
            ActiveLoginWiring::Unreadable {
                service: "gdm-password".into(),
                read_state: SurfaceReadState::Unreadable,
            },
            None,
            None,
            false,
            false,
            false,
        ));
        let unreadable = lines.join("\n");
        assert!(
            unreadable.contains("unreadable")
                && !unreadable.contains("login enable --apply")
                && !summary.contains("login enable --apply"),
            "{unreadable} / {summary}"
        );

        // 9. RGB-only tier: scopes guidance to live-session lock screens only.
        let (lines, summary) = setup_login_guidance(&make_decision(
            Some("sddm"),
            ActiveLoginWiring::NotWired {
                service: "sddm".into(),
                present: true,
                mode: None,
            },
            Some(LockSurfaceState {
                id: "kde".into(),
                present: true,
                read_state: SurfaceReadState::Readable,
                mode: None,
            }),
            None,
            false,
            true,
            false,
        ));
        let rgb = lines.join("\n");
        assert!(
            rgb.contains("live-session lock screens only")
                && rgb.contains("does not unlock cold login")
                && summary.contains("lock screen"),
            "{rgb} / {summary}"
        );

        // 10. No active manager and no wired surfaces: neutral trigger overview.
        let (lines, _) = setup_login_guidance(&make_decision(
            None,
            ActiveLoginWiring::NoActiveManager {
                any_greeter_face_wired: Some(false),
                any_lock_face_wired: Some(false),
            },
            None,
            None,
            false,
            false,
            false,
        ));
        let headless = lines.join("\n");
        assert!(
            headless.contains("depend on your desktop and PAM mode")
                && headless.contains("COSMIC")
                && headless.contains("irlume login status"),
            "{headless}"
        );
    }

    #[test]
    fn setup_scoped_cmd_preserves_and_quotes_target_user() {
        use super::setup_scoped_cmd;
        assert_eq!(
            setup_scoped_cmd("irlume enroll --reset", "alice"),
            "irlume enroll --reset --user 'alice'"
        );
        assert_eq!(
            setup_scoped_cmd("irlume recovery setup", "o'brien;id"),
            "irlume recovery setup --user 'o'\"'\"'brien;id'"
        );
    }

    #[test]
    fn observe_install_origin_preserves_unverified_and_partial_confidence() {
        use super::{
            observe_install_origin_with, InstallOrigin, InstallOriginObservation, SystemCommand,
        };
        use irlume_common::platform::DistroFamily;

        // Primary query timeout/failure stays Unverified instead of Source.
        let obs = observe_install_origin_with(
            DistroFamily::Fedora,
            |_, _| Err("rpm query failed (TimedOut)".into()),
            |_, _| Ok(String::new()),
        );
        assert!(
            matches!(obs, InstallOriginObservation::Unverified(_)),
            "{obs:?}"
        );

        // Confirmed absent is Confirmed(Source).
        let obs = observe_install_origin_with(
            DistroFamily::Fedora,
            |_, _| {
                Ok((
                    Some(1),
                    "package irlume is not installed\n".into(),
                    String::new(),
                ))
            },
            |_, _| Ok(String::new()),
        );
        assert_eq!(
            obs,
            InstallOriginObservation::Confirmed(InstallOrigin::Source)
        );

        // Installed package with failed secondary repo query -> InstalledRepoUnverified.
        let obs = observe_install_origin_with(
            DistroFamily::Debian,
            |cmd, _| {
                assert_eq!(cmd, SystemCommand::DpkgQuery);
                Ok((Some(0), "install ok installed".into(), String::new()))
            },
            |_, _| Err("apt-cache timed out".into()),
        );
        assert_eq!(
            obs,
            InstallOriginObservation::InstalledRepoUnverified(InstallOrigin::LocalDeb)
        );
    }

    #[test]
    fn fingerprint_observation_and_setup_helpers_preserve_tristate_and_prerequisites() {
        use super::{
            format_enroll_error, format_status_fingerprint_line, observe_fingerprint_with,
            setup_camera_step, setup_deps_step, setup_fingerprint_step, setup_recovery_step,
            DepsRow, FingerprintObservation, SetupHealthObservation, SetupStepOutcome,
        };

        // Unnamed present reader must NOT be reported absent or skipped (R2-PARITY-032).
        let unnamed = observe_fingerprint_with(Some(true), Vec::new);
        assert_eq!(
            unnamed,
            FingerprintObservation::Present { names: Vec::new() }
        );
        assert!(format_status_fingerprint_line(&unnamed).contains("present"));
        let (_, outcome, _) = setup_fingerprint_step(&unnamed, "tester");
        assert_eq!(outcome, SetupStepOutcome::Manual);

        // Failed D-Bus / timeout stays Unknown, never "none".
        let unknown = observe_fingerprint_with(None, Vec::new);
        assert_eq!(unknown, FingerprintObservation::Unknown);
        let status_unknown = format_status_fingerprint_line(&unknown);
        assert!(status_unknown.contains("unknown") && !status_unknown.contains("none"));
        let (msg, outcome, _) = setup_fingerprint_step(&unknown, "tester");
        assert_eq!(outcome, SetupStepOutcome::Manual);
        assert!(!msg.contains("no fingerprint reader detected"), "{msg}");

        // Optional TPM absent does not fail setup_deps_step (R2-DIAG-BUG-024).
        let (outcome, note) = setup_deps_step(&[
            ("litert backend", DepsRow::Present),
            ("TPM", DepsRow::Missing("no tpm".into())),
            ("camera (v4l)", DepsRow::Present),
        ]);
        assert_eq!(outcome, SetupStepOutcome::Manual);
        assert!(note.contains("optional TPM absent"), "{note}");

        // Capture stop block fails Camera readiness when face is enabled.
        let (outcome, note) = setup_camera_step(
            &SetupHealthObservation {
                answered: true,
                tier: Some("secure".into()),
                rgb: "none".into(),
                ir: "none".into(),
                capture_blocked: true,
            },
            false,
        );
        assert_eq!(outcome, SetupStepOutcome::Failed);
        assert!(note.contains("capture blocked"), "{note}");

        // Fingerprint-only policy (face disabled) skips camera readiness even
        // when the daemon reports tier="none".
        let no_cam_health = SetupHealthObservation {
            answered: true,
            tier: Some("none".into()),
            rgb: "none".into(),
            ir: "none".into(),
            capture_blocked: false,
        };
        assert_eq!(
            setup_camera_step(&no_cam_health, false).0,
            SetupStepOutcome::Failed
        );
        let (fp_only_outcome, fp_only_note) = setup_camera_step(&no_cam_health, true);
        assert_eq!(fp_only_outcome, SetupStepOutcome::Skipped);
        assert!(fp_only_note.contains("not applicable"), "{fp_only_note}");

        // Recovery prerequisites (R2-PARITY-011).
        let (msg, outcome, _) =
            setup_recovery_step(Some((false, false, false, false)), Some(1), "tester");
        assert_eq!(outcome, SetupStepOutcome::Skipped);
        assert!(msg.contains("no TPM"), "{msg}");
        let (msg, outcome, _) =
            setup_recovery_step(Some((false, false, false, true)), Some(0), "tester");
        assert_eq!(outcome, SetupStepOutcome::Manual);
        assert!(msg.contains("no enrollment stored yet"), "{msg}");
        let (msg, outcome, _) =
            setup_recovery_step(Some((true, true, false, true)), Some(1), "tester");
        assert_eq!(outcome, SetupStepOutcome::Manual);
        assert!(
            msg.contains("irlume recovery restore --user 'tester'"),
            "{msg}"
        );

        // Duplicate hardware prefix formatting (R2-VM-BACK-002).
        assert_eq!(
            format_enroll_error("hardware: hardware: : no camera found"),
            "hardware: no camera found"
        );

        // Setup keyring preflight distinguishes non-GNOME session from unwired login stack.
        assert!(matches!(
            super::classify_setup_token_refusal(format!(
                "{}. Run `irlume keyring arm` from a GNOME session",
                crate::gkr_session::NOT_A_GNOME_SESSION
            )),
            super::SetupKeyringPreflight::DeferNonGnomeSession(_)
        ));
        assert!(matches!(
            super::classify_setup_token_refusal("gdm-password is not wired".into()),
            super::SetupKeyringPreflight::DeferForWiring(_)
        ));
    }

    #[test]
    fn immutable_install_origin_detection_never_invokes_dnf_and_distinguishes_bootc_baked() {
        use super::{
            detect_install_origin_for, observe_install_origin_for, update_check_guidance,
            InstallOrigin, InstallOriginObservation, SystemCommand,
        };
        use crate::immutable::{CoprRepoConfig, OstreeStatus};
        use irlume_common::platform::{DistroFamily, ImmutableKind};

        let no_dnf = |cmd: SystemCommand, _: &[&str]| -> Option<String> {
            panic!("immutable detection must never invoke {}", cmd.basename());
        };
        let no_dnf_res = |cmd: SystemCommand, _: &[&str]| -> Result<String, String> {
            panic!("immutable observation must never invoke {}", cmd.basename());
        };
        let rpm_installed = |cmd: SystemCommand, _: &[&str]| {
            assert_eq!(cmd, SystemCommand::Rpm);
            Ok((
                Some(0),
                "irlume-0.22.0-1.fc44.x86_64\n".into(),
                String::new(),
            ))
        };
        let rpm_absent = |cmd: SystemCommand, _: &[&str]| {
            assert_eq!(cmd, SystemCommand::Rpm);
            Ok((
                Some(1),
                "package irlume is not installed\n".into(),
                String::new(),
            ))
        };

        // 1. Silverblue layered stable Copr.
        let layered_status = OstreeStatus {
            layered_irlume_packages: vec!["irlume".into(), "irlume-kcm".into()],
            ..OstreeStatus::default()
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(layered_status.clone()),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(origin, InstallOrigin::OstreeCopr);
        assert!(!origin.is_nightly());

        // 2. Silverblue layered nightly Copr.
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(layered_status.clone()),
            || Some(CoprRepoConfig::Nightly),
            || None,
        )
        .unwrap();
        assert_eq!(origin, InstallOrigin::OstreeCoprNightly);
        assert!(origin.is_nightly());

        // 2b. Architecture-qualified layered base package (`irlume.x86_64`) on
        // a bootc/ostree host classifies as layered Copr, NOT BootcImage.
        let arch_layered_status = OstreeStatus {
            layered_irlume_packages: vec!["irlume.x86_64".into()],
            container_image: Some(
                "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable".into(),
            ),
            ..OstreeStatus::default()
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(arch_layered_status),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(origin, InstallOrigin::OstreeCopr);

        // 2c. Both stable and nightly Copr repos enabled: disambiguate via
        // installed RPM metadata, and never silently default to OstreeCopr on
        // unavailable or ambiguous metadata.
        let rpm_nightly = |cmd: SystemCommand, _: &[&str]| {
            assert_eq!(cmd, SystemCommand::Rpm);
            Ok((
                Some(0),
                "irlume-0.22.0-1.20261231083012123456.main.42.g3c162b83.fc44.x86_64\n".into(),
                String::new(),
            ))
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_nightly,
            no_dnf,
            || Ok(layered_status.clone()),
            || Some(CoprRepoConfig::Both),
            || None,
        )
        .unwrap();
        assert_eq!(origin, InstallOrigin::OstreeCoprNightly);
        assert!(origin.is_nightly());

        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(layered_status.clone()),
            || Some(CoprRepoConfig::Both),
            || None,
        )
        .unwrap();
        assert_eq!(origin, InstallOrigin::OstreeCopr);

        for raw_ambiguous in ["", "irlume-0.22.0-1.custom.fc44.x86_64\n"] {
            let rpm_ambiguous = |cmd: SystemCommand, _: &[&str]| {
                assert_eq!(cmd, SystemCommand::Rpm);
                Ok((Some(0), raw_ambiguous.to_owned(), String::new()))
            };
            let origin = detect_install_origin_for(
                DistroFamily::Fedora,
                Some(ImmutableKind::Ostree),
                rpm_ambiguous,
                no_dnf,
                || Ok(layered_status.clone()),
                || Some(CoprRepoConfig::Both),
                || None,
            )
            .unwrap();
            assert_eq!(
                origin,
                InstallOrigin::OstreeLocalRpm(raw_ambiguous.trim().to_owned()),
                "ambiguous dual-repo metadata must never silently force OstreeCopr"
            );
        }

        // 3. Silverblue layered local RPM (requested-local-packages NEVRA).
        let local_rpm_status = OstreeStatus {
            layered_irlume_packages: vec!["irlume-0.22.0-1.fc44.x86_64".into()],
            ..OstreeStatus::default()
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(local_rpm_status),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::OstreeLocalRpm("irlume-0.22.0-1.fc44.x86_64".into())
        );

        // 3b. Inactive `requested-packages: ["irlume"]` with `"packages": []`
        // on a bootc OCI image classifies as BootcImage, NOT layered Copr.
        let inactive_bootc_status = crate::immutable::parse_rpm_ostree_status_json(
            r#"{
                "deployments": [
                    {
                        "booted": true,
                        "staged": false,
                        "checksum": "aaaa",
                        "container-image-reference": "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable",
                        "requested-packages": ["irlume"],
                        "requested-local-packages": [],
                        "packages": []
                    }
                ]
            }"#,
        )
        .unwrap();
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(inactive_bootc_status),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::BootcImage(
                "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable".into()
            )
        );

        // 4. Universal Blue / bootc image-baked irlume (even when only a subpackage
        // like irlume-bitwarden-polkit is layered on top!) with staged base OS update.
        let bootc_baked = OstreeStatus {
            layered_irlume_packages: vec!["irlume-bitwarden-polkit".into()],
            container_image: Some(
                "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable".into(),
            ),
            pending_base_image_update: true,
            staged_deployment_present: true,
            ..OstreeStatus::default()
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(bootc_baked.clone()),
            || None,
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::BootcImage(
                "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable".into()
            )
        );
        let (obs, pending) = observe_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf_res,
            || Ok(bootc_baked.clone()),
            || None,
            || None,
        );
        assert_eq!(obs, InstallOriginObservation::Confirmed(origin.clone()));
        assert!(pending, "BootcImage must warn on staged base image update");

        // 4b. Unrelated bootc base OS update must NOT trigger pending reboot warning
        // when irlume is Source or SystemdSysext (RPM absent).
        let (obs, pending) = observe_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_absent,
            no_dnf_res,
            || Ok(bootc_baked.clone()),
            || None,
            || None,
        );
        assert_eq!(
            obs,
            InstallOriginObservation::Confirmed(InstallOrigin::Source)
        );
        assert!(
            !pending,
            "Source on bootc must not warn on unrelated base OS update"
        );
        let (obs, pending) = observe_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_absent,
            no_dnf_res,
            || Ok(bootc_baked),
            || None,
            || Some("/run/extensions/irlume".into()),
        );
        assert_eq!(
            obs,
            InstallOriginObservation::Confirmed(InstallOrigin::SystemdSysext(
                "/run/extensions/irlume".into()
            ))
        );
        assert!(
            !pending,
            "SystemdSysext on bootc must not warn on unrelated base OS update"
        );

        // 4c. Freshly staged `rpm-ostree install irlume` (RPM absent on running boot,
        // pending deployment requests `irlume`): classifies as an OSTree origin
        // (NOT Source) and warns before reboot.
        let staged_new_irlume = OstreeStatus {
            target_uninstall_packages: Some(vec!["irlume".into()]),
            container_image: Some(
                "ostree-image-signed:docker://ghcr.io/ublue-os/bluefin:stable".into(),
            ),
            pending_reboot_for_irlume: true,
            staged_deployment_present: true,
            ..OstreeStatus::default()
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_absent,
            no_dnf,
            || Ok(staged_new_irlume.clone()),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::OstreeCopr,
            "staged rpm-ostree install irlume must classify as OstreeCopr, not Source"
        );
        let (obs, pending) = observe_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_absent,
            no_dnf_res,
            || Ok(staged_new_irlume),
            || Some(CoprRepoConfig::Stable),
            || None,
        );
        assert_eq!(
            obs,
            InstallOriginObservation::Confirmed(InstallOrigin::OstreeCopr)
        );
        assert!(
            pending,
            "freshly staged rpm-ostree install irlume must warn before reboot"
        );

        // Staged local RPM before reboot classifies as OstreeLocalRpm, not Source.
        let staged_local_irlume = OstreeStatus {
            target_uninstall_packages: Some(vec!["irlume-0.22.0-1.fc44.x86_64".into()]),
            pending_reboot_for_irlume: true,
            staged_deployment_present: true,
            ..OstreeStatus::default()
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_absent,
            no_dnf,
            || Ok(staged_local_irlume),
            || None,
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::OstreeLocalRpm("irlume-0.22.0-1.fc44.x86_64".into())
        );

        // 4d. Classic non-OCI OSTree (`container_image: None`) with live-applied
        // `rpm -q irlume` (booted deployment does not list layered base irlume
        // yet) MUST NOT be misclassified as `BootcImage("")`.
        let apply_live_silverblue = OstreeStatus {
            layered_irlume_packages: Vec::new(),
            target_uninstall_packages: Some(vec!["irlume".into()]),
            container_image: None,
            pending_reboot_for_irlume: true,
            staged_deployment_present: true,
            ..OstreeStatus::default()
        };
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(apply_live_silverblue),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::OstreeCopr,
            "non-OCI OSTree without container_image must never classify as BootcImage(\"\")"
        );

        // 4e. Single Copr repo (`Stable`) enabled while a nightly RPM is still
        // installed (user swapped `.repo` before switching back) MUST stay
        // `OstreeCoprNightly` via NEVRA inspection.
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_nightly,
            no_dnf,
            || Ok(layered_status.clone()),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::OstreeCoprNightly,
            "installed nightly RPM must classify as OstreeCoprNightly even when only Stable .repo is enabled"
        );

        // 5. NixOS never queries any distro package manager.
        let origin = detect_install_origin_for(
            DistroFamily::Other,
            Some(ImmutableKind::NixOs),
            |cmd, _| panic!("NixOS must not query {}", cmd.basename()),
            no_dnf,
            || panic!("NixOS must not query ostree"),
            || None,
            || None,
        )
        .unwrap();
        assert_eq!(origin, InstallOrigin::NixOs);

        // 6. openSUSE MicroOS / Aeon transactional-update RPM.
        let origin = detect_install_origin_for(
            DistroFamily::Other,
            Some(ImmutableKind::TransactionalUpdate),
            rpm_installed,
            no_dnf,
            || panic!("openSUSE must not query ostree"),
            || None,
            || None,
        )
        .unwrap();
        assert_eq!(origin, InstallOrigin::TransactionalRpm);

        // 7. systemd-sysext on SteamOS / read-only /usr / ostree absent RPM.
        let origin = detect_install_origin_for(
            DistroFamily::Arch,
            Some(ImmutableKind::SteamOs),
            |cmd, _| panic!("SteamOS must not query {}", cmd.basename()),
            no_dnf,
            || panic!("SteamOS must not query ostree"),
            || None,
            || Some("/var/lib/extensions/irlume-0.22.0.raw".into()),
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::SystemdSysext("/var/lib/extensions/irlume-0.22.0.raw".into())
        );

        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_absent,
            no_dnf,
            || Ok(OstreeStatus::default()),
            || None,
            || Some("/run/extensions/irlume".into()),
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::SystemdSysext("/run/extensions/irlume".into())
        );

        // 8. `update --check` guidance covers all immutable origins accurately.
        let ostree_lines = update_check_guidance(&InstallOrigin::OstreeCopr).join("\n");
        assert!(ostree_lines.contains("sudo rpm-ostree upgrade") && !ostree_lines.contains("dnf"));
        let nightly_lines = update_check_guidance(&InstallOrigin::OstreeCoprNightly).join("\n");
        assert!(
            nightly_lines.contains("rpm-ostree upgrade")
                && nightly_lines.contains("irlume-nightly.repo")
        );
        let bootc_lines =
            update_check_guidance(&InstallOrigin::BootcImage("ghcr.io/x:y".into())).join("\n");
        assert!(
            bootc_lines.contains("sudo bootc upgrade") && bootc_lines.contains("Containerfile")
        );
        let tu_lines = update_check_guidance(&InstallOrigin::TransactionalRpm).join("\n");
        assert!(tu_lines.contains("sudo transactional-update pkg up irlume"));
        let sysext_lines = update_check_guidance(&InstallOrigin::SystemdSysext(
            "/run/extensions/irlume.raw".into(),
        ))
        .join("\n");
        assert!(sysext_lines.contains("sudo systemd-sysext refresh"));
        assert!(sysext_lines.contains("/run/extensions/"));
        let persistent_sysext_lines = update_check_guidance(&InstallOrigin::SystemdSysext(
            "/var/lib/extensions/irlume.raw".into(),
        ))
        .join("\n");
        assert!(persistent_sysext_lines.contains("/var/lib/extensions/"));

        // 8b. `requested-local-fileoverride-packages` classifies as OstreeLocalRpm.
        let fileoverride_status = crate::immutable::parse_rpm_ostree_status_json(
            r#"{
                "deployments": [
                    {
                        "booted": true,
                        "staged": false,
                        "checksum": "fo1",
                        "requested-packages": [],
                        "requested-local-packages": [],
                        "requested-local-fileoverride-packages": ["irlume-0.22.0-1.fc44.x86_64"],
                        "packages": []
                    }
                ]
            }"#,
        )
        .unwrap();
        let origin = detect_install_origin_for(
            DistroFamily::Fedora,
            Some(ImmutableKind::Ostree),
            rpm_installed,
            no_dnf,
            || Ok(fileoverride_status),
            || Some(CoprRepoConfig::Stable),
            || None,
        )
        .unwrap();
        assert_eq!(
            origin,
            InstallOrigin::OstreeLocalRpm("irlume-0.22.0-1.fc44.x86_64".into())
        );
        let nix_lines = update_check_guidance(&InstallOrigin::NixOs).join("\n");
        assert!(nix_lines.contains("nixos-rebuild switch"));

        // 9. OstreeLocalRpm Copr migration guidance replaces the pinned local RPM
        // instead of claiming plain `rpm-ostree upgrade` alone migrates, and links
        // only existing user docs.
        let local_check = update_check_guidance(&InstallOrigin::OstreeLocalRpm(
            "irlume-0.22.0-1.fc44.x86_64".into(),
        ))
        .join("\n");
        assert!(
            local_check.contains("IRLUME_FORCE=1 sh install.sh"),
            "{local_check}"
        );
        assert!(!local_check.contains("IRLUME_UPDATE=1"), "{local_check}");
        let migrate =
            super::ostree_local_rpm_recommend_lines("irlume-0.22.0-1.fc44.x86_64").join("\n");
        assert!(
            migrate
                .contains("sudo rpm-ostree install --uninstall irlume-0.22.0-1.fc44.x86_64 irlume"),
            "{migrate}"
        );
        assert!(
            migrate.contains("IRLUME_FORCE=1 sh install.sh"),
            "{migrate}"
        );
        assert!(!migrate.contains("IRLUME_UPDATE=1"), "{migrate}");
        assert!(migrate.contains("docs/user/PLATFORMS.md"), "{migrate}");
        assert!(!migrate.contains("IMMUTABLE.md"), "{migrate}");
        let migrate_fallback = super::ostree_local_rpm_recommend_lines("unsafe;cmd").join("\n");
        assert!(
            migrate_fallback.contains("--uninstall <local-irlume-pkg> irlume"),
            "{migrate_fallback}"
        );
    }
}

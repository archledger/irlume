# Immutable and atomic Linux

This guide covers installing, updating, troubleshooting, and removing irlume on immutable and image-based Linux distributions where `/usr` is read-only or managed atomically.

Installing irlume never modifies `/etc/pam.d` automatically. PAM wiring remains opt-in under writable `/etc` (or declarative system configuration on NixOS), and your password always stays available as the fallback.

## Quick decision table

All packaged channels are `x86_64` only today. The qualification column states only what has actually been verified.

| Distribution family | Install mechanism | Update and remove | Bitwarden polkit | Current qualification status |
|---|---|---|---|---|
| **Fedora Atomic Desktops** (Silverblue, Kinoite, Sway Atomic, Budgie Atomic, COSMIC Atomic) | `scripts/install.sh` or signed Copr `.repo` + `rpm-ostree install --idempotent irlume` | `irlume update` (`rpm-ostree upgrade`) / `irlume uninstall` (`rpm-ostree uninstall`) + reboot | `sudo rpm-ostree install irlume-bitwarden-polkit` + reboot | Automated CLI, installer, and packaging tests plus the [August 25, 2026 Silverblue 44 VM check](../research/2026-08-25-item5-cosmic-silverblue.md) (no live face grants); v0.22.0 Atomic VM and bare-metal qualification pending |
| **Universal Blue** (Bazzite, Bluefin, Aurora) and **Fedora `bootc`** | Option A: `rpm-ostree` layering (`scripts/install.sh`); Option B: bake into OCI image ([Containerfile.example](../../packaging/bootc/Containerfile.example)) | Layered: `rpm-ostree`; Baked (`bootc OCI image`): `sudo bootc upgrade` / edit Containerfile | Layer or bake `irlume-bitwarden-polkit` | Automated `rpm-ostree`/`bootc` status parser, Containerfile, and lifecycle tests; live VM and bare-metal qualification pending |
| **NixOS** | Declarative `nixosModules.irlume` flake module ([NIXOS.md](NIXOS.md)); `scripts/install.sh` prints the flake snippet | `nix flake update && sudo nixos-rebuild switch` / `services.irlume.enable = false` | Declarative `environment.systemPackages` + `security.polkit` | Historical July 2026 VM matrix plus Sept 29, 2026 live-host KDE lock-screen check; current nixpkgs VM and SDDM greeter re-test pending ([NIXOS.md](NIXOS.md#what-was-tested-unverified)) |
| **openSUSE Atomic** (MicroOS, Aeon, Kalpa) | No official openSUSE package yet; build/install via `transactional-update` or experimental `systemd-sysext` | For installed RPMs: `irlume update` (`transactional-update pkg up`) / `irlume uninstall` (`transactional-update pkg rm`) + reboot | Install policy inside `sudo transactional-update shell` + reboot | Automated `/usr/etc/pam.d` PAM materialization and `transactional-update` CLI lifecycle tests; no hosted package and unqualified on live hosts or VMs |
| **SteamOS** (Steam Deck) | Experimental `systemd-sysext` ([build-sysext.sh](../../packaging/sysext/build-sysext.sh)); `scripts/install.sh` refuses `pacman` | Replace or remove the exact detected extension path under `/run/extensions/` or `/var/lib/extensions/` + `sudo systemd-sysext refresh` | Include policy in `systemd-sysext` staging tree | Experimental (unit-tested only): installer guard and builder layout unit-tested; unqualified on SteamOS VMs or Steam Deck hardware |
| **Vanilla OS (`abroot`)** and **generic read-only `/usr`** (GNOME OS, Endless OS, BlendOS) | Experimental `systemd-sysext` ([build-sysext.sh](../../packaging/sysext/build-sysext.sh)) or `abroot shell`; `scripts/install.sh` refuses mutable managers | Replace or remove the exact detected extension path under `/run/extensions/` or `/var/lib/extensions/` + `sudo systemd-sysext refresh` (or `abroot shell`) | Include policy in `systemd-sysext` image (or `abroot shell`) | Experimental (unit-tested only): installer guards and builder layout unit-tested; unqualified on live hosts or VMs |

## Fedora Atomic Desktops

Applies to Fedora Silverblue, Kinoite, Sway Atomic, Budgie Atomic, and COSMIC Atomic (any Fedora-based host booting with `/run/ostree-booted` and `rpm-ostree`).

### Install

Download, inspect, and run the release-pinned installer script ([scripts/install.sh](../../scripts/install.sh), using `v0.22.0` or a newer tag from [Releases](https://github.com/archledger/irlume/releases) or [README.md](../../README.md#install)):

```sh
curl -fsSL https://raw.githubusercontent.com/archledger/irlume/<release-tag>/scripts/install.sh -o install.sh
less install.sh && sh install.sh
```

On Fedora Atomic hosts, `scripts/install.sh`:

1. Fetches the `archledger/irlume` Copr `.repo` for your Fedora release over HTTPS (supporting stable numeric releases, CoreOS dotted `VERSION_ID` values, and, in installer releases newer than `v0.22.0`, Fedora Rawhide via `fedora-rawhide`) and validates that it contains a single canonical `[copr:copr.fedorainfracloud.org:archledger:irlume]` section, `gpgcheck=1`, HTTPS `download.copr.fedorainfracloud.org` URLs, and no foreign sections or path traversal.
2. Installs the file atomically (`0644 root:root`) to `/etc/yum.repos.d/_copr:copr.fedorainfracloud.org:archledger:irlume.repo`.
3. Runs `sudo rpm-ostree install --idempotent --unchanged-exit-77 irlume` (pulling in `irlume-selinux` automatically via weak dependencies).
4. Skips false daemon-inactive warnings on the freshly staged deployment and prints reboot instructions.

Optional subpackages can be layered before or after reboot:

```sh
sudo rpm-ostree install irlume-kcm               # KDE Plasma 6 System Settings module (Kinoite)
sudo rpm-ostree install irlume-bitwarden-polkit  # Bitwarden biometric-unlock polkit policy
```

Reboot to activate the staged deployment:

```sh
systemctl reboot
```

After rebooting, `90-irlume.preset` starts `irlumed.socket`, `irlumed.service`, and `irlume-reconcile.{path,timer,service}` automatically. Verify hardware and SELinux state, then run guided setup:

```sh
irlume doctor
irlume tui
```

#### Copr outages, `IRLUME_UPDATE=1`, and local-RPM migration

Fedora Atomic releases ship through Copr (GitHub Releases have not shipped standalone `.rpm` files since `v0.11.1`). In installer releases newer than `v0.22.0`, if Copr is temporarily unreachable, `scripts/install.sh` reports the Copr error directly instead of attempting a missing GitHub release RPM download; under `IRLUME_UPDATE=1`, it directs Copr-layered hosts to `sudo rpm-ostree upgrade`, directs local-RPM layers to migrate to Copr using the `IRLUME_FORCE=1` command below before upgrading (since `rpm-ostree upgrade` leaves a local RPM pinned), and continues refusing to layer over baked `bootc` or `ostree` base images.

To migrate a booted local RPM install to Copr (or, in installer releases newer than `v0.22.0`, a pending/staged local RPM or `--force-replacefiles` local layer), run `IRLUME_FORCE=1 sh install.sh` (plain `sh install.sh` hits the already-installed guard and exits `0` without touching `rpm-ostree`), which runs `rpm-ostree install --idempotent --unchanged-exit-77 --uninstall <local-spec> irlume` atomically.

#### SELinux enforcing notes

`irlume-selinux` ships the SELinux policy allowing confined display-manager greeters and `polkit-agent-helper-1` (`policykit_auth_t`) to connect to `/run/irlume.sock` under enforcing SELinux. After booting into the layered deployment and wiring login, confirm zero denials with:

```sh
sudo ausearch -m avc -ts recent | grep irlume
```

OSTree keeps `/etc` writable as a persistent three-way-merged overlay, so `sudo irlume login enable --apply` writes `/etc/pam.d` overrides and `.pre-irlume` backups normally and preserves them across deployments.

### Update

Check or apply Copr updates with:

```sh
irlume update --check
sudo irlume update        # runs: rpm-ostree upgrade
systemctl reboot
```

If you opted into the [nightly Copr channel](PLATFORMS.md#nightly-channel) (`_copr:copr.fedorainfracloud.org:archledger:irlume-nightly.repo`), `irlume update` upgrades from nightly via `rpm-ostree upgrade` and prints the exact `.repo` swap plus `sudo rpm-ostree uninstall irlume && sudo rpm-ostree install irlume && sudo systemctl reboot` sequence to return to releases.

### Uninstall

```sh
sudo irlume uninstall              # unwires PAM, wipes state, layers removal
sudo irlume uninstall --keep-data  # keeps enrollment and /etc/irlume
systemctl reboot
```

`irlume uninstall` checks the GNOME keyring token guard upfront before confirmation, PAM unwiring, daemon teardown, and eligible TPM SRK eviction, then runs `rpm-ostree uninstall` across the layered `irlume*` packages listed in `requested-packages`, `requested-local-packages`, or `requested-local-fileoverride-packages` (`irlume`, `irlume-selinux`, `irlume-kcm`) while intentionally leaving `irlume-bitwarden-polkit` in place because it serves Bitwarden rather than `irlume` (matching `dnf remove irlume`). Afterward, it deletes verified regular, non-symlink, single-section `archledger/irlume` (or `archledger/irlume-nightly`) Copr `.repo` files under `/etc/yum.repos.d/` while leaving any multi-section or symlinked `.repo` files untouched and reporting them for manual cleanup. Reboot to finish removing the layered packages.

## Universal Blue and custom `bootc` images

Applies to Universal Blue desktops (Bazzite, Bluefin, Aurora) and custom Fedora `bootc` OCI images.

### Option A: Layer on an existing host

If your Universal Blue or `bootc` host includes `rpm-ostree` and does not already bake `irlume` into the base image, use the exact same `scripts/install.sh` / `rpm-ostree` layering, update, and uninstall workflow documented under [Fedora Atomic Desktops](#fedora-atomic-desktops). Add `irlume-kcm` on KDE images (Aurora, Bazzite KDE) and `irlume-bitwarden-polkit` if you use Bitwarden Flatpak biometric unlock.

### Option B: Bake into a custom OCI image

For pure `bootc` hosts (including hosts without `rpm-ostree`) or declarative image builds, use [packaging/bootc/Containerfile.example](../../packaging/bootc/Containerfile.example) and [packaging/bootc/README.md](../../packaging/bootc/README.md):

```sh
# Fedora bootc default base (quay.io/fedora/fedora-bootc:44)
podman build -f packaging/bootc/Containerfile.example \
  -t localhost/my-irlume-os:latest .

# Universal Blue base image override (Bluefin, Aurora, Bazzite)
podman build \
  --build-arg BASE_IMAGE=ghcr.io/ublue-os/bluefin:stable \
  -f packaging/bootc/Containerfile.example \
  -t localhost/my-bluefin-irlume:latest .
```

What `Containerfile.example` handles for you:

- Fetches and validates the signed `archledger/irlume` Copr `.repo` with `curl` (no `dnf5-plugins` required; handles both integer Fedora `VERSION_ID` and dotted CoreOS versions).
- Uses `dnf5` (falling back to `dnf`) to install `irlume` (edit that command to add `irlume-kcm` and `irlume-bitwarden-polkit`; `irlume-selinux` is pulled in automatically via weak dependencies).
- Removes DNF caches, logs, and build-time `/run/lock/irlume` and `/run/lock/irlume-pam.lock` files created by `%post` tmpfiles so `bootc container lint` (`nonempty-run-tmp`) passes cleanly (`systemd-tmpfiles` recreates them at boot).
- Applies `systemctl --no-reload preset` for `irlumed.socket`, `irlumed.service`, and `irlume-reconcile.{path,timer,service}`. Never wire `/etc/pam.d` inside a Containerfile; enroll and run `sudo irlume login enable --apply` interactively after booting the image.

### How irlume handles image-baked vs layered installs

irlume inspects `rpm-ostree status --json` (with `bootc status --json` fallback) to distinguish whether the base `irlume` RPM is baked into the booted OCI image (`bootc OCI image`) or layered via `rpm-ostree` (even when an optional subpackage such as `irlume-bitwarden-polkit` is layered on top of a baked `irlume`):

- **`scripts/install.sh`:** refuses to layer over an already-baked `bootc` or `ostree` base image (including under `IRLUME_UPDATE=1` and `IRLUME_FORCE=1`).
- **`irlume update` / `irlume update --check`:** on a `bootc OCI image` install, prints `sudo bootc upgrade` and custom Containerfile rebuild guidance instead of invoking `dnf` or `rpm-ostree`.
- **`irlume uninstall`:** refuses cleanly upfront before modifying PAM or local state. To remove a baked install, run `sudo irlume login disable --apply`, remove `irlume` from your Containerfile (or rebase to an image without it), run `sudo bootc upgrade`, reboot, and remove `/var/lib/irlume` and `/etc/irlume` manually if desired.

## NixOS

NixOS manages `/nix/store`, systemd units, and `/etc/pam.d` declaratively through the `nixosModules.irlume` flake module. See the complete guide in [docs/user/NIXOS.md](NIXOS.md).

Summary of immutable lifecycle behavior on NixOS:

- **`scripts/install.sh`:** detects `ID=nixos`, prints the `nixosModules.irlume` flake snippet and link to `docs/user/NIXOS.md`, and exits `0` without changing the system.
- **PAM wiring:** `irlume login enable` and `irlume login disable` refuse upfront; declare services under `services.irlume.pam.services` and rebuild.
- **Updates:** `irlume update` / `--check` directs you to `nix flake update && sudo nixos-rebuild switch`.
- **Removal:** `irlume uninstall` refuses upfront; set `services.irlume.enable = false`, run `sudo nixos-rebuild switch`, and clean `/var/lib/irlume` and `/etc/irlume` manually if desired.
- **Keyring unlock limit:** NixOS supports login-password keyring unlock only (see [Keyring unlock](NIXOS.md#keyring-unlock)).

## openSUSE Atomic (MicroOS, Aeon, Kalpa)

> [!NOTE]
> Official hosted openSUSE RPM packages are not shipped yet. `scripts/install.sh` detects `transactional-update` upfront and refuses to run mutable `dnf` or `zypper` commands against a read-only root.

What irlume already supports on openSUSE Atomic:

- **Hermetic `/usr/etc/pam.d` PAM wiring:** vendor PAM resolution checks `/usr/lib/pam.d/<service>` first and falls back to `/usr/etc/pam.d/<service>` (matching Linux-PAM and openSUSE search order; stack `include` traversal also searches `/etc/pam.d`, `/usr/lib/pam.d`, then `/usr/etc/pam.d`). Running `sudo irlume login enable --apply` materializes a hash-tracked `/etc/pam.d/<service>` override from `/usr/etc/pam.d/<service>`, and `sudo irlume login disable --apply` deletes the unmodified override cleanly back to vendor defaults.
- **Transactional RPM lifecycle:** when a locally built `irlume` RPM is installed in a `transactional-update` root (`openSUSE transactional-update RPM`), `irlume update` runs `sudo transactional-update pkg up irlume` (then `systemctl reboot`) and `irlume uninstall` completes PAM/state teardown before running `sudo transactional-update --non-interactive pkg rm irlume` (then `systemctl reboot`).

Until an official openSUSE package repository exists, install either by building from source inside `sudo transactional-update shell` (see [DEVELOPMENT.md](../architecture/DEVELOPMENT.md)) or by using the experimental `systemd-sysext` workflow below.

## SteamOS, Vanilla OS, and generic read-only `/usr` (`systemd-sysext`)

> [!WARNING]
> **Experimental (unit-tested only).** The `systemd-sysext` builder layout and immutable installer guards are covered by unit tests, but live installations on SteamOS, Vanilla OS, GNOME OS, Endless OS, and BlendOS have not been VM- or hardware-qualified yet.

### Why `scripts/install.sh` refuses mutable installs

- **SteamOS (`ID=steamos` or `/usr/bin/steamos-readonly`):** detected before the Arch package-manager branch so `install.sh` never invokes `pacman`, `yay`, or `paru` against SteamOS's A/B root filesystem, where every OS update wipes `/usr`.
- **Vanilla OS (`ID=vanilla` or read-only `/usr` with `abroot`):** detected before Debian/Ubuntu `apt-get` so `install.sh` never writes to the read-only A/B root.
- **Generic read-only `/usr`:** any other host whose `/usr` mount is read-only refuses mutable package managers upfront rather than failing mid-install with `EROFS`.

### Building and activating a `systemd-sysext` image

[packaging/sysext/build-sysext.sh](../../packaging/sysext/build-sysext.sh) packages a staged FHS tree containing `usr/` (and optional `opt/`) into a reproducible `squashfs` (default, needs `mksquashfs`) or `erofs` (needs `mkfs.erofs`) `.raw` image, or a validated directory tree (`--dir-only`).

> [!IMPORTANT]
> **SELinux-enforcing hosts require `--format erofs --selinux-file-contexts`:** Unlabeled `squashfs` images (`mksquashfs -no-xattrs`) are for **non-SELinux hosts only** (SteamOS, Debian, Ubuntu, Vanilla OS, Arch). Merging an unlabeled sysext on a SELinux-enforcing host (such as Fedora CoreOS or Fedora Atomic) relabels `/usr/bin` and `/usr/lib64` to `unlabeled_t` and immediately breaks `sudo` and confined services. Use `--format erofs --selinux-file-contexts /etc/selinux/targeted/contexts/files/file_contexts` so `mkfs.erofs` embeds target SELinux contexts (`usr_t`, `bin_t`, `lib_t`, `systemd_unit_file_t`) cleanly without root privileges.

```sh
# Non-SELinux hosts only (SteamOS, Vanilla OS, Debian/Ubuntu, Arch):
SOURCE_DATE_EPOCH=0 sh packaging/sysext/build-sysext.sh \
  --staging-dir ./staged-root \
  --output ./dist/irlume.raw \
  --name irlume \
  --os-id _any \
  --strip-host-state

# SELinux-enforcing hosts (Fedora CoreOS, Fedora Atomic, RHEL/CentOS):
SOURCE_DATE_EPOCH=0 sh packaging/sysext/build-sysext.sh \
  --staging-dir ./staged-root \
  --output ./dist/irlume.raw \
  --name irlume \
  --os-id fedora \
  --os-version-id 45 \
  --format erofs \
  --selinux-file-contexts /etc/selinux/targeted/contexts/files/file_contexts \
  --strip-host-state
```

Useful options in `packaging/sysext/build-sysext.sh`:

- `--name NAME`: writes `/usr/lib/extension-release.d/extension-release.<NAME>` with `ID`, `ARCHITECTURE=x86-64`, `EXTENSION_RELOAD_MANAGER=1`, and `SYSEXT_SCOPE=system`. The `--output` stem must equal `NAME` or start with `NAME_` (for example `irlume.raw` or `irlume_0.22.0.raw`).
- `--os-id ID` / `--os-version-id VER` / `--sysext-level LEVEL`: restrict the extension to a specific host `os-release` `ID` (defaults to `--os-id _any`). Any non-`_any` `--os-id` fails closed unless `--os-version-id` or `--sysext-level` (writing `VERSION_ID` / `SYSEXT_LEVEL`) is supplied; passing `--os-version-id` or `--sysext-level` with `--os-id _any` is rejected because `systemd-sysext(8)` ignores both when `ID=_any`.
- `--version VER`: records optional `IMAGE_VERSION=<VER>` metadata.
- `--format squashfs|erofs`: selects the filesystem image format (default `squashfs`, non-SELinux hosts only); emits `<output-dir>/SHA256SUMS` (override with `--checksum-file PATH`).
- `--selinux-file-contexts PATH`: passes `--file-contexts=<PATH>` to `mkfs.erofs` (requires `--format erofs` and a readable regular file; rejected with `--format squashfs` or `--dir-only`). Image builds targeting a known SELinux-enforcing `--os-id` (`fedora`, `fedora-coreos`, `rhel`, `centos`, `almalinux`, `rocky`, `bazzite`, `bluefin`, `aurora`) fail closed (exit `2`) unless `--selinux-file-contexts` is provided or `--allow-unlabeled-selinux` is explicitly passed for non-enforcing systems; `--os-id _any` without `--selinux-file-contexts` emits a warning on stderr.
- `--allow-unlabeled-selinux`: explicit opt-in to build an unlabeled image for a known SELinux-enforcing `--os-id` when targeting a non-enforcing host.
- `--dir-only`: outputs a validated extension directory instead of a `.raw` image.
- `--strip-host-state`: excludes top-level `etc/` and `var/` from the staging tree with a reminder instead of failing closed. The builder always rejects `/usr/lib/os-release`, `/usr/lib/initrd-release`, special files, and symlinks escaping `usr/` or `opt/`.

### Installing companion host files and activating

Because `systemd-sysext` overlays only `/usr` (and optional `/opt`), install host files under `/etc` separately and let `systemd-tmpfiles` create `/var/lib/irlume` and `/run/lock/irlume`:

```sh
# 1. Install the dedicated retry-reset PAM service on the host
sudo install -Dm0644 packaging/pam/irlume-retry-reset /etc/pam.d/irlume-retry-reset

# 2. Place the verified extension image under /var/lib/extensions/
sudo install -Dm0644 ./dist/irlume.raw /var/lib/extensions/irlume.raw

# 3. Enable systemd-sysext across reboots, merge the extension, apply tmpfiles, and start irlumed
sudo systemctl enable systemd-sysext.service
sudo systemd-sysext refresh
sudo systemd-tmpfiles --create irlume.conf
sudo systemctl daemon-reload
sudo systemctl enable --now irlumed.socket irlumed.service
```

Check `systemd-sysext status` and `irlume doctor`, then run `irlume tui` or `sudo irlume login enable --apply`.

### Updating, removing, and OS-update caveats

- **Update:** replace your installed `irlume` extension image (under `/var/lib/extensions/` or `/run/extensions/`, matching the path reported by `irlume doctor` / `irlume update --check`) with the new image and run `sudo systemd-sysext refresh && sudo systemctl restart irlumed`.
- **Remove:** `irlume uninstall` detects active or installed extensions (`/run/extensions/irlume`, `/run/extensions/irlume.raw`, `/var/lib/extensions/irlume.raw`, `/var/lib/extensions/irlume-<ver>.raw`, `/var/lib/extensions/irlume_<ver>.raw`, or `/var/lib/extensions/irlume/`) and refuses package-manager removal cleanly upfront, printing the exact detected path to remove. Run:
  ```sh
  sudo irlume login disable --apply
  sudo systemctl disable --now irlumed.socket irlumed.service
  sudo rm -f /var/lib/extensions/irlume.raw   # or the exact /run/extensions/... or /var/lib/extensions/... path reported by irlume uninstall (use -rf for an unpacked directory)
  sudo systemd-sysext refresh
  ```
  Then remove `/etc/pam.d/irlume-retry-reset`, `/var/lib/irlume`, and `/etc/irlume` manually if desired.
- **SteamOS A/B survival caveats:** storing the image in `/var/lib/extensions/` avoids direct edits to `/usr` (which SteamOS A/B updates wipe), unlike temporary `sudo steamos-readonly disable` changes. However, SteamOS updates can still bump glibc, PAM, or systemd ABIs or reset `/etc` merge state. After every SteamOS update, check `systemd-sysext status` and `irlume doctor`; if the extension fails to merge or `irlumed` is stopped, password login remains intact.
- **Vanilla OS (`abroot`):** you can either use `systemd-sysext` as above or stage binaries and polkit files inside an `abroot shell` transaction and reboot. `irlume uninstall` refuses direct `/usr` deletion and prints the exact `login disable` plus `abroot shell` / `systemd-sysext refresh` steps.

## Bitwarden polkit on immutable hosts

Bitwarden's **Unlock with system authentication** requires `com.bitwarden.Bitwarden.policy` in `/usr/share/polkit-1/actions/`. Because `polkitd` compiles in that path with no `/etc` fallback, `sudo irlume bitwarden setup --apply` refuses on immutable hosts rather than failing with `EROFS` or clashing with declarative/A/B ownership, and prints your host's supported route:

| Immutable host | How to install `com.bitwarden.Bitwarden.policy` |
|---|---|
| **Fedora Atomic / Universal Blue (layered)** | `sudo rpm-ostree install irlume-bitwarden-polkit && sudo systemctl reboot` |
| **Custom `bootc` image** | Add `irlume-bitwarden-polkit` to the `"$dnf" -y install` line in `Containerfile.example`, rebuild, run `sudo bootc upgrade`, and reboot |
| **NixOS** | Provide `share/polkit-1/actions/com.bitwarden.Bitwarden.policy` in a package under `environment.systemPackages` (`nixosModules.irlume` already sets `security.polkit.enable = true`) and run `sudo nixos-rebuild switch` |
| **openSUSE Atomic** | Install `crates/irlume-cli/resources/com.bitwarden.Bitwarden.policy` to `/usr/share/polkit-1/actions/com.bitwarden.Bitwarden.policy` inside `sudo transactional-update shell` (or a package) and reboot |
| **SteamOS / Vanilla OS / generic read-only `/usr`** | Include `usr/share/polkit-1/actions/com.bitwarden.Bitwarden.policy` in your `systemd-sysext` staging tree and refresh (or on Vanilla OS via `abroot shell` + reboot) |

After rebooting or refreshing your extension, verify registration and wire polkit PAM if not already enabled:

```sh
pkaction --action-id com.bitwarden.Bitwarden.unlock --verbose
irlume bitwarden status
sudo irlume login enable --with-polkit --apply
```

See [Application prompts](APP-INTEGRATION.md#bitwarden-specifics) for Bitwarden desktop settings and security guarantees.

## Troubleshooting, `irlume doctor`, and support reports

### Pending reboot detection (`install-origin`)

`irlume doctor` checks `rpm-ostree status --json` and `bootc status --json` under the `install-origin` check:

- When no `irlume` deployment change is pending, `install-origin` reports `Info` with the detected origin (for example `rpm-ostree Copr (archledger/irlume)`, `bootc OCI image (<ref>)`, `openSUSE transactional-update RPM`, `systemd-sysext extension (<path>)`, or `NixOS declarative package (nixosModules.irlume)`).
- When a staged deployment adds, upgrades, or removes layered `irlume*` packages (or updates the base OCI image when `irlume` is baked into a `bootc OCI image`), `install-origin` reports a warning: `<origin> (staged deployment pending reboot)`. Reboot with `systemctl reboot` to activate the staged deployment.
- Older rollback deployments and unrelated base OS updates on `systemd-sysext` hosts do not trigger false pending-reboot warnings.

`irlume support-report` remains backward-compatible with Machine API Contract 1 and maps immutable install origins onto the existing Contract 1 `install_channel` values (`fedora_copr`, `fedora_copr_nightly`, `local_rpm`, or `source`).

### Useful inspection commands

```sh
irlume doctor
irlume login status
rpm-ostree status           # Fedora Atomic / Universal Blue
bootc status                # bootc OCI hosts
systemd-sysext status       # systemd-sysext hosts
sudo ausearch -m avc -ts recent | grep irlume   # SELinux denials (Fedora)
```

### Rolling back PAM or an OS deployment

- **Remove irlume PAM wiring only:** `sudo irlume login disable --apply` restores `.pre-irlume` backups and removes unmodified `/etc/pam.d` overrides materialized from `/usr/lib/pam.d` or `/usr/etc/pam.d` (on NixOS, remove entries under `services.irlume.pam.services` and rebuild). See [Turning irlume off](DISABLE.md) and [PAM wiring reference](../reference/PAM-WIRING.md).
- **Roll back the OS deployment:** if a layered or image update breaks a host outside PAM, boot the previous deployment or generation (`sudo rpm-ostree rollback`, `sudo bootc rollback`, `sudo transactional-update rollback`, or select an earlier NixOS boot menu generation).
- For camera, daemon, or recognition troubleshooting, see [Debugging](DEBUGGING.md).

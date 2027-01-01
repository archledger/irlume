# Platform support

This page separates current shipped behavior, package install lanes, and dated hardware validation results. Recorded hardware tests apply only to the named build and environment, not every later release; inferred compatibility is marked explicitly.

If you run irlume on hardware or a distro not listed here, share your distro, camera, and `irlume doctor` output (you may redact your account name and any added camera serial number) via [GitHub Issues](https://github.com/archledger/irlume/issues/new/choose).

<a id="v0140-behavior-and-support-boundaries"></a>

## Current behavior and support boundaries

| Surface | Shipped behavior | Qualification or limit |
|---|---|---|
| Login, lock, `sudo`, and polkit | IR-backed face authentication on supported PAM surfaces; fingerprint works as an `fprintd` companion | Face plus fingerprint means either factor, not required two-factor authentication. |
| RGB-only cameras | Allowed only on recognized live-session lock screens (independent of optional `biopolicy`) | Cold login, GDM (including GDM lock), `sudo`, polkit, and secret release refuse face authentication and fall back to the password provider. |
| Start and consent | Empty Enter on supported on-demand greeters; `yes` on COSMIC and privileged prompts (`sudo`, polkit) | Older/undetected GNOME and unknown greeters can use face-first. Owners can waive privileged `yes` ([SUDO.md](SUDO.md)); `privileged_grouped_pad_evidence` runs default-on. Stale qualification can run a delayed background measurement ([LIMITATIONS.md](../reference/LIMITATIONS.md)). |
| Password and cancellation | Face refusal returns to the password provider; daemon windows and disconnect checks bound attempts | No simultaneous password entry or universal Esc/typing cancel during a synchronous scan. OS `pam_faillock` stays independent ([DESKTOP-AUTH.md](DESKTOP-AUTH.md)). |
| Stored enrollment | Primary and secondary embeddings use AES-256-GCM under the TPM template key | Pre-v0.14 plaintext secondary stores migrate on the next authorized write, not on install or read; older plaintext files and backups retain their earlier exposure. No-TPM hosts remain root-only plaintext ([SECURITY_AT_REST.md](../security/SECURITY_AT_REST.md)). |
| Multiple cameras | Enrolled groups with scoped scans, calibration, and authorization | Exact enrolled pair required; no arbitrary RGB/IR mixing or automatic docking failover. Experimental IR-only resolves primary and added enrolled pairs ([ADR-0024](../architecture/adr/0024-multi-camera-enrollment.md), [ADR-0028](../architecture/adr/0028-ir-only-secondary-cameras.md)). |
| Keyring and app vaults | TPM-backed GNOME/KDE keyring unlock; Bitwarden polkit quick unlock | First vault unlock still requires your master password. KeePassXC and 1Password are not qualified ([APP-INTEGRATION.md](APP-INTEGRATION.md)). |
| KDE settings | Read-only KCM dashboard launching TUI actions | Native privileged GUI controls are not shipped; NixOS KCM runtime loading is unverified and off by default ([KCM.md](KCM.md)). |
| MIPI/IPU and YUYV IR cameras | Census identifies unsupported MIPI/IPU pipelines; descriptor-attested YUYV IR supported on experimental split pairs or access-hardened IR nodes | Detection is not a capture backend. Ordinary IR requires an 8-bit grey stream and illumination evidence; YUYV-only IR requires [ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) attestation plus either experimental split-pair opt-in or an access-hardened IR node (`72-irlume-ir-nodes.rules`, `#1069`). |
| Inference acceleration | CPU only | GPU and NPU inference were removed before any release ([ADR-0038](../architecture/adr/0038-remove-gpu-inference.md), [ADR-0039](../architecture/adr/0039-remove-npu-inference.md)). |

<a id="unreleased-rgb-only-shared-greeter-admission"></a>

## RGB-only shared-greeter admission

irlume does not infer lock-screen unlock from `/run/user/<uid>`. Dedicated locker services keep their existing policy, while shared greeters require strict session binding:

- **GDM:** GDM's separate worker does not expose a qualified transaction-purpose binding over irlume's current protocol. **RGB-only GDM requests always fall back to password, including GDM screen unlock.** IR-backed authentication keeps its normal policy.
- **COSMIC (`cosmic-greeter`):** RGB-only face requires the requesting PID to belong to the user's active local graphical `logind` session, verified again before grant delivery. In the Fedora 44 / COSMIC 1.8.0 check, the locker runs under the user manager without a `logind` session for its PID and therefore falls back to password.
- **COSMIC on-demand prompt:** `cosmic-greeter` ignores empty Enter, so on-demand wiring shows a hidden `Password or yes for face:` prompt. Initiation and password fallback are verified; genuine face grants on COSMIC remain unqualified (see [request-purpose evidence](../research/2026-09-20-shared-greeter-purpose.md) and [COSMIC frontend checks](../research/2026-09-21-cosmic-frontend.md)).

## Install lane per distro

All packaged lanes are `x86_64` only today (the arm64 blocker is ONNX Runtime + rebuild validation, not application code).

| Distro | Package lane | Notes |
|---|---|---|
| Fedora (current stable + Rawhide) | Copr `archledger/irlume` (`dnf copr enable` + `dnf install irlume`) | SELinux policy ships as `irlume-selinux`; optional `irlume-kcm` and `irlume-bitwarden-polkit`. |
| Fedora Atomic Desktops (Silverblue, Kinoite, Sway/Budgie/COSMIC Atomic) | Copr `archledger/irlume` via `scripts/install.sh` or `rpm-ostree install --idempotent irlume` | Layered RPM + reboot; optional `irlume-kcm` and `irlume-bitwarden-polkit` ([IMMUTABLE.md](IMMUTABLE.md)). |
| Universal Blue (Bazzite, Bluefin, Aurora) and Fedora `bootc` | `rpm-ostree` layering or custom OCI image ([Containerfile.example](../../packaging/bootc/Containerfile.example)) | Distinguishes layered vs image-baked (`bootc OCI image`) updates and removal ([IMMUTABLE.md](IMMUTABLE.md)). |
| Ubuntu (current LTS: 26.04) | PPA `ppa:archledger/irlume` | Current LTS only. |
| Debian 12+, Ubuntu 22.04/24.04, Mint, Pop!_OS, Zorin, elementary | Universal `.deb` from [Releases](https://github.com/archledger/irlume/releases) | Requires glibc 2.35+. |
| Arch | AUR [`irlume`](https://aur.archlinux.org/packages/irlume) | Builds from the signed release tag; weights come from `models-v2`. |
| NixOS | `nixosModules.irlume` flake module | Declarative daemon and PAM wiring (`login enable`/`disable` and `uninstall` refuse; `install.sh` prints the flake snippet); login-password keyring unlock only ([NIXOS.md](NIXOS.md), [IMMUTABLE.md](IMMUTABLE.md)). |
| openSUSE Atomic (MicroOS, Aeon, Kalpa) | No hosted openSUSE package yet | Hermetic `/usr/etc/pam.d` PAM materialization and `transactional-update` CLI lifecycle supported; build/install via `transactional-update` or experimental `systemd-sysext` ([IMMUTABLE.md](IMMUTABLE.md)). |
| SteamOS, Vanilla OS (`abroot`), generic read-only `/usr` | Experimental `systemd-sysext` ([build-sysext.sh](../../packaging/sysext/build-sysext.sh)) | `scripts/install.sh` refuses mutable package managers to protect A/B and read-only `/usr` hosts ([IMMUTABLE.md](IMMUTABLE.md)). |
| Other Linux | From source | Rust 1.88+ and ONNX Runtime 1.24+ ([DEVELOPMENT.md](../architecture/DEVELOPMENT.md)). |

If an older `install.sh` run left the Ubuntu PPA configured on an unsupported Ubuntu release (such as 22.04), `apt update` fails with `does not have a Release file`. Remove it with `sudo add-apt-repository --remove ppa:archledger/irlume` (`irlume update` flags this and `irlume uninstall` cleans it up).

## Nightly channel

Nightly packages track `main` so you can test fixes before the next release ([ADR-0037](../architecture/adr/0037-nightly-channel.md)). Nightly builds pass CI checks but skip release gates (install matrix, upgrade/rollback tests, hardware qualification) and carry no SBOM, VEX, or SLSA provenance. They can break face login; your password stays unaffected.

| Distro | Install nightly | Update | Return to stable release |
|---|---|---|---|
| Fedora | `sudo dnf copr enable archledger/irlume-nightly && sudo dnf install irlume` | `sudo dnf upgrade --refresh irlume` (every `main` merge) | `sudo dnf copr disable archledger/irlume-nightly && sudo dnf copr enable archledger/irlume && sudo dnf distro-sync --skip-unavailable irlume irlume-selinux irlume-kcm` |
| Arch | `yay -S irlume-git` (optional `irlume-kcm-git`) | `yay -Syu --devel` or `paru -Syu --devel` | `yay -S irlume` (include `irlume-kcm` if installed) |
| Ubuntu 26.04 | `sudo add-apt-repository ppa:archledger/irlume-nightly && sudo apt install irlume` | `sudo apt update && sudo apt install --only-upgrade irlume` (at most daily) | `sudo add-apt-repository --remove ppa:archledger/irlume-nightly && sudo add-apt-repository ppa:archledger/irlume && sudo apt install --allow-downgrades irlume/resolute` (include `irlume-kcm/resolute` if installed) |

Enable only the nightly lane if you want nightly updates. Nightly versions sort after the latest tag and before the next release (`0.15.0.r139.g3c162b83` on AUR, `0.15.0+git139.g3c162b83-0ppa1~resolute1` on PPA). `irlume doctor` (`install-origin`) and `irlume update` detect and follow the active nightly lane automatically, including Fedora Atomic and Universal Blue hosts layered from `archledger/irlume-nightly` via `rpm-ostree` ([IMMUTABLE.md](IMMUTABLE.md#fedora-atomic-desktops)).

## Release upgrade validation

Clean-install checks do not prove upgrade or rollback safety. Follow [Package upgrade and rollback validation](../architecture/UPGRADE-VALIDATION.md) for the disposable Debian/Ubuntu, Arch, and Fedora guest procedure. A passing package upgrade does not extend the hardware qualification below.

<a id="validated-on-real-hardware"></a>

## Recorded hardware and installation validation

Baseline hardware review: **v0.14.0, reviewed September 19, 2026** (summarizing September 17 attended results and September 19 release checks in [the dated validation record](../validation/2026-09-19-support-baseline.md)). The generated [hardware matrix](../reference/HARDWARE.md) keeps earlier measurements separately; newer point releases keep per-release verification notes in release notes and `CHANGELOG.md`.

| Platform | Machine / camera | Tier | Exercised scope |
|---|---|---|---|
| Fedora 44 KDE (Wayland) | ASUS Zenbook S 14, integrated IR | IR/Secure | Reference install: `plasmalogin` greeter, lock screen, face-`sudo`, TPM keyring unlock, SELinux enforcing, calibration, multi-boot audits |
| Ubuntu 26.04 LTS GNOME | ThinkPad X13 Yoga G4, Chicony RGB + Synaptics fingerprint | Convenience | PPA install, lock-screen unlock, fingerprint companion, password-only login/`sudo` refusals, AppArmor enforcing (zero denials) |
| Arch | Desktop, Logitech BRIO + NexiGo N930W | IR/Secure | Sept 17 pre-v0.13 dual grants with default PAD, camera churn, hotplug, attack controls; Sept 19 v0.14 upgrade and KCM loadtest (separate campaigns) |
| Debian 12 | Container (no camera) | None | Source build, `.deb` install, `irlume doctor` |
| External IR | NexiGo HelloCam N930W (`3443:c803`) | IR/Secure | Photo, screen, and replay PAD denials; daemon-to-password fallback |
| External IR | Logitech BRIO 4K (`046d:085e`) | Link-dependent | Historical USB2/USB3 link measurements plus Sept 17 sequential dual grants with default PAD and scoped print/phone refusals |

### Logitech Brio 4K: capability depends on the USB link

Measured August 6–7, 2026 (USB2 `#187` session and USB3 dark room):

- **USB3 required for IR emitter:** On USB3, the emitter strobes on alternate frames after cold re-enumeration with no extension-unit write (dark mean `0.6`, lit `126` to `224`). On USB2, the emitter never strobes, so secure auth works only with external ambient IR.
- **Historical dual-stream note:** In the August probe, held dual streams failed with `QBUF EINVAL` on both links while sequential capture succeeded on both. The IR sensor delivers `340x340 GREY` at ~19 fps regardless of requested size.
- Later September 17 sequential dual-policy authentication with default PAD succeeded on USB3 (see [the validation record](../validation/2026-09-19-support-baseline.md)); this does not qualify USB2 dark-room use or every BRIO firmware revision.

### Buying an external camera: what the model name does not tell you

- **Model names cover multiple hardware revisions.** For example, the tested NexiGo HelloCam N930W is `3443:c803`, whereas `3443:930d` includes both RGB-only units and `640x360 GREY` IR units (`#449`, `#1311`). irlume includes a built-in emitter rule for `3443:930d` guarded by single-configuration and Microsoft XU descriptor checks (`IRLUME_IR_EMITTER` and `ir-setup` override it). Always verify nodes with `irlume doctor` and inspect unknown emitters with `sudo irlume ir-setup --dry-run` before allowing writes.
- **"Windows Hello compatible" is not enough.** Microsoft allows RGB-only, IR-only, and combined RGB+IR designs. Check for a `GREY` or `Y`-family format in `irlume doctor`, do not guess from `/dev/video*` node counts, and verify emitter control availability.
- **Unmeasured popular models:** Dell UltraSharp WB7022 and Lenovo 510 / Performance FHD have no reproducible Linux IR+emitter reports here yet, so do not purchase them on this project's say-so.
- **Cue calibration note:** Recognition calibrates per enrollment, while liveness cue floors were tuned on Zenbook and NexiGo modules (see [Per-camera cue tuning](../reference/TRACING.md#per-camera-cue-tuning-and-ir-debug-variables)). The initial Arch/Ubuntu survey lives in [the cross-distro survey](../cross-distro/2026-07-01-arch-ubuntu-survey.md).

## Login managers

`irlume login enable` selects a PAM recipe for your detected login manager. Most modern greeters use on-demand empty Enter (`yes` on COSMIC); older or undetected stacks can use face-first compatibility wiring. Preview the plan before applying.

| Login manager | Status |
|---|---|
| Plasma Login Manager (`plasmalogin`) | Validated live on hardware, daily-driven |
| KDE lock screen (`kde`) | Validated live on hardware, daily-driven |
| GDM (`gdm-password`) | On-demand for GNOME 46+ (measured on 50, inferred for 46–49); older/undetected GNOME uses face-first |
| SDDM (`sddm`) | Wired and exercised in the login-manager matrix |
| LightDM (`lightdm`, gtk/slick, X11) | Wired and exercised in the login-manager matrix |
| `greetd` (`tuigreet`) | Wired and exercised in the login-manager matrix |
| COSMIC (`cosmic-greeter`) | Explicit `yes` prompt, password fallback, and vendor override verified on Fedora 44 / COSMIC 1.8.0; genuine face grants unqualified; user-manager locker fails RGB-only session binding |
| `ly` (TUI) | Detected, wired, and password fallback verified; live face login not driven, so face-first wiring is the conservative default |
| `polkit-1` (Bitwarden, `pkexec`) | Validated live on Bitwarden Flatpak (originally pre-v0.12 head-nod; current confirmation is typed `yes`) |

For custom Wayland lockers wired with `ondemand` face unlock, `hyprlock` with `general:ignore_empty_input = true` (common with native `hyprlock` fingerprint auth) or `swaylock -e` (`--ignore-empty-password`) drops empty Enter before PAM sees it; set `ignore_empty_input = false` or omit `-e` so empty Enter reaches `pam_irlume.so` ([DESKTOP-AUTH.md](DESKTOP-AUTH.md)).

<a id="not-tested-yet-reports-welcome"></a>

## Limited qualification and untested configurations

- **openSUSE (Tumbleweed/Leap and Atomic MicroOS/Aeon/Kalpa):** No hosted openSUSE package yet; from-source builds and live openSUSE Atomic VM/hardware qualification are unconfirmed. Hermetic `/usr/etc/pam.d` override handling and `transactional-update` CLI lifecycle commands are unit-tested ([IMMUTABLE.md](IMMUTABLE.md)).
- **Fedora Atomic Desktops, Universal Blue, and `bootc`:** [August 25, 2026 Silverblue 44 VM validation](../research/2026-08-25-item5-cosmic-silverblue.md) covered layered install, SELinux enforcing, `/etc/pam.d` wiring, password fallback, disable, and removal (no live face grants). Kinoite, Universal Blue (Bazzite, Bluefin, Aurora), custom `bootc` images, current-release Atomic upgrades and uninstall, and live bare-metal face grants on Atomic desktops remain unqualified ([IMMUTABLE.md](IMMUTABLE.md)).
- **SteamOS, Vanilla OS (`abroot`), and generic read-only `/usr` (`systemd-sysext`):** Immutable installer guards and `packaging/sysext/build-sysext.sh` layout checks are unit-tested only; live deployments on SteamOS, Vanilla OS, and other read-only `/usr` distros are experimental and unqualified ([IMMUTABLE.md](IMMUTABLE.md)).
- **Ubuntu derivatives:** Pop!_OS 24.04 COSMIC `.deb` install and Cinnamon/Mint prompt wiring have separate records (not an all-derivative qualification); Zorin and elementary remain unconfirmed.
- **Arch derivatives:** Manjaro and EndeavourOS via AUR are community-tested only.
- **NixOS:** Login-password keyring unlock only; VM greeter matrix from initial module landing has not been re-run against current nixpkgs, and physical-hardware face login is unreported ([NIXOS.md](NIXOS.md)).
- **Non-8-bit IR formats (`Y16`, `Y10`, `Y12`, `NV12`):** Refused explicitly (`#358`) because they expose no sensor ceiling for IR exposure checks. YUYV-only IR cameras (such as ThinkPad T480 `5986:1141`, `#887`) require descriptor attestation, per-burst [ADR-0031](../architecture/adr/0031-descriptor-attested-yuyv-luma-ir.md) checks, and either experimental split-pair opt-in or an access-hardened IR node (`72-irlume-ir-nodes.rules`, `#1069`; reporter-evidenced grant on T480; broader qualification stays open).
- **musl distros (Alpine):** Untested; release binaries target glibc.

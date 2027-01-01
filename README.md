<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner.svg">
  <img src="docs/assets/banner.svg" alt="irlume: face authentication for Linux" width="320">
</picture>

### Your face or fingerprint unlocks Linux

Login, lock screen, `sudo`, and app prompts like Bitwarden. In the dark, with an
IR camera. Enrollment stores embeddings, never images. Password fallback stays available.

[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Linux-1f2328)
![Built with Rust](https://img.shields.io/badge/built%20with-Rust-dea584)
![Packaged](https://img.shields.io/badge/packaged-Fedora%20·%20Arch%20·%20Debian%2FUbuntu%20·%20NixOS-2ea44f)
[![Version](https://img.shields.io/github/v/release/archledger/irlume?label=version&color=dc354a)](https://github.com/archledger/irlume/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/archledger/irlume/badge)](https://scorecard.dev/viewer/?uri=github.com/archledger/irlume)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13671/badge)](https://www.bestpractices.dev/projects/13671)
[![AI-assisted](https://img.shields.io/badge/AI--assisted-human--directed-7c5cbf)](docs/user/FAQ.md#is-this-ai-generated)

**[Website](https://irlume.org/)** · **[Compare](https://irlume.org/compare/)** · **[Setup](docs/user/SETUP.md)** · **[Commands](docs/reference/COMMANDS.md)** · **[Limits](docs/reference/LIMITATIONS.md)** · **[Verify](docs/security/VERIFY.md)** · **[FAQ](docs/user/FAQ.md)** · **[Discussions](https://github.com/archledger/irlume/discussions)** · **[Problems?](.github/SUPPORT.md)** · **[All docs](docs/README.md)**

<br>

<img src="docs/assets/irlume-demo.gif" alt="irlume TUI walkthrough: Simple Mode Overview Hero readiness card and 2x2 tiles, Faces and 2x half-block enrollment framing viewfinder, Login and Apps PAM matrix with inline TPM Password Wallet, 9-page Advanced Mode Diagnostics, Cameras, Camera Controls, 3-node TPM Unlock Pipeline, and Ctrl+K Command Palette" width="760">

<sub>Rendered directly from the current <code>irlume tui</code> interface using
synthetic sample data: Simple Mode Overview and Faces, the 2x half-block
enrollment framing viewfinder, Login &amp; Apps PAM matrix with inline TPM 2.0
Password Wallet, the 9-page Advanced Mode cockpit (Diagnostics, Cameras,
Camera Controls, and TPM Unlock Pipeline), and the <code>Ctrl+K</code> fuzzy
Command Palette. See [TUI.md](docs/reference/TUI.md) for static screenshots
and controls, and [COMMANDS.md](docs/reference/COMMANDS.md) for the CLI.</sub>

</div>

---

> [!IMPORTANT]
> **Anti-spoofing models stay on by default because infrared alone does not
> block printed photos** (69 of 70 passed IR-only liveness in
> [measured tests](https://irlume.org/research/ir-photo-spoofing/)).
> To stop photo and screen attacks, irlume runs RGB and IR presentation-attack
> models (ViT RGB and FLIR IR, per authentication route) and checks their
> SHA-256 manifest at startup (logging a warning on mismatch by default; set
> `IRLUME_MODELS_STRICT=1` to refuse unverified weights).
>
> If a required check is missing, disabled, or fails, irlume refuses face
> authentication and falls back to your password. Read
> **[Limits](docs/reference/LIMITATIONS.md)** before wiring this into anything
> that matters.

<br>

<div align="center">

| Capability | Details |
|:--|:--|
| **Works in the dark** | Uses your infrared (Windows Hello) camera and emitter; camera and lighting limits are in [Platforms](docs/user/PLATFORMS.md) |
| **Login, lock, and prompts** | Login and lock screens (GNOME, KDE, Cinnamon, Omarchy; XFCE screensaver is unsupported, see [Limits](docs/reference/LIMITATIONS.md)), plus opt-in `sudo` and polkit prompts |
| **Unlocks your keyring** | Seals your keyring secret in TPM 2.0 so a face match opens GNOME Keyring or KWallet without a second prompt ([Keyring guide](docs/user/KEYRING.md)) |
| **No photos saved** | Stores mathematical face embeddings only, encrypted with your TPM when present (root-only plaintext without a TPM; [details](docs/security/SECURITY_AT_REST.md)) |
| **Choose face or password** | Press Enter on an empty login field (or type `yes` at `sudo`) to scan, or type your password to skip the camera. GDM with GNOME < 46, undetected GNOME versions, and unknown greeters scan automatically ([desktop flow](docs/user/DESKTOP-AUTH.md)) |
| **Anti-spoofing by default** | Runs RGB and IR anti-spoofing models plus cross-spectrum checks; measured photo and screen refusals with [explicit test limits](docs/reference/LIMITATIONS.md) |
| **Safe password fallback** | Any refusal or camera error returns to your password prompt; desktop delays and OS account lockouts still apply ([support boundaries](docs/user/PLATFORMS.md#v0140-behavior-and-support-boundaries)) |
| **Native Rust packages** | Packaged authentication binaries without a Python, dlib, or pip stack; distro and camera support are tracked in [Platforms](docs/user/PLATFORMS.md) |
| **Guided repair** | Interactive TUI (Simple and Advanced modes, mouse and keyboard) fixes common faults, and PAM wiring survives distro updates |

</div>

<br>

## Before you install

**Requirements:** x86-64 Linux with `systemd` and PAM. A TPM 2.0 is strongly recommended for encrypted templates and keyring unlock. Your hardware determines what unlocks:

| Hardware | What unlocks | Notes |
|:--|:--|:--|
| **Paired RGB + IR (Windows Hello) camera** | Login screen, lock screen, opt-in `sudo` and polkit, TPM keyring unlock, works in the dark | Default policy needs paired RGB and 8-bit grey IR streams with qualified illumination (IR-only is experimental opt-in: [Experimental modes](docs/reference/EXPERIMENTAL-MODES.md), [Platforms](docs/user/PLATFORMS.md), [Hardware](docs/reference/HARDWARE.md)) |
| **Standard RGB webcam** | Supported live-session lock screens only | Never cold login, GDM lock, `sudo`, polkit, or keyring by design |
| **Fingerprint reader** | Companion factor via `fprintd` | Works alongside face or in fingerprint-only fallback |

**Can this lock you out?** No. Installing the package never modifies `/etc/pam.d`, and standard refusals, timeouts, or camera errors return `PAM_IGNORE` so your normal password always works.

- **Turn off PAM wiring (Fedora, Ubuntu, Debian, Arch):** run `sudo irlume login disable --apply` (if a GNOME keyring token guard requires `--force`, see [Turning irlume off](docs/user/DISABLE.md)).
- **Turn off PAM wiring (NixOS):** `irlume login disable` refuses even with `--force`; remove the entries under `services.irlume.pam.services` and rebuild ([NixOS](docs/user/NIXOS.md)).

## Install

Install from your distribution's native channel (recommended):

```sh
# Fedora (Copr)
sudo dnf copr enable archledger/irlume && sudo dnf install irlume

# Ubuntu 26.04 (PPA)
sudo add-apt-repository ppa:archledger/irlume && sudo apt install irlume

# Arch (AUR; use yay, paru, or build from aur.archlinux.org/packages/irlume)
yay -S irlume

# Debian 12+ and Ubuntu 22.04/24.04 (verify SHA256SUMS.asc first)
sudo apt install ./irlume_*.deb
```

- **Ubuntu 22.04/24.04 and derivatives (Mint, Pop!_OS, Zorin, elementary):** download the universal `.deb` from GitHub [Releases](https://github.com/archledger/irlume/releases) and verify `SHA256SUMS.asc`, or use the verified installer script below.
- **Immutable and atomic Linux (Fedora Atomic, Universal Blue, `bootc`, openSUSE Atomic, SteamOS, Vanilla OS):** see [docs/user/IMMUTABLE.md](docs/user/IMMUTABLE.md) for `rpm-ostree` layering via `install.sh`, custom `bootc` Containerfiles, `irlume-bitwarden-polkit`, and experimental `systemd-sysext` builds.
- **NixOS:** use `nixosModules.irlume` from this flake ([docs/user/NIXOS.md](docs/user/NIXOS.md)).
- **Direct signed downloads & channel table:** GitHub [Releases](https://github.com/archledger/irlume/releases) attach the universal `.deb` and Arch `.pkg.tar.zst` packages alongside `SHA256SUMS.asc`, SBOMs, VEX, and provenance (verify `SHA256SUMS.asc` before installing downloaded packages; see [Verification](docs/security/VERIFY.md)). For Fedora (Copr), Ubuntu 26.04 (PPA), Arch (AUR), and NixOS (flake), see [install lanes per distro](docs/user/PLATFORMS.md#install-lane-per-distro).
- **Nightly builds:** to test fixes before the next release, see the [nightly channel](docs/user/PLATFORMS.md#nightly-channel) (unreleased: no release checks, and it can break face login; your password still works).

<details>
<summary>Or use the one-step installer script (inspect first)</summary>

<br>

Download and inspect the release-pinned script before running it:

```sh
curl -fsSL https://raw.githubusercontent.com/archledger/irlume/v0.22.0/scripts/install.sh -o install.sh
less install.sh && sh install.sh
```

The script installs the appropriate package for your distro, pins release signing key `F350 5339 8E3C 80FE 2089 1B82 C10B 8492 BD7F 30C6`, verifies `SHA256SUMS.asc` before installing any release asset, and never modifies `/etc/pam.d`.

</details>

Then check your hardware and run guided setup:

```sh
irlume doctor    # what your hardware supports
irlume tui       # guided enrollment and wiring
```

Or open **Irlume** from your application menu. It runs the same TUI as your
normal user in the terminal selected by your desktop. Privileged changes ask
for authorization when you choose them. If your desktop cannot select a
terminal, run `irlume tui` in one you opened yourself.

On KDE Plasma 6, install the optional `irlume-kcm` package for an Irlume page
in System Settings. It shows status, diagnostics, cameras, and login wiring;
interactive changes open the TUI. See [KDE System Settings](docs/user/KCM.md) for
package availability and the optional NixOS configuration.

## Verification and supply chain

- **Reproduce every claim yourself:** [Verification](docs/security/VERIFY.md) maps template encryption, anti-spoofing readings, accuracy benchmarks, and build checks to commands you can run locally.
- **Signed releases and SLSA provenance:** Releases publish GPG-signed `SHA256SUMS.asc` (key committed at [`.github/release-signing-key.asc`](.github/release-signing-key.asc)) and a provenance bundle (`multiple.intoto.jsonl`, verified with `gh attestation verify` for releases after `v0.16.0`, or `slsa-verifier` for `v0.16.0` and older; see [Verification](docs/security/VERIFY.md)).
- **SBOM, VEX, and build inputs:** Releases include per-crate CycloneDX SBOMs ([SBOM integrity](docs/security/SBOM-INTEGRITY.md)) and an OpenVEX advisory statement; [Reproducibility](docs/security/REPRODUCIBILITY.md) documents pinned inputs and limits.
- **No bundled telemetry:** The bundled ONNX Runtime is built from upstream source without Microsoft's telemetry provider and gated in CI ([ADR-0044](docs/architecture/adr/0044-bundled-onnxruntime-built-without-telemetry.md)).

## Documentation

The project website at [irlume.org](https://irlume.org/) publishes quick-reference
pages for [comparing Linux face authentication tools](https://irlume.org/compare/),
[validated IR cameras and emitters](https://irlume.org/hardware/),
[IR photo-spoofing measurements](https://irlume.org/research/ir-photo-spoofing/),
and [TPM 2.0 keyring unlock](https://irlume.org/guides/tpm-keyring/).

The [documentation index](docs/README.md) lists all repository user guides,
reference material, security documentation, and architecture decisions.
See [Contributing](.github/CONTRIBUTING.md) for project guidelines.

## Status

**v0.22.0 is the latest published release.**
Recorded face-authentication results cover Fedora, Ubuntu and
Arch; Debian install checks and a NixOS module are also available. Build and
test dates differ: see the [support matrix and dated validation record](docs/user/PLATFORMS.md).
Self-tested against ISO/IEC 30107-3, not
lab-certified. Interfaces may shift before 1.0. Validated cameras are listed
in [Hardware compatibility](docs/reference/HARDWARE.md) (generated from measured
evidence, never hand-edited); dated captures live in the
[validation record](docs/validation/2026-09-19-support-baseline.md).

For changes by version and historical measurements, see the
[changelog](CHANGELOG.md) and [release notes](https://github.com/archledger/irlume/releases):
[Discussions](https://github.com/archledger/irlume/discussions) ·
[Issues](https://github.com/archledger/irlume/issues) ·
[Security](.github/SECURITY.md)

## Support the project

irlume is maintained by one person. Starring the repository, sharing working
or broken laptop and IR camera reports in
[Discussions](https://github.com/archledger/irlume/discussions/categories/hardware-distros)
or [Issues](https://github.com/archledger/irlume/issues/new/choose), and
reporting reproducible bugs all help the project grow.

Maintaining a security-critical authentication daemon across Fedora, Ubuntu,
Debian, Arch, and Nix takes real time and out-of-pocket cost: test IR cameras
and laptops, build and test infrastructure, and ongoing security maintenance.
If irlume saves you time every day, please consider sponsoring development
through [GitHub Sponsors](https://github.com/sponsors/archledger),
[Ko-fi](https://ko-fi.com/archledger), or
[PayPal](https://www.paypal.me/WisbendjiFimerlus). The project stays free and
GPL-3.0-or-later either way.

<p align="center">
  <a href="https://github.com/sponsors/archledger"><img src="https://img.shields.io/badge/GitHub%20Sponsors-sponsor-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="GitHub Sponsors"></a>
  <a href="https://ko-fi.com/archledger"><img src="https://img.shields.io/badge/Ko--fi-donate-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white" alt="Ko-fi"></a>
  <a href="https://www.paypal.me/WisbendjiFimerlus"><img src="https://img.shields.io/badge/PayPal-donate-00457C?style=for-the-badge&logo=paypal&logoColor=white" alt="PayPal"></a>
</p>

---

<div align="center">

**GPL-3.0-or-later** · no CLA, no commercial relicensing · [credits](docs/reference/CREDITS.md)

<sub>Built with Rust and AI assistance, human-directed ([details](docs/user/FAQ.md#is-this-ai-generated)) ·
Windows Hello is a Microsoft trademark; irlume is independent · your face stays yours</sub>

</div>

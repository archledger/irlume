# Downstream packaging reference

One-page guide for distribution packagers and downstream maintainers building `irlume` packages. For per-distro recipe internals (Copr, Launchpad PPA, Debian nfpm, Arch PKGBUILD, Nix), see [packaging/README.md](../../packaging/README.md). For release sign-off and upgrade checks, see [RELEASING.md](../architecture/RELEASING.md) and [UPGRADE-VALIDATION.md](../architecture/UPGRADE-VALIDATION.md).

## Build and runtime dependencies

- **Rust toolchain:** MSRV **1.88** (`edition = "2021"`, `Cargo.lock` locked; [Cargo.toml](../../Cargo.toml)). `fuzz/` is a separate nightly workspace excluded from release builds.
- **System build libraries:** `clang` / `libclang` (`v4l2-sys-mit` bindgen), Linux kernel headers (`<linux/videodev2.h>`), `pkg-config`, `linux-pam` headers, `tpm2-tss` headers, `dbus` and `systemd` headers (see per-distro package lists in [DEVELOPMENT.md](../architecture/DEVELOPMENT.md)).
- **Optional KDE module (`kcm/`):** CMake + Qt 6 + KDE Frameworks 6 (`irlume-kcm` is a read-only C++/QML plugin linking distro Qt/KF6 libraries; see [KCM.md](../user/KCM.md)).

### Pinned Git crate dependencies and offline vendoring

Two Rust dependencies are pinned by exact commit revision in [Cargo.toml](../../Cargo.toml) (and frozen in `Cargo.lock`) rather than pulled from crates.io:

| Crate | Repository | Purpose |
|:--|:--|:--|
| `pamlume` | `github.com/archledger/pamlume` ([ADR-0012](../architecture/adr/0012-maintain-pamsm-github-fork.md)) | Maintained Linux-PAM service module FFI bindings |
| `tss-esapi` | `github.com/archledger/rust-tss-esapi` | TPM 2.0 ESAPI bindings with project patches |

For offline distribution builders (Launchpad PPA, Koji/Copr, isolated chroots), run `mkdir -p .cargo && cargo vendor --locked vendor > .cargo/config.toml` (or merge its source-replacement output into your existing Cargo configuration; see [`scripts/build-ppa-source.sh`](../../scripts/build-ppa-source.sh)) during source tarball preparation, then build with `--offline --locked` (or `--frozen --offline`). See [REPRODUCIBILITY.md](../security/REPRODUCIBILITY.md) for exact pinned inputs.

## Bundled runtimes and model weights

| Component | Version / source | Integrity & policy | Packaging location |
|:--|:--|:--|:--|
| **ONNX Runtime** | **1.32.0** (`api-24` ABI), custom no-telemetry build ([ADR-0044](../architecture/adr/0044-bundled-onnxruntime-built-without-telemetry.md)) | Pinned SHA-256 in [`scripts/fetch-ort.sh`](../../scripts/fetch-ort.sh); symbol-gated without telemetry | Arch uses system `onnxruntime` (>= 1.24); Fedora bundles under `/usr/share/irlume/onnxruntime`; Debian/Ubuntu bundles under `/opt/irlume/onnxruntime` with `ORT_DYLIB_PATH` unit drop-in; NixOS (`nix/module.nix`) bundles `1.32.0` via `ORT_DYLIB_PATH` |
| **TFLite C runtime** | `libtensorflowlite_c.so` (built from pinned TensorFlow `v2.19.0`, `ubuntu:22.04` glibc/libstdc++ floor) | Signed checksums on `tflite-runtime-v2.19.0` release | Bundled at `/usr/share/irlume/tflite/` on Fedora, Arch, Debian, and PPA (first path `irlumed` probes). NixOS does not bundle it yet; users set `IRLUME_TFLITE_LIB` manually and `nix/module.nix` defaults the mesh to `face_landmark.onnx` |
| **ML models** | `models-v2` GitHub release assets + git-tracked `face_landmarks_detector.tflite` ([models/README.md](../../models/README.md)) | Permissive MIT / Apache-2.0 BOM only (GPLv3-compatible); SHA-256 pinned in [`models/SHA256SUMS`](../../models/SHA256SUMS) and embedded into `irlumed` at build time | Fetched and SHA-256-verified at build time from `models-v2` (directly by Fedora spec, Arch PKGBUILD, and Nix flake, or via [`scripts/fetch-models.sh`](../../scripts/fetch-models.sh) in `.deb`/PPA builds); installed to `/usr/share/irlume/models/` so end-user installs need no download |

## Installed files and system integration

Every package recipe sets its public homepage (`URL` / `Homepage` / `url` / `meta.homepage`) to `https://irlume.org/` while keeping source tarballs, model downloads, and VCS fields pinned to `https://github.com/archledger/irlume`.

Every FHS package ships these components together (upgrade daemon, CLI, PAM module, and helpers in lockstep, then restart `irlumed`):

- **Binaries:** `/usr/bin/irlume`, `/usr/bin/irlumed`, and private helpers under `/usr/libexec/irlume/` (`irlume-gkr-unlock`, `irlume-kwallet-init`) and `/usr/libexec/irlume-password-verify`.
- **PAM modules:** `pam_irlume.so` and `pam_irlume_view.so` in the distro's PAM security directory (Fedora `/usr/lib64/security/`, Debian/Ubuntu `/usr/lib/x86_64-linux-gnu/security/`, Arch `/usr/lib/security/`), plus `/etc/pam.d/irlume-retry-reset`.
- **Systemd units and tmpfiles:** `irlumed.service`, `irlumed.socket`, `irlume-reconcile.{path,timer,service}`, LightDM private PAM view units and `lightdm.service.d` drop-in, and `tmpfiles.d/irlume.conf` (applied before daemon start).
- **udev and polkit:** `72-irlume-ir-nodes.rules` (sorts between `70-uaccess.rules` and `73-seat-late.rules` to keep `NO_RECORDS_YUYV_IR` IR nodes root-only), plus polkit actions for enrollment and recovery authorization. On Fedora, [packaging/fedora/irlume.spec](../../packaging/fedora/irlume.spec) also defines the optional `irlume-bitwarden-polkit` (`BuildArch: noarch`, `Requires: polkit`) subpackage installing `/usr/share/polkit-1/actions/com.bitwarden.Bitwarden.policy` for immutable Fedora Atomic and `bootc` hosts where `/usr` is read-only.
- **MAC policies:** AppArmor profile `packaging/apparmor/usr.bin.irlumed` (Debian/Ubuntu, Arch; reloaded on upgrade); Fedora ships the `irlume-selinux` subpackage.
- **Desktop entry:** `io.github.archledger.Irlume.desktop` and SVG icon under `/usr/share/applications/` and `/usr/share/icons/hicolor/scalable/apps/`.
- **Camera profiles (ADR-0023):** `/usr/share/irlume/cameras.d/` (`0755`) plus any shipped `cameras.d/*.toml` files (`0644`; `cameras.d/README.md` stays in source only). On NixOS, `nix/package.nix` installs them to `$out/share/irlume/cameras.d/` and binds the compiled default path to the store directory.

Packages must **never** wire `pam_irlume.so` into `/etc/pam.d/*` automatically during installation; PAM wiring is opt-in via `sudo irlume login enable --apply` (or `nixosModules.irlume` on NixOS; see [NIXOS.md](../user/NIXOS.md)).

## Immutable image and extension recipes

- **Fedora `irlume-bitwarden-polkit` subpackage:** defined in [packaging/fedora/irlume.spec](../../packaging/fedora/irlume.spec) (`BuildArch: noarch`, `Requires: polkit`) and parity-checked by `scripts/check-packaging-parity.sh` against `crates/irlume-cli/resources/com.bitwarden.Bitwarden.policy`.
- **`bootc` and Universal Blue OCI images:** [packaging/bootc/Containerfile.example](../../packaging/bootc/Containerfile.example) and [packaging/bootc/README.md](../../packaging/bootc/README.md) validate and install the signed `archledger/irlume` Copr `.repo` via `curl` (no `dnf5-plugins` required), install `irlume` (and optional `irlume-kcm` / `irlume-bitwarden-polkit`) via `dnf5`/`dnf`, clear DNF caches and build-time `/run/lock/irlume*` entries so `bootc container lint` passes, and apply `90-irlume.preset` without wiring `/etc/pam.d`.
- **Experimental `systemd-sysext` builder:** [packaging/sysext/build-sysext.sh](../../packaging/sysext/build-sysext.sh) builds reproducible `squashfs` (non-SELinux hosts only) or `erofs` `.raw` images (or `--dir-only` trees) with `/usr/lib/extension-release.d/extension-release.<NAME>`, strict `/etc`, `/var`, `/usr/lib/os-release`, and symlink-escape rejection, and `SHA256SUMS`. For SELinux-enforcing hosts (such as Fedora CoreOS or Fedora Atomic), pass `--format erofs --selinux-file-contexts /etc/selinux/targeted/contexts/files/file_contexts` so merged `/usr` directories keep target SELinux labels instead of `unlabeled_t` (known SELinux-enforcing `--os-id` targets fail closed without `--selinux-file-contexts` unless `--allow-unlabeled-selinux` is passed). This lane is experimental (unit-tested only on SteamOS, Vanilla OS, and non-SELinux hosts; full face-grant qualification pending); see [IMMUTABLE.md](../user/IMMUTABLE.md).

## Verification commands for packagers

```sh
# 1. Verify cross-lane declaration parity (helpers, units, tmpfiles, udev, AppArmor, cameras.d, pamlume pin, hardware matrix)
bash scripts/check-packaging-parity.sh

# 2. Verify a downloaded release asset set (GPG signature, SHA256SUMS, package layout, no /home builder paths)
python3 scripts/verify-release-assets.py /path/to/downloaded-assets

# 3. Generate per-crate CycloneDX SBOMs and OpenVEX document for a release tag
bash scripts/generate-release-sbom.sh <version> <asset-dir>
python3 scripts/generate-vex.py --version <version> --out <asset-dir>/irlume-<version>-vex.json
```

For SBOM contract checks, see [SBOM-INTEGRITY.md](../security/SBOM-INTEGRITY.md). For SLSA attestation verification (`gh attestation verify`), see [VERIFY.md](../security/VERIFY.md). For supported install channels and nightly lane definitions, see [PLATFORMS.md](../user/PLATFORMS.md) and [ADR-0037](../architecture/adr/0037-nightly-channel.md).

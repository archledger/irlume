# Packaging irlume

Family-aware packaging (see `../docs/cross-distro/family-vs-capability.md`): the
concerns that differ here (PAM module directory, onnxruntime dependency, LSM
policy, package format) are genuine distro conventions, so each family gets its
own recipe. Everything the daemon does at *runtime* stays capability-detected.

## Shared install layout (FHS, all families)

| Artifact | Path |
|---|---|
| `irlumed`, `irlume` | `/usr/bin/` |
| application menu entry | `/usr/share/applications/io.github.archledger.Irlume.desktop` |
| application icon | `/usr/share/icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg` |
| `pam_irlume.so` | Fedora `/usr/lib64/security/` · Debian `/usr/lib/x86_64-linux-gnu/security/` · Arch `/usr/lib/security/` |
| models (bundled) | `/usr/share/irlume/models/*.onnx` |
| camera profiles (ADR-0023) | `/usr/share/irlume/cameras.d/` (`0755` dir, `*.toml` `0644`) |
| systemd units | `/usr/lib/systemd/system/irlumed.service` + `irlume-reconcile.path`/`.service` (self-heal watcher; all families incl. PPA enable the `.path`) |
| LSM policy | Fedora SELinux module · Debian/Ubuntu and Arch `apparmor/usr.bin.irlumed` (source installs: `apparmor/usr.local.bin.irlumed`) |

Models are hosted as release assets (the `models-v2` release), not Git LFS; each
lane fetches and sha256-verifies them at build time (`scripts/fetch-models.sh`,
or the Source URLs in the spec / PKGBUILD / flake). An installed package bundles
the weights, so a running system needs no download.

Wallet-salt routing is one package-level compatibility unit: upgrade the daemon,
CLI, PAM module, and `irlume-kwallet-init` helper together, then restart the
running daemon. A new daemon clearly refuses an older client that did not perform
the account-scoped lookup. A new client talking to an old daemon is not protected
by the client change alone because the old daemon ignores the additive request
fields and retains its former path read. Existing sealed envelopes and wallet
files need no migration.

The package also includes `/usr/libexec/irlume-password-verify`, the dedicated
`/etc/pam.d/irlume-retry-reset` service, and enrollment/recovery polkit policies.
Keep these matched to the daemon. Nix uses store paths and its module installs
the PAM service. Before a release, follow the [candidate upgrade and rollback
checklist](../docs/architecture/RELEASING.md); recipe parity alone does not validate installation.

## Per-family

The application-menu entry uses `Terminal=true` and directly runs `irlume tui`
as the desktop user. Terminal selection belongs to the desktop; no specific
emulator or universal terminal preference is assumed. It adds no sudo prompt
or camera action at launch. A working terminal emulator remains necessary;
`irlume tui` in an existing terminal is the fallback.

All four FHS package recipes own the entry and SVG icon, so package removal
removes them. Nix installs both under `$out/share` and binds Exec/TryExec to
`$out/bin/irlume`; removing the package from the active profile/system removes
its menu integration. The source host installer (`scripts/install-host.sh`) uses
`/usr/local/share` and `/usr/local/bin/irlume`, copies the concrete versioned
ONNX Runtime shared library and model weights into root-owned `0755`/`0644`
`/usr/local/share/irlume/`, uses root-owned `0700` `/var/lib/irlume` with
`packaging/tmpfiles.d/irlume.conf` (and loads `packaging/apparmor/usr.local.bin.irlumed`
when AppArmor is active), derives `/etc/systemd/system/irlumed.service`
hardening from `packaging/systemd/irlumed.service`, and restarts an
already-running `irlumed` on upgrades; source uninstall removes only its two
desktop assets, leaving package-owned entries and user overrides alone. A source
launcher has the same desktop ID as the packaged one and takes precedence while
installed.

`scripts/check-packaging-parity.sh` requires Python 3 and `desktop-file-validate`
(desktop-file-utils). It runs `scripts/test-desktop-integration.py`, which
validates the shared entry, checks package ownership and destinations, stages
the actual install commands in temporary directories, and checks prefix
bindings. Fedora and Nix also validate their installed entry during the build.
These checks do not launch the TUI or prove desktop-session compatibility.

- **Fedora** (`fedora/irlume.spec` + `../.packit.yaml`): Packit builds in Copr
  from signed GitHub tags. Bundles onnxruntime 1.32.0 (Source1 ->
  `/usr/share/irlume/onnxruntime` + `ORT_DYLIB_PATH` drop-in); PAM to
  `/usr/lib64/security`; SELinux subpackage; optional `irlume-bitwarden-polkit`
  (`noarch`) subpackage shipping `com.bitwarden.Bitwarden.policy` for immutable
  `rpm-ostree` / `bootc` hosts where `/usr/share/polkit-1/actions/` is
  read-only. Update path: `dnf upgrade` / Copr (`rpm-ostree upgrade` on Fedora
  Atomic), driven by `irlume update`.
- **Immutable / `bootc` & `systemd-sysext`**: `bootc/Containerfile.example`
  (see `bootc/README.md`) shows how to bake `irlume` (and optional
  `irlume-kcm` / `irlume-bitwarden-polkit`) into a custom Fedora Atomic or
  Universal Blue OCI image with `bootc container lint` cleanup.
  `sysext/build-sysext.sh` (experimental; see `../docs/user/IMMUTABLE.md`)
  builds a reproducible `systemd-sysext` extension image or staging directory
  with `extension-release.<NAME>` metadata while rejecting `/etc` and `/var`
  leakage. Use `--format erofs --selinux-file-contexts /etc/selinux/targeted/contexts/files/file_contexts`
  for SELinux-enforcing hosts (unlabeled `squashfs` images are for non-SELinux
  hosts only; known SELinux-enforcing `--os-id` targets fail closed without
  `--selinux-file-contexts` unless `--allow-unlabeled-selinux` is passed).
- **Arch**: primary channel is the **AUR**
  ([aur.archlinux.org/packages/irlume](https://aur.archlinux.org/packages/irlume),
  builds the signed release tag); `arch/PKGBUILD` here is its source of truth
  and also serves local source builds (`makepkg -si`). Release `.pkg.tar.zst`
  assets are built from `arch/PKGBUILD` in a clean, digest-pinned container by
  `arch/build-arch-container.sh` at `/build`, keeping host paths and the host
  package list out of `.BUILDINFO`. The recipe adds two path mappings, so that
  no directory of the build account ends up in the binaries, binds
  `CARGO_TARGET_DIR` explicitly to `$srcdir/irlume/target` so an inherited
  environment override cannot package stale binaries, and passes the
  compiler flags to cargo in `CARGO_ENCODED_RUSTFLAGS`: a `RUSTFLAGS` you
  export is carried over, a `rustflags` entry of your `~/.cargo/config.toml` is
  not read. Depends on `onnxruntime` (system pkg is current), `tpm2-tss`,
  `pam`; PAM to `/usr/lib/security`.
  Update path: `yay -Syu` / `paru -Syu`, driven by `irlume update`.
- **Nightly** ([ADR-0037](../docs/architecture/adr/0037-nightly-channel.md)): builds of
  `main`, beside the release lanes and never in their place. Fedora: the
  Copr project `archledger/irlume-nightly`, built by the `.packit.yaml`
  commit job on every push to `main`. Arch: the AUR's `irlume-git` and
  `irlume-kcm-git`, whose recipe `arch-git/PKGBUILD` and its `.SRCINFO`
  (made by `makepkg --printsrcinfo` in a pinned Arch container) are generated
  from `arch/PKGBUILD` by `scripts/arch-git-pkgbuild.py` (CI fails when the
  committed copy is stale); the maintainer pushes it to the AUR, and the
  daily `aur-recipe.yml` fails, raising a `ci-alert` issue, when the AUR's
  copy differs from `main`'s. Ubuntu: `ppa:archledger/irlume-nightly`,
  uploaded at most once a day by `scripts/ppa-nightly.py` from a user timer
  on the maintainer's machine (`ppa/nightly/`), built with the release's
  `ppa/container-build.sh` in the same pinned image.
- **Ubuntu** ([`ppa:archledger/irlume`](https://launchpad.net/~archledger/+archive/ubuntu/irlume)):
  source package built on Launchpad from a self-contained orig tarball
  (`ppa/debian/` + `scripts/build-ppa-source.sh`: vendored crates, bundled
  onnxruntime, real model weights; LP builders have no network). Update path:
  plain `apt upgrade`. **The lane ends at "binary published", not at "upload
  accepted"**: `dput` reports only that Launchpad took the upload, and the
  build and binary publication after it are both silent. Finish with
  `python3 scripts/verify-ppa-publish.py`, which polls Launchpad and exits
  non-zero unless a binary is actually installable. 0.6.1 was accepted, failed
  to build, and left Ubuntu users on 0.6.0 for four days unnoticed; this is the
  only lane where a green upload and a broken package look the same from the
  maintainer's side.
  PPA upgrades restart an already running daemon/socket while preserving units
  that an administrator stopped, disabled or masked. A first installation still
  enables and starts them, subject to the system's service-start policy.
  Reconciliation keeps its existing upgrade behavior. After an aborted removal,
  a stopped daemon stays stopped until an administrator starts it again.
- **Debian** (and Ubuntu series the PPA doesn't cover), `debian/` via nfpm or
  dpkg-buildpackage: **bundles onnxruntime** (the archive ships 1.22; irlume
  needs ≥1.24); ships the AppArmor profile; PAM to the multiarch dir. The
  universal `.deb` is built on debian:12 (`debian/build-deb-container.sh`),
  binds `CARGO_TARGET_DIR` to the repo `target/` directory during standard
  builds, and declares `libc6 (>= 2.35)`, verifying the glibc 2.35 floor across
  all seven shipped Rust binaries and shared libraries (`irlume`, `irlumed`,
  `libpam_irlume.so`, `libpam_irlume_view.so`, `irlume-kwallet-init`,
  `irlume-gkr-unlock`, and `irlume-password-verify`), so it covers Debian 12+
  and Ubuntu 22.04+ and refuses cleanly on anything older. Update path: a
  `.deb` from GitHub Releases via `irlume update`.
  Standard, LiteRT-capable and LiteRT add-on Debian builds with nFPM 2.47.0
  require Python 3.11+ (standard library only). Before publication,
  `debian/fix-installed-size.py` reads the unsigned package's `data.tar.gz`
  and corrects `Installed-Size` under
  [Debian Policy §5.6.20](https://www.debian.org/doc/debian-policy/ch-controlfields.html#installed-size).
  The compressed payload stays byte-identical. Use the finalized capable
  package when building the add-on so its provenance records the final digest.

## TFLite C runtime (native .tflite models, #295)

Google publishes no prebuilt Linux x86_64 C-API artifact at stable URLs, so
irlume builds `libtensorflowlite_c.so` from a pinned tensorflow tag
(`scripts/build-tflite-runtime.sh`, currently v2.19.0) and publishes the
tarball with signed checksums on the `tflite-runtime-<tag>` GitHub release.
The four FHS lanes (Fedora, Arch, Debian/nfpm, PPA) bundle it at
`/usr/share/irlume/tflite/`, the first path the daemon's resolver probes, so
unlike onnxruntime no environment drop-in is needed; a missing library is a
recoverable "runtime not installed" answer, never a startup failure. Nix is
the exception and is not yet wired: a flake user sets IRLUME_TFLITE_LIB.
Fedora: Source6 in the spec. Arch: an extra pinned source in the PKGBUILD
(no usable system package exists). Debian/nfpm and the PPA orig tarball:
fetched + sha256-checked by their build scripts, floors asserted against
the declared libc6/libstdc++ baseline. The artifact is BUILT on that floor
(scripts/build-tflite-runtime-container.sh, ubuntu:22.04) and the build
script refuses output whose symbol versions exceed it.

## onnxruntime ≥ 1.24 (the api-24 pin)

- Fedora: bundled in the RPM (Source1 tarball → `/usr/share/irlume/onnxruntime`,
  `ORT_DYLIB_PATH` unit drop-in).
- Arch: system `onnxruntime` is current (≥1.24), a plain dependency.
- Debian/Ubuntu: NOT in the archive at ≥1.24 → bundle under
  `/opt/irlume/onnxruntime` and point `ORT_DYLIB_PATH` via a unit override.

# Rung 3: Book 2 Simulated Lab CI Lane Plan

This plan defines **Rung 3 (CI lane)** of the Book 2 simulated native backend delivery ladder in [docs/superpowers/specs/2026-11-28-embedded-book2-native-backend-design.md](../specs/2026-11-28-embedded-book2-native-backend-design.md) for `Part of #1379`.

## Role and Boundaries

- **Purpose:** Provide an independent second build and regression guard on GitHub-hosted `ubuntu-24.04` in QEMU TCG mode whenever lab files change.
- **Not a replacement for local proof:** The local two-round `-DBOOK2_LAB_EVIDENCE` exact-head run on Archhost stays the reference proof. This CI lane runs each selected case once (`15` distinct nonces), is **not** a required branch-protection check, and never runs on a self-hosted runner or real Book 2 hardware.
- **Path-filtered triggers:** `.github/workflows/book2-lab.yml` triggers only on `pull_request` and `push` to `main` touching `.github/workflows/book2-lab.yml`, `scripts/ci-bubblewrap.sh`, `scripts/ci/prefer-ubuntu-archive.py`, `scripts/research/1379-lab-boot/**`, `scripts/research/1379-lab-capture/**`, `scripts/research/1379-lab-discovery/**`, or `scripts/research/1379-stage-a/**`, plus `workflow_dispatch`.
- **No product or nix changes:** Zero edits under `crates/`, `fuzz/`, `kcm/`, `nix/`, `packaging/`, `scripts/ci/`, or `scripts/research/1379-stage-a/`.

## Toolchain Decision (Hosted `ubuntu-24.04` vs Container vs Nix)

Three options were evaluated:

1. **Direct hosted `ubuntu-24.04` VM (selected):**
   - Ships LTS-frozen QEMU `8.2.2` (`QEMU emulator version 8.2.2`) at `/usr/bin/qemu-system-x86_64`, matching `-machine q35,accel=tcg`.
   - Ships GCC 13, static C/C++ libraries, `bc`, `bison`, `flex`, `libelf-dev`, `libssl-dev`, `cpio`, `ninja-build`, `pkg-config`, `libgnutls28-dev` (`libgnutls.so.30`), `libyaml-dev` (`libyaml-0.so.2`), and `bubblewrap` (configured via `scripts/ci-bubblewrap.sh`), producing the exact same 9 `needed_allow` SONAMEs as Archhost without changing C++ code or patches.
   - Installs Meson `1.9.1` cleanly in a dedicated virtual environment from PyPI binary wheels pinned with `pip --require-hashes --only-binary=:all:` in `scripts/research/1379-lab-discovery/meson-requirements.txt`.
   - Installs Rust `1.88.0` via SHA-pinned `dtolnay/rust-toolchain`, matching `scripts/research/1379-lab-capture/Cargo.toml` and `guards.py`.
   - Caches pinned upstream sources (Linux `v7.3.5` commit `988117cc1bb17338c586a4e21ade88b5397eac33`, libcamera `v0.8.0` tag `df8e348d64b4932a0676256ed24f0da3ee9438bc`), Cargo registry, and the Meson venv by input hashes, always re-verifying exact commits, tag, and clean `git status` before building.
2. **Arch Linux container (rejected):** Rolling `pacman -Syu` drifts QEMU versions, Arch does not package Meson `1.9.1`, and non-privileged GitHub containers cannot create the user namespaces required by `1379-lab-capture/run_host.py` (`bwrap`).
3. **Modifying `flake.nix` (rejected):** Pinned `nixpkgs` ships QEMU `11.1.1` and Meson `1.12.1` (neither matches), and editing `nix/` violates the B11 scope boundary.

## Surgical Portability Edits

1. `scripts/research/1379-lab-boot/run_guest.py` and `scripts/research/1379-lab-discovery/run_discovery.py`: add `REVIEWED_VERSIONS` (`11.1.4` reference pin plus `QEMU emulator version 8.2.2` for `ubuntu-24.04`) checked via `is_reviewed_qemu_version`, continuing to fail closed on any unreviewed QEMU version or prefix spoof.
2. `scripts/research/1379-lab-discovery/build_discovery_guest.sh`:
   - Size kernel and header `make` concurrency via `nproc` instead of hardcoded `-j12`.
   - Require either `pacman` or `dpkg-query` for host shared-library package attribution, matching exact file paths across usrmerge (`/usr/lib/...` and `/lib/...`).
   - Pass `--libdir=lib --libexecdir=libexec` to `meson setup` so Ubuntu multiarch installs `libcamera.so.0.8` and `ipa_ipu3.so` under `usr/lib` identically to Arch and Landlock rules.
   - Search `/usr/lib`, `/usr/lib/x86_64-linux-gnu`, and `/lib/x86_64-linux-gnu` in `closure()`.
   - Point the initramfs dynamic linker symlink in `image_list()` to `/usr/lib/<basename>` where the copied loader binary resides.
3. `scripts/research/1379-lab-capture/run_host.py`: keep frozen `1379-stage-a/run_isolated.py` untouched while defining a local `sandbox_run` admitting both Arch (`/usr/lib`) and Ubuntu 24.04 (`/usr/lib64` for `/lib64`) usrmerge loader targets, rejecting any unreviewed loader target.
4. `scripts/research/1379-lab-capture/guards.py` and `run_host.py`: extend `ALLOWED` with `scripts/research/1379-lab-boot/` and exact path `ALLOWED_EXACT = {".github/workflows/book2-lab.yml"}`, keeping all other workflows and `scripts/` paths rejected by default; add optional `extra_allowed`/`extra_exact` parameters on `changes_outside_allowlist` wired only through `run_host.py --allow-ci-trigger-deps` in `.github/workflows/book2-lab.yml` so PRs touching its non-lab workflow trigger dependencies (`scripts/ci-bubblewrap.sh`, `scripts/ci/prefer-ubuntu-archive.py`, `scripts/research/1379-stage-a/`) pass the CI scope check while local proof runs keep `ALLOWED`/`ALLOWED_EXACT` strict.
5. `scripts/research/1379-lab-capture/src/dev/sys.rs`: fix a latent tmpfs inode-number collision in `sys_node_binds_devnum_and_kernfs_inode_on_a_non_camera_device` where the first file created in a fresh bubblewrap scratch directory could inherit the same inode (`4`) as `/dev/null` on devtmpfs.
6. `scripts/research/1379-lab-discovery/{test_run_discovery.py,test_verify_stream.py}`: honor optional `BOOK2_LAB_UAPI` in host C++ test compiles (and `FAKE_MAKE` header export) so Ubuntu 24.04 runners with 6.8 `linux-libc-dev` compile against the exported Linux `7.3.5` UAPI headers (`V4L2_CID_FLASH_STROBE_OE`, `LANDLOCK_ACCESS_FS_IOCTL_DEV`) without changing local default behavior.
7. `scripts/research/1379-lab-discovery/rgb-helper/rgb_helper_sandbox.cpp`: intercept `TCGETS` (`0x5401`) -> `SECCOMP_RET_ERRNO | ENOTTY` immediately alongside `TCGETS2` (`0x802c542a`) so glibc 2.39 `isatty(STDERR_FILENO)` on Ubuntu 24.04 receives `ENOTTY` without entering kernel ioctl dispatch or triggering `SECCOMP_RET_KILL_PROCESS`.

## Defined 15-Case TCG Subset (`ci_book2_lab.py`)

Executed once each from a full `-DBOOK2_LAB_EVIDENCE` build under QEMU TCG (`-machine q35,accel=tcg`), verifying 15 distinct receipt nonces:

- **B03 (3):** `stock-baseline`, `lab-front`, `worker-cgroup-sibling`
- **Stage A (3):** `stream-ir`, `halt-never`, `imgu-pipe`
- **Stage B (3):** `rgb-burst`, `rgb-ctrl-unlisted`, `rgb-cfg-imgu-fmt-refused`
- **Stage C (6):** `op-ir-rgb-ir-armed`, `op-rgb-ir-rgb-armed`, `op-ir-ports-busy`, `op-ir-disarm-fail`, `op-ir-frame-stall`, `op-worker-cgroup-rear-denied`

The workflow also runs `cargo +1.88.0` `fmt`/`clippy`/`doc`, `run_host.py`, Python/C++ unit suites (`1379-lab-boot`, `1379-lab-capture`, `1379-lab-discovery` with pinned `IRLUME_LAB_LINUX`), prints the accelerator and exact tool/package versions (`env-report`), and uploads a compact receipt artifact.

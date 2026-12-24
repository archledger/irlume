# Build reproducibility

irlume's shipped binaries are not certified bit-for-bit reproducible: no
independent rebuild of a released `.deb`, RPM or PPA binary has been compared
against the published digests. What the project does maintain, and checks in
CI, is that the inputs of every lane the repository controls are pinned and
digest-verified (crates, model weights, bundled runtimes, container base
images), that cargo builds refuse to drift from the committed lockfile, and
that one artifact class, the PPA orig tarball, is packed deterministically.
The distribution lanes build with toolchains this repository does not pin;
the table below states that per lane. This page says exactly what that means
and what a third party can compare, and its scope is the decision of
[ADR-0040](../architecture/adr/0040-reproducibility-scope.md).

To reproduce irlume's *behavior claims* (anti-spoof numbers, encryption at
rest), see [`VERIFY.md`](VERIFY.md). The release process that publishes the
digests below is [`RELEASING.md`](../architecture/RELEASING.md).

## Pinned inputs

| Input | Pinned by |
|---|---|
| Rust crates | committed `Cargo.lock`; forks by `rev` in `Cargo.toml` |
| Rust compiler | 1.88.0, the MSRV (the lanes that build with it directly: the CI check job, `nix develop`, the universal `.deb` container, the PPA container route; the nix package build uses the toolchain of the pinned nixpkgs/rust-overlay revisions) |
| Nix package set | `flake.lock` (nixpkgs, rust-overlay, flake-utils) |
| Model weights | per-file sha256, `models-v2` release assets |
| ONNX Runtime | 1.32.0, built by `scripts/build-ort-runtime.sh` from upstream commit `fab30a46491a`; archive sha256 (`scripts/fetch-ort.sh`) |
| TensorFlow Lite runtime | v2.19.0 asset sha256 (`build-ppa-source.sh`) |
| Container base images | digest-pinned `ubuntu:26.04`, `debian:12`, and `archlinux:base-devel` (Arch's container runs `pacman -Syu` against rolling Arch repositories for clean `.BUILDINFO` isolation, not a frozen mirror); the PPA container's build toolchain is rustup-pinned `RUST_VER` (1.88.0, the same pin the universal `.deb` lane uses; the archive's `cargo`/`rustc` stay installed only to satisfy the source package's Build-Depends gate) |
| Universal `.deb` build packages | Debian Bookworm, updates and security from the same dated [Debian snapshot](https://snapshot.debian.org/), verified using the Debian archive keyring |

The model digests are recorded in `models/SHA256SUMS`,
`scripts/fetch-models.sh`, `nix/package.nix`, `packaging/arch/PKGBUILD` (and
generated `packaging/arch-git/{PKGBUILD,.SRCINFO}`), and the Fedora spec, and
the two bundled runtimes' digests in the packaging scripts that fetch them (the
Fedora spec repeats both).

Every lane the repository builds itself pins cargo 1.88.0: `nix develop`
takes it from rust-overlay, which `flake.lock` pins; the CI `check` job
installs it with the `dtolnay/rust-toolchain` action pinned by commit SHA;
the universal `.deb` container and the PPA container install it with
rustup (`RUST_VER`), and the rustup installer itself is pinned
(`RUSTUP_VER`) and verified against its published checksum before it
runs, in both container lanes. The Fedora and Arch lanes build with their
distribution's toolchains, which this repository does not pin. The PPA
container route also installs the archive's `cargo`/`rustc` packages, but
only to satisfy the source package's Build-Depends gate, which Launchpad's
own builders re-check on their side; the build inside the container runs
the pinned toolchain. The offline build check that gate exists for checks
the vendored set under the pinned toolchain; it does not preview
Launchpad's own build, which runs under whatever the archive serves the
builder that day. Cargo builds run `--locked` or `--frozen`,
so they refuse to drift from the committed `Cargo.lock`, and cargo verifies
each fetched registry crate against the checksums recorded there. The PPA
lane's vendoring step runs `cargo vendor --locked` too, so the staged
lockfile cannot be re-resolved before its `--frozen` build accepts it.

The ONNX Runtime version and sha256 are written in several places (the PPA
and `.deb` scripts, the Fedora spec, the Nix files); CI's packaging parity
step (`scripts/check-packaging-parity.sh`) fails if any copy drifts. The
`.deb` lane also pins the `nfpm` version and amd64 package SHA-256 in the
recipe. When updating the Debian build packages, update the snapshot timestamp
deliberately and recheck the Debian and Ubuntu install matrix. The snapshot
sources disable only the expiry check for historical metadata; APT still
verifies the Debian archive signatures and package hashes.

## The PPA orig tarball is packed deterministically

`scripts/build-ppa-source.sh` packs the orig tarball with a fixed timestamp,
fixed ownership, sorted names and an undated gzip stream, so one upstream
version always yields the same orig tarball (Launchpad keeps a single orig
per version and rejects a second upload whose checksum differs). The
timestamp comes from the release tag's commit date:

```sh
SDE="${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct "v${VERSION}" 2>/dev/null || echo 1600000000)}"
tar --exclude="irlume-$VERSION/target" \
    --sort=name --mtime="@${SDE}" --owner=0 --group=0 --numeric-owner \
    --pax-option='exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime' \
    -cf - "irlume-$VERSION" | gzip -n > "irlume_${VERSION}.orig.tar.gz"
```

The nightly PPA lane (`scripts/ppa-nightly.py`) passes the same kind of value
(the built commit's commit date) as `SOURCE_DATE_EPOCH`, so nightly origs are
deterministic the same way.

What this gives you: re-running the same route from the same tag produces a
byte-identical orig tarball when the staged tree's file modes match. The
recipe fixes timestamps, ownership and order but not permission bits:
`fetch-models.sh` writes the weights with the writing umask's bits,
`rsync -a` preserves them and tar records them, so a umask difference
between runs changes the tarball. What it does not: the container route
(`packaging/ppa/build-ppa-container.sh`) and a native Ubuntu run do not
produce identical bytes (gzip and `cargo vendor` differ between
environments), so each release uploads from one route only. Two runs of
the container route itself, on different machines, do: see the published
comparison below.

### A published two-host comparison

For tag `v0.16.0`, the container route ran twice on 2026-11-14, from
two different machines, from clean checkouts of the same lane, with
`umask 022`:

| Host | Engine | `irlume_0.16.0.orig.tar.gz` sha256 |
|---|---|---|
| archhost (Arch Linux, kernel 7.2.15, x86_64) | podman 6.2.0, rootless | `8d46e41188390f96ea1ed65fdef5078b870f9777a3eb3bb110d6c1d5f2d44e47` |
| minihost (CachyOS, kernel 7.2.9, x86_64) | Docker 29.9.1, rootful | `8d46e41188390f96ea1ed65fdef5078b870f9777a3eb3bb110d6c1d5f2d44e47` |

Both runs used the digest-pinned `ubuntu:26.04` image, the
checksum-verified `rustup-init` (`RUSTUP_VER=1.29.3`) installing
`RUST_VER=1.88.0`, and `SOURCE_DATE_EPOCH=1794402902` (the tag's commit
date), and produced a byte-identical orig tarball. An earlier pair of
runs the same day, before `--no-modify-path`, produced a different but
also cross-host-identical digest (`694fdb07...`): that orig carried a
stray `.profile` rustup had written into the source tree, which is why
the corrected runs above are the published ones. The four Debian
control files the route writes beside it (`debian.tar.xz`, `.dsc`,
`.buildinfo`, `.changes`) differ between the two runs: they record the
packaging run itself, and the determinism guarantee covers the orig
tarball only.

## Nix builds

`nix build .#default` builds irlume in a sandbox with no network and no view
of host state (with Nix's default sandboxing enabled): every build input,
from the
nixpkgs revision through the pinned toolchain to the vendored crates
(`Cargo.lock` via `importCargoLock`, with
recorded hashes for the fork crates) and the model weights,
enters the sandbox as a fixed, content-addressed store path. Host impurities
such as the checkout location or locally installed libraries cannot reach the
build. The package build takes its toolchain from the pinned nixpkgs and
rust-overlay revisions; only `nix develop` additionally selects 1.88.0.
ONNX Runtime is deliberately NOT a build input of the default package
(`nix/package.nix` loads it at runtime, and the flake ships it as the
separate `onnxruntime-bin` output): a full rebuild-and-run comparison
builds `.#onnxruntime-bin` beside `.#default`, and the runtime's own
sha256 pin is what the table above records.

To compare two machines: run `nix build .#default --no-link --print-out-paths`
on the same commit in both. The printed store path is derived from the
derivation inputs, so equal paths mean the inputs matched. For the byte
comparison, hash the built output (`nix hash path <store-path>`) on each
machine and compare those digests.

## What is not claimed

- No released binary (`.deb`, RPM, PPA binary) has a published
  bit-for-bit rebuild comparison; the published comparison above covers
  the PPA orig tarball only. Nothing on this page has been verified
  against the release `SHA256SUMS` by an independent rebuild.
- A plain cargo build does not prove byte-identical binaries across
  machines: the linker, the build-id and paths the compiler embeds can
  differ with the build environment. The pinned toolchain and lockfile are
  an input guarantee, not an output guarantee.
- PPA binaries are built by Launchpad on Ubuntu infrastructure; the Fedora
  and Arch lanes build with distribution toolchains this repo does not pin.
  Those binaries are authenticated by signature and digest, not by rebuild.
- The C++ System Settings module (`kcm/`, CMake) has no reproducibility
  mechanism documented here.

## Attempting a rebuild

1. **Release packages.** Download the release assets, `SHA256SUMS` and its
   detached `SHA256SUMS.asc`, then run
   `python3 scripts/verify-release-assets.py <asset-dir>` (it needs
   GnuPG, `dpkg-deb`, `zstd` for Arch assets, and `rpm` with `rpm2cpio`
   when an RPM asset is present) to check the signature, coverage,
   package structure and absence of builder `/home/` paths in ELF binaries
   and Arch `.BUILDINFO`. A historical release may need the verifier's
   conditional options: `--require deb` when it has no Arch asset,
   `--allow-no-metadata` when it predates the SBOM/VEX policy, and
   `--allow-builder-paths` when it predates the clean-builder policy (the
   script's `--help` states the defaults). Check out the
   release tag you are comparing first: another revision represents a
   different artifact. For tags with the snapshot-based recipe, run
   `bash packaging/debian/build-deb-container.sh` from a clean committed
   checkout without local `info/attributes` overrides. The host needs Git,
   podman or Docker, and a PEM CA bundle
   (`CA_BUNDLE` defaults to `/etc/ssl/certs/ca-certificates.crt`).
   The recipe exports the committed tree, verifies any reused model files,
   and builds at `/build` in a fresh amd64 container. By default, it uses the
   commit's Unix timestamp as `SOURCE_DATE_EPOCH`; record the value if you
   override it. Set `OUT` to an existing output directory if needed.
   To compare two builders, use the same commit, recipe pins and epoch and
   compare the resulting `.deb` hashes. To verify reproduction of a published
   binary, compare against the signed `SHA256SUMS` as well. A match between
   two new builds does not establish a match to an older release. In
   particular, v0.16.0 did not use this snapshot and timestamp policy, so
   these settings do not recover its original build environment.
   For Arch release packages (`irlume` and `irlume-kcm`), run
   `bash packaging/arch/build-arch-container.sh` from a clean committed
   checkout without local `info/attributes` overrides (needs Git and podman
   or Docker). `BASE` defaults to a digest-pinned `archlinux:base-devel`
   image, and optional `MODELS_DIR` seeds verified local weights checked
   against `models/SHA256SUMS` (unseeded weights are downloaded and verified
   by `makepkg`). Because the container runs `pacman -Syu` against rolling
   Arch repositories, it provides a clean `/build` environment with no
   `/home/` paths or host package inventory in `.BUILDINFO` rather than a
   frozen-mirror bit-identical rebuild.
2. **PPA orig tarball.** Build from a clean disposable checkout of tag
   `vX.Y.Z` (a fresh `git clone --depth 1 --branch vX.Y.Z`, or
   `git worktree add` on the tag): `build-ppa-source.sh` stages the
   working tree with `rsync -a`, which does not honor `.gitignore`, so
   ignored local files (downloaded weights, enrollment templates left by
   a test run) would be bundled into the orig. The container route does
   this by design already: it git-archives the tag to a clean tree. From
   that checkout, run `scripts/build-ppa-source.sh` (needs `rsync`,
   `cargo`, `dpkg-buildpackage` and `curl`). It writes
   `~/ppa-build/irlume_X.Y.Z.orig.tar.gz` and deletes and recreates that
   path on every run, so before rerunning, either copy the first tarball
   aside or record its `sha256sum`. Run the script again and compare the
   fresh tarball's digest against the recorded one; equal digests are the
   deterministic-packing check, subject to the permission-bits caveat
   above. Comparing the container route works the same way; compare like
   with like, since the two routes are not byte-identical to each other.
3. **Nix.** `nix build .#default --no-link --print-out-paths` and
   `nix hash path <store-path>`, as above, on two machines.
4. **Weights and runtime.** `bash scripts/fetch-models.sh` and
   `bash scripts/fetch-ort.sh 1.32.0` each verify their sha256 pins and
   refuse to proceed on a mismatch. This checks the inputs, not any binary.

## Where digests are published

- Every release carries `SHA256SUMS` and a detached `SHA256SUMS.asc`
  signature; the release key's fingerprint is
  `F35053398E3C80FE20891B82C10B8492BD7F30C6`, its public key
  `.github/release-signing-key.asc`. `scripts/verify-release-assets.py`
  checks the manifest's coverage and structure.
- The model weights' digests are in `models/SHA256SUMS` and match the
  `models-v2` release assets.
- Each crate SBOM and the release VEX document are themselves `SHA256SUMS`
  entries; see [`SBOM-INTEGRITY.md`](SBOM-INTEGRITY.md) and
  [`RELEASING.md`](../architecture/RELEASING.md).

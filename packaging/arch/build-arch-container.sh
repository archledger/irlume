#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Build the Arch release packages (irlume and irlume-kcm) from
# packaging/arch/PKGBUILD in a clean, digest-pinned Arch container at a fixed
# non-home path (/build).
#
# Running makepkg directly on a workstation writes the builder's /home path
# into .BUILDINFO (builddir, startdir) and records the host's full installed
# package inventory (#1525). Building in a fresh container keeps /home/ out of
# .BUILDINFO, limits the installed list to base-devel plus the recipe's
# dependencies, sets a real PACKAGER, and pairs with PKGBUILD's
# --remap-path-prefix mappings (#1524).
#
# packaging/arch/PKGBUILD itself stays untouched (the AUR still builds the
# signed release tag). Inside the container, only the staged copy's git tag
# source line and leading 'SKIP' checksum are swapped for the committed HEAD
# git archive tarball and its sha256sum; makepkg still verifies every checksum
# (source archive, 7 models, TFLite runtime) and runs prepare(), build(),
# package_irlume() and package_irlume-kcm() verbatim.
#
# Requires: podman (or docker; rootless is fine) and Git.
#   bash packaging/arch/build-arch-container.sh
# Optional environment overrides:
#   BASE               digest-pinned image (@sha256:<64 hex>)
#   OUT                output directory (default: checkout root)
#   PACKAGER           .BUILDINFO packager (default: Irlume Release <archledger236@gmail.com>)
#   MODELS_DIR         local verified model seed directory (default: $REPO/models)
#   JOBS               parallel build jobs for cargo/cmake/make (default: 6)
#   SOURCE_DATE_EPOCH  Unix timestamp (default: HEAD commit timestamp)
# Output: irlume-<pkgver>-<pkgrel>-x86_64.pkg.tar.zst and
#         irlume-kcm-<pkgver>-<pkgrel>-x86_64.pkg.tar.zst in OUT.
set -euo pipefail
umask 022

validate_packager() {
    local value="$1"
    if [[ -z "${value//[[:space:]]/}" || "$value" == "Unknown Packager" || "$value" == *$'\n'* || "$value" == *"/home/"* ]]; then
        echo "invalid PACKAGER: set a non-empty packager without newlines, /home/, or 'Unknown Packager'" >&2
        exit 1
    fi
}

build_in_container() {
    export LC_ALL=C.UTF-8 TZ=UTC
    umask 022

    if [[ "$(id -u)" != 0 || ! -f /tmp/irlume-source.tar || ! -d /src/packaging/arch || ! -d /models || ! -d /out ]]; then
        echo "--in-container must run as root inside the Arch build container" >&2
        exit 1
    fi
    if [[ ! "${SOURCE_DATE_EPOCH:-}" =~ ^[0-9]{1,12}$ ]]; then
        echo "invalid SOURCE_DATE_EPOCH: expected 1 to 12 decimal digits" >&2
        exit 1
    fi
    validate_packager "${PACKAGER:-}"
    if [[ ! "${JOBS:-}" =~ ^[1-9][0-9]*$ ]]; then
        echo "invalid JOBS: expected a positive integer" >&2
        exit 1
    fi

    # Fixed non-home layout: builder's HOME, startdir, builddir and TMPDIR all
    # live under /build so no /home/ path enters .BUILDINFO or ELF metadata.
    mkdir -p /build/pkg /build/work /build/home /build/tmp
    if ! id -u builder >/dev/null 2>&1; then
        useradd -M -d /build/home -s /bin/bash builder
    fi

    install -m 0644 -- /src/packaging/arch/irlume.install /build/pkg/irlume.install
    ln -sf -- /tmp/irlume-source.tar /build/pkg/irlume.tar

    local source_sha256
    source_sha256="$(sha256sum /build/pkg/irlume.tar | cut -d' ' -f1)"
    if [[ ! "$source_sha256" =~ ^[0-9a-f]{64}$ ]]; then
        echo "failed to hash /build/pkg/irlume.tar" >&2
        exit 1
    fi

    # Patch only the staged container copy of PKGBUILD so it builds the exact
    # committed HEAD tarball with sha256 verification.
    awk -v sha="$source_sha256" -v sq="'" '
        $0 == "source=(\"git+https://github.com/archledger/irlume.git#tag=v${pkgver}?signed\"" {
            print "source=(\"irlume.tar\""
            src_hits++
            next
        }
        $0 == "sha256sums=(" sq "SKIP" sq {
            print "sha256sums=(" sq sha sq
            sum_hits++
            next
        }
        { print }
        END {
            if (src_hits != 1 || sum_hits != 1) {
                printf "PKGBUILD source/sha256sums anchors did not match cleanly (src=%d, sum=%d)\n", src_hits, sum_hits > "/dev/stderr"
                exit 1
            }
        }
    ' /src/packaging/arch/PKGBUILD > /build/pkg/PKGBUILD
    chmod 0644 -- /build/pkg/PKGBUILD

    # Link host-seeded verified models into /build/pkg so makepkg reuses them
    # without copying ~344 MiB into overlayfs and still checks every sha256sum.
    local model
    shopt -s nullglob
    for model in /models/*; do
        if [[ -f "$model" && ! -L "$model" ]]; then
            ln -sf -- "$model" "/build/pkg/$(basename "$model")"
        fi
    done
    shopt -u nullglob

    # Install only the recipe's depends and makedepends, mapping the virtual
    # onnxruntime package to onnxruntime-cpu as documented in PKGBUILD.
    local -a pkgs
    # shellcheck disable=SC2016  # expanded by the subshell sourcing PKGBUILD
    mapfile -t pkgs < <(
        bash -ec '
            source /build/pkg/PKGBUILD
            for dep in "${depends[@]}" "${makedepends[@]}"; do
                dep="${dep%%[<>=]*}"
                if [[ "$dep" == "onnxruntime" ]]; then
                    printf "%s\n" "onnxruntime-cpu"
                else
                    printf "%s\n" "$dep"
                fi
            done
        ' | sort -u
    )
    if [[ "${#pkgs[@]}" -eq 0 ]]; then
        echo "failed to read depends/makedepends from /build/pkg/PKGBUILD" >&2
        exit 1
    fi
    pacman -Syu --noconfirm --needed "${pkgs[@]}"

    chown -R builder:builder /build

    (
        cd /build/pkg
        runuser -u builder -- env -i \
            PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
            USER="builder" \
            LOGNAME="builder" \
            HOME="/build/home" \
            TMPDIR="/build/tmp" \
            LC_ALL="C.UTF-8" \
            TZ="UTC" \
            SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
            PACKAGER="$PACKAGER" \
            BUILDDIR="/build/work" \
            MAKEFLAGS="-j${JOBS}" \
            CARGO_BUILD_JOBS="$JOBS" \
            CMAKE_BUILD_PARALLEL_LEVEL="$JOBS" \
            CARGO_INCREMENTAL="0" \
            makepkg --noconfirm
    )

    local pkgver pkgrel pkg pkg_path buildinfo
    pkgver="$(sed -n 's/^pkgver=//p' /build/pkg/PKGBUILD | head -n1)"
    pkgrel="$(sed -n 's/^pkgrel=//p' /build/pkg/PKGBUILD | head -n1)"
    if [[ ! "$pkgver" =~ ^[0-9][0-9A-Za-z._+]*$ || ! "$pkgrel" =~ ^[0-9][0-9.]*$ ]]; then
        echo "invalid pkgver/pkgrel in /build/pkg/PKGBUILD" >&2
        exit 1
    fi

    local -a expected=(
        "irlume-${pkgver}-${pkgrel}-x86_64.pkg.tar.zst"
        "irlume-kcm-${pkgver}-${pkgrel}-x86_64.pkg.tar.zst"
    )
    for pkg in "${expected[@]}"; do
        pkg_path="/build/pkg/$pkg"
        if [[ ! -f "$pkg_path" || -L "$pkg_path" ]]; then
            echo "expected Arch package missing after makepkg: $pkg" >&2
            exit 1
        fi
        buildinfo="$(bsdtar -xOf "$pkg_path" .BUILDINFO)"
        if grep -Fq '/home/' <<< "$buildinfo"; then
            echo ".BUILDINFO in $pkg contains /home/" >&2
            exit 1
        fi
        if ! grep -Eq '^builddir = /build(/|$)' <<< "$buildinfo"; then
            echo ".BUILDINFO in $pkg has unexpected builddir" >&2
            exit 1
        fi
        if ! grep -Eq '^startdir = /build(/|$)' <<< "$buildinfo"; then
            echo ".BUILDINFO in $pkg has unexpected startdir" >&2
            exit 1
        fi
        if ! grep -Fqx "packager = $PACKAGER" <<< "$buildinfo"; then
            echo ".BUILDINFO in $pkg does not match PACKAGER" >&2
            exit 1
        fi
        # Written as container root (mapped host user under rootless podman)
        # with mode 0644 so rootful docker callers can read the result too.
        install -m 0644 -v -- "$pkg_path" /out/
    done
}

if [[ "$#" -gt 0 ]]; then
    if [[ "$#" -eq 1 && "$1" == "--in-container" ]]; then
        build_in_container
        exit 0
    fi
    echo "usage: $0" >&2
    exit 2
fi

# Digest-pinned Arch base-devel image; bump the digest deliberately when
# refreshing the container base (tag: archlinux:base-devel).
BASE="${BASE-docker.io/library/archlinux:base-devel@sha256:4ae23828f35c51930f5c86bb48832100e371907cd9762bd1a1ff5dcee6dae062}"
PACKAGER="${PACKAGER-Irlume Release <archledger236@gmail.com>}"
JOBS="${JOBS-6}"
MODELS_DIR="${MODELS_DIR:-}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${OUT:-$REPO}"

if [[ ! "$BASE" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
    echo "invalid BASE: expected a digest-pinned image reference (@sha256:<64 hex>)" >&2
    exit 1
fi
validate_packager "$PACKAGER"
if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
    echo "invalid JOBS: expected a positive integer" >&2
    exit 1
fi
if [[ -n "$MODELS_DIR" && ! -d "$MODELS_DIR" ]]; then
    echo "MODELS_DIR is not a directory: $MODELS_DIR" >&2
    exit 1
fi

commit="$(git -C "$REPO" rev-parse --verify HEAD)"
epoch="${SOURCE_DATE_EPOCH-$(git -C "$REPO" show -s --format=%ct "$commit")}"
if [[ ! "$epoch" =~ ^[0-9]{1,12}$ ]]; then
    echo "invalid SOURCE_DATE_EPOCH: expected 1 to 12 decimal digits" >&2
    exit 1
fi
if ! git -C "$REPO" diff --quiet -- || ! git -C "$REPO" diff --cached --quiet "$commit" --; then
    echo "tracked changes found; build from a clean committed checkout" >&2
    exit 1
fi
if [[ -s "$(git -C "$REPO" rev-parse --path-format=absolute --git-path info/attributes)" ]]; then
    echo "local Git attributes can change the source archive; build from a fresh clone" >&2
    exit 1
fi

CONTAINER_RUN="$(command -v podman || command -v docker)" || {
    echo "need podman (or docker)" >&2
    exit 1
}

mkdir -p -- "$OUT"
OUT="$(cd "$OUT" && pwd)"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source" "$work/models" "$work/out"
chmod 0755 -- "$work/source" "$work/models" "$work/out"

# Export the exact committed tree with deterministic modes and an irlume/
# top-level prefix matching what makepkg extracts from the git source URL.
GIT_ATTR_NOSYSTEM=1 git -C "$REPO" -c core.attributesFile=/dev/null -c tar.umask=0022 \
    archive --format=tar --prefix=irlume/ "$commit" > "$work/irlume.tar"
chmod 0644 -- "$work/irlume.tar"
tar --no-same-owner --strip-components=1 -xf "$work/irlume.tar" -C "$work/source"

pkgver="$(sed -n 's/^pkgver=//p' "$work/source/packaging/arch/PKGBUILD" | head -n1)"
pkgrel="$(sed -n 's/^pkgrel=//p' "$work/source/packaging/arch/PKGBUILD" | head -n1)"
if [[ ! "$pkgver" =~ ^[0-9][0-9A-Za-z._+]*$ || ! "$pkgrel" =~ ^[0-9][0-9.]*$ ]]; then
    echo "invalid pkgver/pkgrel in packaging/arch/PKGBUILD" >&2
    exit 1
fi

# Seed only manifest-listed model weights from the local cache (if present) and
# verify each staged copy against models/SHA256SUMS before mounting it into the
# container. Any unseeded weight is downloaded and checksum-verified by makepkg.
seed_dir="${MODELS_DIR:-$REPO/models}"
manifest_count=0
while read -r expected_sha model extra || [[ -n "${expected_sha:-}" ]]; do
    if [[ -z "${expected_sha:-}" ]]; then
        continue
    fi
    if [[ -n "${extra:-}" || ! "$expected_sha" =~ ^[0-9a-f]{64}$ || ! "$model" =~ ^[[:alnum:]_][[:alnum:]_.-]*$ ]]; then
        echo "invalid model entry in models/SHA256SUMS" >&2
        exit 1
    fi
    manifest_count=$((manifest_count + 1))
    if [[ -f "$seed_dir/$model" ]]; then
        install -m 0644 -- "$seed_dir/$model" "$work/models/$model"
    elif [[ -f "$work/source/models/$model" ]]; then
        install -m 0644 -- "$work/source/models/$model" "$work/models/$model"
    else
        continue
    fi
    # A staging filesystem's default ACL can override the umask.
    chmod 0644 -- "$work/models/$model"
    printf '%s  %s\n' "$expected_sha" "$work/models/$model" | sha256sum --quiet --strict -c -
done < "$work/source/models/SHA256SUMS"
if [[ "$manifest_count" -eq 0 ]]; then
    echo "models/SHA256SUMS is empty" >&2
    exit 1
fi

echo "==> building Arch release packages in $BASE (PACKAGER=$PACKAGER, JOBS=$JOBS)"
"$CONTAINER_RUN" run --rm --platform linux/amd64 \
    -v "$work/source:/src:ro,z" \
    -v "$work/irlume.tar:/tmp/irlume-source.tar:ro,z" \
    -v "$work/models:/models:ro,z" \
    -v "$work/out:/out:z" \
    -e "SOURCE_DATE_EPOCH=$epoch" \
    -e "PACKAGER=$PACKAGER" \
    -e "JOBS=$JOBS" \
    "$BASE" bash /src/packaging/arch/build-arch-container.sh --in-container

expected=(
    "irlume-${pkgver}-${pkgrel}-x86_64.pkg.tar.zst"
    "irlume-kcm-${pkgver}-${pkgrel}-x86_64.pkg.tar.zst"
)
for pkg in "${expected[@]}"; do
    if [[ ! -f "$work/out/$pkg" || -L "$work/out/$pkg" ]]; then
        echo "expected Arch release package missing: $pkg" >&2
        exit 1
    fi
done
shopt -s nullglob
produced=("$work"/out/*)
if [[ "${#produced[@]}" != "${#expected[@]}" ]]; then
    echo "unexpected extra files in container output directory" >&2
    exit 1
fi
for pkg in "${expected[@]}"; do
    install -m 0644 -- "$work/out/$pkg" "$OUT/"
done
echo "==> Arch release packages in $OUT/:"
for pkg in "${expected[@]}"; do
    echo "  $OUT/$pkg"
done

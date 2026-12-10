#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Build irlume's bundled TFLite C runtime (libtensorflowlite_c.so) from a
# pinned TensorFlow tag, for the #295 packaging lane.
#
# Google publishes no prebuilt Linux x86_64 C-API artifact with stable URLs
# (the Maven AAR and Python wheels are the wrong shape), so irlume builds
# this once per pin, publishes the tarball on its own GitHub release
# (tflite-runtime-<TF_TAG>), and every packaging lane consumes that artifact
# by sha256 exactly the way they consume the pinned onnxruntime tarball.
#
# The build itself is the documented CMake path (tensorflow/lite/c), XNNPACK
# on. Inputs are pinned by the TF_TAG git tag; the third-party dependencies
# are fetched by CMake at configure time from the commit pins recorded in
# tensorflow/lite/tools/cmake/modules/*.cmake, so the full input set is
# determined by the tag. The output is NOT claimed to be bit-reproducible;
# the recipe plus the published sha256 is the trust chain, same as any
# release asset here.
#
# Measured 2026-08-05 on a 2.2GHz-capped Zenbook: 210s at -j8, 8.2MB .so.
#
# Usage: scripts/build-tflite-runtime.sh [work_dir]
#        scripts/build-tflite-runtime.sh --check-floors <library>
#   Produces work_dir/libtensorflowlite_c-<TF_TAG>-linux-x64.tar.gz and
#   prints its sha256. Needs: git, cmake >= 3.16, a C++17 toolchain, network
#   (for the TF clone and CMake's dependency fetches).
set -euo pipefail

# The TF tag every consumer of this artifact is pinned to. Bump deliberately:
# the runtime and the edgefirst-tflite binding version range move together
# (0.9.0 states TFLite 2.14+).
TF_TAG="v2.19.0"
# The COMMIT the tag must resolve to: `git describe` only proves a name, and
# a hostile or stale mirror can attach the name to any commit (#297 review).
TF_COMMIT="e36baa302922ea3c7131b302c2996bd2051ee5c4"
# Symbol-version ceilings for the universal .deb's floor (Ubuntu 22.04 /
# Debian 12: glibc 2.35, GCC-12-era libstdc++). The first published build,
# made on a current Fedora, demanded GLIBC_2.43/GLIBCXX_3.4.32 and could not
# load on the systems the package declares (#297 review). Build inside
# scripts/build-tflite-runtime-container.sh; these guards refuse any output
# that exceeds the floor regardless of where it was built.
GLIBC_MAX="2.35"
GLIBCXX_MAX="3.4.30"

usage() {
    echo "Usage: scripts/build-tflite-runtime.sh [work_dir]" >&2
    echo "       scripts/build-tflite-runtime.sh --check-floors <library>" >&2
    exit 2
}

refuse() {
    echo "refusing: $*" >&2
    return 1
}

# The dynamic symbols of a library. Fails when objdump fails or prints nothing.
dynamic_symbols() {
    local symbols
    symbols="$(LC_ALL=C objdump -T -- "$1" 2>/dev/null)" || return 1
    [ -n "$symbols" ] || return 1
    printf '%s\n' "$symbols"
}

# Highest versioned-symbol requirement with the given prefix among symbols
# already read. Fails when no versioned symbol with that prefix is present.
max_symbol_version() {
    local prefix="$1" symbols="$2" matches version
    matches="$(printf '%s\n' "$symbols" | sed '/: *file format /d' | grep -oE "\<${prefix}_[0-9]+(\.[0-9]+)*\>")" || return 1
    version="$(printf '%s\n' "$matches" | sed "s/^${prefix}_//" | LC_ALL=C sort -Vu | tail -n1)" || return 1
    [ -n "$version" ] || return 1
    printf '%s\n' "$version"
}

require_at_most() {
    local kind="$1" version="$2" max="$3" highest
    if [ -z "$version" ]; then
        refuse "no versioned $kind symbol found"
        return 1
    fi
    highest="$(printf '%s\n%s\n' "$version" "$max" | LC_ALL=C sort -V | tail -n1)" || {
        refuse "cannot compare $kind version $version against $max"
        return 1
    }
    if [ "$highest" != "$max" ]; then
        refuse "$kind floor $version exceeds supported maximum $max"
        return 1
    fi
}

check_floors() {
    local lib="$1" symbols version
    symbols="$(dynamic_symbols "$lib")" || {
        refuse "cannot read the dynamic symbols of $lib"
        return 1
    }
    version="$(max_symbol_version GLIBC "$symbols")" || {
        refuse "no versioned GLIBC symbol found in $lib"
        return 1
    }
    require_at_most GLIBC "$version" "$GLIBC_MAX" || return 1
    version="$(max_symbol_version GLIBCXX "$symbols")" || {
        refuse "no versioned GLIBCXX symbol found in $lib"
        return 1
    }
    require_at_most GLIBCXX "$version" "$GLIBCXX_MAX" || return 1
}

full_build() {
    local WORK="$1"
    local SRC="$WORK/tensorflow"
    local BUILD="$WORK/build"
    local OUT="$WORK/libtensorflowlite_c-${TF_TAG}-linux-x64"
    local ACTUAL TAR

    mkdir -p "$WORK"
    if [ ! -d "$SRC/.git" ]; then
        git clone --depth 1 --branch "$TF_TAG" https://github.com/tensorflow/tensorflow.git "$SRC"
    fi
    ACTUAL=$(git -C "$SRC" rev-parse HEAD)
    if [ "$ACTUAL" != "$TF_COMMIT" ]; then
        echo "refusing: checkout is $ACTUAL, expected $TF_COMMIT ($TF_TAG)" >&2
        exit 1
    fi

    mkdir -p "$BUILD"
    # CMAKE_POLICY_VERSION_MINIMUM: several of TF's vendored deps (neon2sse among
    # them) declare pre-3.5 minimums that current CMake refuses outright.
    cmake -S "$SRC/tensorflow/lite/c" -B "$BUILD" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
        -DTFLITE_ENABLE_XNNPACK=ON
    cmake --build "$BUILD" -j "$(nproc)"

    test -f "$BUILD/libtensorflowlite_c.so"

    check_floors "$BUILD/libtensorflowlite_c.so" || exit 1
    mkdir -p "$OUT/lib"
    cp "$BUILD/libtensorflowlite_c.so" "$OUT/lib/"
    # The licenses ride with the binary: the runtime is Apache-2.0 and the
    # bundled artifact must say so on its own.
    cp "$SRC/LICENSE" "$OUT/LICENSE.tensorflow"
    {
        echo "libtensorflowlite_c.so built from tensorflow $TF_TAG"
        echo "recipe: scripts/build-tflite-runtime.sh (irlume repo)"
        echo "commit: $(git -C "$SRC" rev-parse HEAD)"
    } > "$OUT/PROVENANCE"

    TAR="$WORK/libtensorflowlite_c-${TF_TAG}-linux-x64.tar.gz"
    tar -C "$WORK" -czf "$TAR" "$(basename "$OUT")"
    sha256sum "$TAR"
}

# Each check is called as the build calls it, with errexit off inside it.
case "${1:-}" in
    --check-floors)
        [ "$#" -eq 2 ] && [ -n "$2" ] || usage
        check_floors "$2" || exit 1
        ;;
    -*)
        usage
        ;;
    *)
        [ "$#" -le 1 ] || usage
        full_build "${1:-$(pwd)/tflite-runtime-build}"
        ;;
esac

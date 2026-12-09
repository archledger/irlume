#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Build irlume's bundled ONNX Runtime from the unmodified upstream source, with
# upstream's telemetry provider left out (ADR-0044).
#
# Microsoft's official Linux binaries have carried the 1DS provider on by
# default since 1.29: their Privacy.md says so, and the provider keeps a device
# id and a cache and sends events to Microsoft. irlume builds the runtime it
# bundles instead: the source at a pinned tag and commit, upstream's own Linux
# x64 CPU flags, and --no_telemetry. scripts/check-ort-runtime.sh then proves,
# on the staged tree and again on the packed archive, that no provider is in it.
#
# The recipe is Microsoft's
# tools/ci_build/github/azure-pipelines/templates/c-api-linux-cpu.yml without
# Java, Node and its internal asset cache. Run it through
# scripts/build-ort-runtime-container.sh, which checks the model weights, pins
# the image and starts it as root: the script then installs the tools, creates
# an ordinary user and runs itself again as that user, because upstream's
# build driver refuses root.
#
# Usage: scripts/build-ort-runtime.sh <work_dir>
#        scripts/build-ort-runtime.sh --check-source <checkout>
#        scripts/build-ort-runtime.sh --check-submodules <checkout>
#        scripts/build-ort-runtime.sh --check-tree <release_dir>
#        scripts/build-ort-runtime.sh --check-floors <library>
# Output, in <work_dir>/out/: onnxruntime-linux-x64-1.32.0.tgz,
# BUILD-INFO.txt, the Eigen source archive vcpkg fetched (Eigen is compiled
# into the library under MPL 2.0) and vcpkg-status, the ports vcpkg installed.
# The last line printed is the archive's sha256.
#
# The output is NOT claimed to be bit-reproducible. The recipe, the published
# digest and the gate on the published file are the trust chain, as for the
# TFLite runtime (scripts/build-tflite-runtime.sh).
set -euo pipefail

# The gate reads the lists committed beside this script, whatever the caller's
# environment holds (only scripts/test-check-ort-runtime.sh sets the variable).
unset ORT_RUNTIME_SYMBOLS_DIR

# The source every consumer of the archive is pinned to. Bump deliberately:
# scripts/fetch-ort.sh, the lanes and scripts/ort-runtime-symbols move with it.
# A tag name alone proves nothing (#297 review): the commit is checked too.
ORT_TAG="v1.32.0"
ORT_COMMIT="fab30a46491a40f5e4c968b80e8a59acbbb91b53"
ORT_URL="https://github.com/microsoft/onnxruntime.git"
ORT_VERSION="1.32.0"
ARCHIVE="onnxruntime-linux-x64-$ORT_VERSION"
# Read by the build. cmake/external/emsdk is read by the WebAssembly build only.
ORT_SUBMODULES="cmake/external/onnx cmake/external/libprotobuf-mutator"
# Only these targets are built: with the default target, upstream's test
# programs linked for 24 minutes after the library was done.
ORT_TARGETS="onnxruntime onnxruntime_providers_shared"
THREADS="${THREADS:-8}"
# The image scripts/build-ort-runtime-container.sh runs; recorded in BUILD-INFO.
IMAGE_DIGEST="sha256:b682e31336cc8e0a73ed91ab32b7a95e32591c5ff09994490a20accf9b3600f9"
# CMake at the version upstream's build pins (tools/ci_build/build_tool_info.json).
# PyPI does not carry it; Kitware's release does.
CMAKE_VERSION="3.31.8"
CMAKE_SHA256="630615d8e98ac33eba7fbe472626dff5c899c85af3c024585ae109166a6909d0"
CMAKE_URL="https://github.com/kitware/cmake/releases/download/v${CMAKE_VERSION}/cmake-${CMAKE_VERSION}-linux-x86_64.tar.gz"
# What tools/ci_build/build.py imports, at upstream's pins where it has them.
# shellcheck disable=SC2034  # expanded into the pip command by name
PYTHON_PINS="numpy==2.2.6 sympy==1.14 protobuf==6.33.6 onnx==1.23.2"
PYTHON_PACKAGES="flatbuffers packaging psutil"
# Symbol-version ceilings for the universal .deb's floor (Ubuntu 22.04 and
# Debian 12: glibc 2.35, GCC-12-era libstdc++), as in build-tflite-runtime.sh.
GLIBC_MAX="2.35"
GLIBCXX_MAX="3.4.30"
# Upstream's recipe, without Java, Node and the internal asset cache.
BUILD_FLAGS=(
  --config Release --skip_submodule_sync --use_vcpkg
  --use_binskim_compliant_compile_flags --build_shared_lib --enable_lto
  --no_telemetry --skip_tests
)

# Upstream's archive, read from its official 1.32.0 release: 34 paths, with
# README.md and Privacy.md left out here (both describe telemetry this library
# does not contain) and PROVENANCE added.
SESSION_HEADERS="
  onnxruntime_c_api.h onnxruntime_cxx_api.h onnxruntime_cxx_inline.h
  onnxruntime_env_config_keys.h onnxruntime_ep_c_api.h
  onnxruntime_ep_device_ep_metadata_keys.h onnxruntime_error_code.h
  onnxruntime_experimental_c_api.h onnxruntime_experimental_c_api.inc
  onnxruntime_experimental_cxx_api.h onnxruntime_float16.h
  onnxruntime_lite_custom_op.h onnxruntime_run_options_config_keys.h
  onnxruntime_session_options_config_keys.h onnxruntime_type_conversion.h
"
ARCHIVE_PATHS="GIT_COMMIT_ID LICENSE PROVENANCE ThirdPartyNotices.txt VERSION_NUMBER
  include/core/providers/custom_op_context.h include/core/providers/resource.h
  include/cpu_provider_factory.h include/provider_options.h
  lib/cmake/onnxruntime/onnxruntimeConfig.cmake
  lib/cmake/onnxruntime/onnxruntimeConfigVersion.cmake
  lib/cmake/onnxruntime/onnxruntimeTargets.cmake
  lib/cmake/onnxruntime/onnxruntimeTargets-release.cmake
  lib/libonnxruntime.so lib/libonnxruntime.so.1 lib/libonnxruntime.so.$ORT_VERSION
  lib/libonnxruntime_providers_shared.so lib/pkgconfig/libonnxruntime.pc
"
for header in $SESSION_HEADERS; do
  ARCHIVE_PATHS="$ARCHIVE_PATHS include/$header"
done

usage() {
  sed -n '/^# Usage:/,/^# The last line/p' "$0" | sed 's/^#\( \|$\)/ /' >&2
  exit 2
}

refuse() {
  echo "refusing: $*" >&2
  return 1
}

check_source() {
  local dir="$1" head changes
  [ -d "$dir/.git" ] || { refuse "$dir is not a git checkout"; return 1; }
  # PROVENANCE calls the source unmodified: the checkout is exactly its commit,
  # with no changed file and no file, tracked or not, that the commit lacks.
  changes="$(git -C "$dir" status --porcelain --untracked-files=all --ignored=matching)" \
    || { refuse "cannot read the state of $dir"; return 1; }
  [ -z "$changes" ] || { refuse "$dir differs from its own commit: $(printf '%s' "$changes" | tr '\n' ' ')"; return 1; }
  head="$(git -C "$dir" rev-parse HEAD)" || return 1
  [ "$head" = "$ORT_COMMIT" ] || { refuse "checkout is $head, expected $ORT_COMMIT ($ORT_TAG)"; return 1; }
}

# git submodule status prefixes a line with a space when the submodule is at
# the commit the source names, with '-' when it is not checked out, '+' when
# it is at another commit and 'U' when a merge is in progress. It says which
# commit a submodule holds, not whether its files were changed since: the
# build runs this on a clone made for that run alone, so nothing stands
# between the two.
check_submodules() {
  local dir="$1" lines line
  # shellcheck disable=SC2086  # a list of paths
  lines="$(git -C "$dir" submodule status -- $ORT_SUBMODULES)" \
    || { refuse "cannot read the submodules of $dir"; return 1; }
  # shellcheck disable=SC2086  # a list of paths
  if [ "$(printf '%s\n' "$lines" | grep -c .)" -ne "$(printf '%s\n' $ORT_SUBMODULES | grep -c .)" ]; then
    refuse "$dir does not hold the submodules the build reads: $ORT_SUBMODULES"
    return 1
  fi
  while IFS= read -r line; do
    case "$line" in
      ' '*) ;;
      *) refuse "a submodule is not at the commit the source names: $line"; return 1 ;;
    esac
  done <<< "$lines"
}

# The dynamic symbols of a library. Fails when it cannot be read.
dynamic_symbols() {
  local symbols
  symbols="$(objdump -T "$1" 2>/dev/null)" || return 1
  [ -n "$symbols" ] || return 1
  printf '%s\n' "$symbols"
}

# Highest versioned-symbol requirement with the given prefix among symbols
# already read; empty when there is none, as in the providers bridge.
max_symbol_version() {
  printf '%s\n' "$2" | grep -o "${1}_[0-9][0-9.]*" | sed "s/^${1}_//" | sort -Vu | tail -n1 | grep . \
    || true
}

require_at_most() {
  if [ -n "$2" ] && [ "$(printf '%s\n%s\n' "$2" "$3" | sort -V | tail -n1)" != "$3" ]; then
    refuse "$1 floor $2 exceeds supported maximum $3"
  fi
}

check_floors() {
  local symbols
  symbols="$(dynamic_symbols "$1")" || { refuse "cannot read the dynamic symbols of $1"; return 1; }
  require_at_most GLIBC "$(max_symbol_version GLIBC "$symbols")" "$GLIBC_MAX" || return 1
  require_at_most GLIBCXX "$(max_symbol_version GLIBCXX "$symbols")" "$GLIBCXX_MAX" || return 1
}

# The build tree: telemetry is off, and nothing of the provider was built.
# The second argument takes the list of generated build files that mention a
# telemetry definition.
check_tree() {
  local release="$1" list="$2" first rc=0
  grep --quiet --extended-regexp '^onnxruntime_USE_TELEMETRY:BOOL=OFF[[:space:]]*$' "$release/CMakeCache.txt" \
    || { refuse "CMakeCache.txt does not hold onnxruntime_USE_TELEMETRY:BOOL=OFF"; return 1; }
  # The alternation is the point: without extended expressions the pipes are
  # three literal characters and nothing matches.
  grep --recursive --extended-regexp --files-with-matches \
    --regexp='USE_1DS_TELEMETRY|ORT_USE_TELEMETRY|ORT_TELEMETRY_USES_STATIC_CURL' \
    "$release/CMakeFiles" > "$list" || rc=$?
  case "$rc" in
    0) refuse "a generated build file mentions a telemetry definition: $(head -n 3 "$list" | tr '\n' ' ')"; return 1 ;;
    1) ;;
    *) refuse "cannot search the generated build files of $release/CMakeFiles"; return 1 ;;
  esac
  # find's own errors matter here too: a directory it cannot read must not
  # read as a tree without the provider.
  first="$(find "$release" \( -name 'telemetry_1ds*.o' -o -name 'device_id*.o' \) -print -quit)" \
    || { refuse "cannot search $release for an object file of a telemetry source"; return 1; }
  [ -z "$first" ] || { refuse "an object file of a telemetry source was built: $first"; return 1; }
  # vcpkg's own port catalogue names all four, so the search stops at the
  # project's build directory and what vcpkg installed.
  first="$(find "$release" "$release/vcpkg_installed" \
    \( -iname '*cpp_client_telemetry*' -o -iname 'libcurl*' -o -iname 'libmbed*' -o -iname '*sqlite3*' \) \
    -print -quit)" || { refuse "cannot search the build tree for a library of the provider"; return 1; }
  [ -z "$first" ] || { refuse "the build tree holds $first"; return 1; }
}

install_tools() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -qy --no-install-recommends \
    git make g++ python3 python3-pip ca-certificates binutils ninja-build pkg-config \
    curl unzip zip tar xz-utils time >/dev/null
  python3 -m pip install --no-cache-dir --quiet --upgrade pip
  # shellcheck disable=SC2086  # each pin is one package
  python3 -m pip install --no-cache-dir --quiet $PYTHON_PINS $PYTHON_PACKAGES
  curl -fsSL -o /tmp/cmake.tgz "$CMAKE_URL"
  echo "$CMAKE_SHA256  /tmp/cmake.tgz" | sha256sum --check --strict -
  tar -xzf /tmp/cmake.tgz -C /opt
  ln -s "/opt/cmake-${CMAKE_VERSION}-linux-x86_64" /opt/cmake
  useradd --uid 1001 --create-home --shell /bin/bash builder
  chown -R builder:builder /work
}

full_build() {
  local work="$1" started="$(( $(date +%s) ))"
  if [ "$(id -u)" -eq 0 ]; then
    install_tools
    exec runuser -u builder -- env PATH="/opt/cmake/bin:$PATH" THREADS="$THREADS" bash "$0" "$work"
  fi

  local src="$work/src" build="$work/build"
  local release="$build/Release"
  local stage="$work/stage/$ARCHIVE" out="$work/out"
  local submodules header epoch target sha eigens
  # The archive is for x64, and everything recorded about it says so.
  [ "$(uname -m)" = x86_64 ] \
    || { refuse "this build is for x86_64, and it is running on $(uname -m)"; exit 1; }
  local cmd=("${BUILD_FLAGS[@]}" --build_dir "$build" --parallel "$THREADS")
  mkdir -p "$work" "$out"
  cd "$work"

  # 1. The source, fresh for this run, at its tag and commit. A checkout left
  # behind by an earlier run is not reused: the build compiles the pinned
  # commit, and nothing that was added or changed beside it.
  rm -rf "$src"
  git clone --depth 1 --branch "$ORT_TAG" "$ORT_URL" "$src"
  check_source "$src" || exit 1

  # 2. The two submodules the build reads, at the commits the superproject names.
  # shellcheck disable=SC2086  # a list of paths
  git -C "$src" submodule update --init --depth 1 $ORT_SUBMODULES
  check_submodules "$src" || exit 1
  # shellcheck disable=SC2086  # a list of paths
  submodules="$(git -C "$src" submodule status -- $ORT_SUBMODULES | tr '\n' ';')"

  # 3. The build, on a fresh directory, with only the two libraries as targets.
  for target in $ORT_TARGETS; do
    cmd+=(--target "$target")
  done
  rm -rf "$build"
  echo "==> building ONNX Runtime $ORT_VERSION from $ORT_COMMIT with $THREADS threads"
  if ! (cd "$src" && /usr/bin/time --verbose python3 tools/ci_build/build.py "${cmd[@]}") \
    > "$work/build.log" 2> "$work/build.time.log"; then
    # The driver's errors are on standard error, so in the second file.
    tail -n 40 "$work/build.log" >&2
    tail -n 60 "$work/build.time.log" >&2
    exit 1
  fi

  # 4. The build tree: telemetry is off, and nothing of the provider was built.
  check_tree "$release" "$work/telemetry-definitions.txt" || exit 1

  # 5. The archive, with upstream's layout: the files the install would write.
  # cmake --install is not run: its script also installs a test runner that
  # this build does not make, and stops there.
  rm -rf "$work/stage"
  mkdir -p "$stage/lib/pkgconfig" "$stage/lib/cmake/onnxruntime" "$stage/include/core/providers"
  cp -a "$release/libonnxruntime.so" "$release/libonnxruntime.so.1" \
    "$release/libonnxruntime.so.$ORT_VERSION" "$release/libonnxruntime_providers_shared.so" "$stage/lib/"
  cp "$release/libonnxruntime.pc" "$stage/lib/pkgconfig/"
  cp "$release/onnxruntimeConfig.cmake" "$release/onnxruntimeConfigVersion.cmake" \
    "$stage/lib/cmake/onnxruntime/"
  cp "$release"/CMakeFiles/Export/*/onnxruntimeTargets.cmake \
    "$release"/CMakeFiles/Export/*/onnxruntimeTargets-release.cmake "$stage/lib/cmake/onnxruntime/"
  for header in $SESSION_HEADERS; do
    cp "$src/include/onnxruntime/core/session/$header" "$stage/include/"
  done
  cp "$src/include/onnxruntime/core/providers/cpu/cpu_provider_factory.h" \
    "$src/include/onnxruntime/core/framework/provider_options.h" "$stage/include/"
  cp "$src/include/onnxruntime/core/providers/custom_op_context.h" \
    "$src/include/onnxruntime/core/providers/resource.h" "$stage/include/core/providers/"
  cp "$src/LICENSE" "$stage/LICENSE"
  cp "$src/ThirdPartyNotices.txt" "$stage/ThirdPartyNotices.txt"
  cp "$src/VERSION_NUMBER" "$stage/VERSION_NUMBER"
  git -C "$src" rev-parse HEAD > "$stage/GIT_COMMIT_ID"
  cat > "$stage/PROVENANCE" <<PROVENANCE
ONNX Runtime $ORT_VERSION for Linux x64, built by irlume from the unmodified upstream source.
Upstream commit: $ORT_COMMIT (tag $ORT_TAG), https://github.com/microsoft/onnxruntime
Built with upstream's --no_telemetry flag: no telemetry provider is in this library.
Source snapshot: https://github.com/archledger/irlume-ci-assets/releases/download/onnxruntime-$ORT_VERSION-linux-x64/onnxruntime-$ORT_COMMIT.tar.gz
Recipe: scripts/build-ort-runtime.sh in https://github.com/archledger/irlume
PROVENANCE
  first="$(cd "$work/stage" && find "$ARCHIVE" \( -type f -o -type l \) | sed "s#^$ARCHIVE/##" | LC_ALL=C sort)"
  # shellcheck disable=SC2086  # each path is one word
  if [ "$first" != "$(printf '%s\n' $ARCHIVE_PATHS | LC_ALL=C sort)" ]; then
    # shellcheck disable=SC2086
    refuse "the staged paths differ from upstream's layout (paths only here, then only upstream): $(diff <(printf '%s\n' $first) <(printf '%s\n' $ARCHIVE_PATHS) | grep -E '^[<>]' | tr '\n' ' ')"
    exit 1
  fi

  # 6. The floors, on every ELF file the archive ships (the daemon loads the
  # providers bridge beside the library), then the gates on the staged tree,
  # which takes the archive's top directory as theirs.
  while IFS= read -r lib; do
    [ "$(head -c 4 -- "$lib" 2>/dev/null)" = $'\x7fELF' ] || continue
    check_floors "$lib" || exit 1
  done < <(find "$stage/lib" -type f | LC_ALL=C sort)
  bash "$(dirname "$0")/check-ort-runtime.sh" "$stage"

  # 7. Packed deterministically; a second pack must give the same bytes.
  epoch="$(git -C "$src" show -s --format=%ct HEAD)"
  pack() {
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
      -C "$work/stage" -cf - "$ARCHIVE" | gzip -9n > "$1"
  }
  pack "$out/$ARCHIVE.tgz"
  pack "$work/second.tgz"
  if [ "$(sha256sum < "$out/$ARCHIVE.tgz")" != "$(sha256sum < "$work/second.tgz")" ]; then
    refuse "two packs of the same tree differ"
    exit 1
  fi
  rm -f "$work/second.tgz"

  # 8. The packed archive passes the gates, loads through API level 24 and
  # runs one inference.
  rm -rf "$work/smoke"
  mkdir -p "$work/smoke/home"
  tar -xzf "$out/$ARCHIVE.tgz" -C "$work/smoke"
  bash "$(dirname "$0")/check-ort-runtime.sh" "$work/smoke/$ARCHIVE"
  cc -O2 -Wall -Wextra -Werror -o "$work/smoke/ort-runtime-smoke" "$(dirname "$0")/ort-runtime-smoke.c" \
    -I"$work/smoke/$ARCHIVE/include" -L"$work/smoke/$ARCHIVE/lib" \
    "-Wl,-rpath,$work/smoke/$ARCHIVE/lib" -lonnxruntime
  HOME="$work/smoke/home" "$work/smoke/ort-runtime-smoke" /models/glintr100.onnx

  # 9. What the release publishes beside the archive.
  eigens=("$build"/vcpkg/downloads/libeigen-*.tar.gz)
  [ -e "${eigens[0]}" ] || { refuse "vcpkg's download cache holds no Eigen archive"; exit 1; }
  cp "${eigens[0]}" "$out/"
  cp "$release/vcpkg_installed/vcpkg/status" "$out/vcpkg-status"

  sha="$(sha256sum "$out/$ARCHIVE.tgz" | cut -d' ' -f1)"
  {
    echo "ONNX Runtime $ORT_VERSION for Linux x64, built by irlume (scripts/build-ort-runtime.sh, ADR-0044)."
    echo "built: $(date -u +%Y-%m-%dT%H:%M:%SZ), $(( $(date +%s) - started )) s in total"
    echo "source: $ORT_URL at $ORT_COMMIT (tag $ORT_TAG), unmodified"
    echo "submodules: $submodules"
    echo "build command: (cd src && /usr/bin/time --verbose python3 tools/ci_build/build.py ${cmd[*]})"
    echo "threads: $THREADS"
    echo "container image: docker.io/library/ubuntu@$IMAGE_DIGEST"
    echo "cmake: $CMAKE_VERSION from $CMAKE_URL, sha256 $CMAKE_SHA256"
    echo "vcpkg: $(git -C "$build/vcpkg" describe --tags --always 2>/dev/null || echo unknown); registry baseline $(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["default-registry"]["baseline"])' "$src/cmake/vcpkg-configuration.json")"
    echo "tools vcpkg fetched for itself: $(find "$build/vcpkg/downloads/tools" -mindepth 1 -maxdepth 1 -printf '%f ')"
    echo "compiler: $(g++ --version | sed -n 1p)"
    echo "linker: $(ld --version | sed -n 1p)"
    echo "build tools: $(cmake --version | sed -n 1p); $(ninja --version)"
    echo "python: $(python3 --version 2>&1); $(python3 -m pip --version)"
    echo "python packages:"
    python3 -m pip freeze | sed 's/^/  /'
    echo "time and memory of the build driver (/usr/bin/time --verbose):"
    grep -E 'Elapsed \(wall clock\)|Maximum resident set size' "$work/build.time.log" | sed 's/^/  /'
    echo "peak memory of the container's cgroup: $(awk '{ printf "%.2f GiB", $1 / 1073741824 }' /sys/fs/cgroup/memory.peak 2>/dev/null || echo unknown)"
    echo "archive: $ARCHIVE.tgz, $(stat -c %s "$out/$ARCHIVE.tgz") bytes, sha256 $sha"
  } > "$out/BUILD-INFO.txt"
  echo "$sha"
}

# Each check is called as the build calls it, with errexit off inside it.
case "${1:-}" in
  --check-source) [ "$#" -eq 2 ] || usage; check_source "$2" || exit 1 ;;
  --check-submodules) [ "$#" -eq 2 ] || usage; check_submodules "$2" || exit 1 ;;
  --check-tree) [ "$#" -eq 2 ] || usage; check_tree "$2" "$(mktemp)" || exit 1 ;;
  --check-floors) [ "$#" -eq 2 ] || usage; check_floors "$2" || exit 1 ;;
  -*) usage ;;
  *) [ "$#" -eq 1 ] && [ -n "$1" ] || usage; full_build "$1" ;;
esac

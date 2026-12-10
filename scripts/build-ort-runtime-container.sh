#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Run scripts/build-ort-runtime.sh inside ubuntu:22.04, pinned by digest: the
# oldest system the universal .deb advertises (glibc 2.35, GCC-12-era
# libstdc++), so the library's symbol-version floors hold. The build script's
# own guards refuse an output that regresses. The build runs as an ordinary
# user, as upstream's own image does, because upstream's build driver refuses
# root.
#
# The wrapper downloads nothing. The model weights are the repository's
# models/ directory, which scripts/fetch-models.sh fills; MODELS names another
# directory. The build itself needs the network: the source at the pinned
# commit, vcpkg, Ubuntu's archive, PyPI and Kitware's release.
#
# Usage: scripts/build-ort-runtime-container.sh [work_dir] [threads]
#   threads: a positive integer, 8 by default. The container gets as many CPUs
#   and 16 GiB of memory, and the build the same parallelism. With 8 threads
#   the trial peaked at 12.3 GiB.
set -euo pipefail

WORK="${1:-$(pwd)/ort-runtime-build}"
THREADS="${2:-8}"
case "$THREADS" in
  '' | *[!0-9]* | 0)
    echo "usage: $0 [work_dir] [threads]: threads must be a positive integer, not '$THREADS'" >&2
    exit 2
    ;;
esac
command -v podman >/dev/null || { echo "need podman" >&2; exit 1; }

REPO="$(cd "$(dirname "$0")/.." && pwd)"
MODELS="${MODELS:-$REPO/models}"
if [ ! -f "$MODELS/SHA256SUMS" ] \
  || ! (cd "$MODELS" && sha256sum --quiet --strict --check SHA256SUMS); then
  echo "no model weights that verify in $MODELS: run scripts/fetch-models.sh first, or set MODELS" >&2
  exit 1
fi
# A relative source would be a named volume to podman, mounted empty.
MODELS="$(cd "$MODELS" && pwd)"
mkdir -p "$WORK"
WORK="$(cd "$WORK" && pwd)"

# scripts/ goes in whole: the build script finds the gate and its symbol lists
# beside it. The container starts as root and makes itself the build user.
# The platform is named, and the build refuses any other: the archive is for
# x64, whatever the host is. The builder's user in the container is the
# invoking user's own outside it, so the work directory and its outputs stay
# that user's; under the default mapping they would belong to a subordinate
# user, and the invoking user could read them but not remove them. The
# container still starts as its root, which the build's first stage needs.
exec podman run --rm --platform linux/amd64 --userns=keep-id:uid=1001,gid=1001 --user 0:0 \
  --cpus "$THREADS" --memory 16g -e THREADS="$THREADS" \
  -v "$REPO/scripts:/irlume-scripts:ro,z" \
  -v "$MODELS:/models:ro,z" \
  -v "$WORK:/work:Z" \
  docker.io/library/ubuntu@sha256:b682e31336cc8e0a73ed91ab32b7a95e32591c5ff09994490a20accf9b3600f9 \
  bash /irlume-scripts/build-ort-runtime.sh /work

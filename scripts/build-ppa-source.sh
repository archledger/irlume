#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
# Build the Ubuntu PPA *source* package (Launchpad builds the binaries).
#
# Launchpad builders have NO network, so the orig tarball must be
# self-contained: vendored crates (cargo vendor), the bundled onnxruntime
# release libs, and the real ONNX model weights (fetched from the models-v2
# release, see scripts/fetch-models.sh).
#
# Run on an Ubuntu/Debian box from a repo checkout (the script fetches models).
#
# The PPA targets ONLY the current Ubuntu LTS (its cargo is new enough for our
# ort/edition-2024 deps). Older LTSs like noble (24.04, cargo 1.75) can't build
# irlume at all, so their derivatives (Mint, Pop!_OS, Zorin, elementary) use the
# universal .deb from the GitHub release instead; built on the oldest supported
# base + rustup in a container (see the noble-container build). Build + upload
# just the current series:
#   SERIES=resolute bash scripts/build-ppa-source.sh
#   debsign  "$HOME/ppa-build/irlume_"*"~resolute1_source.changes"   # release key
#   dput ppa:archledger/irlume "$HOME/ppa-build/irlume_"*"~resolute1_source.changes"
# (The deterministic orig below still lets a NEW LTS be added cleanly later.)
#
# Env knobs: SERIES (default resolute), PPAREV (0ppa1), ORT_VER (1.32.0),
# BUILDROOT (~/ppa-build), SKIP_BUILD_CHECK=1 to skip the offline test build.
# A nightly (ADR-0037, scripts/ppa-nightly.py) also sets PPA_VERSION, its
# upstream version (0.15.0+git139.g3c162b83), and PPA_CHANGELOG, its
# changelog entry; a release sets neither and keeps the crate version.
set -euo pipefail

SERIES="${SERIES:-resolute}"
PPAREV="${PPAREV:-0ppa1}"
ORT_VER="${ORT_VER:-1.32.0}"
# sha256 of onnxruntime-linux-x64-${ORT_VER}.tgz; the bundled .so runs in the
# privileged daemon, so verify it rather than trusting HTTPS alone. Update
# together with ORT_VER.
ORT_SHA256="${ORT_SHA256:-44eacf0bc5636d1568a0b158d9e0e0807efc562df5caccd87fa9912bd9fd0b73}"
BUILDROOT="${BUILDROOT:-$HOME/ppa-build}"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${PPA_VERSION:-$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' "$REPO/Cargo.toml" | head -1)}"
DEBVER="${VERSION}-${PPAREV}~${SERIES}1"
TREE="$BUILDROOT/irlume-$VERSION"

for tool in rsync cargo dpkg-buildpackage curl; do
    command -v "$tool" >/dev/null || { echo "need $tool"; exit 1; }
done

# Models are release assets (not Git LFS); fetch + verify them.
bash "$REPO/scripts/fetch-models.sh"

echo "==> staging source tree $TREE (irlume $DEBVER)"
mkdir -p "$BUILDROOT"
rm -rf "$TREE"
# A BUILDROOT inside the tree (the container builds use /work/ppa-build) is
# left out of the copy: rsync reads directories while it copies, so it would
# find the staged tree inside its source and copy it into itself again, one
# level deeper each time, until the disk is full.
buildroot_abs="$(cd "$BUILDROOT" && pwd)"
skip_buildroot=()
case "$buildroot_abs" in
  "$REPO"/*) skip_buildroot=(--exclude "/${buildroot_abs#"$REPO"/}") ;;
esac
# Leading / anchors each exclude to the tree root (a bare "debian" would
# also strip packaging/ppa/debian and packaging/debian).
rsync -a --exclude .git --exclude /target --exclude /.deb-staging \
      --exclude /debian --exclude /vendor "${skip_buildroot[@]}" "$REPO/" "$TREE/"

echo "==> bundling onnxruntime $ORT_VER"
ORT_TGZ="$BUILDROOT/onnxruntime-linux-x64-${ORT_VER}.tgz"
if [ "$ORT_VER" = 1.32.0 ]; then
    ort_url="https://github.com/archledger/irlume-ci-assets/releases/download/onnxruntime-${ORT_VER}-linux-x64/onnxruntime-linux-x64-${ORT_VER}.tgz"
else
    # Other versions selected with ORT_VER/ORT_SHA256 are not mirrored.
    ort_url="https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VER}/onnxruntime-linux-x64-${ORT_VER}.tgz"
fi
[ -f "$ORT_TGZ" ] || curl -fsSL -o "$ORT_TGZ" "$ort_url"
# Verify every time (also re-checks a reused cached tarball).
echo "${ORT_SHA256}  ${ORT_TGZ}" | sha256sum -c - \
    || { echo "onnxruntime tarball failed sha256 check; refusing to bundle."; exit 1; }
mkdir -p "$TREE/ort-prebuilt"
tar -xzf "$ORT_TGZ" -C "$TREE/ort-prebuilt" --strip-components=1
bash "$REPO/scripts/check-ort-runtime.sh" "$TREE/ort-prebuilt"
rm -rf "$TREE/ort-prebuilt/include"   # headers unused (load-dynamic)

echo "==> bundling tflite runtime v2.19.0"
TFLITE_TGZ="$BUILDROOT/libtensorflowlite_c-v2.19.0-linux-x64.tar.gz"
[ -f "$TFLITE_TGZ" ] || curl -fsSL -o "$TFLITE_TGZ" \
    "https://github.com/archledger/irlume/releases/download/tflite-runtime-v2.19.0/libtensorflowlite_c-v2.19.0-linux-x64.tar.gz"
echo "dd3abcdbc0f35a9466a682358955ac3826a9a81590cd6b8abcf98548e17bd311  $TFLITE_TGZ" | sha256sum -c - \
    || { echo "tflite runtime tarball failed sha256 check; refusing to bundle."; exit 1; }
mkdir -p "$TREE/tflite-prebuilt"
tar -xzf "$TFLITE_TGZ" -C "$TREE/tflite-prebuilt" --strip-components=1

echo "==> vendoring crates"
cd "$TREE"
mkdir -p .cargo
cargo vendor --locked vendor > .cargo/config.toml

if [ "${SKIP_BUILD_CHECK:-0}" != "1" ]; then
    echo "==> offline build check (catches missing vendor bits before upload)"
    CARGO_HOME="$TREE/.cargo-home-check" cargo build --release --frozen --offline
    rm -rf "$TREE/.cargo-home-check" "$TREE/target"
fi

echo "==> creating orig tarball (deterministic, same bytes for every series)"
cd "$BUILDROOT"
rm -f "irlume_${VERSION}.orig.tar.gz"
# If more than one Ubuntu series is ever uploaded for the same upstream version,
# Launchpad keeps one orig tarball per version; a second upload with a different
# checksum is rejected ("already exists with different contents"). So
# pack reproducibly: fixed mtime/owner, sorted names, gzip without a timestamp,
# so every series build yields a byte-identical orig. mtime = the release tag's
# commit date (override with SOURCE_DATE_EPOCH).
SDE="${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct "v${VERSION}" 2>/dev/null || echo 1600000000)}"
tar --exclude="irlume-$VERSION/target" \
    --sort=name --mtime="@${SDE}" --owner=0 --group=0 --numeric-owner \
    --pax-option='exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime' \
    -cf - "irlume-$VERSION" | gzip -n > "irlume_${VERSION}.orig.tar.gz"

echo "==> debianizing for $SERIES"
cp -r "$TREE/packaging/ppa/debian" "$TREE/debian"
cat > "$TREE/debian/changelog" <<EOF
irlume (${DEBVER}) ${SERIES}; urgency=medium

  * ${PPA_CHANGELOG:-PPA release of irlume ${VERSION} for ${SERIES}.}
    Self-contained source: vendored crates, bundled onnxruntime ${ORT_VER},
    bundled model weights (see debian/copyright and the README model BOM).

 -- Wisbendji Fimerlus <archledger236@gmail.com>  $(date -R)
EOF

echo "==> building source package"
cd "$TREE"
dpkg-buildpackage -S -us -uc

echo
echo "Artifacts in $BUILDROOT:"
ls -lh "$BUILDROOT"/irlume_"${DEBVER%%~*}"* "$BUILDROOT"/irlume_"${VERSION}".orig.tar.gz 2>/dev/null || ls -lh "$BUILDROOT"
echo
# PPA_NAME names the target PPA (the nightly channel's is irlume-nightly).
ppa="${PPA_NAME:-irlume}"
verify_env=""
[ "$ppa" = irlume ] || verify_env="PPA_NAME=$ppa "
echo "Next: sign with the release key, upload, then VERIFY IT PUBLISHED:"
echo "  debsign $BUILDROOT/irlume_${DEBVER}_source.changes"
echo "  dput ppa:archledger/$ppa $BUILDROOT/irlume_${DEBVER}_source.changes"
echo "  ${verify_env}python3 $REPO/scripts/verify-ppa-publish.py $VERSION --series $SERIES --pparev $PPAREV"
echo
# dput's "Successfully uploaded packages." only means Launchpad accepted the
# upload. 0.6.1 was accepted, then its build failed, and Ubuntu users sat on
# 0.6.0 for four days because nothing checked the two silent steps after it.
echo "The upload is NOT the release. dput reports that Launchpad accepted the"
echo "upload; the build and the binary publication come after it and are silent."
echo "The lane is done when verify-ppa-publish.py exits 0."

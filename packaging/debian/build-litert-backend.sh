#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
set -euo pipefail
umask 077
export LC_ALL=C

if [[ $# != 4 ]]; then
    echo "usage: $0 CAPABLE-BASE.deb VERIFIED-PAYLOAD-DIR HISTORICAL-SIGNED-OFFER-DIR PRIVATE-OUTPUT-DIR" >&2
    exit 2
fi
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
base=$(realpath -e -- "$1")
payload=$(realpath -e -- "$2")
offer=$(realpath -e -- "$3")
out=$(cd -- "$4" && pwd -P)
[[ -f "$base" && -d "$payload" && -d "$offer" && "$(stat -c %a "$out")" == 700 ]]
for tool in dpkg-deb nfpm gpgv zstd tar; do command -v "$tool" >/dev/null; done

hash() { sha256sum < "$1" | cut -d ' ' -f1; }
version=$(sed -n 's/^version: \([0-9][0-9.]*\)$/\1/p' "$here/nfpm.yaml")
field() { dpkg-deb --field "$base" "$1"; }
[[ -n "$version" && "$(field Package)" == irlume &&
   "$(field Version)" == "$version" && "$(field Architecture)" == amd64 ]]
target="$out/irlume-litert-backend_${version}_amd64.deb"
[[ ! -e "$target" && ! -L "$target" ]]

stage=$(mktemp -d -- "$out/.litert-backend.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
dpkg-deb --extract "$base" "$stage/base"
root="$stage/base"
receipt="$root/usr/share/irlume/backend-activation-v1.json"
units="$root/usr/lib/systemd/system"
daemon="$root/usr/bin/irlumed"
[[ -f "$receipt" && ! -L "$receipt" && -f "$daemon" && ! -L "$daemon" ]]
cmp "$units/irlumed.service" "$here/../systemd/irlumed.service"
cmp "$units/irlumed.socket" "$here/../systemd/irlumed.socket"
cmp "$units/irlumed.service.d/10-ort.conf" "$here/10-ort.conf"
cat > "$stage/expected-receipt" <<EOF
{"version":1,"daemon_sha256":"$(hash "$daemon")","service_sha256":"$(hash "$units/irlumed.service")","socket_sha256":"$(hash "$units/irlumed.socket")","ort_drop_in_sha256":"$(hash "$units/irlumed.service.d/10-ort.conf")"}
EOF
cmp "$receipt" "$stage/expected-receipt"
capability="irlume-backend-activation-v1-$(hash "$receipt")"
[[ "$(field Provides)" == "$capability" ]]

# Preview 1 is an offline asset provenance input only, never an installed
# package, source of enrollments, or a signature on these new local outputs.
(
    cd "$offer"
    sha256sum --strict -c - <<'PINS'
2c64f5874916c9b1fe65228ffa932b22a6e4ae81e63eebb1e0d0f775c39c38ea  SHA256SUMS
357d118c17d3add5ca161a6ace924b896454a62d96cd85d8f6b1b9a6a7870eea  preview-checksum-public.gpg
PINS
    gpgv --status-fd 1 --keyring "$offer/preview-checksum-public.gpg" \
        SHA256SUMS.sig SHA256SUMS > "$stage/preview-signature"
    grep -q '^\[GNUPG:\] VALIDSIG 9CBA7FC3A872E8167F6218EE5A37F5676C5946F7 ' "$stage/preview-signature"
    sha256sum --quiet --strict -c SHA256SUMS
)
cd "$stage"
mkdir runtime models docs
while read -r _ member; do
    [[ -f "$payload/$member" && ! -L "$payload/$member" ]]
    install -m 0644 -- "$payload/$member" "$member"
done <<'MEMBERS'
12110a45fd323dad734667ce56702ea1b1fe3914c8c8ca01aa8ce0feb3ca4ecb  models/flir_float32.tflite
3523cbd926c3070983e367810a9e82a7a2983d5ed196481165dba307967c51a1  models/liveness_vit_float32.tflite
58346c74a302f34dfcb8aa2d7db5301f71eaaa06f39d4201f794eef27968b225  models/face_detection_yunet_2023mar_float32.tflite
8fbdab61b184bd36979c2159dac0ea9569652e37962ca0b0985c72ddda92e034  runtime/libtensorflowlite_c.so
c7d54204ce0448474c7f3fa9af494787c0965cbdd6f20fc72867e43046bd43d5  models/face_landmarks_detector.tflite
ddaa0470bbacd3f73e5bce48d7fb6d1efe96b24c4c9f6a3bb56ef631db8f687d  models/blaze_face_short_range_float32.tflite
dee3c724145eddcebe9593c0676a370f0621999dbc544373b18b02ec92946982  models/glintr100_float32.tflite
MEMBERS
printf 'irlume-litert-v1 %s\n' "$version" > models/payload-abi

(
    cd "$offer"
    install -m 0644 -- PREVIEW-NOTICES.md SOURCE-AND-VERIFICATION.md runtime-notices.tar.gz "$stage/docs/"
    zstd -dc -- irlume-preview-sbom.tar.zst |
        tar -xOf - bom/candidate-runtime.spdx.json > "$stage/docs/runtime.spdx.json"
)
cat > docs/PROVENANCE <<EOF
Private local qualification input. Do not distribute. RGB ViT weight rights are unresolved.
The historical Preview 1 notices, source map and runtime SBOM document the reused inputs,
not this application build, its Debian package, or a migration path.
Historical signed offer SHA256SUMS: $(hash "$offer/SHA256SUMS")
Historical source archive digests (from the signed offer):
$(grep -E '  (litert-runtime-source|irlume-portable-model-conversion)\.tar\.zst$' "$offer/SHA256SUMS")
Capable base package SHA-256: $(hash "$base")
Activation capability: $capability
EOF
cat > docs/SHA256SUMS <<'PINS'
12110a45fd323dad734667ce56702ea1b1fe3914c8c8ca01aa8ce0feb3ca4ecb  /usr/share/irlume/litert-v1/flir_float32.tflite
3523cbd926c3070983e367810a9e82a7a2983d5ed196481165dba307967c51a1  /usr/share/irlume/litert-v1/liveness_vit_float32.tflite
58346c74a302f34dfcb8aa2d7db5301f71eaaa06f39d4201f794eef27968b225  /usr/share/irlume/litert-v1/face_detection_yunet_2023mar_float32.tflite
8fbdab61b184bd36979c2159dac0ea9569652e37962ca0b0985c72ddda92e034  /usr/lib/irlume/litert-v1/libtensorflowlite_c.so
c7d54204ce0448474c7f3fa9af494787c0965cbdd6f20fc72867e43046bd43d5  /usr/share/irlume/litert-v1/face_landmarks_detector.tflite
ddaa0470bbacd3f73e5bce48d7fb6d1efe96b24c4c9f6a3bb56ef631db8f687d  /usr/share/irlume/litert-v1/blaze_face_short_range_float32.tflite
dee3c724145eddcebe9593c0676a370f0621999dbc544373b18b02ec92946982  /usr/share/irlume/litert-v1/glintr100_float32.tflite
PINS
printf '%s  /usr/share/irlume/litert-v1/payload-abi\n' "$(hash models/payload-abi)" >> docs/SHA256SUMS
# Check the bytes nFPM will read, after copying from the private fixture.
sed -e 's@/usr/share/irlume/litert-v1/@models/@' -e 's@/usr/lib/irlume/litert-v1/@runtime/@' \
    docs/SHA256SUMS | sha256sum --strict -c -
chmod 644 models/payload-abi docs/{PROVENANCE,SHA256SUMS,runtime.spdx.json}

export IRLUME_LITERT_PACKAGE_VERSION="$version" IRLUME_LITERT_CAPABILITY="$capability"
nfpm package --config "$here/nfpm-litert-backend.yaml" --packager deb \
    --target "$stage/payload.deb"
chmod 600 "$stage/payload.deb"
ln -- "$stage/payload.deb" "$target"
printf 'Built private LiteRT payload: %s\n' "$target"

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
    echo "usage: $0 [--format deb|archlinux] CAPABLE-BASE VERIFIED-PAYLOAD-DIR HISTORICAL-SIGNED-OFFER-DIR PRIVATE-OUTPUT-DIR" >&2
    exit 2
}
die() {
    printf '%s: %s\n' "${0##*/}" "$*" >&2
    exit 1
}
format=deb
if [[ $# -ge 2 && "$1" == --format ]]; then
    format=$2
    shift 2
fi
[[ $# == 4 && ( "$format" == deb || "$format" == archlinux ) ]] || usage
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
base=$(realpath -e -- "$1")
payload=$(realpath -e -- "$2")
offer=$(realpath -e -- "$3")
out=$(cd -- "$4" && pwd -P)
[[ -f "$base" && -d "$payload" && -d "$offer" && "$(stat -c %a "$out")" == 700 ]]
tools=(dpkg-deb nfpm gpgv zstd tar python3)
[[ "$format" == archlinux ]] && tools=(bsdtar vercmp nfpm gpgv zstd tar)
for tool in "${tools[@]}"; do command -v "$tool" >/dev/null; done

hash() { sha256sum < "$1" | cut -d ' ' -f1; }
# app_version goes into the payload's ABI marker and is the base application's
# Cargo version; package_version is the base's full package version, which
# the payload carries as its own and depends on exactly.
if [[ "$format" == deb ]]; then
    version=$(sed -n 's/^version: \([0-9][0-9.]*\)$/\1/p' "$here/nfpm.yaml")
    field() { dpkg-deb --field "$base" "$1"; }
    [[ -n "$version" && "$(field Package)" == irlume &&
       "$(field Version)" == "$version" && "$(field Architecture)" == amd64 ]]
    app_version=$version package_version=$version nfpm_version=$version nfpm_release='' epoch=''
    drop_in="$here/10-ort.conf" base_kind=Debian
    target="$out/irlume-litert-backend_${version}_amd64.deb"
else
    pkginfo=$(bsdtar -xOf "$base" .PKGINFO) || die "cannot read .PKGINFO from $base"
    values() { sed -n "s/^$1 = //p" <<< "$pkginfo"; }
    one() {
        local found
        found=$(values "$1")
        [[ -n "$found" && "$found" != *$'\n'* ]] || die ".PKGINFO does not have exactly one $1"
        printf '%s' "$found"
    }
    pkgname=$(one pkgname)
    [[ "$pkgname" == irlume || "$pkgname" == irlume-git ]] || die "the base is $pkgname, not irlume or irlume-git"
    [[ "$(one arch)" == x86_64 ]] || die "the base's arch is not x86_64"
    # makepkg writes the full version, [epoch:]pkgver-pkgrel, as .PKGINFO pkgver.
    package_version=$(one pkgver)
    rest=$package_version epoch=''
    if [[ "$rest" =~ ^([^:]*):(.*)$ ]]; then
        epoch=${BASH_REMATCH[1]} rest=${BASH_REMATCH[2]}
        [[ "$epoch" =~ ^(0|[1-9][0-9]*)$ ]] || die "the base's epoch '$epoch' is not an integer"
    fi
    [[ "$rest" == ?*-?* ]] || die "the base's version $package_version has no -pkgrel"
    nfpm_version=${rest%-*} nfpm_release=${rest##*-}
    # nFPM writes pkgrel as an integer (strconv.Atoi), so 1.1 would become 1.
    [[ "$nfpm_release" =~ ^(0|[1-9][0-9]*)$ ]] ||
        die "the base's pkgrel '$nfpm_release' is not an integer nFPM writes back unchanged"
    # pacman accepts a base for irlume=<full version> by its own name and
    # version, or by a provision compared with vercmp (libalpm deps.c). An
    # irlume-git with an epoch provides irlume=<pkgver> without it, which
    # vercmp ranks lower, so that pair could never be installed.
    if [[ "$pkgname" == irlume-git ]]; then
        provided=$(values provides | sed -n 's/^irlume=//p')
        [[ -n "$provided" && "$provided" != *$'\n'* ]] ||
            die ".PKGINFO does not provide exactly one irlume=<version>"
        [[ "$(vercmp "$provided" "$package_version")" == 0 ]] ||
            die "pacman does not accept the base's provision irlume=$provided for irlume=$package_version: the payload could not be installed with it"
    fi
    # The application version comes only from the base's one ABI provide,
    # declared from the Cargo.toml it was built from, never from pkgver.
    abi=$(values provides | grep -E '^irlume-litert-abi-v1' || true)
    [[ -n "$abi" && "$abi" != *$'\n'* ]] ||
        die ".PKGINFO does not provide exactly one irlume-litert-abi-v1=<application version>"
    [[ "$abi" =~ ^irlume-litert-abi-v1=((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$ ]] ||
        die ".PKGINFO provides '$abi', not irlume-litert-abi-v1=MAJOR.MINOR.PATCH"
    app_version=${BASH_REMATCH[1]}
    drop_in="$here/../arch/10-ort.conf" base_kind=Arch
    target="$out/irlume-litert-backend-${package_version}-x86_64.pkg.tar.zst"
fi
[[ ! -e "$target" && ! -L "$target" ]]

stage=$(mktemp -d -- "$out/.litert-backend.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
if [[ "$format" == deb ]]; then
    dpkg-deb --extract "$base" "$stage/base"
else
    mkdir "$stage/base"
    bsdtar -xf "$base" -C "$stage/base"
fi
root="$stage/base"
receipt="$root/usr/share/irlume/backend-activation-v1.json"
units="$root/usr/lib/systemd/system"
daemon="$root/usr/bin/irlumed"
[[ -f "$receipt" && ! -L "$receipt" && -f "$daemon" && ! -L "$daemon" ]]
cmp "$units/irlumed.service" "$here/../systemd/irlumed.service"
cmp "$units/irlumed.socket" "$here/../systemd/irlumed.socket"
cmp "$units/irlumed.service.d/10-ort.conf" "$drop_in"
cat > "$stage/expected-receipt" <<EOF
{"version":1,"daemon_sha256":"$(hash "$daemon")","service_sha256":"$(hash "$units/irlumed.service")","socket_sha256":"$(hash "$units/irlumed.socket")","ort_drop_in_sha256":"$(hash "$units/irlumed.service.d/10-ort.conf")"}
EOF
cmp "$receipt" "$stage/expected-receipt"
capability="irlume-backend-activation-v1-$(hash "$receipt")"
if [[ "$format" == deb ]]; then
    [[ "$(field Provides)" == "$capability" ]]
else
    [[ "$(values provides | grep -E '^irlume-backend-activation-v1-' || true)" == "$capability" ]] ||
        die ".PKGINFO does not provide exactly $capability"
fi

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
printf 'irlume-litert-v1 %s\n' "$app_version" > models/payload-abi

(
    cd "$offer"
    install -m 0644 -- PREVIEW-NOTICES.md SOURCE-AND-VERIFICATION.md runtime-notices.tar.gz "$stage/docs/"
    zstd -dc -- irlume-preview-sbom.tar.zst |
        tar -xOf - bom/candidate-runtime.spdx.json > "$stage/docs/runtime.spdx.json"
)
cat > docs/PROVENANCE <<EOF
Private local qualification input. Do not distribute. RGB ViT weight rights are unresolved.
The historical Preview 1 notices, source map and runtime SBOM document the reused inputs,
not this application build, its $base_kind package, or a migration path.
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

export IRLUME_LITERT_VERSION="$nfpm_version" IRLUME_LITERT_RELEASE="$nfpm_release" \
    IRLUME_LITERT_PACKAGE_VERSION="$package_version" IRLUME_LITERT_CAPABILITY="$capability"
if [[ "$format" == deb ]]; then
    nfpm package --config "$here/nfpm-litert-backend.yaml" --packager deb \
        --target "$stage/payload.deb"
    built="$stage/payload.deb"
    python3 -B "$here/fix-installed-size.py" "$built"
elif [[ -z "$epoch" ]]; then
    nfpm package --config "$here/nfpm-litert-backend.yaml" --packager archlinux \
        --target "$stage/payload.pkg.tar.zst"
    built="$stage/payload.pkg.tar.zst"
else
    # nFPM does not expand the environment in epoch, so the one manifest is
    # read from stdin with the base's epoch added.
    { cat -- "$here/nfpm-litert-backend.yaml"; printf 'epoch: "%s"\n' "$epoch"; } |
        nfpm package --config - --packager archlinux --target "$stage/payload.pkg.tar.zst"
    built="$stage/payload.pkg.tar.zst"
fi
if [[ "$format" == archlinux ]]; then
    pkginfo=$(bsdtar -xOf "$built" .PKGINFO) || die "cannot read .PKGINFO from the built payload"
    built_version=$(one pkgver)
    [[ "$built_version" == "$package_version" ]] ||
        die "built .PKGINFO pkgver '$built_version' does not match the base's '$package_version'"
fi
chmod 600 "$built"
ln -- "$built" "$target"
printf 'Built private LiteRT payload: %s\n' "$target"

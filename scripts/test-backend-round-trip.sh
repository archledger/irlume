#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
set -euo pipefail
umask 077
export LC_ALL=C
here=$(cd -- "$(dirname -- "$0")" && pwd -P)

if [[ $# == 1 && "$1" == --self-test ]]; then
    exec python3 -I -B "$here/backend-round-trip-guest.py" --self-test
fi
if [[ $# != 4 || "$1" != --private-bookworm-vm ]]; then
    echo "usage: $0 --private-bookworm-vm VERIFIED-PACKAGE-DIR PACKAGE-SHA256SUMS PINNED-STAGE.PY" >&2
    exit 2
fi
packages=$(cd -- "$2" && pwd -P)
manifest=$(realpath -e -- "$3")
stage=$(realpath -e -- "$4")
cache=/mnt/archhost-hdd/irlume-litert-distro-20261119
debs=/mnt/archhost-hdd/irlume-litert-desktop-guest-20261119/inputs/debs
base="$cache/inputs/debian-12-generic-amd64-20261117-2665.qcow2"
image=15b62283b08551df1306f9e3e4a908b048f827f08ca8eb69e5af83da9b51a235
names=(standard.deb capable.deb addon.deb)

[[ $EUID -ne 0 && -r /dev/kvm && -w /dev/kvm && ! -L "$base" && -f "$base" ]]
repo=$(dirname -- "$here")
revision=$(git -C "$repo" rev-parse --verify HEAD)
git -C "$repo" diff --quiet "$revision" -- scripts/test-backend-round-trip.sh scripts/backend-round-trip-guest.py
[[ $(podman info --format '{{.Host.Security.Rootless}}') == true ]]
[[ $(podman image inspect --format '{{.Id}}' "$image") == "$image" ]]
printf '1b399a51396c645155698ff89324e530446829d1ec0035aa26c784d4292bc22a  %s\n' "$stage" |
    sha256sum --strict -c -
(
    cd "$cache/evidence"
    sha256sum --strict -c - <<'PINS'
753bba7c1383e38781379308d8c912502b59d21fab10b35d850cecdefa39cafe  BOOKWORM-IMAGE-SHA512.txt
5f2ff398b145d9567f61e21cd098b24a548c722a9fbf2e95d46cdb73e224ab58  GUEST-DEPS-SHA256SUMS
PINS
    cd "$cache/inputs"
    sha512sum --strict -c "$cache/evidence/BOOKWORM-IMAGE-SHA512.txt"
)
qemu-img info --output=json "$base" | jq -e \
    '.format == "qcow2" and (has("backing-filename")|not) and .["dirty-flag"] == false' >/dev/null
(
    cd "$debs"
    sha256sum --strict -c - <<'PINS'
836877779b4253e97c31c62513f894c1b741abcbc020989cbe8298590dc60e8f  SHA256SUMS
e4246cbc23e2ff8eab83490952fecae4b815a44125b60a5e85e3dbcdc433c087  APT-RELEASES.sha256
PINS
)
[[ $(stat -c %a "$packages") == 700 ]]
[[ $(wc -l < "$manifest") == "${#names[@]}" ]]
for name in "${names[@]}"; do
    [[ -f "$packages/$name" && ! -L "$packages/$name" ]]
    [[ $(grep -Ec "^[0-9a-f]{64}  ${name//./\\.}\$" "$manifest") == 1 ]]
done
(cd "$packages" && sha256sum --strict -c "$manifest")

# The pinned staging tool also refuses any other scratch path or older attempt.
work=$(mktemp -d /mnt/archhost-hdd/irlume-bookworm-typed-attempt.XXXXXX)
printf 'Private disposable guest evidence: %s\n' "$work"
export TMPDIR="$work"
printf 'commit=%s\ntree=%s\n' "$revision" "$(git -C "$repo" rev-parse "$revision^{tree}")" > "$work/source.txt"
sha256sum "$here/test-backend-round-trip.sh" "$here/backend-round-trip-guest.py" >> "$work/source.txt"
for name in "${names[@]}"; do
    install -m 0400 -- "$packages/$name" "$work/$name"
done
(
    cd "$work"
    sha256sum --strict -c "$manifest"
)
python3 -I -B "$stage" "$work" "$debs" "$cache/evidence/GUEST-DEPS-SHA256SUMS" \
    "$here/backend-round-trip-guest.py"
(
    cd "$work"
    sha256sum "${names[@]}" Packages deps/*.deb > MEDIA-SHA256SUMS
)
seed_args=(--rm --pull=never --network none --cap-drop ALL
    --security-opt=no-new-privileges --http-proxy=false)
podman run "${seed_args[@]}" --volume "$work:/seed:rw" --workdir /seed "$image" \
    genisoimage -output seed.iso -volid cidata -joliet -rock -graft-points \
    user-data meta-data network-config "${names[@]}" MEDIA-SHA256SUMS Packages deps=deps \
    > "$work/seed.log" 2>&1
chmod 400 "$work/seed.iso"
podman run "${seed_args[@]}" --read-only --volume "$work/seed.iso:/seed.iso:ro" "$image" \
    isoinfo -R -f -i /seed.iso > "$work/iso-files.txt"
(
    cd "$work"
    { printf '/%s\n' user-data meta-data network-config "${names[@]}" MEDIA-SHA256SUMS Packages deps
      printf '/%s\n' deps/*.deb; } | sort > expected-iso-files.txt
    sort iso-files.txt | diff -u expected-iso-files.txt -
    sha256sum seed.iso > seed.sha256
)
while read -r expected name; do
    actual=$(bsdtar -xOf "$work/seed.iso" "$name" | sha256sum | cut -d ' ' -f1)
    if [[ "$actual" != "$expected" ]]; then
        printf 'ISO candidate bytes did not match: %s\n' "$name" >&2
        exit 1
    fi
done < "$manifest"
qemu-img create -f qcow2 -F qcow2 -b "$base" "$work/disk.qcow2" 14G
args=(/usr/bin/qemu-system-x86_64
    -machine 'q35,usb=off' -accel kvm -cpu host -m 4096 -smp 2 -nodefaults -no-reboot
    # Keep the kernel/getty console away from the evidence UART.
    -nic none -display none -monitor none -serial null -serial stdio
    -smbios 'type=1,serial=irlume-litert-private-bookworm'
    -sandbox 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny'
    -drive "file=$work/disk.qcow2,if=virtio,format=qcow2"
    -drive "file=$work/seed.iso,if=virtio,format=raw,readonly=on")
printf '%q ' "${args[@]}" > "$work/qemu-argv.txt"
printf '\n' >> "$work/qemu-argv.txt"
date -u +%FT%TZ > "$work/start-utc.txt"
set +e
timeout --kill-after=10s 720s "${args[@]}" </dev/null 2>"$work/qemu-stderr.txt" |
    python3 -I -B "$here/backend-round-trip-guest.py" --filter > "$work/serial.jsonl"
codes=("${PIPESTATUS[@]}")
set -e
date -u +%FT%TZ > "$work/end-utc.txt"
printf 'qemu_exit=%s\nfilter_exit=%s\n' "${codes[@]}" > "$work/status.txt"
(cd "$cache/inputs" && sha512sum --strict -c "$cache/evidence/BOOKWORM-IMAGE-SHA512.txt")
[[ "${codes[*]}" == '0 0' ]]
python3 -I -B "$here/backend-round-trip-guest.py" --validate "$work/serial.jsonl" "$manifest"

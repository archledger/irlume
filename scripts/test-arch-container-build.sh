#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
src="$tmp/source"
mkdir -p "$src/packaging/arch" "$src/models" "$tmp/bin" "$tmp/out" "$tmp/alt-models"
cp -- "$repo/packaging/arch/build-arch-container.sh" "$src/packaging/arch/"
cp -- "$repo/packaging/arch/PKGBUILD" "$src/packaging/arch/"
cp -- "$repo/packaging/arch/irlume.install" "$src/packaging/arch/"

pkgver="$(sed -n 's/^pkgver=//p' "$src/packaging/arch/PKGBUILD" | head -n1)"
pkgrel="$(sed -n 's/^pkgrel=//p' "$src/packaging/arch/PKGBUILD" | head -n1)"
main_pkg="irlume-${pkgver}-${pkgrel}-x86_64.pkg.tar.zst"
kcm_pkg="irlume-kcm-${pkgver}-${pkgrel}-x86_64.pkg.tar.zst"

mkdir "$tmp/model-cache"
printf 'pinned model\n' > "$tmp/model-cache/model.onnx"
(cd "$tmp/model-cache" && sha256sum model.onnx > "$src/models/SHA256SUMS")
printf 'test-only source\n' > "$src/Cargo.lock"
printf '/target/\n/models/*.onnx\n' > "$src/.gitignore"

git -C "$src" init -q
git -C "$src" config tar.umask 0077
printf 'Cargo.lock export-ignore\n' > "$tmp/global-attributes"
git -C "$src" config core.attributesFile "$tmp/global-attributes"
git -C "$src" add .
GIT_AUTHOR_DATE='@1700000000 +0000' GIT_COMMITTER_DATE='@1700000000 +0000' \
    git -C "$src" -c user.name=Fixture -c user.email=fixture@example.invalid \
    -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm fixture

mkdir "$src/target"
cp -- "$tmp/model-cache/model.onnx" "$src/models/"
chmod 0600 -- "$src/models/model.onnx"
touch "$src/target/stale-binary" "$src/host-only.txt" "$src/models/unlisted.onnx"

cp -- "$tmp/model-cache/model.onnx" "$tmp/alt-models/"
touch "$tmp/alt-models/unlisted-alt.onnx"

cat > "$tmp/bin/podman" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$CALLS"
for arg; do
    case "$arg" in
        *:/src:ro,z) source=${arg%:/src:ro,z} ;;
        *:/tmp/irlume-source.tar:ro,z) archive=${arg%:/tmp/irlume-source.tar:ro,z} ;;
        *:/models:ro,z) models=${arg%:/models:ro,z} ;;
        *:/out:z) out=${arg%:/out:z} ;;
    esac
done
test -n "${source:-}"
test -n "${archive:-}"
test -n "${models:-}"
test -n "${out:-}"
test -f "$source/Cargo.lock"
test -f "$source/packaging/arch/PKGBUILD"
test -f "$source/packaging/arch/irlume.install"
test ! -e "$source/.git"
test ! -e "$source/target"
test ! -e "$source/host-only.txt"
test ! -e "$source/models/unlisted.onnx"
test ! -e "$models/unlisted.onnx"
test ! -e "$models/unlisted-alt.onnx"
test "$(tar -tvf "$archive" irlume/Cargo.lock | cut -c1-10)" = '-rw-r--r--'
if [[ "${EXPECT_SEEDED_MODEL:-1}" == 1 ]]; then
    test -f "$models/model.onnx"
    test "$(stat -c %a "$models/model.onnx")" = 644
    (cd "$models" && sha256sum --quiet --strict -c "$source/models/SHA256SUMS")
else
    test ! -e "$models/model.onnx"
fi
test "$out" != "$OUT"
printf 'fixture main package\n' > "$out/$MAIN_PKG"
printf 'fixture kcm package\n' > "$out/$KCM_PKG"
if [[ "${EMIT_EXTRA_FILE:-0}" == 1 ]]; then
    printf 'unexpected debug package\n' > "$out/irlume-debug-0.0.0-1-x86_64.pkg.tar.zst"
fi
EOF
chmod +x "$tmp/bin/podman"

export PATH="$tmp/bin:$PATH" CALLS="$tmp/podman-args" OUT="$tmp/out"
export MAIN_PKG="$main_pkg" KCM_PKG="$kcm_pkg"
unset SOURCE_DATE_EPOCH PACKAGER BASE JOBS MODELS_DIR
builder="$src/packaging/arch/build-arch-container.sh"

# Verify container build script keeps all build paths under /build and matches
# the committed PKGBUILD source/sha256sums anchors.
grep -Fq 'mkdir -p /build/pkg /build/work /build/home /build/tmp' "$builder"
grep -Fq 'useradd -M -d /build/home -s /bin/bash builder' "$builder"
grep -Fq 'HOME="/build/home"' "$builder"
grep -Fq 'BUILDDIR="/build/work"' "$builder"
if grep -Eq '(useradd[[:space:]]+-m|/home/builder)' "$builder"; then
    echo 'FAIL: builder script references /home/builder or useradd -m' >&2
    exit 1
fi
# shellcheck disable=SC2016  # literal ${pkgver} line in packaging/arch/PKGBUILD
grep -Fqx 'source=("git+https://github.com/archledger/irlume.git#tag=v${pkgver}?signed"' "$repo/packaging/arch/PKGBUILD"
grep -Fqx "sha256sums=('SKIP'" "$repo/packaging/arch/PKGBUILD"

# Reject invalid SOURCE_DATE_EPOCH values before invoking podman.
for invalid in '' -1 '123; exit 0' 1000000000000; do
    if SOURCE_DATE_EPOCH="$invalid" bash "$builder" > "$tmp/invalid.log" 2>&1; then
        echo 'FAIL: invalid SOURCE_DATE_EPOCH accepted' >&2
        exit 1
    fi
    grep -F 'invalid SOURCE_DATE_EPOCH' "$tmp/invalid.log" || { cat "$tmp/invalid.log" >&2; exit 1; }
    test ! -e "$CALLS"
done

# Reject unpinned or malformed BASE references.
for bad_base in '' 'archlinux:base-devel' 'docker.io/library/archlinux:base-devel@sha256:deadbeef' \
    'docker.io/library/archlinux:base-devel@sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; do
    if BASE="$bad_base" bash "$builder" > "$tmp/bad-base.log" 2>&1; then
        echo "FAIL: invalid BASE accepted: $bad_base" >&2
        exit 1
    fi
    grep -F 'invalid BASE' "$tmp/bad-base.log" || { cat "$tmp/bad-base.log" >&2; exit 1; }
    test ! -e "$CALLS"
done

# Reject empty, default Unknown Packager, or /home/-containing PACKAGER values.
for bad_packager in '' '   ' 'Unknown Packager' 'Builder </home/alice>' $'Line1\nLine2'; do
    if PACKAGER="$bad_packager" bash "$builder" > "$tmp/bad-packager.log" 2>&1; then
        echo "FAIL: invalid PACKAGER accepted: $bad_packager" >&2
        exit 1
    fi
    grep -F 'invalid PACKAGER' "$tmp/bad-packager.log" || { cat "$tmp/bad-packager.log" >&2; exit 1; }
    test ! -e "$CALLS"
done

# Reject non-positive JOBS values.
for bad_jobs in '' 0 -2 abc; do
    if JOBS="$bad_jobs" bash "$builder" > "$tmp/bad-jobs.log" 2>&1; then
        echo "FAIL: invalid JOBS accepted: $bad_jobs" >&2
        exit 1
    fi
    grep -F 'invalid JOBS' "$tmp/bad-jobs.log" || { cat "$tmp/bad-jobs.log" >&2; exit 1; }
    test ! -e "$CALLS"
done

# Reject dirty tracked checkouts.
printf 'dirty\n' >> "$src/Cargo.lock"
if bash "$builder" > "$tmp/dirty.log" 2>&1; then
    echo 'FAIL: dirty tracked source accepted' >&2
    exit 1
fi
grep -F 'tracked changes' "$tmp/dirty.log"
test ! -e "$CALLS"
git -C "$src" show HEAD:Cargo.lock > "$src/Cargo.lock"

# Reject corrupt local model weights before invoking podman.
printf 'corrupt\n' > "$src/models/model.onnx"
if bash "$builder" > "$tmp/corrupt-model.log" 2>&1; then
    echo 'FAIL: corrupt model weight accepted' >&2
    exit 1
fi
test ! -e "$CALLS"
cp -- "$tmp/model-cache/model.onnx" "$src/models/"
chmod 0600 -- "$src/models/model.onnx"

# Reject nonexistent MODELS_DIR and corrupt weights inside MODELS_DIR.
if MODELS_DIR="$tmp/no-such-dir" bash "$builder" > "$tmp/missing-models.log" 2>&1; then
    echo 'FAIL: nonexistent MODELS_DIR accepted' >&2
    exit 1
fi
grep -F 'MODELS_DIR is not a directory' "$tmp/missing-models.log"
test ! -e "$CALLS"

mkdir "$tmp/corrupt-models"
printf 'corrupt\n' > "$tmp/corrupt-models/model.onnx"
if MODELS_DIR="$tmp/corrupt-models" bash "$builder" > "$tmp/corrupt-alt.log" 2>&1; then
    echo 'FAIL: corrupt MODELS_DIR weight accepted' >&2
    exit 1
fi
test ! -e "$CALLS"

# Clean build with default repo model seed and restrictive host umask.
(umask 077; bash "$builder")
grep -Fx 'SOURCE_DATE_EPOCH=1700000000' "$CALLS"
grep -Fx 'PACKAGER=Irlume Release <archledger236@gmail.com>' "$CALLS"
grep -Fx 'linux/amd64' "$CALLS"
grep -Fx '/src/packaging/arch/build-arch-container.sh' "$CALLS"
grep -Fx -- '--in-container' "$CALLS"
grep -Eq '^docker\.io/library/archlinux:base-devel@sha256:[0-9a-f]{64}$' "$CALLS"
grep -Fx 'fixture main package' "$OUT/$main_pkg"
grep -Fx 'fixture kcm package' "$OUT/$kcm_pkg"
test "$(stat -c %a "$OUT/$main_pkg")" = 644
test "$(stat -c %a "$OUT/$kcm_pkg")" = 644

# Explicit MODELS_DIR override seeds only manifest-listed weights.
rm -- "$src/models/model.onnx" "$CALLS"
(umask 077; MODELS_DIR="$tmp/alt-models" SOURCE_DATE_EPOCH=1700000010 \
    PACKAGER='Custom Builder <builder@example.invalid>' bash "$builder")
grep -Fx 'SOURCE_DATE_EPOCH=1700000010' "$CALLS"
grep -Fx 'PACKAGER=Custom Builder <builder@example.invalid>' "$CALLS"

# Absent local model cache still succeeds on host prep (makepkg downloads it).
rm -- "$CALLS"
EXPECT_SEEDED_MODEL=0 bash "$builder"
test -e "$CALLS"

# Reject unexpected extra files (such as debug packages) in container /out.
rm -- "$CALLS"
if EXPECT_SEEDED_MODEL=0 EMIT_EXTRA_FILE=1 bash "$builder" > "$tmp/extra.log" 2>&1; then
    echo 'FAIL: unexpected extra container output file accepted' >&2
    exit 1
fi
grep -F 'unexpected extra files' "$tmp/extra.log"

# Reject local .git/info/attributes tampering.
rm -- "$CALLS"
printf 'Cargo.lock export-ignore\n' > "$src/.git/info/attributes"
if bash "$builder" > "$tmp/attributes.log" 2>&1; then
    echo 'FAIL: local archive attributes accepted' >&2
    exit 1
fi
grep -F 'local Git attributes' "$tmp/attributes.log"
test ! -e "$CALLS"

echo 'PASS: Arch container builder validates pins, packager, paths, models and clean checkouts.'

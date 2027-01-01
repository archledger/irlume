#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
src="$tmp/source"
mkdir -p "$src/packaging/debian" "$src/scripts" "$src/models" "$tmp/bin" "$tmp/out"
cp -- "$repo/packaging/debian/build-deb-container.sh" "$src/packaging/debian/"
for name in container-build.sh bookworm-snapshot.sources; do
    if [ -f "$repo/packaging/debian/$name" ]; then
        cp -- "$repo/packaging/debian/$name" "$src/packaging/debian/"
    fi
done
printf 'test CA fixture\n' > "$tmp/ca.pem"
mkdir "$tmp/model-cache"
printf 'pinned model\n' > "$tmp/model-cache/model.onnx"
(cd "$tmp/model-cache" && sha256sum model.onnx > "$src/models/SHA256SUMS")
printf 'test-only source\n' > "$src/Cargo.lock"
cat > "$src/scripts/fetch-models.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../models"
if [[ ! -f model.onnx ]]; then
    printf 'pinned model\n' > model.onnx
    # A restrictive staging default ACL can mask out read access.
    chmod 0600 model.onnx
fi
sha256sum --quiet -c SHA256SUMS
EOF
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
touch "$src/target/stale-binary" "$src/host-only.txt" "$src/models/unlisted.onnx"

cat > "$tmp/bin/podman" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$CALLS"
for arg; do
    case "$arg" in
        *:/src:ro,z) source=${arg%:/src:ro,z} ;;
        *:/tmp/irlume-source.tar:ro,z) archive=${arg%:/tmp/irlume-source.tar:ro,z} ;;
        *:/tmp/irlume-ca.pem:ro,z) ca=${arg%:/tmp/irlume-ca.pem:ro,z} ;;
        *:/out:z) out=${arg%:/out:z} ;;
    esac
done
test -n "${source:-}"
test -n "${archive:-}"
test -f "$source/Cargo.lock"
test ! -e "$source/.git"
test ! -e "$source/target"
test ! -e "$source/host-only.txt"
test ! -e "$source/models/unlisted.onnx"
test -f "$source/packaging/debian/bookworm-snapshot.sources"
test "$(stat -c %a "$source/models/model.onnx")" = 644
test "$(tar -tvf "$archive" Cargo.lock | cut -c1-10)" = '-rw-r--r--'
(cd "$source/models" && sha256sum --quiet -c SHA256SUMS)
test -n "${ca:-}"
cmp "$CA_BUNDLE" "$ca"
test -n "${out:-}"
test "$out" != "$OUT"
printf 'fixture package\n' > "$out/irlume_0.0.0_amd64.deb"
EOF
chmod +x "$tmp/bin/podman"
export PATH="$tmp/bin:$PATH" CALLS="$tmp/podman-args" CA_BUNDLE="$tmp/ca.pem" OUT="$tmp/out"
unset SOURCE_DATE_EPOCH
builder="$src/packaging/debian/build-deb-container.sh"

for invalid in '' -1 '123; exit 0' 1000000000000; do
    if SOURCE_DATE_EPOCH="$invalid" bash "$builder" > "$tmp/invalid.log" 2>&1; then
        echo 'FAIL: invalid SOURCE_DATE_EPOCH accepted' >&2
        exit 1
    fi
    grep -F 'invalid SOURCE_DATE_EPOCH' "$tmp/invalid.log" || { cat "$tmp/invalid.log" >&2; exit 1; }
    test ! -e "$CALLS"
done

printf 'dirty\n' >> "$src/Cargo.lock"
if bash "$builder" > "$tmp/dirty.log" 2>&1; then
    echo 'FAIL: dirty tracked source accepted' >&2
    exit 1
fi
grep -F 'tracked changes' "$tmp/dirty.log"
test ! -e "$CALLS"
git -C "$src" show HEAD:Cargo.lock > "$src/Cargo.lock"

(umask 077; bash "$builder")
grep -Fx 'SOURCE_DATE_EPOCH=1700000000' "$CALLS"
grep -Fx 'linux/amd64' "$CALLS"
grep -Fx 'NFPM_SHA256=3f1cf344bd0b57373ca55636a78c08b0491f7293d609a456a9ac3b0b150fda97' "$CALLS"
grep -Fx '/src/packaging/debian/container-build.sh' "$CALLS"
grep -Fx 'fixture package' "$OUT/irlume_0.0.0_amd64.deb"
rm -- "$src/models/model.onnx"
(umask 077; SOURCE_DATE_EPOCH=1700000010 bash "$builder")
grep -Fx 'SOURCE_DATE_EPOCH=1700000010' "$CALLS"

rm -- "$CALLS"
printf 'Cargo.lock export-ignore\n' > "$src/.git/info/attributes"
if bash "$builder" > "$tmp/attributes.log" 2>&1; then
    echo 'FAIL: local archive attributes accepted' >&2
    exit 1
fi
grep -F 'local Git attributes' "$tmp/attributes.log"
test ! -e "$CALLS"
echo 'PASS: Debian builder rejects bad epoch, tracked drift and local archive attributes.'

# Exercise both offline entry points without a release download or a Debian host.
cp -- "$repo/packaging/debian/"{build-deb.sh,nfpm.yaml} "$src/packaging/debian/"
for tool in nfpm dpkg-deb cargo curl; do
    cat > "$tmp/bin/$tool" <<'EOF'
#!/bin/sh
echo "$0" >> "$CALLS"
exit 1
EOF
    chmod +x "$tmp/bin/$tool"
done
donor="$tmp/irlume_0.22.0_amd64.deb"
printf 'wrong package\n' > "$donor"
wrong=$(sha256sum < "$donor" | cut -d' ' -f1)
expected=e70706a99b5beed68a6e62c3d01c890b1b31470ca9931e4e7793726c857cbcb4
for mode in --offline --litert-capable; do
    if DONOR_SHA256="$wrong" bash "$src/packaging/debian/build-deb.sh" "$mode" "$donor" > "$tmp/donor.log" 2>&1; then
        echo "FAIL: $mode accepted incorrect donor bytes" >&2
        exit 1
    fi
    grep -F "$expected" "$tmp/donor.log" || { cat "$tmp/donor.log" >&2; exit 1; }
    test ! -e "$CALLS"
done
echo 'PASS: both offline builds require the signed 0.22.0 donor digest before extraction.'

# Verify standard build-deb.sh binds CARGO_TARGET_DIR and --target
# x86_64-unknown-linux-gnu, ignores stale flat target/release/ binaries,
# rejects unsupported CARGO_BUILD_TARGET, and checks the glibc floor across
# all seven shipped Rust artifacts (not just 4).
std="$tmp/std-repo"
mkdir -p "$std/packaging/debian" "$std/scripts" "$std/target/release" "$tmp/std-bin" "$tmp/external-target"
cp -- "$repo/packaging/debian/"{build-deb.sh,nfpm.yaml} "$std/packaging/debian/"
cat > "$std/scripts/fetch-models.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$std/scripts/fetch-models.sh"
for artifact in irlume irlumed libpam_irlume.so libpam_irlume_view.so \
                irlume-kwallet-init irlume-gkr-unlock irlume-password-verify; do
    printf 'stale\n' > "$std/target/release/$artifact"
done
cat > "$tmp/std-bin/nfpm" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$tmp/std-bin/cargo" <<'EOF'
#!/bin/sh
printf '%s\n' "${CARGO_TARGET_DIR:-<unset>}" > "$TEST_CARGO_TARGET_LOG"
printf '%s\n' "$*" > "$TEST_CARGO_ARGS_LOG"
target="${CARGO_BUILD_TARGET:-}"
prev=""
for arg in "$@"; do
    if [ "$prev" = "--target" ]; then
        target="$arg"
        prev=""
    elif [ "$arg" = "--target" ]; then
        prev="--target"
    fi
done
if [ -n "$target" ]; then
    outdir="$CARGO_TARGET_DIR/$target/release"
else
    outdir="$CARGO_TARGET_DIR/release"
fi
mkdir -p "$outdir"
for a in irlume irlumed libpam_irlume.so libpam_irlume_view.so \
         irlume-kwallet-init irlume-gkr-unlock irlume-password-verify; do
    printf 'fresh\n' > "$outdir/$a"
done
EOF
cat > "$tmp/std-bin/objdump" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > "$TEST_OBJDUMP_ARGS"
shift # -T
for p in "$@"; do
    base="$(basename "$p")"
    if [ "$base" = "${TEST_HIGH_GLIBC_ARTIFACT:-}" ]; then
        printf '0000000000000000      DF *UND*  0000000000000000  GLIBC_2.38  foo\n'
    else
        printf '0000000000000000      DF *UND*  0000000000000000  GLIBC_2.35  bar\n'
    fi
done
EOF
cat > "$tmp/std-bin/curl" <<'EOF'
#!/bin/sh
# Stop cleanly right after the glibc floor check succeeds.
exit 42
EOF
chmod +x "$tmp/std-bin"/{nfpm,cargo,objdump,curl}

# All 7 artifacts within 2.35 with explicit native CARGO_BUILD_TARGET and stale
# flat target/release/ artifacts -> compiles into target/x86_64-unknown-linux-gnu/release,
# checks those fresh artifacts, and never consumes stale flat files.
rc=0
PATH="$tmp/std-bin:$PATH" CARGO_TARGET_DIR="$tmp/external-target" \
    CARGO_BUILD_TARGET="x86_64-unknown-linux-gnu" \
    TEST_CARGO_TARGET_LOG="$tmp/cargo-target.log" TEST_CARGO_ARGS_LOG="$tmp/cargo-args.log" \
    TEST_OBJDUMP_ARGS="$tmp/objdump-args.log" \
    bash "$std/packaging/debian/build-deb.sh" > "$tmp/std-ok.log" 2>&1 || rc=$?
[ "$rc" -eq 42 ] || { echo "FAIL: expected stop at curl after floor check, got rc=$rc" >&2; cat "$tmp/std-ok.log" >&2; exit 1; }
grep -Fx "$std/target" "$tmp/cargo-target.log"
grep -Fq -- '--target x86_64-unknown-linux-gnu' "$tmp/cargo-args.log"
grep -Fx 'fresh' "$std/target/x86_64-unknown-linux-gnu/release/irlumed"
grep -Fx 'stale' "$std/target/release/irlumed"
grep -Fx 'glibc floor ok: binaries need 2.35, package declares >= 2.35' "$tmp/std-ok.log"
for artifact in irlume irlumed libpam_irlume.so libpam_irlume_view.so \
                irlume-kwallet-init irlume-gkr-unlock irlume-password-verify; do
    grep -Fx "$std/target/x86_64-unknown-linux-gnu/release/$artifact" "$tmp/objdump-args.log" \
      || { echo "FAIL: objdump did not check $artifact" >&2; exit 1; }
done

# An incompatible CARGO_BUILD_TARGET must be refused before invoking cargo.
rm -f "$tmp/cargo-target.log"
if PATH="$tmp/std-bin:$PATH" CARGO_TARGET_DIR="$tmp/external-target" \
    CARGO_BUILD_TARGET="aarch64-unknown-linux-gnu" \
    TEST_CARGO_TARGET_LOG="$tmp/cargo-target.log" TEST_CARGO_ARGS_LOG="$tmp/cargo-args.log" \
    TEST_OBJDUMP_ARGS="$tmp/objdump-args.log" \
    bash "$std/packaging/debian/build-deb.sh" > "$tmp/std-bad-target.log" 2>&1; then
    echo "FAIL: unsupported CARGO_BUILD_TARGET was not rejected" >&2
    exit 1
fi
grep -F 'unsupported CARGO_BUILD_TARGET=aarch64-unknown-linux-gnu' "$tmp/std-bad-target.log" \
  || { cat "$tmp/std-bad-target.log" >&2; exit 1; }
test ! -e "$tmp/cargo-target.log"

# Each of the three previously omitted artifacts exceeding GLIBC_2.35 must fail the build.
for high in libpam_irlume_view.so irlume-kwallet-init irlume-gkr-unlock; do
    if PATH="$tmp/std-bin:$PATH" CARGO_TARGET_DIR="$tmp/external-target" \
        TEST_CARGO_TARGET_LOG="$tmp/cargo-target.log" TEST_CARGO_ARGS_LOG="$tmp/cargo-args.log" \
        TEST_OBJDUMP_ARGS="$tmp/objdump-args.log" \
        TEST_HIGH_GLIBC_ARTIFACT="$high" \
        bash "$std/packaging/debian/build-deb.sh" > "$tmp/std-high.log" 2>&1; then
        echo "FAIL: $high with GLIBC_2.38 was not rejected" >&2
        exit 1
    fi
    grep -F 'binaries need glibc 2.38 but nfpm.yaml declares libc6 (>= 2.35)' "$tmp/std-high.log" \
      || { cat "$tmp/std-high.log" >&2; exit 1; }
done
echo 'PASS: Debian standard build binds CARGO_TARGET_DIR and --target and enforces glibc floor across all 7 Rust artifacts.'

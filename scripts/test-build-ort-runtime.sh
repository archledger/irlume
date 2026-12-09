#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Tests scripts/build-ort-runtime-container.sh and scripts/build-ort-runtime.sh
# without a build: the wrapper's argument check, the source pin and the
# symbol-version floors. The build itself runs only for real, in a container.
#
#   bash scripts/test-build-ort-runtime.sh
#
# Checked:
#   - a thread count that is not a positive integer: exit 2, and no container
#     is started
#   - model weights that are missing or do not verify: exit 1, no container
#   - a valid call: the container gets the thread count, the models read-only
#     and the build script at its mounted path
#   - a checkout at another commit than the pinned one: exit 1
#   - a library above the floors: exit 1, naming the floor; within them: 0
#   - an unknown mode and no argument: exit 2
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
wrapper="$root/scripts/build-ort-runtime-container.sh"
inner="$root/scripts/build-ort-runtime.sh"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Stand-ins first on PATH: podman records that it ran, objdump prints the
# symbol versions a case asks for.
mkdir -p "$work/bin"
cat > "$work/bin/podman" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$BUILD_ORT_TEST_LOG"
echo "stand-in podman: a container must not start in this test" >&2
exit 99
EOF
cat > "$work/bin/objdump" <<'EOF'
#!/usr/bin/env bash
printf 'g    DF *ABS*  0000000000000000  GLIBC_%s  fixture\n' "$BUILD_ORT_TEST_GLIBC"
printf 'g    DF *ABS*  0000000000000000  GLIBC_2.2.5  fixture\n'
printf 'w    DF *ABS*  0000000000000000  GLIBCXX_%s  _Zfixture\n' "$BUILD_ORT_TEST_GLIBCXX"
EOF
chmod +x "$work/bin/podman" "$work/bin/objdump"
export PATH="$work/bin:$PATH"
export BUILD_ORT_TEST_LOG="$work/podman.log"
: > "$BUILD_ORT_TEST_LOG"

failures=0
check() {
  if [ "$2" = "$3" ]; then
    printf '  ok    %s\n' "$1"
  else
    printf '  FAIL  %s: got %s, want %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

# run <script> [args...]: sets rc and out.
run() {
  rc=0
  out="$(bash "$@" 2>&1)" || rc=$?
}

echo "== the wrapper refuses a thread count that is not a positive integer =="
for threads in 0 abc -1; do
  run "$wrapper" "$(mktemp -d)" "$threads"
  check "threads $threads: exit status" "$rc" 2
  check "threads $threads: says why" "$(printf '%s\n' "$out" | grep -c threads)" 1
done
check "no container was started" "$(grep -c . "$BUILD_ORT_TEST_LOG" || true)" 0

echo "== the model weights =="
mkdir -p "$work/no-models" "$work/bad-models" "$work/models"
MODELS="$work/no-models" run "$wrapper" "$(mktemp -d)" 2
check "no models: exit status" "$rc" 1
check "no models: names the directory" "$(printf '%s\n' "$out" | grep -c "$work/no-models")" 1
printf 'not a weight\n' > "$work/bad-models/a.onnx"
printf '%064d  b.onnx\n' 0 > "$work/bad-models/SHA256SUMS"
MODELS="$work/bad-models" run "$wrapper" "$(mktemp -d)" 2
check "models that do not verify: exit status" "$rc" 1
check "models: no container was started" "$(grep -c . "$BUILD_ORT_TEST_LOG" || true)" 0

echo "== a valid call hands everything to the container =="
printf 'weight\n' > "$work/models/a.onnx"
(cd "$work/models" && sha256sum a.onnx > SHA256SUMS)
MODELS="$work/models" run "$wrapper" "$(mktemp -d)" 2
check "valid call: the container command ran" "$rc" 99
check "valid call: as many CPUs as threads" "$(grep -c -- '--cpus 2' "$BUILD_ORT_TEST_LOG")" 1
check "valid call: the thread count is handed over" "$(grep -c 'THREADS=2' "$BUILD_ORT_TEST_LOG")" 1
check "valid call: the models are mounted read-only" \
  "$(grep -c -F -- "$work/models:/models:ro" "$BUILD_ORT_TEST_LOG")" 1
check "valid call: the build script at its mounted path" \
  "$(grep -c -F -- '/irlume-scripts/build-ort-runtime.sh /work' "$BUILD_ORT_TEST_LOG")" 1

echo "== the source pin =="
git init -q "$work/repo"
git -C "$work/repo" -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m one
run "$inner" --check-source "$work/repo"
check "another commit: exit status" "$rc" 1
check "another commit: refuses and says which checkout" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: checkout is ')" 1

echo "== the floors =="
: > "$work/empty"
export BUILD_ORT_TEST_GLIBC=2.36 BUILD_ORT_TEST_GLIBCXX=3.4.31
run "$inner" --check-floors "$work/empty"
check "above the floors: exit status" "$rc" 1
check "above the floors: names the glibc floor" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: GLIBC floor 2.36 exceeds supported maximum 2.35')" 1
export BUILD_ORT_TEST_GLIBC=2.35 BUILD_ORT_TEST_GLIBCXX=3.4.32
run "$inner" --check-floors "$work/empty"
check "above the libstdc++ floor: exit status" "$rc" 1
check "above the libstdc++ floor: names it" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: GLIBCXX floor 3.4.32 exceeds supported maximum 3.4.30')" 1
export BUILD_ORT_TEST_GLIBC=2.34 BUILD_ORT_TEST_GLIBCXX=3.4.30
run "$inner" --check-floors "$work/empty"
check "within the floors: exit status" "$rc" 0

echo "== an unknown mode and no argument =="
run "$inner" --check-nothing
check "unknown mode: exit status" "$rc" 2
run "$inner"
check "no argument: exit status" "$rc" 2

if [ "$failures" -ne 0 ]; then
  echo "build-ort-runtime.sh test: $failures check(s) FAILED"
  echo "last output:" "$out"
  exit 1
fi
echo "build-ort-runtime.sh test: OK"

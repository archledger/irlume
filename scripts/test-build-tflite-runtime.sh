#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Tests scripts/build-tflite-runtime.sh without a build or network access:
# the --check-floors mode (real objdump and stand-in objdump), CLI argument
# handling, and backward-compatible default/work_dir invocation.
#
#   bash scripts/test-build-tflite-runtime.sh
#
# Checked:
#   - real objdump on a missing file, an unreadable file (non-root), a non-ELF
#     text file, an empty file and a directory: exit 1, refuses
#   - real objdump on a compiled ELF with no versioned symbols (even under a
#     path naming GLIBC_2.35 and GLIBCXX_3.4.30): exit 1, refuses
#   - real objdump on a compiled ELF at GLIBC_2.35 and GLIBCXX_3.4.30: exit 0
#   - stand-in objdump returning non-zero (even with stdout symbols): exit 1
#   - stand-in objdump returning empty output with exit 0: exit 1
#   - stand-in objdump with no GLIBC_ symbol, or GLIBC_2.35 with no GLIBCXX_
#     symbol: exit 1, refuses naming the missing symbol kind
#   - stand-in objdump above GLIBC_2.35 or GLIBCXX_3.4.30: exit 1, naming the
#     offending floor; within both floors (with lower versions out of order): 0
#   - --check-floors with missing, empty or extra arguments, an unknown option,
#     or extra positional arguments: exit 2
#   - default invocation (0 args) and single work_dir invocation stay
#     backward-compatible and reach the checkout pin without network
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
script="$root/scripts/build-tflite-runtime.sh"
if [ ! -f "$script" ]; then
  echo "test-build-tflite-runtime: $script not found" >&2
  exit 1
fi
command -v objdump >/dev/null || { echo "test-build-tflite-runtime: need objdump" >&2; exit 1; }
command -v cc >/dev/null || { echo "test-build-tflite-runtime: need cc" >&2; exit 1; }

work="$(mktemp -d)"
trap 'chmod -R u+rwX "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

orig_path="$PATH"

mkdir -p "$work/bin"
cat > "$work/bin/objdump" <<'EOF'
#!/usr/bin/env bash
if [ -n "${BUILD_TFLITE_TEST_OBJDUMP_FAIL:-}" ]; then
  # Print valid-looking symbols before failing to prove exit status is checked.
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBC_2.35) fixture\n'
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBCXX_3.4.30) _Zfixture\n'
  exit "$BUILD_TFLITE_TEST_OBJDUMP_FAIL"
fi
if [ -n "${BUILD_TFLITE_TEST_EMPTY:-}" ]; then
  exit 0
fi
[ -f "${@: -1}" ] || exit 1
printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBC_PRIVATE) __private\n'
if [ -n "${BUILD_TFLITE_TEST_GLIBC:-}" ]; then
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBC_2.10) f10\n'
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBC_%s) fmax\n' "$BUILD_TFLITE_TEST_GLIBC"
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBC_2.9) f9\n'
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBC_2.2.5) f225\n'
fi
if [ -n "${BUILD_TFLITE_TEST_GLIBCXX:-}" ]; then
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBCXX_3.4) _Zbase\n'
  printf '0000000000000000      DF *UND*\t0000000000000000 (GLIBCXX_%s) _Zmax\n' "$BUILD_TFLITE_TEST_GLIBCXX"
fi
EOF
chmod +x "$work/bin/objdump"

failures=0
check() {
  if [ "$2" = "$3" ]; then
    printf '  ok    %s\n' "$1"
  else
    printf '  FAIL  %s: got %s, want %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

# run <script> [args...]: runs with current PATH and sets rc and out.
run() {
  rc=0
  out="$(bash "$@" 2>&1)" || rc=$?
}

echo "== real objdump refuses missing, unreadable, non-ELF and empty inputs =="
PATH="$orig_path"
run "$script" --check-floors "$work/no-such-library"
check "missing file: exit status" "$rc" 1
check "missing file: refuses and names path" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: cannot read the dynamic symbols of $work/no-such-library")" 1

if [ "$(id -u)" -ne 0 ]; then
  printf 'secret\n' > "$work/unreadable.so"
  chmod 000 "$work/unreadable.so"
  run "$script" --check-floors "$work/unreadable.so"
  chmod 600 "$work/unreadable.so"
  check "unreadable file: exit status" "$rc" 1
  check "unreadable file: refuses and names path" \
    "$(printf '%s\n' "$out" | grep -cFx "refusing: cannot read the dynamic symbols of $work/unreadable.so")" 1
fi

printf 'not an ELF binary\n' > "$work/not-elf.so"
run "$script" --check-floors "$work/not-elf.so"
check "non-ELF text file: exit status" "$rc" 1
check "non-ELF text file: refuses and names path" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: cannot read the dynamic symbols of $work/not-elf.so")" 1

: > "$work/empty.so"
run "$script" --check-floors "$work/empty.so"
check "empty file: exit status" "$rc" 1
check "empty file: refuses and names path" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: cannot read the dynamic symbols of $work/empty.so")" 1

run "$script" --check-floors "$work"
check "directory path: exit status" "$rc" 1
check "directory path: refuses and names path" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: cannot read the dynamic symbols of $work")" 1

echo "== real objdump on compiled ELF fixtures =="
mkdir -p "$work/GLIBC_2.35/GLIBCXX_3.4.30"
printf 'int f(void) { return 0; }\n' \
  | cc -shared -nostdlib -fPIC -x c - -o "$work/GLIBC_2.35/GLIBCXX_3.4.30/no-sym.so"
run "$script" --check-floors "$work/GLIBC_2.35/GLIBCXX_3.4.30/no-sym.so"
check "real ELF without versioned symbols: exit status" "$rc" 1
check "real ELF without versioned symbols: refuses GLIBC absence" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: no versioned GLIBC symbol found in $work/GLIBC_2.35/GLIBCXX_3.4.30/no-sym.so")" 1

cat > "$work/ver.map" <<'EOF'
GLIBC_2.35 { global: a; };
GLIBCXX_3.4.30 { global: b; };
EOF
printf 'int a(void) { return 0; }\nint b(void) { return 0; }\n' \
  | cc -shared -nostdlib -fPIC -Wl,--version-script="$work/ver.map" -x c - -o "$work/valid-elf.so"
run "$script" --check-floors "$work/valid-elf.so"
check "real ELF within floors: exit status" "$rc" 0

echo "== stand-in objdump failure and missing-symbol cases =="
PATH="$work/bin:$orig_path"
: > "$work/stub.so"

BUILD_TFLITE_TEST_OBJDUMP_FAIL=1 run "$script" --check-floors "$work/stub.so"
check "objdump exit 1 with stdout symbols: exit status" "$rc" 1
check "objdump exit 1 with stdout symbols: refuses" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: cannot read the dynamic symbols of $work/stub.so")" 1

BUILD_TFLITE_TEST_EMPTY=1 run "$script" --check-floors "$work/stub.so"
check "objdump exit 0 with empty output: exit status" "$rc" 1
check "objdump exit 0 with empty output: refuses" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: cannot read the dynamic symbols of $work/stub.so")" 1

BUILD_TFLITE_TEST_GLIBC="" BUILD_TFLITE_TEST_GLIBCXX="3.4.30" run "$script" --check-floors "$work/stub.so"
check "no GLIBC symbol: exit status" "$rc" 1
check "no GLIBC symbol: refuses" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: no versioned GLIBC symbol found in $work/stub.so")" 1

BUILD_TFLITE_TEST_GLIBC="2.35" BUILD_TFLITE_TEST_GLIBCXX="" run "$script" --check-floors "$work/stub.so"
check "GLIBC_2.35 without GLIBCXX symbol: exit status" "$rc" 1
check "GLIBC_2.35 without GLIBCXX symbol: refuses" \
  "$(printf '%s\n' "$out" | grep -cFx "refusing: no versioned GLIBCXX symbol found in $work/stub.so")" 1

echo "== stand-in objdump version ceiling checks =="
BUILD_TFLITE_TEST_GLIBC="2.36" BUILD_TFLITE_TEST_GLIBCXX="3.4.30" run "$script" --check-floors "$work/stub.so"
check "GLIBC 2.36 / GLIBCXX 3.4.30: exit status" "$rc" 1
check "GLIBC 2.36 / GLIBCXX 3.4.30: names GLIBC floor" \
  "$(printf '%s\n' "$out" | grep -cFx 'refusing: GLIBC floor 2.36 exceeds supported maximum 2.35')" 1
check "GLIBC 2.36 / GLIBCXX 3.4.30: single refusal" \
  "$(printf '%s\n' "$out" | grep -c '^refusing:')" 1

BUILD_TFLITE_TEST_GLIBC="2.35" BUILD_TFLITE_TEST_GLIBCXX="3.4.31" run "$script" --check-floors "$work/stub.so"
check "GLIBC 2.35 / GLIBCXX 3.4.31: exit status" "$rc" 1
check "GLIBC 2.35 / GLIBCXX 3.4.31: names GLIBCXX floor" \
  "$(printf '%s\n' "$out" | grep -cFx 'refusing: GLIBCXX floor 3.4.31 exceeds supported maximum 3.4.30')" 1
check "GLIBC 2.35 / GLIBCXX 3.4.31: single refusal" \
  "$(printf '%s\n' "$out" | grep -c '^refusing:')" 1

BUILD_TFLITE_TEST_GLIBC="2.35" BUILD_TFLITE_TEST_GLIBCXX="3.4.30" run "$script" --check-floors "$work/stub.so"
check "GLIBC 2.35 / GLIBCXX 3.4.30: exit status" "$rc" 0

echo "== CLI argument handling and backward compatibility =="
PATH="$orig_path"
run "$script" --check-floors
check "--check-floors missing arg: exit status" "$rc" 2

run "$script" --check-floors ""
check "--check-floors empty arg: exit status" "$rc" 2

run "$script" --check-floors "$work/valid-elf.so" extra
check "--check-floors extra arg: exit status" "$rc" 2

run "$script" --check-nothing
check "unknown --check-* option: exit status" "$rc" 2

# Pre-populate a dummy checkout so build mode reaches the commit pin without
# invoking git clone over the network.
git init -q "$work/compat/tensorflow"
git -C "$work/compat/tensorflow" -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m fixture

run "$script" "$work/compat" extra
check "extra positional arg: exit status" "$rc" 2

run "$script" "$work/compat"
check "positional work_dir mode: reaches commit pin" "$rc" 1
check "positional work_dir mode: refuses mismatched commit" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: checkout is ')" 1

mkdir -p "$work/compat-default"
git init -q "$work/compat-default/tflite-runtime-build/tensorflow"
git -C "$work/compat-default/tflite-runtime-build/tensorflow" \
  -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m fixture
rc=0
out="$(cd "$work/compat-default" && bash "$script" 2>&1)" || rc=$?
check "default 0-arg mode: reaches commit pin" "$rc" 1
check "default 0-arg mode: refuses mismatched commit" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: checkout is ')" 1

if [ "$failures" -ne 0 ]; then
  echo "build-tflite-runtime.sh test: $failures check(s) FAILED"
  echo "last output:" "$out"
  exit 1
fi
echo "build-tflite-runtime.sh test: OK"

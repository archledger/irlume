#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Tests scripts/check-ort-runtime.sh on compiled fixtures, without the
# network. Every fixture is a tiny shared library. One passes all seven
# gates; each other one breaks exactly one, so a gate that quietly stopped
# checking fails its case here instead of passing a runtime that carries
# telemetry.
#
#   bash scripts/test-check-ort-runtime.sh
#
# Checked:
#   - the clean fixture given as a file, as an unpacked directory and as an
#     archive
#   - each gate, by a fixture that breaks only that gate: exit 1, and the
#     first line names the gate and the offending name
#   - a library with no symbol list; a directory without its provenance file
#   - no argument: exit 2
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
gate="$root/scripts/check-ort-runtime.sh"
command -v cc >/dev/null || { echo "test-check-ort-runtime: need cc" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fix="$work/fixtures"
mkdir -p "$fix"

failures=0
check() {
  if [ "$2" = "$3" ]; then
    printf '  ok    %s\n' "$1"
  else
    printf '  FAIL  %s: got %s, want %s\n' "$1" "$2" "$3"
    failures=$((failures + 1))
  fi
}

# The names the gate reads: the soname where there is one, else the file name.
soname_of() {
  local name
  name="$(objdump -p "$1" | awk '$1 == "SONAME" { print $2 }')"
  printf '%s\n' "${name:-$(basename "$1")}"
}

# lists_for <label> <elf> [<exports-elf>]: write the lists of <elf> the way
# the committed ones were written into lists-<label>; the exports may come
# from another fixture.
lists_for() {
  local dir="$work/lists-$1" elf="$2" name
  mkdir -p "$dir"
  name="$(soname_of "$elf")"
  nm -D --undefined-only "$elf" | awk '{ print $2 }' | sort -u > "$dir/$name"
  nm -D --defined-only "${3:-$elf}" | awk '{ print $3 }' | sed 's/@.*//' \
    | grep -v '^VERS_' | sort -u > "$dir/$name.exports"
}

# run <lists-dir> <argument>...: run the gate; sets rc, out and first.
run() {
  local lists="$1"
  shift
  rc=0
  out="$(ORT_RUNTIME_SYMBOLS_DIR="$lists" bash "$gate" "$@" 2>&1)" || rc=$?
  first="$(printf '%s\n' "$out" | head -n 1)"
}

cat > "$fix/clean.c" <<'EOF'
/* Passes every gate. One libc import gives the allowlist something to hold. */
#include <string.h>
const void *OrtGetApiBase(void);
const void *OrtSessionOptionsAppendExecutionProvider_CPU(void *options);
const void *OrtGetApiBase(void) { return (const void *)sizeof(long); }
const void *OrtSessionOptionsAppendExecutionProvider_CPU(void *options) {
    return (const void *)strlen(options ? "a" : "");
}
EOF
hidden='__attribute__((visibility("hidden")))'
cat > "$fix/v_unlisted.c" <<EOF
#include "clean.c"
#include <unistd.h>
$hidden long fixture_unlisted(void) { return (long)getppid(); }
EOF
cat > "$fix/v_network.c" <<EOF
#include "clean.c"
#include <sys/socket.h>
$hidden int fixture_network(void) { return connect(-1, (const struct sockaddr *)0, 0); }
EOF
cat > "$fix/v_marker.c" <<EOF
#include "clean.c"
$hidden const char *fixture_marker(void) { return "x" "OneCollector" "y"; }
EOF
cat > "$fix/v_telemetry.c" <<EOF
#include "clean.c"
$hidden const char *const *fixture_telemetry(void) {
    static const char *const lines[] = {
        "telemetry line one", "telemetry line two", "telemetry line three",
        "telemetry line four", "telemetry line five", "telemetry line six",
        "telemetry line seven", "telemetry line eight", "telemetry line nine",
    };
    return lines;
}
EOF
cat > "$fix/v_exports.c" <<EOF
#include "clean.c"
void fixture_exported(void) {}
EOF
cat > "$fix/v_needed.c" <<EOF
#include "clean.c"
extern int fixture_extra(void);
$hidden int fixture_needed(void) { return fixture_extra(); }
EOF
cat > "$fix/extra.c" <<'EOF'
int fixture_extra(void) { return 1; }
EOF
cat > "$fix/bridge.c" <<'EOF'
void *Provider_GetHost(void) { return 0; }
void Provider_SetHost(void *host) { (void)host; }
EOF

# Each -Wl,... is one argument that the driver splits at its commas.
# shellcheck disable=SC2054
common=(-shared -fPIC -O0 -Wl,-z,relro,-z,defs -Wl,-soname,libonnxruntime.so.1)
now="-Wl,-z,now"
cc "${common[@]}" "$now" -o "$fix/clean.so" "$fix/clean.c"
cc "${common[@]}" "$now" -o "$fix/v_unlisted.so" "$fix/v_unlisted.c"
cc "${common[@]}" "$now" -o "$fix/v_network.so" "$fix/v_network.c"
cc "${common[@]}" "$now" -o "$fix/v_marker.so" "$fix/v_marker.c"
cc "${common[@]}" "$now" -o "$fix/v_telemetry.so" "$fix/v_telemetry.c"
cc "${common[@]}" "$now" -o "$fix/v_exports.so" "$fix/v_exports.c"
cc -shared -fPIC -O0 -Wl,-soname,libfixture_extra.so -o "$fix/libfixture_extra.so" "$fix/extra.c"
cc "${common[@]}" "$now" -o "$fix/v_needed.so" "$fix/v_needed.c" -L"$fix" -lfixture_extra
cc "${common[@]}" -o "$fix/v_lazy.so" "$fix/clean.c"
cc -shared -fPIC -O0 -Wl,-z,relro,-z,defs -Wl,-soname,libonnxruntime_providers_shared.so "$now" \
  -o "$fix/v_bridge.so" "$fix/bridge.c"
cc -shared -fPIC -O0 -Wl,-z,relro,-z,defs -Wl,-soname,libunknown.so.1 "$now" \
  -o "$fix/v_unknown.so" "$fix/clean.c"

lists_for clean "$fix/clean.so"
lists_for network "$fix/v_network.so"
lists_for marker "$fix/v_marker.so"
lists_for telemetry "$fix/v_telemetry.so"
lists_for needed "$fix/v_needed.so"
# The export case keeps its own imports and takes the clean fixture's exports.
lists_for exports "$fix/v_exports.so" "$fix/clean.so"
lists_for lazy "$fix/v_lazy.so"
lists_for bridge "$fix/v_bridge.so"

fails_with() {  # fails_with <label> <check> <name>
  check "$1: exit status" "$rc" 1
  check "$1: names the gate and the name" \
    "$(printf '%s\n' "$first" | grep -c -E "^check-ort-runtime: FAIL $2: .*$3")" 1
}

echo "== the clean fixture passes =="
run "$work/lists-clean" "$fix/clean.so"
check "clean file: exit status" "$rc" 0
check "clean file: seven checks" "$(printf '%s\n' "$out" | grep -c 'check-ort-runtime: .*: 7 checks ok')" 1

echo "== one fixture per gate =="
run "$work/lists-clean" "$fix/v_unlisted.so"
fails_with "unlisted symbol" imports-not-listed getppid
run "$work/lists-network" "$fix/v_network.so"
fails_with "socket import" socket-import connect
run "$work/lists-marker" "$fix/v_marker.so"
fails_with "telemetry marker" telemetry-marker OneCollector
run "$work/lists-telemetry" "$fix/v_telemetry.so"
fails_with "telemetry strings" telemetry-strings ""
run "$work/lists-needed" "$fix/v_needed.so"
fails_with "needed library" needed-library libfixture_extra.so
run "$work/lists-exports" "$fix/v_exports.so"
fails_with "unlisted export" exports-not-listed fixture_exported
run "$work/lists-lazy" "$fix/v_lazy.so"
fails_with "lazy binding" hardening ""

echo "== what has no list, and what has no argument =="
run "$work/lists-clean" "$fix/v_unknown.so"
fails_with "library without a list" imports-not-listed "no symbol list"
run "$work/lists-clean"
check "no argument: exit status" "$rc" 2

echo "== an unpacked directory and an archive =="
dir="$work/onnxruntime-linux-x64-1.32.0"
mkdir -p "$dir/lib" "$work/lists-dir"
cp "$fix/clean.so" "$dir/lib/libonnxruntime.so.1.32.0"
cp "$fix/v_bridge.so" "$dir/lib/libonnxruntime_providers_shared.so"
printf 'built by irlume\n' > "$dir/PROVENANCE"
printf 'MIT\n' > "$dir/LICENSE"
printf 'notices\n' > "$dir/ThirdPartyNotices.txt"
cp "$work"/lists-clean/* "$work"/lists-bridge/* "$work/lists-dir/"
run "$work/lists-dir" "$dir"
check "directory: exit status" "$rc" 0
check "directory: one verdict per ELF" \
  "$(printf '%s\n' "$out" | grep -c 'check-ort-runtime: .*: 7 checks ok')" 2

mv "$dir/PROVENANCE" "$work/PROVENANCE"
run "$work/lists-dir" "$dir"
fails_with "directory without provenance" notices PROVENANCE
mv "$work/PROVENANCE" "$dir/PROVENANCE"

mv "$work/lists-dir/libonnxruntime_providers_shared.so" "$work/bridge-list"
run "$work/lists-dir" "$dir"
fails_with "directory without the bridge's list" imports-not-listed libonnxruntime_providers_shared.so
mv "$work/bridge-list" "$work/lists-dir/libonnxruntime_providers_shared.so"

tar czf "$work/onnxruntime-linux-x64-1.32.0.tgz" -C "$work" "$(basename "$dir")"
run "$work/lists-dir" "$work/onnxruntime-linux-x64-1.32.0.tgz"
check "archive: exit status" "$rc" 0
check "archive: one verdict per ELF" \
  "$(printf '%s\n' "$out" | grep -c 'check-ort-runtime: .*: 7 checks ok')" 2

if [ "$failures" -ne 0 ]; then
  echo "check-ort-runtime.sh test: $failures check(s) FAILED"
  echo "last gate output:" "$out"
  exit 1
fi
echo "check-ort-runtime.sh test: OK"

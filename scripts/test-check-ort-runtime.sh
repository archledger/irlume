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
#   - what the gate must not pass: a tree whose lib/libonnxruntime.so is
#     missing, is not an ELF file or leads to a file that is not the runtime,
#     an ELF file below the first level of lib/ or outside it, a link in the
#     tree that leads out of it or to nothing, an export list
#     naming a symbol the library does not define, a soname that names a
#     path, a library without a GNU_STACK header, and (not as root, which
#     reads every file) a file, a directory, a notice or a list the gate
#     cannot read
#   - a list that grep cannot read, by a stand-in grep that fails on it
#   - a path that is a link: refused, the file or the directory itself is
#     wanted
#   - a special file (FIFO) in a directory or archive: refused
#   - a non-ELF64 / non-x86-64 or truncated ELF file: refused
#   - a name that holds a newline does not take an ELF out of the listing
#   - the gate removes what it unpacked, also after a refusal
#   - the lists beside the gate are the gate's own: no variable of the
#     environment replaces them
#   - no argument: exit 2
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
gate="$root/scripts/check-ort-runtime.sh"
command -v cc >/dev/null || { echo "test-check-ort-runtime: need cc" >&2; exit 1; }
command -v python3 >/dev/null || { echo "test-check-ort-runtime: need python3" >&2; exit 1; }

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

# gate_for <lists-dir>: the gate's path for a case, with <lists-dir> linked
# beside it as the lists, as the committed lists stand beside the committed
# gate. A case may then move or lock a list between two runs.
gate_for() {
  local dir
  dir="$work/gate-for/$(basename "$1")"
  mkdir -p "$dir"
  ln -sfn "$gate" "$dir/check-ort-runtime.sh"
  ln -sfn "$1" "$dir/ort-runtime-symbols"
  printf '%s\n' "$dir/check-ort-runtime.sh"
}

# run <lists-dir> <argument>...: run the gate; sets rc, out and first.
run() {
  local lists="$1"
  shift
  rc=0
  out="$(bash "$(gate_for "$lists")" "$@" 2>&1)" || rc=$?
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
cc -shared -fPIC -O0 -Wl,-z,relro,-z,defs "$now" -Wl,-soname,../evil.so \
  -o "$fix/v_slash.so" "$fix/clean.c"
# No linker here drops the GNU_STACK header, so this fixture turns the header
# into PT_NULL (the program header table: offset 0x20, entry size 0x36, count 0x38).
python3 - "$fix/clean.so" "$fix/v_nostack.so" <<'EOF'
import struct, sys
data = bytearray(open(sys.argv[1], 'rb').read())
phoff = struct.unpack_from('<Q', data, 0x20)[0]
phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
for i in range(phnum):
    at = phoff + i * phentsize
    if struct.unpack_from('<I', data, at)[0] == 0x6474E551:  # PT_GNU_STACK
        struct.pack_into('<I', data, at, 0)  # PT_NULL
        break
else:
    sys.exit('no PT_GNU_STACK in the fixture')
open(sys.argv[2], 'wb').write(data)
EOF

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

# The word alone must not do: a lazy-bound library whose run path holds it.
cc -shared -fPIC -O0 -Wl,-z,relro,-z,defs -Wl,-soname,libonnxruntime.so.1 \
  -Wl,-rpath,/nowhere/BIND_NOW -o "$fix/v_decoy.so" "$fix/clean.c"
run "$work/lists-clean" "$fix/v_decoy.so"
fails_with "the flag's name in a string, not the flag" hardening "bound lazily"

echo "== what must not pass =="
run "$work/lists-clean" "$fix/v_nostack.so"
fails_with "no GNU_STACK header" hardening "no GNU_STACK header"

# The export list of this run names a symbol the fixture never defines.
mkdir -p "$work/lists-absent"
cp "$work"/lists-clean/* "$work/lists-absent/"
printf 'fixture_never_defined\n' >> "$work/lists-absent/libonnxruntime.so.1.exports"
run "$work/lists-absent" "$fix/clean.so"
fails_with "export on the list, not in the library" exports-not-listed fixture_never_defined

# The soname would resolve ../evil.so to a list beside the lists directory,
# where the gate must never read one from.
mkdir -p "$work/lists-slash"
cp "$work"/lists-clean/* "$work/lists-slash/"
cp "$work/lists-clean/libonnxruntime.so.1" "$work/evil.so"
cp "$work/lists-clean/libonnxruntime.so.1.exports" "$work/evil.so.exports"
run "$work/lists-slash" "$fix/v_slash.so"
fails_with "soname that names a path" imports-not-listed "names a path"

echo "== what has no list, and what has no argument =="
run "$work/lists-clean" "$fix/v_unknown.so"
fails_with "library without a list" imports-not-listed "no readable symbol list"
run "$work/lists-clean"
check "no argument: exit status" "$rc" 2

echo "== the lists are the gate's own =="
# No variable of the environment replaces them: a lane that inherited one
# would gate its runtime against lists nobody committed. The lists beside the
# gate here name an export the clean fixture lacks.
rc=0
out="$(ORT_RUNTIME_SYMBOLS_DIR="$work/lists-clean" bash "$(gate_for "$work/lists-absent")" "$fix/clean.so" 2>&1)" || rc=$?
check "a variable naming other lists: the gate keeps the lists beside it" "$rc" 1

echo "== an unpacked directory and an archive =="
dir="$work/onnxruntime-linux-x64-1.32.0"
mkdir -p "$dir/lib" "$work/lists-dir"
cp "$fix/clean.so" "$dir/lib/libonnxruntime.so.1.32.0"
ln -s libonnxruntime.so.1.32.0 "$dir/lib/libonnxruntime.so.1"
ln -s libonnxruntime.so.1 "$dir/lib/libonnxruntime.so"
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

# The PPA lane ships lib/ recursively: a provider below the first level is checked.
mkdir -p "$dir/lib/deep"
cp "$fix/v_marker.so" "$dir/lib/deep/libonnxruntime.so.1.32.0"
run "$work/lists-dir" "$dir"
fails_with "ELF file below the first level of lib/" telemetry-marker "lib/deep/"
rm -r "$dir/lib/deep"

# The library every consumer loads by name: a text file under that name, with
# a bridge that passes beside it, must not pass the tree.
mv "$dir/lib/libonnxruntime.so.1.32.0" "$work/runtime.so"
printf 'not a library\n' > "$dir/lib/libonnxruntime.so.1.32.0"
run "$work/lists-dir" "$dir"
check "a runtime library that is not an ELF file: exit status" "$rc" 1
check "a runtime library that is not an ELF file: names it" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: lib/libonnxruntime\.so is missing or is not an ELF file$')" 1
rm "$dir/lib/libonnxruntime.so.1.32.0"
run "$work/lists-dir" "$dir"
check "no runtime library, only the bridge: exit status" "$rc" 1
# Its link leads to nothing and the library is missing: the gate says both.
check "no runtime library, only the bridge: names it twice" \
  "$(printf '%s\n' "$out" | grep -c -E '^check-ort-runtime: FAIL unpack: lib/libonnxruntime\.so is (a link to no file in the tree|missing or is not an ELF file)$')" 2
mv "$work/runtime.so" "$dir/lib/libonnxruntime.so.1.32.0"

# An ELF of another kind under the runtime's name: the bridge's bytes. Each
# file is checked against the lists its own soname names, so all of that
# passes. What refuses is the rule that the name every consumer loads leads
# to the runtime, which exports the entry point.
cp "$fix/v_bridge.so" "$dir/lib/libonnxruntime.so.1.32.0"
run "$work/lists-dir" "$dir"
check "the bridge under the runtime's name: exit status" "$rc" 1
check "the bridge under the runtime's name: names the rule" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL runtime: lib/libonnxruntime\.so leads to lib/libonnxruntime\.so\.1\.32\.0, which exports no OrtGetApiBase$')" 1
cp "$fix/clean.so" "$dir/lib/libonnxruntime.so.1.32.0"

echo "== what the gate cannot read (root reads every file, so not as root) =="
if [ "$(id -u)" -eq 0 ]; then
  echo "  skipped: this test runs as root"
else
  cp "$fix/clean.so" "$dir/lib/unreadable.so"
  chmod 000 "$dir/lib/unreadable.so"
  run "$work/lists-dir" "$dir"
  check "file under lib/ that cannot be read: exit status" "$rc" 1
  check "file under lib/ that cannot be read: names the file" \
    "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: cannot read lib/unreadable\.so$')" 1
  rm "$dir/lib/unreadable.so"

  # find would report the directory and go on, leaving what it holds unchecked.
  mkdir -p "$dir/lib/hidden"
  cp "$fix/v_marker.so" "$dir/lib/hidden/libonnxruntime.so.1.32.0"
  chmod 000 "$dir/lib/hidden"
  run "$work/lists-dir" "$dir"
  check "directory under lib/ that cannot be read: exit status" "$rc" 1
  check "directory under lib/ that cannot be read: names the listing" \
    "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: cannot list the files of the tree')" 1
  chmod 755 "$dir/lib/hidden"
  rm -r "$dir/lib/hidden"

  chmod 000 "$work/lists-dir/libonnxruntime.so.1"
  run "$work/lists-dir" "$dir"
  check "symbol list that cannot be read: exit status" "$rc" 1
  check "symbol list that cannot be read: names the gate and the list" \
    "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL imports-not-listed: .*no readable symbol list for libonnxruntime\.so\.1 ')" 1
  chmod 644 "$work/lists-dir/libonnxruntime.so.1"

  chmod 000 "$work/lists-dir/libonnxruntime.so.1.exports"
  run "$work/lists-dir" "$dir"
  check "export list that cannot be read: exit status" "$rc" 1
  check "export list that cannot be read: names the gate and the list" \
    "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL exports-not-listed: .*no readable export list for libonnxruntime\.so\.1 ')" 1
  chmod 644 "$work/lists-dir/libonnxruntime.so.1.exports"

  chmod 000 "$dir/PROVENANCE"
  run "$work/lists-dir" "$dir"
  check "notice that cannot be read: exit status" "$rc" 1
  check "notice that cannot be read: names it" \
    "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL notices: cannot read PROVENANCE$')" 1
  chmod 644 "$dir/PROVENANCE"
fi

echo "== links below lib/ =="
# Upstream's own layout is in the fixture, two links to the one file the gate
# checks, and passed with it above.
run "$work/lists-dir" "$dir"
check "links to the checked file inside lib/: exit status" "$rc" 0
# The lanes copy lib/ as it is, links included.
rm "$dir/lib/libonnxruntime.so.1"
ln -s ../../elsewhere/libonnxruntime.so.1 "$dir/lib/libonnxruntime.so.1"
run "$work/lists-dir" "$dir"
check "a link below lib/ out of the tree: exit status" "$rc" 1
check "a link below lib/ out of the tree: names it" \
  "$(printf '%s\n' "$out" | grep -c -E '^check-ort-runtime: FAIL unpack: lib/libonnxruntime\.so\.1 is a link out of the tree$')" 1
rm "$dir/lib/libonnxruntime.so.1"
ln -s libonnxruntime.so.1.32.0 "$dir/lib/libonnxruntime.so.1"
rm "$dir/lib/libonnxruntime.so"
ln -s nowhere.so "$dir/lib/libonnxruntime.so"
run "$work/lists-dir" "$dir"
check "a link that leads to nothing: exit status" "$rc" 1
check "a link that leads to nothing: names it" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: lib/libonnxruntime\.so is a link to no file in the tree$')" 1
rm "$dir/lib/libonnxruntime.so"
ln -s libonnxruntime.so.1 "$dir/lib/libonnxruntime.so"

echo "== the rest of the tree =="
# The lanes unpack the whole archive and gate the directory, so an ELF is
# checked wherever it is: one under include/ must not escape by its place.
mkdir "$dir/include"
cp "$fix/v_marker.so" "$dir/include/onnxruntime_c_api.h"
run "$work/lists-dir" "$dir"
fails_with "ELF file outside lib/" telemetry-marker "include/"
rm "$dir/include/onnxruntime_c_api.h"
# A link anywhere in the tree is shipped as it is, like a link below lib/.
: > "$work/outside-the-tree"
ln -s ../../outside-the-tree "$dir/include/outside"
ln -s nowhere "$dir/include/dangling"
run "$work/lists-dir" "$dir"
check "links outside lib/: exit status" "$rc" 1
check "links outside lib/: both are named" \
  "$(printf '%s\n' "$out" | grep -c -E '^check-ort-runtime: FAIL unpack: include/(outside is a link out of the tree|dangling is a link to no file in the tree)$')" 2
rm -r "$dir/include" "$work/outside-the-tree"

# A name may hold a newline. Listed line by line, the ELF below would read as
# two other paths: a benign file, and one outside the tree. The gate lists
# paths between NUL bytes, so it is checked like any other.
mkdir -p "$dir/lib/decoy"$'\n'"/etc"
: > "$dir/lib/decoy"
cp "$fix/v_marker.so" "$dir/lib/decoy"$'\n'"/etc/passwd"
run "$work/lists-dir" "$dir"
check "an ELF whose name holds a newline: exit status" "$rc" 1
check "an ELF whose name holds a newline: is checked, in one line" \
  "$(printf '%s\n' "$out" | grep -c -F 'check-ort-runtime: FAIL telemetry-marker: lib/decoy\n/etc/passwd contains OneCollector')" 1
rm -r "$dir/lib/decoy" "$dir/lib/decoy"$'\n'

echo "== a path that is a link =="
# The gate is given the file or the directory itself. Given a link, it would
# certify whatever the link leads to, outside what the caller named, as a link
# for an archive's one entry would.
ln -s "$fix/clean.so" "$work/clean-link.so"
run "$work/lists-clean" "$work/clean-link.so"
check "a link to a library: exit status" "$rc" 1
check "a link to a library: names it" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: .*clean-link\.so is a link: name the file or the directory itself$')" 1
ln -s "$dir" "$work/dir-link"
run "$work/lists-dir" "$work/dir-link"
check "a link to a directory: exit status" "$rc" 1
check "a link to a directory: names it" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: .*dir-link is a link: name the file or the directory itself$')" 1
run "$work/lists-dir" "$work/dir-link/"
check "a link to a directory with a trailing slash: exit status" "$rc" 1
check "a link to a directory with a trailing slash: names it" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: .*dir-link/ is a link: name the file or the directory itself$')" 1
rm "$work/clean-link.so" "$work/dir-link"

echo "== a special file (FIFO) in the tree or archive =="
# Only regular files, directories and links belong in the tree: a FIFO, device
# node or socket would otherwise be skipped by the -type f and -type l walks.
mkfifo "$dir/lib/extra-fifo"
run "$work/lists-dir" "$dir"
check "a FIFO in a directory: exit status" "$rc" 1
check "a FIFO in a directory: names it" \
  "$(printf '%s\n' "$first" | grep -c -F 'check-ort-runtime: FAIL unpack: lib/extra-fifo is not a regular file, directory or link')" 1
tar czf "$work/fifo.tgz" -C "$(dirname "$dir")" "$(basename "$dir")"
run "$work/lists-dir" "$work/fifo.tgz"
check "a FIFO in an archive: exit status" "$rc" 1
check "a FIFO in an archive: names it" \
  "$(printf '%s\n' "$first" | grep -c -F 'check-ort-runtime: FAIL unpack: lib/extra-fifo is not a regular file, directory or link')" 1
rm "$dir/lib/extra-fifo" "$work/fifo.tgz"

echo "== a non-ELF64, non-x86-64 or truncated ELF file =="
# The archive and symbol policy are Linux x86-64 only: another ELF class,
# machine or an unreadable ELF header must be refused before symbol checks.
cp "$fix/clean.so" "$work/aarch64.so"
printf '\xb7\x00' | dd of="$work/aarch64.so" bs=1 seek=18 count=2 conv=notrunc 2>/dev/null
run "$work/lists-clean" "$work/aarch64.so"
check "an AArch64 ELF: exit status" "$rc" 1
check "an AArch64 ELF: names the refusal" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: .*AArch64, not ELF64 little-endian x86-64$')" 1
cp "$fix/clean.so" "$work/elf32.so"
printf '\x01' | dd of="$work/elf32.so" bs=1 seek=4 count=1 conv=notrunc 2>/dev/null
run "$work/lists-clean" "$work/elf32.so"
check "an ELF32 file: exit status" "$rc" 1
check "an ELF32 file: names the refusal" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: .*ELF32.*, not ELF64 little-endian x86-64$')" 1
printf '\x7fELF' > "$work/trunc.so"
run "$work/lists-clean" "$work/trunc.so"
check "a truncated ELF header: exit status" "$rc" 1
check "a truncated ELF header: names the refusal" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: .*cannot read ELF header$')" 1
rm "$work/aarch64.so" "$work/elf32.so" "$work/trunc.so"

echo "== a list that grep cannot read =="
# The gate's test only: grep fails as it does on a read error, for one list.
mkdir -p "$work/bin"
cat > "$work/bin/grep" <<EOF
#!/bin/bash
for arg in "\$@"; do
  [ "\$arg" = "$work/gate-for/lists-dir/ort-runtime-symbols/libonnxruntime.so.1" ] && exit 2
done
exec /usr/bin/grep "\$@"
EOF
chmod +x "$work/bin/grep"
rc=0
out="$(PATH="$work/bin:$PATH" bash "$(gate_for "$work/lists-dir")" "$dir" 2>&1)" || rc=$?
check "a list grep cannot read: exit status" "$rc" 1
check "a list grep cannot read: the gate says so" \
  "$(printf '%s\n' "$out" | grep -c 'cannot read the symbol list')" 1

echo "== what an archive may not be made of =="
# tar can hold a link as its only entry; -d follows it, so the gate would
# check a tree that is not in the archive.
ln -s "$dir" "$work/link-root"
tar czf "$work/link.tgz" -C "$work" link-root
run "$work/lists-dir" "$work/link.tgz"
check "an archive whose one entry is a link: exit status" "$rc" 1
check "an archive whose one entry is a link: says so" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: .*link\.tgz does not hold exactly one top directory$')" 1
rm "$work/link-root" "$work/link.tgz"
# The notices are carried into the packages: a link is not a file the tree holds.
mv "$dir/PROVENANCE" "$work/PROVENANCE"
ln -s "$work/PROVENANCE" "$dir/PROVENANCE"
run "$work/lists-dir" "$dir"
check "a notice that is a link: exit status" "$rc" 1
check "a notice that is a link: names it" \
  "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL notices: PROVENANCE is a link$')" 1
rm "$dir/PROVENANCE"
mv "$work/PROVENANCE" "$dir/PROVENANCE"

tar czf "$work/onnxruntime-linux-x64-1.32.0.tgz" -C "$work" "$(basename "$dir")"
run "$work/lists-dir" "$work/onnxruntime-linux-x64-1.32.0.tgz"
check "archive: exit status" "$rc" 0
check "archive: one verdict per ELF" \
  "$(printf '%s\n' "$out" | grep -c 'check-ort-runtime: .*: 7 checks ok')" 2

if [ "$(id -u)" -ne 0 ]; then
  # A lane unpacks an archive as a user, and tar keeps a directory's mode.
  # The directory is appended unreadable, since tar cannot archive what it
  # cannot read.
  mkdir -p "$dir/lib/hidden"
  cp "$fix/v_marker.so" "$dir/lib/hidden/libonnxruntime.so.1.32.0"
  tar cf "$work/hidden.tar" -C "$work" --exclude="$(basename "$dir")/lib/hidden" "$(basename "$dir")"
  tar rf "$work/hidden.tar" -C "$work" --mode=000 "$(basename "$dir")/lib/hidden"
  gzip -c "$work/hidden.tar" > "$work/hidden.tgz"
  # What the gate unpacks is its own to remove, refusal or not: the run gets
  # a temporary directory of its own, and nothing may stay in it.
  mkdir -p "$work/tmp"
  rc=0
  out="$(TMPDIR="$work/tmp" bash "$(gate_for "$work/lists-dir")" "$work/hidden.tgz" 2>&1)" || rc=$?
  first="$(printf '%s\n' "$out" | head -n 1)"
  check "archive with a directory under lib/ that cannot be read: exit status" "$rc" 1
  check "archive with a directory under lib/ that cannot be read: names the listing" \
    "$(printf '%s\n' "$first" | grep -c -E '^check-ort-runtime: FAIL unpack: cannot list the files of the tree')" 1
  check "the gate removes what it unpacked, also after a refusal" "$(find "$work/tmp" -mindepth 1 | wc -l)" 0
  find "$work/tmp" -type d -exec chmod u+rwx {} + 2>/dev/null
  rm -rf "$work/tmp"
  rm -r "$dir/lib/hidden"
fi

if [ "$failures" -ne 0 ]; then
  echo "check-ort-runtime.sh test: $failures check(s) FAILED"
  echo "last gate output:" "$out"
  exit 1
fi
echo "check-ort-runtime.sh test: OK"

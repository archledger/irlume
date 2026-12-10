#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
#
# Gate for a bundled ONNX Runtime: the archive, a directory unpacked from it,
# or one ELF file of it. irlume builds the runtime it bundles without
# upstream's telemetry provider (scripts/build-ort-runtime.sh, ADR-0044), and
# these checks prove that on the file itself instead of trusting the recipe.
# scripts/build-ort-runtime.sh runs them on what it packs. A lane that fetches
# or bundles a runtime must run them on what it unpacks (ADR-0044).
#
#   scripts/check-ort-runtime.sh <archive.tgz | directory | library>
#
# Seven checks per ELF file of the tree, at any depth:
#   socket-import        none of 22 named socket functions is imported
#   imports-not-listed   every undefined symbol is on scripts/ort-runtime-symbols/<name>
#   telemetry-marker     none of the telemetry provider's strings is present
#   telemetry-strings    at most 8 lines containing "telemetry" (a clean build has 5)
#   needed-library       every needed library is one of upstream's eight
#   exports-not-listed   the defined symbols are exactly scripts/ort-runtime-symbols/<name>.exports
#   hardening            BIND_NOW, a GNU_RELRO segment and no executable stack
# <name> is the soname, else the file name; a soname that names a path has no
# list. A list that cannot be read is no list. Every file of the tree is
# looked at and every link in it must lead to a file in it, any entry that is
# neither a regular file, a directory nor a link fails (FAIL unpack), every ELF
# must be ELF64 little-endian x86-64 (FAIL unpack), and
# lib/libonnxruntime.so has to lead to an ELF file that exports OrtGetApiBase
# (FAIL runtime). An archive or a directory must also carry PROVENANCE,
# LICENSE and ThirdPartyNotices.txt, readable and not links. The path given is
# the file or the directory itself, never a link to one.
# Exit: 0 when every check passed, 1 when one failed (each failure is one
# line, "check-ort-runtime: FAIL <check>: <detail>"), 2 on a usage error or a
# missing tool. The lists are read from beside this script and from nowhere
# else: no variable of the environment replaces them, since a lane could
# inherit one and gate its runtime against lists nobody committed.
set -euo pipefail

fail() {
  # One failure is one line: a name that holds a newline is shown as \n.
  printf 'check-ort-runtime: FAIL %s: %s\n' "$1" "${2//$'\n'/\\n}"
  failed=1
}

[ "$#" -eq 1 ] && [ -n "$1" ] || {
  echo "usage: $0 <archive.tgz | directory | library>" >&2
  exit 2
}
for tool in nm objdump strings readelf realpath; do
  command -v "$tool" >/dev/null || { echo "check-ort-runtime: need $tool (binutils)" >&2; exit 2; }
done

# Every socket-related symbol in the difference between Microsoft's official
# 1.28.1 and 1.32.0 Linux x64 libraries: 1.28.1 has none, 1.32.0 has all. A
# floor that never changes, not a complete list of socket functions: the
# symbol list of the second check holds every other import.
SOCKET_NAMES=(
  accept4 bind connect freeaddrinfo freeifaddrs getaddrinfo gethostname
  getifaddrs getpeername getsockname getsockopt if_nametoindex inet_pton
  listen poll recv recvfrom select send sendto setsockopt socket
)
# Strings of the 1DS provider and of what it links.
MARKERS=(
  'events.data.microsoft.com' OneCollector ORT_DISABLE_TELEMETRY
  OneDsTelemetry sqlite_master mbedtls 'CLIENT libcurl' SSL_CERT_FILE
  'Microsoft::Applications::Events'
)
# What upstream's library needs; libdl, librt and libpthread are part of libc
# since glibc 2.34, so a build there needs fewer.
UPSTREAM_LIBS=(
  libdl.so.2 librt.so.1 libpthread.so.0 libstdc++.so.6 libm.so.6
  libgcc_s.so.1 libc.so.6 ld-linux-x86-64.so.2
)
MAX_TELEMETRY_LINES=8

lists="$(cd "$(dirname "$0")" && pwd)/ort-runtime-symbols"

failed=0
target="$1"
# Scratch space: the unpacked archive, and the listing of lib/.
tmp="$(mktemp -d)"
mode=""
# A directory of an archive may be unreadable: make the tree removable first.
# Each directory is opened as it is met, before the search goes below it, and
# a failed search does not stop the removal: what was unpacked never stays.
trap '{ find "$tmp" -type d -exec chmod u+rwx {} \; 2>/dev/null || true; }; rm -rf -- "$tmp"' EXIT

# Through a link the gate would certify whatever the link leads to, outside
# what the caller named, as a link for an archive's one entry would. Strip
# trailing slashes before testing -L: POSIX resolves a link followed by /.
trimmed="$target"
while [ "$trimmed" != "/" ] && [ "${trimmed%/}" != "$trimmed" ]; do
  trimmed="${trimmed%/}"
done
if [ -L "$trimmed" ]; then
  fail unpack "$target is a link: name the file or the directory itself"
  exit 1
fi

if [ -d "$target" ]; then
  target="$trimmed"
  mode=dir
elif [ -f "$target" ]; then
  case "$target" in
    *.tgz)
      command -v tar >/dev/null || { echo "check-ort-runtime: need tar for an archive" >&2; exit 2; }
      mkdir "$tmp/tree"
      tar -xzf "$target" -C "$tmp/tree" || { fail unpack "cannot unpack $target"; exit 1; }
      top="$(ls -A "$tmp/tree")"
      # A link for the one entry would have the gate follow it out of the
      # archive and check a tree the archive does not hold.
      if [ "$(printf '%s\n' "$top" | grep -c .)" -ne 1 ] || [ -L "$tmp/tree/$top" ] \
        || [ ! -d "$tmp/tree/$top" ]; then
        fail unpack "$target does not hold exactly one top directory"
        exit 1
      fi
      target="$tmp/tree/$top"
      mode=dir
      ;;
    *) mode="file" ;;
  esac
else
  echo "check-ort-runtime: no such file or directory: $target" >&2
  exit 2
fi

if [ "$mode" = dir ]; then
  for notice in PROVENANCE LICENSE ThirdPartyNotices.txt; do
    if [ -L "$target/$notice" ]; then
      fail notices "$notice is a link"
    elif [ ! -f "$target/$notice" ]; then
      fail notices "missing $notice"
    elif [ ! -r "$target/$notice" ]; then
      fail notices "cannot read $notice"
    fi
  done
  [ -d "$target/lib" ] || { fail unpack "no lib/ directory under $target"; exit 1; }
  # find's own errors matter: a directory it cannot read would hide its files.
  # The arguments are the file type and the name of the listing. Paths are
  # listed between NUL bytes: a name may hold a newline, and listed line by
  # line it would read as two other paths.
  list_in_tree() {
    if ! find "$target" -type "$1" -print0 > "$tmp/$2" 2> "$tmp/find.err"; then
      fail unpack "cannot list the files of the tree: $(head -n 1 "$tmp/find.err")"
      exit 1
    fi
  }
  list_in_tree f files
  list_in_tree l links
  # Only directories, regular files and symlinks belong in the tree: a FIFO,
  # device node or socket would escape the file and link checks.
  if ! find "$target" ! -type d ! -type f ! -type l -print0 > "$tmp/other" 2> "$tmp/find.err"; then
    fail unpack "cannot list the files of the tree: $(head -n 1 "$tmp/find.err")"
    exit 1
  fi
  while IFS= read -r -d '' o; do
    fail unpack "${o#"$target"/} is not a regular file, directory or link"
  done < <(LC_ALL=C sort -z < "$tmp/other")
  # A link is shipped as it is by the lanes, so it must lead to a file of the
  # tree and nowhere else.
  root="$(realpath -m -- "$target")"
  while IFS= read -r -d '' l; do
    where="$(realpath -m -- "$l")"
    if [ "${where#"$root"/}" = "$where" ]; then
      fail unpack "${l#"$target"/} is a link out of the tree"
    elif [ ! -f "$l" ]; then
      fail unpack "${l#"$target"/} is a link to no file in the tree"
    fi
  done < <(LC_ALL=C sort -z < "$tmp/links")
  elves=()
  # Every file of the tree, at any depth: the lanes unpack the whole archive,
  # so an ELF is checked wherever it is. A file that cannot be read is not
  # passed over as no ELF.
  while IFS= read -r -d '' f; do
    if ! magic="$(head -c 4 -- "$f" 2>/dev/null)"; then
      fail unpack "cannot read ${f#"$target"/}"
    elif [ "$magic" = $'\x7fELF' ]; then
      elves+=("$f")
    fi
  done < <(LC_ALL=C sort -z < "$tmp/files")
  # The library every consumer loads by name has to be one of the files
  # checked: a tree with the bridge alone, or with a file of another kind
  # under that name, would ship no runtime.
  runtime="$target/lib/libonnxruntime.so"
  if [ ! -f "$runtime" ] || [ "$(head -c 4 -- "$runtime" 2>/dev/null)" != $'\x7fELF' ]; then
    fail unpack "lib/libonnxruntime.so is missing or is not an ELF file"
    exit 1
  fi
  runtime_real="$(realpath -m -- "$runtime")"
  if [ "${#elves[@]}" -eq 0 ]; then
    fail unpack "no ELF file under $target/lib"
    exit 1
  fi
else
  [ "$(head -c 4 -- "$target" 2>/dev/null || true)" = $'\x7fELF' ] \
    || { fail unpack "$target is not an ELF file"; exit 1; }
  elves=("$target")
  runtime_real=""
fi

# The lines of stdin that are on one of the fixed-string list's lines, and
# those on none of them. grep's own error is neither: it becomes a line that
# says so, which no caller can take for a name.
on_list() {
  local rc=0
  grep -x -F -f "$1" > "$tmp/on.out" 2> "$tmp/on.err" || rc=$?
  grep . < "$tmp/on.out" || true
  [ "$rc" -le 1 ] || echo "cannot read the symbol list ($1)"
}
not_on() {
  local rc=0
  grep -v -x -F -f "$1" > "$tmp/off.out" 2> "$tmp/off.err" || rc=$?
  grep . < "$tmp/off.out" || true
  [ "$rc" -le 1 ] || echo "cannot read the symbol list ($1)"
}

# Verdicts are printed after every file was checked, so that a failure is
# always the first line.
ok_lines=()
for f in "${elves[@]}"; do
  rel="${f#"$target"/}"
  rel="${rel//$'\n'/\\n}"
  # The archive and symbol policy are Linux x86-64 only: verify the ELF class,
  # endianness and machine before reading dynamic sections or symbol lists.
  if ! elf_hdr="$(LC_ALL=C readelf -h -- "$f" 2>/dev/null)"; then
    fail unpack "$rel: cannot read ELF header"
    continue
  fi
  elf_class="$(awk -F': *' '$1 ~ /Class$/ { print $2 }' <<< "$elf_hdr")"
  elf_data="$(awk -F': *' '$1 ~ /Data$/ { print $2 }' <<< "$elf_hdr")"
  elf_machine="$(awk -F': *' '$1 ~ /Machine$/ { print $2 }' <<< "$elf_hdr")"
  if [ "$elf_class" != "ELF64" ] \
    || [ "$elf_data" != "2's complement, little endian" ] \
    || [ "$elf_machine" != "Advanced Micro Devices X86-64" ]; then
    fail unpack "$rel is ${elf_class:-unknown} (${elf_data:-unknown}) / ${elf_machine:-unknown}, not ELF64 little-endian x86-64"
    continue
  fi
  soname="$(objdump -p "$f" | awk '$1 == "SONAME" { print $2 }')"
  # Read once in full: a `grep -q` on a pipe from `strings` would cut it short,
  # and under pipefail that reads as "not found".
  text="$(strings -a "$f")"
  name="${soname:-$(basename "$f")}"
  case "$name" in
    */*)
      # A soname is a name. One that names a path would have its lists read
      # from wherever it points.
      fail imports-not-listed "$rel: soname $name names a path"
      continue
      ;;
  esac
  undef="$(nm -D --undefined-only "$f" | awk '{ print $2 }' | sort -u)"
  undef_names="$(printf '%s\n' "$undef" | sed 's/@.*//' | sort -u)"
  defs="$(nm -D --defined-only "$f" | awk '{ print $3 }' | sed 's/@.*//' | grep -v '^VERS_' | sort -u)"

  # The name every consumer loads has to lead to the runtime itself. An ELF
  # of another kind under that name, the bridge for one, is checked against
  # the lists its own soname names, and would pass them all.
  if [ -n "$runtime_real" ] && [ "$(realpath -m -- "$f")" = "$runtime_real" ] \
    && ! grep -q -x -F OrtGetApiBase <<< "$defs"; then
    fail runtime "lib/libonnxruntime.so leads to $rel, which exports no OrtGetApiBase"
  fi

  bad="$(printf '%s\n' "$undef_names" | on_list <(printf '%s\n' "${SOCKET_NAMES[@]}") | tr '\n' ' ')"
  [ -z "$bad" ] || fail socket-import "$rel imports $bad"

  list="$lists/$name"
  if [ ! -f "$list" ] || [ ! -r "$list" ]; then
    fail imports-not-listed "$rel: no readable symbol list for $name in $lists"
  else
    missing="$(printf '%s\n' "$undef" | not_on "$list" | head -n 10 | tr '\n' ' ')"
    [ -z "$missing" ] || fail imports-not-listed "$rel imports names that are on no list: $missing"
  fi

  for marker in "${MARKERS[@]}"; do
    if printf '%s\n' "$text" | grep -c -F -- "$marker" > /dev/null; then
      fail telemetry-marker "$rel contains $marker"
      break
    fi
  done

  count="$(printf '%s\n' "$text" | grep -c -i telemetry || true)"
  [ "$count" -le "$MAX_TELEMETRY_LINES" ] \
    || fail telemetry-strings "$rel has $count lines containing \"telemetry\" (at most $MAX_TELEMETRY_LINES)"

  extra="$(objdump -p "$f" | awk '$1 == "NEEDED" { print $2 }' \
    | not_on <(printf '%s\n' "${UPSTREAM_LIBS[@]}") | tr '\n' ' ')"
  [ -z "$extra" ] || fail needed-library "$rel needs $extra, which upstream's library does not"

  exports="$lists/$name.exports"
  if [ ! -f "$exports" ] || [ ! -r "$exports" ]; then
    fail exports-not-listed "$rel: no readable export list for $name in $lists"
  else
    missing="$(printf '%s\n' "$defs" | not_on "$exports" | head -n 10 | tr '\n' ' ')"
    [ -z "$missing" ] || fail exports-not-listed "$rel exports names that are on no list: $missing"
    # The other direction: a listed name the library no longer defines.
    # The patterns are the defined names, empty when there are none.
    absent="$(not_on <(printf '%s\n' "$defs" | grep .) < "$exports" | head -n 10 | tr '\n' ' ')"
    [ -z "$absent" ] || fail exports-not-listed "$rel does not export names on its list: $absent"
  fi

  # Only the dynamic tags count: a soname, a run path or any other string of
  # the section could hold the same letters.
  flags="$(LC_ALL=C readelf -dW "$f" | awk '$2 == "(FLAGS)" || $2 == "(FLAGS_1)"')"
  case "$flags" in
    *BIND_NOW* | *NOW*) ;;
    *) fail hardening "$rel is bound lazily" ;;
  esac
  grep -q GNU_RELRO < <(LC_ALL=C readelf -lW "$f") || fail hardening "$rel has no GNU_RELRO segment"
  # Without the header a loader gives the library an executable stack.
  stack="$(readelf -lW "$f" | awk '$1 == "GNU_STACK" { print $7 }')"
  [ -n "$stack" ] || fail hardening "$rel has no GNU_STACK header"
  case "$stack" in
    *E*) fail hardening "$rel has an executable stack" ;;
  esac

  ok_lines+=("check-ort-runtime: $rel: 7 checks ok")
done

[ "$failed" -ne 0 ] || printf '%s\n' "${ok_lines[@]}"
[ "$failed" -eq 0 ]

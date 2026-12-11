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
#     and the build script at its mounted path, and the builder's user is the
#     invoking user's own, so the outputs stay that user's
#   - a relative MODELS is mounted by its absolute path
#   - a checkout at another commit than the pinned one: exit 1
#   - a checkout with a changed file, an untracked file or an ignored file,
#     which PROVENANCE would still call unmodified: exit 1
#   - submodules at the commits the source names: exit 0; one at another
#     commit, one not checked out, or a checkout without them: exit 1
#   - a library above the floors: exit 1, naming the floor; within them: 0
#   - the smoke program sets the telemetry switch before it loads the
#     runtime, the build compiles the program without linking the runtime, and
#     the program checks the entry a library gives before it uses it, its
#     version call included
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
# Like the real one: no file, no symbols, and a failing status.
[ -f "${@: -1}" ] || exit 1
printf 'g    DF *ABS*  0000000000000000  GLIBC_%s  fixture\n' "$BUILD_ORT_TEST_GLIBC"
printf 'g    DF *ABS*  0000000000000000  GLIBC_2.2.5  fixture\n'
[ -n "${BUILD_ORT_TEST_NO_CXX:-}" ] || printf 'w    DF *ABS*  0000000000000000  GLIBCXX_%s  _Zfixture\n' "$BUILD_ORT_TEST_GLIBCXX"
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
first_call="$(head -n 1 "$BUILD_ORT_TEST_LOG")"
check "valid call: the platform is named, whatever the host is" \
  "$(printf '%s' "$first_call" | grep -c -F -- '--platform linux/amd64')" 1
check "valid call: the invoking user keeps the work directory and its outputs" \
  "$(printf '%s' "$first_call" | grep -c -F -- '--userns=keep-id:uid=1001,gid=1001 --user 0:0')" 1
check "valid call: the image by the digest of the design" \
  "$(printf '%s' "$first_call" | grep -c -F -- 'docker.io/library/ubuntu@sha256:b682e31336cc8e0a73ed91ab32b7a95e32591c5ff09994490a20accf9b3600f9')" 1
check "valid call: as many CPUs as threads" "$(grep -c -- '--cpus 2' "$BUILD_ORT_TEST_LOG")" 1
check "valid call: the thread count is handed over" "$(grep -c 'THREADS=2' "$BUILD_ORT_TEST_LOG")" 1
check "valid call: the models are mounted read-only" \
  "$(grep -c -F -- "$work/models:/models:ro" "$BUILD_ORT_TEST_LOG")" 1
check "valid call: the build script at its mounted path" \
  "$(grep -c -F -- '/irlume-scripts/build-ort-runtime.sh /work' "$BUILD_ORT_TEST_LOG")" 1
# podman would take a relative source for a named volume, and mount it empty.
(cd "$work" && MODELS=models bash "$wrapper" "$(mktemp -d)" 2) > "$work/relative.log" 2>&1 || true
check "a relative MODELS is mounted by its absolute path" \
  "$(grep -c -F -- "$work/models:/models:ro" "$BUILD_ORT_TEST_LOG")" 2

echo "== the source pin =="
git init -q "$work/repo"
printf 'tracked\n' > "$work/repo/file"
git -C "$work/repo" add file
git -C "$work/repo" -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q -m one
run "$inner" --check-source "$work/repo"
check "another commit: exit status" "$rc" 1
check "another commit: refuses and says which checkout" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: checkout is ')" 1
printf 'changed\n' >> "$work/repo/file"
run "$inner" --check-source "$work/repo"
check "a changed file: exit status" "$rc" 1
check "a changed file: refuses and names the change" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: .* differs from its own commit:  M file')" 1
# The build calls the check in a way that turns errexit off inside it, so the
# refusal has to end the check by itself.
check "a changed file: one refusal, then stop" "$(printf '%s\n' "$out" | grep -c '^refusing:')" 1
# A .git directory that is no repository: an empty answer must not read as clean.
mkdir -p "$work/not-a-repo/.git"
run "$inner" --check-source "$work/not-a-repo"
check "a state git cannot read: exit status" "$rc" 1
check "a state git cannot read: refuses and says so" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: cannot read the state of ')" 1
# What the commit does not hold: a file git does not know, and an ignored one.
git -C "$work/repo" checkout -q -- file
printf 'new\n' > "$work/repo/untracked"
run "$inner" --check-source "$work/repo"
check "an untracked file: exit status" "$rc" 1
check "an untracked file: refuses and names it" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: .* differs from its own commit: ?? untracked')" 1
rm "$work/repo/untracked"
printf '*.log\n' > "$work/repo/.gitignore"
git -C "$work/repo" add .gitignore
git -C "$work/repo" -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q -m ignore
printf 'line\n' > "$work/repo/run.log"
run "$inner" --check-source "$work/repo"
check "an ignored file: exit status" "$rc" 1
check "an ignored file: refuses and names it" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: .* differs from its own commit: !! run.log')" 1
rm "$work/repo/run.log"
run "$inner" --check-source "$work/repo"
check "a clean checkout again: only the pin refuses" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: checkout is ')" 1

echo "== the submodules =="
for m in a b; do
  git init -q "$work/mod-$m"
  git -C "$work/mod-$m" -c user.name=fixture -c user.email=fixture@example.invalid \
    commit -q --allow-empty -m one
done
git init -q "$work/super"
# A local path is a submodule source only with file transfers allowed.
git -C "$work/super" -c protocol.file.allow=always submodule add -q "$work/mod-a" cmake/external/onnx
git -C "$work/super" -c protocol.file.allow=always submodule add -q "$work/mod-b" cmake/external/libprotobuf-mutator
git -C "$work/super" -c user.name=fixture -c user.email=fixture@example.invalid commit -q -m submodules
run "$inner" --check-submodules "$work/super"
check "at their commits: exit status" "$rc" 0
git -C "$work/mod-a" -c user.name=fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m two
git -C "$work/super/cmake/external/onnx" -c protocol.file.allow=always fetch -q origin
git -C "$work/super/cmake/external/onnx" checkout -q FETCH_HEAD
run "$inner" --check-submodules "$work/super"
check "at another commit: exit status" "$rc" 1
check "at another commit: names the submodule" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: a submodule is not at the commit the source names: +[0-9a-f]* cmake/external/onnx')" 1
git -C "$work/super" submodule deinit -q -f cmake/external/onnx
run "$inner" --check-submodules "$work/super"
check "not checked out: exit status" "$rc" 1
check "not checked out: names the submodule" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: a submodule is not at the commit the source names: -[0-9a-f]* cmake/external/onnx')" 1
run "$inner" --check-submodules "$work/repo"
check "a checkout without them: exit status" "$rc" 1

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
run "$inner" --check-floors "$work/no-such-library"
check "a library that is not there: exit status" "$rc" 1
check "a library that is not there: names what could not be read" \
  "$(printf '%s\n' "$out" | grep -c "^refusing: cannot read the dynamic symbols of $work/no-such-library\$")" 1
# The archive's providers bridge names no versioned libstdc++ symbol: that is
# a library within the floors, not one the check could not read.
BUILD_ORT_TEST_NO_CXX=1 run "$inner" --check-floors "$work/empty"
check "a library that names no libstdc++ version: exit status" "$rc" 0

echo "== the build tree's checks =="
t="$work/tree"
mkdir -p "$t/CMakeFiles/x" "$t/vcpkg_installed"
printf 'onnxruntime_USE_TELEMETRY:BOOL=OFF\n' > "$t/CMakeCache.txt"
run "$inner" --check-tree "$t"
check "telemetry off and nothing of the provider: exit status" "$rc" 0
printf 'CXX_FLAGS = -DORT_USE_TELEMETRY=1\n' > "$t/CMakeFiles/x/flags.make"
run "$inner" --check-tree "$t"
check "a build file that defines telemetry: exit status" "$rc" 1
check "a build file that defines telemetry: names the file" \
  "$(printf '%s\n' "$out" | grep -c '^refusing: a generated build file mentions a telemetry definition: .*flags\.make')" 1
rm "$t/CMakeFiles/x/flags.make"
: > "$t/telemetry_1ds.o"
run "$inner" --check-tree "$t"
check "an object file of the provider: exit status" "$rc" 1
rm "$t/telemetry_1ds.o"
: > "$t/vcpkg_installed/libcurl.so"
run "$inner" --check-tree "$t"
check "a library of the provider: exit status" "$rc" 1
rm "$t/vcpkg_installed/libcurl.so"
sed -i 's/=OFF/=ON/' "$t/CMakeCache.txt"
run "$inner" --check-tree "$t"
check "telemetry on in the cache: exit status" "$rc" 1
sed -i 's/=ON/=OFF/' "$t/CMakeCache.txt"
if [ "$(id -u)" -ne 0 ]; then
  # find reports a directory it cannot read and goes on: that must not read
  # as a tree without the provider.
  mkdir -p "$t/hidden"
  : > "$t/hidden/telemetry_1ds.o"
  chmod 000 "$t/hidden"
  run "$inner" --check-tree "$t"
  check "a directory of the tree the search cannot read: exit status" "$rc" 1
  check "a directory of the tree the search cannot read: says so" \
    "$(printf '%s\n' "$out" | grep -c '^refusing: cannot search .* for an object file of a telemetry source')" 1
  chmod 755 "$t/hidden"
  rm "$t/hidden/telemetry_1ds.o"
  rmdir "$t/hidden"
fi

echo "== the smoke program sets the switch before the runtime is loaded =="
# Linked into the program, the runtime would be mapped before main runs, and
# when it first read the switch would be its own affair. The program loads it
# by its path after the switch is set; a replay runs the compiled program.
smoke="$root/scripts/ort-runtime-smoke.c"
check "the switch is set before the library is loaded" \
  "$(awk '/setenv\("ORT_DISABLE_TELEMETRY"/ { set = NR } /dlopen\(/ { load = NR } END { print (set && load && set < load) ? 1 : 0 }' "$smoke")" 1
check "the build compiles the program without linking the runtime" \
  "$(grep -c -E '(^|[[:space:]])-lonnxruntime([[:space:]]|$)' "$inner")" 0
check "the entry a library gives is checked before it is used" \
  "$(awk '/[(]base == NULL/ { checked = NR } /base->GetApi\(24\)/ { used = NR } END { print (checked && used && checked < used) ? 1 : 0 }' "$smoke")" 1
check "the version call of the table is checked before it is used" \
  "$(awk '/GetVersionString == NULL/ { checked = NR } /base->GetVersionString\(\)/ { used = NR } END { print (checked && used && checked < used) ? 1 : 0 }' "$smoke")" 1
check "a null version string is checked before it is printed" \
  "$(awk '/version == NULL/ { checked = NR } /ONNX Runtime %s/ && !used { used = NR } END { print (checked && used && checked < used) ? 1 : 0 }' "$smoke")" 1

echo "== staged layout check enumerates every non-directory entry =="
check "staged layout find lists all non-directory entries" \
  "$(grep -c -F "find \"\$ARCHIVE\" ! -type d" "$inner")" 1

echo "== pip installs are hash-pinned =="
req="$root/scripts/ort-runtime-requirements.txt"
check "requirements file exists beside build-ort-runtime.sh" "$([ -r "$req" ] && echo 1 || echo 0)" 1
check "every pip install in build-ort-runtime.sh requires hashes" \
  "$(awk '/pip[[:space:]]+install/ && !/^[[:space:]]*#/ && !/--require-hashes/ { bad++ } END { print bad + 0 }' "$inner")" 0
check "at least one hash-pinned pip install exists in build-ort-runtime.sh" \
  "$(awk '/pip[[:space:]]+install/ && !/^[[:space:]]*#/ && /--require-hashes/ { ok++ } END { print (ok > 0) ? 1 : 0 }' "$inner")" 1
check "requirements file pins every entry with == and --hash=sha256" \
  "$(python3 - "$req" <<'PY'
import re, sys
lines = [l.strip() for l in open(sys.argv[1], encoding="utf-8") if l.strip() and not l.lstrip().startswith("#")]
pkgs = 0
i = 0
ok = bool(lines)
while ok and i < len(lines):
    if not re.fullmatch(r"[A-Za-z0-9._-]+==[A-Za-z0-9._+-]+\s*\\", lines[i]):
        ok = False; break
    i += 1
    hashes = 0
    while i < len(lines) and re.fullmatch(r"--hash=sha256:[0-9a-f]{64}(\s*\\)?", lines[i]):
        cont = lines[i].endswith("\\")
        hashes += 1
        i += 1
        if not cont:
            break
    else:
        ok = False; break
    if hashes == 0:
        ok = False; break
    pkgs += 1
print(1 if ok and pkgs > 0 else 0)
PY
)" 1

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

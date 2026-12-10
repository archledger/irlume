# Bundled ONNX Runtime 1.32.0 without telemetry: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace Microsoft's official ONNX Runtime 1.28.1 binary with irlume's own build of 1.32.0 without the telemetry provider, gated at every step, and make irlume enable telemetry in no runtime it loads.

**Architecture:** A documentation pull request carries the design, this plan and ADR-0044. The first change pull request adds the gate script with its test and symbol lists, the build scripts with their test, and the two code layers that keep telemetry off; it moves no pin, so CI still runs on 1.28.1. The final archive is then built once from the merged commit. After the owner's named approvals it is published on the mirror, and the second change pull request moves every pin, adds the gate to CI and to the lanes that bundle the runtime, and ships the notices.

**Tech Stack:** Bash (podman 6, binutils), Rust 1.88.0 with `ort` `=2.0.0-rc.13` (`load-dynamic`, `api-24`), CMake 3.31.8, vcpkg 2026.07.29, Nix, GitHub Actions, rpm, debhelper.

**Spec:** `docs/superpowers/specs/2026-12-09-onnxruntime-132-build-design.md`

## Global Constraints

- Source: tag `v1.32.0`, commit `fab30a46491a40f5e4c968b80e8a59acbbb91b53`; submodules `cmake/external/onnx` and `cmake/external/libprotobuf-mutator`; `cmake/external/emsdk` is never checked out.
- Build command: `python3 tools/ci_build/build.py --build_dir <work>/build --config Release --parallel <threads> --skip_submodule_sync --use_vcpkg --use_binskim_compliant_compile_flags --build_shared_lib --enable_lto --no_telemetry --skip_tests --target onnxruntime --target onnxruntime_providers_shared`.
- Container: `docker.io/library/ubuntu@sha256:b682e31336cc8e0a73ed91ab32b7a95e32591c5ff09994490a20accf9b3600f9`, memory 16 GiB, default 8 threads, build as an ordinary user (uid 1001).
- CMake 3.31.8: `https://github.com/kitware/cmake/releases/download/v3.31.8/cmake-3.31.8-linux-x86_64.tar.gz`, sha256 `630615d8e98ac33eba7fbe472626dff5c899c85af3c024585ae109166a6909d0`.
- Python packages: `numpy==2.2.6`, `sympy==1.14`, `protobuf==6.33.6`, `onnx==1.23.2`; `flatbuffers` and `packaging`, which upstream's own requirements file lists without a version, `psutil`, which it does not list, and `pip` itself are installed at whatever version the index serves on the day and recorded in `BUILD-INFO.txt`. That is the limit of the build's provenance, as the design's constraints state it and the maintainer accepted it on 2026-12-09: these run inside the build container, which holds no credential, and what they could change is the archive, which is then gated, digested and signed, and fetched by that digest.
- Floors: `GLIBC_MAX="2.35"`, `GLIBCXX_MAX="3.4.30"`.
- Gate 1 names (22), a floor that never changes and not a complete list of socket functions (gate 2 holds every other import, and a socket, name-resolution or event-poll function is added to a symbol list only by the owner's decision): accept4, bind, connect, freeaddrinfo, freeifaddrs, getaddrinfo, gethostname, getifaddrs, getpeername, getsockname, getsockopt, if_nametoindex, inet_pton, listen, poll, recv, recvfrom, select, send, sendto, setsockopt, socket.
- Gate 3 strings (9): `events.data.microsoft.com`, `OneCollector`, `ORT_DISABLE_TELEMETRY`, `OneDsTelemetry`, `sqlite_master`, `mbedtls`, `CLIENT libcurl`, `SSL_CERT_FILE`, `Microsoft::Applications::Events`.
- Gate 4: at most 8 lines containing "telemetry", case-insensitive.
- Gate 5, upstream's eight: libdl.so.2, librt.so.1, libpthread.so.0, libstdc++.so.6, libm.so.6, libgcc_s.so.1, libc.so.6, ld-linux-x86-64.so.2.
- Archive: `onnxruntime-linux-x64-1.32.0.tgz`, top directory `onnxruntime-linux-x64-1.32.0/`: 33 paths, the 34 of upstream's official archive with `README.md` and `Privacy.md` left out and `PROVENANCE` added; 19 headers under `include/`, two of them under `core/providers/`.
- Mirror: `archledger/irlume-ci-assets`, release and tag `onnxruntime-1.32.0-linux-x64`, address pattern `https://github.com/archledger/irlume-ci-assets/releases/download/onnxruntime-<version>-linux-x64/onnxruntime-linux-x64-<version>.tgz`.
- Repository rules: Rust 1.88.0 (`cargo +1.88.0`), edition 2021; no em dashes; subject `type(scope): summary`; exactly one `Signed-off-by: Wisbendji Fimerlus <archledger236@gmail.com>` per commit, no attribution of any tool; tests never write real system paths and use the crate's environment lock; no limit is widened and no recorded value is regenerated to make a test pass.
- Signing, creating the tag or the release, publishing, and pushing a branch need the owner's approval; the first three as named steps in the order of Task 12, performed by the agent the owner answered, never by a subagent.

## Review Focus

1. A user's `ORT_DYLIB_PATH` that names an official binary with the provider: expected, no event and no connect attempt. Pinned by Tasks 3 and 4 (the code and its tests) and by the trace of Task 11.
2. A rebuild whose toolchain imports one new symbol: expected, a failure naming the symbol, never a silent pass. Pinned by Task 1's unlisted-symbol case.
3. An ELF file in the archive that nobody listed: expected, a failure naming the file. Pinned by Task 1's no-list case.
4. A lane override (`ORT_VER`, `ORT_SHA256`) that fetches Microsoft's own release: expected, the lane refuses after unpacking. Pinned structurally by Task 8's parity rule and by Task 11's run of the gate on Microsoft's 1.32.0.
5. A process where something configured the runtime before irlume's loader ran: expected, an error that says why, not a silent environment with telemetry on. Pinned by Task 3's verdict test.

---

## File map

Pull request 2 (no pin moves):

- Create `scripts/check-ort-runtime.sh`: the seven gates on an archive, an unpacked directory or one ELF file.
- Create `scripts/ort-runtime-symbols/libonnxruntime.so.1` and `.exports`, `libonnxruntime_providers_shared.so` and `.exports`: this build's symbol lists; and `scripts/ort-runtime-symbols/README`: what may not be added to them.
- Create `scripts/ort-runtime-smoke.c`: loads an archive through API level 24 and runs one inference; the build's smoke test and Task 11's positive control.
- Create `scripts/test-check-ort-runtime.sh`: the gates on compiled fixtures.
- Create `scripts/build-ort-runtime.sh`: the recipe, with two check modes its test uses.
- Create `scripts/build-ort-runtime-container.sh`: the wrapper.
- Create `scripts/test-build-ort-runtime.sh`: the wrapper's usage, the source pin and the floors.
- Modify `crates/irlume-vision/src/lib.rs` (`load_ort`, its tests, and the test helper that points at a runtime), `crates/irlume-common/src/process.rs` (the switch), `crates/irlume-cli/src/main.rs` and `crates/irlume-daemon/src/main.rs` (the first statement of `main`, and a test each).
- Modify `.github/workflows/ci.yml` (two test steps), `CHANGELOG.md`, `docs/security/THREAT_MODEL.md`, `docs/architecture/DEVELOPMENT.md`, `scripts/README.md`, `AGENTS.md`.

Pull request 3 (the pins, CI, the lanes, the notices):

- Modify `scripts/fetch-ort.sh`, the five workflow fetch sites, `flake.nix` and `nix/module.nix` (pins, notices, and the gate in the derivation's build), `packaging/fedora/irlume.spec`, `packaging/debian/build-deb.sh`, `packaging/debian/nfpm.yaml`, `scripts/build-ppa-source.sh`, `packaging/ppa/debian/rules`, `packaging/ppa/debian/copyright`, `scripts/check-packaging-parity.sh`, `CHANGELOG.md`, `docs/architecture/DEVELOPMENT.md`, `docs/security/REPRODUCIBILITY.md`, `packaging/README.md`, `AGENTS.md`, `docs/architecture/RELEASING.md`, the comment at `crates/irlume-vision/src/lib.rs` line 3647.

## Pull request 1: the documents

Not tasks of this plan. After the owner's review of the plan: add `docs/architecture/adr/0044-bundled-onnxruntime-built-without-telemetry.md` (sections `## Status`, `## Context`, `## Decision`, `## Consequences`, `## Acceptance tests`; it amends nothing and cites the design), commit it on the branch that holds the design and this plan, push the branch, and open the pull request as `docs: design, plan and ADR-0044 for the bundled ONNX Runtime 1.32.0 build without telemetry`.

---

## Pull request 2: the gate, the build, and telemetry off in irlume

Branch `build/onnxruntime-132-tooling` from `origin/main` after pull request 1 merges, in a linked worktree under `/home/wisbfime/.local-tasks/irlume-ort-132-20261209/`.

### Task 1: The gate script, the symbol lists and the gate's test

**Files:**
- Create: `scripts/check-ort-runtime.sh`
- Create: `scripts/ort-runtime-symbols/libonnxruntime.so.1`, `scripts/ort-runtime-symbols/libonnxruntime.so.1.exports`, `scripts/ort-runtime-symbols/libonnxruntime_providers_shared.so`, `scripts/ort-runtime-symbols/libonnxruntime_providers_shared.so.exports`
- Create: `scripts/test-check-ort-runtime.sh`
- Test: `bash scripts/test-check-ort-runtime.sh`

**Interfaces:**
- Produces: `scripts/check-ort-runtime.sh <path>`; exit 0 when every gate passes, 1 when a gate fails (first line `check-ort-runtime: FAIL <check>: <detail>`), 2 on a usage error or a missing tool (`nm`, `objdump`, `strings`, `readelf`, and `tar` for an archive). `<path>` is a `.tgz`, a directory unpacked from it, or one ELF file. The lists are `scripts/ort-runtime-symbols/`, read from beside the script and from nowhere else: no variable of the environment replaces them, since a lane could inherit one and gate its runtime against lists nobody committed (the test runs the gate through a link to itself, with each case's lists linked beside it).

- [ ] **Step 1: Write the symbol lists from the trial build**

The trial library is `/home/wisbfime/.local-tasks/irlume-ort-132-20261209/trial-1/out/libonnxruntime.so` and its bridge `/home/wisbfime/.local-tasks/irlume-ort-132-20261209/trial-1/work/build/Release/libonnxruntime_providers_shared.so`. The trial passed every gate but this one (design section 9).

```bash
mkdir -p scripts/ort-runtime-symbols
lib=/home/wisbfime/.local-tasks/irlume-ort-132-20261209/trial-1/out/libonnxruntime.so
br=/home/wisbfime/.local-tasks/irlume-ort-132-20261209/trial-1/work/build/Release/libonnxruntime_providers_shared.so
for pair in "$lib:libonnxruntime.so.1" "$br:libonnxruntime_providers_shared.so"; do
  f=${pair%%:*}; n=${pair#*:}
  nm -D --undefined-only "$f" | awk '{print $2}' | sort -u > "scripts/ort-runtime-symbols/$n"
  nm -D --defined-only "$f" | awk '{print $3}' | sed 's/@.*//' | grep -v '^VERS_' | sort -u > "scripts/ort-runtime-symbols/$n.exports"
done
wc -l scripts/ort-runtime-symbols/*
```

Expected: 416, 2, 4 and 2 lines; the library's exports are `OrtGetApiBase` and `OrtSessionOptionsAppendExecutionProvider_CPU`; the bridge's are `Provider_GetHost` and `Provider_SetHost`; no line of either undefined list is one of the 22 names of gate 1.

Write `scripts/ort-runtime-symbols/README` (plain text, a few lines): these are the undefined and the defined dynamic symbols of irlume's build of ONNX Runtime 1.32.0, read by `scripts/check-ort-runtime.sh`; a name is added or removed only in the pull request of a runtime bump, with the reason; no socket, name-resolution or event-poll function, and no function that writes a file or reads an account, is added without the owner's decision.

- [ ] **Step 2: Write the failing test**

`scripts/test-check-ort-runtime.sh`, in the form of `scripts/test-fetch-ort.sh` (`check`, a `failures` count, `ok`/`FAIL` lines, exit 1 on any failure, final line `check-ort-runtime.sh test: OK`). It needs `cc` and binutils, and no network.

Fixture sources, each compiled with `cc -shared -fPIC -O0 -Wl,-z,relro,-z,defs,-soname,libonnxruntime.so.1` and, except for the lazy variant, `-Wl,-z,now`:

```c
/* clean.c: passes every gate. One libc import gives the allowlist something to hold. */
#include <string.h>
const void *OrtGetApiBase(void);
const void *OrtSessionOptionsAppendExecutionProvider_CPU(void *options);
const void *OrtGetApiBase(void) { return (const void *)sizeof(long); }
const void *OrtSessionOptionsAppendExecutionProvider_CPU(void *options) { return (const void *)strlen(options ? "a" : ""); }
```

Variants add one hidden function (`__attribute__((visibility("hidden"))`) to `clean.c` so that exactly one gate fails: `v_unlisted.c` calls `getppid()` (include `<unistd.h>`); `v_network.c` calls `connect(-1, 0, 0)` (include `<sys/socket.h>`); `v_marker.c` returns `"x" "OneCollector" "y"`; `v_telemetry.c` returns a pointer to an array of 9 distinct strings that contain `Telemetry`; `v_exports.c` adds a visible `void fixture_exported(void) {}`; `v_needed.c` calls `fixture_extra()` defined in a second tiny library `libfixture_extra.so` it links against; the lazy variant is `clean.c` linked without `-Wl,-z,now`.

Each fixture's lists are written the way Step 1 writes them, into a per-case directory, and the gate is run through a link to itself with that directory linked beside it as `ort-runtime-symbols` (`gate_for` in the test), so a case may move or lock a list between two runs; except where a case says otherwise.

Checks, each asserting the exit status and, for a failure, that the first output line starts with `check-ort-runtime: FAIL <check>:`:

| Case | Lists | Expected |
|---|---|---|
| `clean.so` given as a file | its own | exit 0, output `7 checks ok` |
| `v_unlisted.so` | the clean fixture's | exit 1, FAIL `imports-not-listed`, detail names `getppid` |
| `v_network.so` | its own | exit 1, FAIL `socket-import`, detail names `connect` |
| `v_marker.so` | its own | exit 1, FAIL `telemetry-marker`, detail names `OneCollector` |
| `v_telemetry.so` | its own | exit 1, FAIL `telemetry-strings` |
| `v_needed.so` | its own | exit 1, FAIL `needed-library`, detail names `libfixture_extra.so` |
| `v_exports.so` | its own undefined list, the clean fixture's exports | exit 1, FAIL `exports-not-listed`, detail names `fixture_exported` |
| lazy `clean.so` | its own | exit 1, FAIL `hardening` |
| a fixture compiled with `-Wl,-soname,libunknown.so.1` | a directory without that name | exit 1, FAIL `imports-not-listed`, detail says there is no list |
| no argument | | exit 2 |
| `clean.so`, with `ORT_RUNTIME_SYMBOLS_DIR` naming the clean fixture's lists, beside a gate whose lists name an export the fixture lacks | the lists that name `fixture_never_defined` | exit 1: a variable of the environment cannot replace the lists |
| a directory `onnxruntime-linux-x64-1.32.0/` with `lib/libonnxruntime.so.1.32.0` (the clean fixture), upstream's two links to it (`lib/libonnxruntime.so.1` and `lib/libonnxruntime.so`), `lib/libonnxruntime_providers_shared.so` (a fixture with that soname and its two lists), and `PROVENANCE`, `LICENSE`, `ThirdPartyNotices.txt` | that directory's two pairs | exit 0, one `7 checks ok` line per ELF |
| the same directory without `PROVENANCE` | | exit 1, FAIL `notices` |
| the same directory without the bridge's list | | exit 1, FAIL `imports-not-listed`, detail names the bridge |
| the same directory with its runtime replaced by a text file under its name | | exit 1, FAIL `unpack`, detail `lib/libonnxruntime.so is missing or is not an ELF file` |
| the same directory without its runtime and its two links | | exit 1, FAIL `unpack`, naming the library |
| the same directory with the bridge's bytes under the runtime's name | | exit 1, FAIL `runtime`, detail names the file under the runtime's name |
| the same directory, complete, packed as `onnxruntime-linux-x64-1.32.0.tgz` | | exit 0 |
| the same directory with an ELF under `include/`, where a header was, that carries a telemetry marker | | exit 1, FAIL `telemetry-marker`, detail names the file under `include/` |
| the same directory with a link under `include/` to a file outside the tree, and one to nothing | | exit 1, FAIL `unpack`, two lines: `is a link out of the tree` and `is a link to no file in the tree` |
| the same directory with an ELF whose name holds a newline (`lib/decoy<newline>/etc/passwd`) beside a benign `lib/decoy` | | exit 1, FAIL `telemetry-marker`, one line naming the file with `\n` |
| a link to `clean.so`, a link to the directory, and a link to the directory with a trailing slash | | exit 1, FAIL `unpack`, naming the link |
| an archive with a directory below `lib/` that cannot be read (not as root), run with a temporary directory of its own | | exit 1, and nothing left in that directory |

- [ ] **Step 3: Run the test to verify it fails**

Run: `bash scripts/test-check-ort-runtime.sh`
Expected: exit 1, every case FAIL because `scripts/check-ort-runtime.sh` is not found.

- [ ] **Step 4: Implement `scripts/check-ort-runtime.sh`**

Header as the other scripts (SPDX line, copyright line, a comment block stating what it checks and why, the usage). Then:

1. One argument, else exit 2. Refuse a path that is a link (stripping trailing slashes before `-L`, so POSIX does not resolve a directory link) with `unpack` (`<path> is a link: name the file or the directory itself`) before classifying the input, and normalize trailing slashes on a directory target. Resolve it: a `.tgz` is unpacked with `tar -xzf` into a `mktemp -d` directory (removed on exit); a directory is used as is; a regular file is the only ELF to check. For an archive or a directory, `PROVENANCE`, `LICENSE` and `ThirdPartyNotices.txt` must exist at the top level (check `notices`), and the ELF files are the regular files of the tree, at any depth, whose first four bytes are `\x7fELF`, for the lanes unpack the whole archive and an ELF must not escape by its place (with Microsoft's library put where a header was, the gate as it first was passed the tree); `lib/libonnxruntime.so`, the name every consumer loads, has to be an ELF file of the tree (`unpack`, `is missing or is not an ELF file`) that exports `OrtGetApiBase` (a rule of its own, `runtime`: `lib/libonnxruntime.so leads to <file>, which exports no OrtGetApiBase`), for each file is checked against the lists its own soname names and the bridge under that name passes every other check; a file that cannot be read fails (`unpack`, `cannot read`), and so does a directory the listing cannot read (`unpack`, `cannot list the files of the tree`); paths are listed, sorted and read between NUL bytes (`-print0`, `sort -z`, `read -d ''`), for a name may hold a newline, and listed line by line an ELF under such a name read as two other paths (Microsoft's library under `lib/decoy<newline>/etc/passwd`, beside a benign `lib/decoy`, passed with two verdicts), while a failure stays one line, such a name shown as `\n`; what the gate unpacks it removes, refusal or not, each directory opened as the search meets it and the removal running whatever the search returns (an archive with a directory of mode 000 left 14 entries behind before); a link in the tree must lead to a file in it (`unpack`, `is a link out of the tree`, `is a link to no file in the tree`), a notice must be readable, and a list grep fails to read is reported and never taken for an empty answer.
2. For each ELF: soname from `objdump -p` (`SONAME`), else the file name. Undefined symbols: `nm -D --undefined-only`, second column, `sort -u`. Defined symbols: `nm -D --defined-only`, third column, `@` and after removed, `VERS_` names dropped, `sort -u`.
3. The seven gates in the order of the spec, each printing nothing on success and one `check-ort-runtime: FAIL <check>: <detail>` line on failure: `socket-import` (names without their version against the 22), `imports-not-listed` (a list file that is missing or cannot be read is a failure that says so, and so is a soname that names a path; up to 10 unlisted names in the detail), `telemetry-marker`, `telemetry-strings`, `needed-library`, `exports-not-listed` (a defined name on no list, and a listed name the library does not define), `hardening` (`readelf -d` shows `BIND_NOW`, or a `FLAGS_1` line with `NOW`; `readelf -lW` shows a `GNU_RELRO` segment; a `GNU_STACK` line exists and does not contain `E`).
4. End with `check-ort-runtime: <file>: 7 checks ok` per ELF, and exit with 1 if any gate failed.

- [ ] **Step 5: Run the test to verify it passes**

Run: `bash scripts/test-check-ort-runtime.sh`
Expected: every case `ok`, last line `check-ort-runtime.sh test: OK`.

- [ ] **Step 6: Run the gate on the three real libraries**

Run: `bash scripts/check-ort-runtime.sh /home/wisbfime/.local-tasks/irlume-ort-132-20261209/trial-1/out/libonnxruntime.so`
Expected: `7 checks ok`.
Run the same on `/tmp/opencode/irlume-interim/ort128/onnxruntime-linux-x64-1.28.1/lib/libonnxruntime.so.1.28.1` and on `/tmp/opencode/irlume-interim/ort132/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so.1.32.0`.
Expected: 1.28.1 fails `imports-not-listed` only; 1.32.0 fails `socket-import`, `imports-not-listed`, `telemetry-marker` and `telemetry-strings` (both official binaries are not this build, so both fail the symbol list). Record the three outputs in the pull request. If either official library fails another gate, stop: the spec's reference points are wrong and the owner decides.

- [ ] **Step 7: Commit**

```bash
git add scripts/check-ort-runtime.sh scripts/ort-runtime-symbols scripts/test-check-ort-runtime.sh
git commit -s -m "build(ort): add the gate for a bundled ONNX Runtime without telemetry"
```

### Task 2: The build scripts and their test

**Files:**
- Create: `scripts/build-ort-runtime.sh`
- Create: `scripts/build-ort-runtime-container.sh`
- Create: `scripts/ort-runtime-smoke.c`
- Create: `scripts/test-build-ort-runtime.sh`
- Test: `bash scripts/test-build-ort-runtime.sh`

**Interfaces:**
- Produces: `scripts/build-ort-runtime-container.sh [work_dir] [threads]`; `threads` a positive integer, default 8; exit 2 otherwise, before any container starts. The wrapper downloads nothing: it mounts a models directory read-only (the repository's `models/`, or `MODELS`) after checking it against its `SHA256SUMS`, and exits 1 without one. It hands `threads` to the container as `THREADS` and limits the container to as many CPUs.
- Produces: `scripts/build-ort-runtime.sh <work_dir>` (the full build, run inside the container) and four modes the test calls, `--check-source <checkout>`, `--check-submodules <checkout>`, `--check-tree <release_dir>` and `--check-floors <library>`, which exit 0 or 1 with a line starting `refusing:`; any other option or no argument exits 2.
- Produces, in `<work_dir>/out/`: `onnxruntime-linux-x64-1.32.0.tgz`, `BUILD-INFO.txt`, `libeigen-eigen-<version>.tar.gz` (the archive vcpkg fetched) and `vcpkg-status` (vcpkg's installed status file). The script prints the archive's sha256 as its last line.

- [ ] **Step 1: Write the failing test**

`scripts/test-build-ort-runtime.sh`, in the form of `scripts/test-fetch-ort.sh`. Two stand-ins first on `PATH`: `podman`, which appends its arguments to `$BUILD_ORT_TEST_LOG` and exits 99, and `objdump`, whose `-T` output names the versions in `$BUILD_ORT_TEST_GLIBC` and `$BUILD_ORT_TEST_GLIBCXX`. Checks:

| Case | How | Expected |
|---|---|---|
| thread count `0`, `abc`, `-1` | `bash scripts/build-ort-runtime-container.sh "$(mktemp -d)" <value>` | exit 2, output contains `threads`, and the podman log stays empty |
| no models | `MODELS=<empty directory>`, thread count `2` | exit 1, output contains `models`, podman log empty |
| models that do not verify | `MODELS=<directory>` with a `SHA256SUMS` that names a file it lacks | exit 1, podman log empty |
| a valid call | `MODELS=<directory>` holding one file named in its `SHA256SUMS`, thread count `2` | the stand-in's exit 99; its log has `--cpus 2`, `THREADS=2`, the models directory with `:ro`, and `/irlume-scripts/build-ort-runtime.sh` |
| a checkout at another commit | a temporary git repository with one commit; `bash scripts/build-ort-runtime.sh --check-source <repo>` | exit 1, output starts `refusing: checkout is` |
| a checkout with a changed file | a temporary git repository with one committed file, then changed; `--check-source <repo>` | exit 1, output contains `differs from its own commit` |
| a checkout with a file the commit lacks | the same repository, restored, with an untracked file, then with an ignored one | exit 1, output names the file after `??` or `!!`; restored again, only the pin refuses |
| a checkout whose state git cannot read | an empty `.git` directory; `--check-source <dir>` | exit 1, output starts `refusing: cannot read the state of` |
| submodules | a temporary repository with two submodules at the paths the build reads: `--check-submodules <repo>` | exit 0 at their commits; exit 1 with one at another commit, with one not checked out, and for a repository without them |
| a relative `MODELS` | `MODELS=models`, run from the directory that holds it | the stand-in's log holds that directory's absolute path before `:/models:ro` |
| a changed file stops the check | the changed-file checkout above | exactly one `refusing:` line |
| a library that is not there | `--check-floors <path to no file>` | exit 1, output starts `refusing: cannot read the dynamic symbols of` |
| the build tree's checks | a fixture tree: `CMakeCache.txt` with the line `onnxruntime_USE_TELEMETRY:BOOL=OFF`; then a generated file under `CMakeFiles` that defines `ORT_USE_TELEMETRY`, an object file `telemetry_1ds*.o`, a library `libcurl*` under `vcpkg_installed`, and the cache line with `ON`; `--check-tree <tree>` | exit 0 for the first; exit 1 for each of the others |
| a library above the floors | the stand-in names `GLIBC_2.36` and `GLIBCXX_3.4.31`; `--check-floors` on an empty file | exit 1, output starts `refusing: GLIBC floor 2.36 exceeds supported maximum 2.35` |
| above the libstdc++ floor | the stand-in names `GLIBC_2.35` and `GLIBCXX_3.4.32` | exit 1, output starts `refusing: GLIBCXX floor 3.4.32 exceeds supported maximum 3.4.30` |
| a library within the floors | the stand-in names `GLIBC_2.34` and `GLIBCXX_3.4.30` | exit 0 |
| a library that names no versioned libstdc++ symbol | the stand-in prints no `GLIBCXX_` line, as the archive's providers bridge names none; `--check-floors` on an empty file | exit 0: within the floors, and not a library the check could not read |
| the smoke program | its source, and the build script's | the switch is set before the library is loaded; the build compiles the program without linking the runtime (`-ldl`, no `-lonnxruntime`); the table a library gives (`GetApi` and `GetVersionString`) and the version string it returns are checked before either is used |
| unknown mode, no argument | `bash scripts/build-ort-runtime.sh --check-nothing`, then with no argument | exit 2 |

- [ ] **Step 2: Run the test to verify it fails**

Run: `bash scripts/test-build-ort-runtime.sh`
Expected: exit 1; the checks fail because the scripts are not found.

- [ ] **Step 3: Implement `scripts/build-ort-runtime-container.sh`**

Modeled on `scripts/build-tflite-runtime-container.sh`. Validate `threads` first. Then `MODELS="${MODELS:-$REPO/models}"`; without a `SHA256SUMS` there, or when `sha256sum --quiet --strict -c` fails in that directory, exit 1 naming the directory and `scripts/fetch-models.sh`. Then resolve `MODELS` to its absolute path. Then `podman run --rm --platform linux/amd64 --userns=keep-id:uid=1001,gid=1001 --user 0:0 --cpus "$threads" --memory 16g -e THREADS="$threads"` (the builder's user is the invoking user's own outside the container, so the work directory and its outputs stay that user's, where the default mapping would make them a subordinate user's; the container still starts as its root, which the build's first stage needs), mounting the repository's `scripts/` directory read-only at `/irlume-scripts` (the build script finds the gate and its symbol lists beside it), the models directory read-only at `/models`, and the work directory at `/work`. The image is the digest of Global Constraints. The container command is `bash /irlume-scripts/build-ort-runtime.sh /work`. That script, as root, installs the tools (the step below says which), makes the ordinary user and runs itself again as that user, because upstream's build driver refuses root; the wrapper does none of that itself.

- [ ] **Step 4: Implement `scripts/ort-runtime-smoke.c`**

The program of the design's section 5.1, step 8: sets `ORT_DISABLE_TELEMETRY` to `1` first and exits 1 if that fails; takes two arguments (`<libonnxruntime.so> <model.onnx>`); loads the library by its path with `dlopen` and resolves `OrtGetApiBase` with `dlsym`; checks that `base`, `base->GetApi` and `base->GetVersionString` are non-null, reads `base->GetVersionString()` once and refuses a null version string, then asks `base->GetApi(24)` and fails when it is null; creates an environment and a session from the model argument; asks the session for the input's name, type and shape, takes a dynamic first (batch) dimension (`dims[0] <= 0`, as `glintr100.onnx` has) as 1, and fails on any other dynamic dimension or a non-float input; builds a zero tensor; runs the session once and fetches the first output. One line on standard output says what ran; a failure names the call on standard error. Exit 0, 1 or 2 (usage).

- [ ] **Step 5: Implement `scripts/build-ort-runtime.sh`**

Constants at the top, each on one line: `ORT_TAG="v1.32.0"`, `ORT_COMMIT`, `ORT_VERSION="1.32.0"`, `ORT_SUBMODULES="cmake/external/onnx cmake/external/libprotobuf-mutator"`, `ORT_TARGETS="onnxruntime onnxruntime_providers_shared"`, `THREADS="${THREADS:-8}"`, `CMAKE_VERSION`, `CMAKE_SHA256`, `GLIBC_MAX="2.35"`, `GLIBCXX_MAX="3.4.30"`, `IMAGE_DIGEST`, the Python pins and packages of Global Constraints, and the build flags of Global Constraints as one array.

- The four check modes come first and exit, each called as the build calls it (`|| exit 1`), so every refusal ends its check by itself: `--check-source` runs the unmodified check and the pin check (a `.git` directory; no changed file and no file the commit does not hold, tracked or ignored (`git status --porcelain --untracked-files=all --ignored=matching` prints nothing), else `refusing: <dir> differs from its own commit: <status>`, and a state git cannot read is refused; and `git rev-parse HEAD` equal to `ORT_COMMIT`, else `refusing: checkout is <sha>, expected <ORT_COMMIT> (<ORT_TAG>)`); `--check-submodules` runs only the submodule check (`git submodule status` of the two paths: one line each with a space before the commit, else `refusing: a submodule is not at the commit the source names: <line>`, and a refusal when the two paths are not both submodules); `--check-tree` runs only the four checks of step 4 on a build tree (the cache line; a generated build file that mentions a telemetry definition, searched with extended expressions; an object file of a telemetry source; a library of the provider under the build directory or what vcpkg installed); `--check-floors` runs only the floors: `dynamic_symbols` reads a library's dynamic symbols and fails when it cannot (`refusing: cannot read the dynamic symbols of <library>`); `max_symbol_version` gives the highest version with the given prefix among them, empty when there is none, as in the providers bridge, which names no versioned libstdc++ symbol; `require_at_most` refuses a version above a floor with `refusing: <GLIBC or GLIBCXX> floor <found> exceeds supported maximum <limit>`. The script has its own three functions: the like-named one of `scripts/build-tflite-runtime.sh` fails on a library that names no version, under `set -euo pipefail`.
- The full build, as root inside the container, does what the design's section 5.2 lists (`apt-get update -q`; install `git make g++ python3 python3-pip ca-certificates binutils ninja-build pkg-config curl unzip zip tar xz-utils time`; upgrade pip; install the Python packages of Global Constraints; download CMake at its pinned address, check its sha256, unpack it into `/opt` and link it as `/opt/cmake`; `useradd --uid 1001 --create-home --shell /bin/bash builder; chown -R builder:builder /work`; `exec runuser -u builder -- env PATH=/opt/cmake/bin:$PATH THREADS="$THREADS" bash "$0" "$work"`) and runs itself again as that user with `THREADS` in its environment.
- As that user it follows the nine steps of the design's section 5.1: clone (`--depth 1 --branch "$ORT_TAG"`) into `<work>/src`, afresh for every run (a checkout left behind by an earlier run is removed); the unmodified check, which counts files the commit does not hold, and the pin check; `git submodule update --init --depth 1` of `ORT_SUBMODULES`, then their status checked and their commits recorded; on a fresh `<work>/build`, `(cd src && /usr/bin/time -v python3 tools/ci_build/build.py <flags>)` with the flags of Global Constraints, output in `<work>/build.log`; the build-tree checks of step 4; the archive of step 5, taken from `build/Release` (`libonnxruntime.so`, its link, `libonnxruntime.so.1.32.0`, `libonnxruntime_providers_shared.so`, `libonnxruntime.pc` as `lib/pkgconfig/`, `onnxruntimeConfig.cmake`, `onnxruntimeConfigVersion.cmake`, and `onnxruntimeTargets.cmake` with `onnxruntimeTargets-release.cmake` from `CMakeFiles/Export/*/`, as `lib/cmake/onnxruntime/`) and from the source's `include/onnxruntime/` (the 15 names under `core/session/` that upstream ships, `core/providers/cpu/cpu_provider_factory.h`, `core/framework/provider_options.h`, all at the top of `include/`; `core/providers/custom_op_context.h` and `core/providers/resource.h` under `include/core/providers/`), plus `LICENSE`, `ThirdPartyNotices.txt`, `VERSION_NUMBER`, `GIT_COMMIT_ID` and `PROVENANCE` (five lines: built by irlume from the unmodified upstream source; the commit; the flag; the mirror's address of the source snapshot; the recipe's path in the irlume repository). It refuses when the staged paths are not exactly the 33 of Global Constraints.
- Step 6: the floors on every ELF file under the staged `lib/`, the bridge beside the library, then the gate, which reads the lists beside itself and from nowhere else: `bash "$(dirname "$0")/check-ort-runtime.sh" "<work>/stage/onnxruntime-linux-x64-1.32.0"` (the gate takes the archive's top directory).
- Step 7: pack with `tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@<commit time>"` through `gzip -9n` into `<work>/out/onnxruntime-linux-x64-1.32.0.tgz`, pack a second time into `<work>/second.tgz`, and refuse when the two differ. `BUILD-INFO.txt` holds everything the design's step 7 lists.
- Step 8: unpack the packed archive into `<work>/smoke`, run the gate on `<work>/smoke/onnxruntime-linux-x64-1.32.0`, compile `scripts/ort-runtime-smoke.c` against its headers (`cc -O2 -Wall -Wextra -Werror`, `-I<smoke>/<archive>/include -ldl`) without linking the runtime, and run it with a fresh empty `HOME` on `<smoke>/<archive>/lib/libonnxruntime.so` and `/models/glintr100.onnx`. The program sets the switch, then loads the library by its path with `dlopen` and asks for API level 24: linked into the program, the runtime would be mapped before `main` runs, and when it first read the switch would be its own affair. It refuses, with exit 1, a library that gives no table, one without `GetApi` or `GetVersionString`, or one whose `GetVersionString` returns null; the pointers in the table that `GetApi(24)` gives are the contract of API level 24 in the header it is compiled against.
- Step 9: copy the Eigen archive from `build/vcpkg/downloads/libeigen-*.tar.gz` and `build/Release/vcpkg_installed/vcpkg/status` as `vcpkg-status` into `out/`.
- Last line: the archive's sha256.

- [ ] **Step 6: Run the test to verify it passes**

Run: `bash scripts/test-build-ort-runtime.sh`
Expected: every case `ok`, last line `build-ort-runtime.sh test: OK`.

- [ ] **Step 7: Compile and run the smoke program against Microsoft's official archive on this host**

Run, with `$O` = `/tmp/opencode/irlume-interim/ort132/onnxruntime-linux-x64-1.32.0`: `cc -O2 -Wall -Wextra -Werror -o /tmp/opencode/irlume-interim/smoke scripts/ort-runtime-smoke.c -I"$O/include" -ldl && readelf -d /tmp/opencode/irlume-interim/smoke | grep NEEDED && unshare -rn env -i HOME="$(mktemp -d)" PATH=/usr/bin /tmp/opencode/irlume-interim/smoke "$O/lib/libonnxruntime.so" <the worktree's models/glintr100.onnx>`
Expected: compiles without a warning; `readelf` names no needed library of the runtime; one line `ort-runtime-smoke: ran ... once: input ... element(s), output present: yes`. (The program sets the switch itself. It runs the official binary without irlume, inside `unshare -rn` and with a throwaway `HOME`, so that nothing leaves the machine and no device id is written in a real home. Delete nothing but the binary afterwards.)

- [ ] **Step 8: Run the shell checks**

Run: `bash -n` on the five scripts, then `shellcheck` on the five scripts.
Expected: no output from `bash -n`; `shellcheck` reports nothing.

- [ ] **Step 9: Commit**

```bash
git add scripts/build-ort-runtime.sh scripts/build-ort-runtime-container.sh scripts/ort-runtime-smoke.c scripts/test-build-ort-runtime.sh
git commit -s -m "build(ort): build the bundled ONNX Runtime from source without telemetry"
```

### Task 3: irlume's loader asks any runtime for no telemetry

**Files:**
- Modify: `crates/irlume-vision/src/lib.rs` (`load_ort`, lines 661 to 679, in the module that holds `probe_runtime`; its test module)
- Test: `cargo +1.88.0 test --locked -p irlume-vision --lib load_ort`

**Interfaces:**
- Produces: `fn environment_committed(inserted: bool, version: String) -> Result<String, String>` beside `load_ort`.
- Consumes: `ort::init_from(path)` returns `ort::Result<EnvironmentBuilder>`; `EnvironmentBuilder::with_telemetry(self, bool) -> Self`; `EnvironmentBuilder::commit(self) -> bool`.

- [ ] **Step 1: Write the failing tests**

In the test module that holds the loader's tests:

```rust
#[test]
fn only_a_builder_irlume_committed_is_accepted() {
    assert_eq!(environment_committed(true, "1.32.0".into()).unwrap(), "1.32.0");
    let error = environment_committed(false, "1.32.0".into()).unwrap_err();
    assert!(error.contains("telemetry"), "{error}");
}

#[test]
fn load_ort_commits_the_environment_with_telemetry_disabled() {
    let source = include_str!("lib.rs");
    let start = source.find("fn load_ort(path: &std::path::Path)").expect("fn load_ort");
    let body = &source[start..];
    let end = body.find("\n    }\n").expect("the end of load_ort");
    let body = &body[..end];
    let commit = body.find(".with_telemetry(false).commit()").expect("telemetry off before the commit");
    assert!(!body.contains(".map(|_| version)"), "the builder must not be dropped");
    assert!(body[commit..].contains("environment_committed("), "the commit's verdict is checked");
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `ORT_DYLIB_PATH=/tmp/opencode/irlume-interim/ort128/onnxruntime-linux-x64-1.28.1/lib/libonnxruntime.so cargo +1.88.0 test --locked -p irlume-vision --lib -- load_ort only_a_builder_irlume`
Expected: compile error, `environment_committed` not found.

- [ ] **Step 3: Implement**

`environment_committed`: `Ok(version)` when `inserted`; otherwise an error saying that an ONNX Runtime environment was configured before irlume could disable its telemetry, so the runtime is refused. In `load_ort`, replace the dropped builder by:

```rust
    ort::init_from(path)
        .map(|builder| builder.with_telemetry(false).commit())
        .map_err(|e| format!("cannot initialize ONNX Runtime from {}: {e}", path.display()))
        .and_then(|inserted| environment_committed(inserted, version))
```

with a doc comment on `load_ort` of one paragraph: the pinned binding enables the provider's events by default, so irlume commits the environment itself with them disabled; the process environment is still never written here.

- [ ] **Step 4: Write the failing test for the test helper**

The crate's test helper `ort_init()` returns early when `ORT_DYLIB_PATH` is already set, which is how a test run reaches a self-chosen runtime. It must set the switch first. In the test module that holds the helper:

```rust
#[test]
fn the_test_helper_sets_the_telemetry_switch_before_any_load() {
    let source = include_str!("lib.rs");
    let start = source.find("fn ort_init()").expect("fn ort_init");
    let body = &source[start..];
    let set = body
        .find("set_var(\"ORT_DISABLE_TELEMETRY\", \"1\")")
        .expect("the switch is set");
    let dylib = body.find("ORT_DYLIB_PATH").expect("the library path");
    assert!(set < dylib, "the switch comes first, whatever ORT_DYLIB_PATH holds");
}
```

- [ ] **Step 5: Run it to verify it fails, then make the helper set the switch**

Run: `cargo +1.88.0 test --locked -p irlume-vision --lib -- the_test_helper_sets`
Expected: FAIL on `expect("the switch is set through the one function that overwrites it")`.

In `ort_init()`, before the `ORT_DYLIB_PATH` check: with its own line, `std::env::set_var("ORT_DISABLE_TELEMETRY", "1")`, whatever the variable held, in the same `Once` closure and with a one-line comment saying why (the design's section 5.8: a test against a runtime that has the provider must not send its initialization event). Task 4 makes the shared function and replaces that line by a call to it, so the helper and the programs have one definition of the switch.

- [ ] **Step 6: Run the tests to verify they pass**

Run: the command of Step 2 without the two names.
Expected: all `irlume-vision` unit tests pass (121 passed, 4 ignored, plus the three new).

- [ ] **Step 7: Run the crate's other checks**

Run: `cargo +1.88.0 check -p irlume-vision --all-features --locked` and `cargo +1.88.0 clippy --locked -p irlume-vision --all-targets -- -D warnings`
Expected: no error, no warning.

- [ ] **Step 8: Commit**

```bash
git add crates/irlume-vision/src/lib.rs
git commit -s -m "fix(vision): disable ONNX Runtime telemetry in the environment irlume commits"
```

### Task 4: The entry points set the documented switch

**Files:**
- Modify: `crates/irlume-common/src/process.rs` (the function and its test)
- Modify: `crates/irlume-cli/src/main.rs` (first statement of `fn main`, line 160; a test in its test module)
- Modify: `crates/irlume-daemon/src/main.rs` (first statement of `fn main`, line 759; a test beside those that read `include_str!("main.rs")`; the tests' `ort_init` helper and a test on the source)
- Modify: `crates/irlume-auth/src/lib.rs` (the engine tests' `ort_init` helper and a test on the source)
- Modify: `crates/irlume-vision/src/lib.rs` (the test helper, one test, and a test on the source)

**Interfaces:**
- Produces: `pub fn deny_third_party_telemetry()` in `irlume_common::process`. The vision crate's test helper (Task 3) calls it from here on, in place of its own line, and its test on the source looks for the call. The test helpers of `irlume-auth` and `irlume-daemon`, whose test binaries load the recognizer through an `ort_init` of their own, call it first as well, and a test on the source of each crate looks for the call before the helper's first read of `ORT_DYLIB_PATH`.

- [ ] **Step 1: Write the failing tests**

In `crates/irlume-common/src/process.rs`, in `mod tests`:

```rust
#[test]
fn third_party_telemetry_is_denied_whatever_the_variable_held() {
    let _guard = crate::testenv::lock();
    std::env::set_var("ORT_DISABLE_TELEMETRY", "0");
    super::deny_third_party_telemetry();
    assert_eq!(std::env::var("ORT_DISABLE_TELEMETRY").as_deref(), Ok("1"));
    std::env::remove_var("ORT_DISABLE_TELEMETRY");
}
```

In the test module of each `main.rs`:

```rust
#[test]
fn main_denies_third_party_telemetry_before_anything_else() {
    let source = include_str!("main.rs");
    let after = source.split("fn main() {").nth(1).expect("fn main");
    let first = after
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("//"))
        .expect("a first statement");
    assert_eq!(first, "irlume_common::process::deny_third_party_telemetry();");
}
```

For the CLI the split text is `fn main() -> std::process::ExitCode {`.

In the test module that holds the engine tests of `crates/irlume-auth/src/lib.rs`, and in that of `crates/irlume-daemon/src/main.rs` (`"main.rs"` there):

```rust
#[test]
fn the_test_helper_sets_the_telemetry_switch_before_any_load() {
    let source = include_str!("lib.rs");
    let body = source.split("fn ort_init() {").nth(1).expect("fn ort_init");
    let set = body
        .find("irlume_common::process::deny_third_party_telemetry();")
        .expect("the switch is set through the one function that overwrites it");
    let dylib = body
        .find("std::env::var_os(\"ORT_DYLIB_PATH\")")
        .expect("the library path check");
    assert!(
        set < dylib,
        "the switch comes first, whatever ORT_DYLIB_PATH holds"
    );
}
```

It is the test the vision crate has from Task 3.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo +1.88.0 test --locked -p irlume-common --lib third_party_telemetry`; `cargo +1.88.0 test --locked -p irlume-cli --bin irlume -- main_denies_third_party_telemetry` (build `irlume-cli`'s dependencies first with `cargo +1.88.0 build --locked -p irlume-cli`); `cargo +1.88.0 test --locked -p irlume-daemon --bin irlumed -- main_denies_third_party_telemetry`; `cargo +1.88.0 test --locked -p irlume-auth --lib the_test_helper_sets_the_telemetry_switch_before_any_load` and the same for `-p irlume-daemon`.
Expected: the first does not compile; the next two fail on the assertion; the last two fail on `the switch is set through the one function that overwrites it`.

- [ ] **Step 3: Implement**

`deny_third_party_telemetry` sets `ORT_DISABLE_TELEMETRY` to `1`, with a doc comment of two sentences: ONNX Runtime's documented switch, read once when the library initializes, so it must be set before any thread can load a runtime; call it as the first statement of `main`. Both `main` functions call it as their first statement.

In the vision crate's tests: `model_tests::ort_init` becomes `pub(crate)` and its own line is replaced by a call to the shared function; and `a_refused_affinity_loads_at_the_small_pool`, the one test that built a session without the helper and so could load a runtime before the switch was set, calls the helper first. A test on the source, `a_session_is_not_built_before_the_test_helper_ran`, holds every test that builds a session without a model loader to that order, and reads every file of the crate for it: one outside `lib.rs`, the LiteRT comparison test in `src/litert/tests.rs`, builds a session too, and calls the helper first.

In `irlume-auth` and `irlume-daemon`, the tests' `ort_init` calls the shared function first, before its return on a set `ORT_DYLIB_PATH`. Every load of a model in their test binaries passes through that helper, through `shared()` or through `engine()`; the one test that runs the production loader in a child process gives it one path for every model, missing or tampered, which strict mode refuses before anything loads. The test of Step 1 holds each helper to that order.

- [ ] **Step 4: Run the tests to verify they pass**

Run: the commands of Step 2, `cargo +1.88.0 test --locked -p irlume-vision --lib` with `ORT_DYLIB_PATH` on a runtime, and the tests of `irlume-auth` and `irlume-daemon` under it.
Expected: pass.

- [ ] **Step 5: Run the workspace checks these files need**

Run: `cargo +1.88.0 fmt --all --check`, `cargo +1.88.0 clippy --locked --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo +1.88.0 doc --locked --workspace --no-deps --document-private-items`
Expected: clean.

- [ ] **Step 6: Commit**

```bash
git add crates/irlume-common/src/process.rs crates/irlume-cli/src/main.rs crates/irlume-daemon/src/main.rs
git commit -s -m "fix: set the ONNX Runtime telemetry switch before irlume starts"
git add crates/irlume-vision/src/lib.rs
git commit -s -m "fix(vision): the test helper calls the shared function, and no test loads the runtime before it"
git add crates/irlume-auth/src/lib.rs crates/irlume-daemon/src/main.rs
git commit -s -m "fix: the auth and daemon test helpers set the telemetry switch first"
```

### Task 5: CI steps and documents for pull request 2, the repository gate, the pull request

**Files:**
- Modify: `.github/workflows/ci.yml` (after the step "ONNX runtime fetcher test (fixtures only, no network)", lines 232 to 233)
- Modify: `scripts/README.md`, `AGENTS.md`, `CHANGELOG.md`, `docs/security/THREAT_MODEL.md`, `docs/architecture/DEVELOPMENT.md`

- [ ] **Step 1: Add the two test steps to the `check` job**

```yaml
      - name: ONNX runtime gate test (compiled fixtures, no network)
        run: bash scripts/test-check-ort-runtime.sh

      - name: ONNX runtime build script test (stand-ins, no build)
        run: bash scripts/test-build-ort-runtime.sh
```

- [ ] **Step 2: Document the scripts and the switch**

- `scripts/README.md`: the rows say "the archive" and do not spell its file name, which the parity script's last rule would otherwise require to be checked against a digest. In the build table, rows for `build-ort-runtime.sh` (what it builds, from which commit, with which flag, and that its output is not bit-reproducible) and `build-ort-runtime-container.sh`; in the checks table, rows for `check-ort-runtime.sh` (the seven gates, every ELF, called by the build, by CI and by the lanes), `test-check-ort-runtime.sh` and `test-build-ort-runtime.sh`.
- `AGENTS.md`: one row in "When you touch": `scripts/check-ort-runtime.sh`, `scripts/build-ort-runtime*.sh` or `scripts/ort-runtime-symbols/` also run `bash scripts/test-check-ort-runtime.sh && bash scripts/test-build-ort-runtime.sh`.
- `CHANGELOG.md`: under `## [Unreleased]`, a `### Changed` section with one bullet: no irlume program enables telemetry in an ONNX Runtime, whichever runtime it loads; the loader commits the environment with telemetry disabled and `irlume` and `irlumed` set `ORT_DISABLE_TELEMETRY=1` before the library can initialize; the pinned `ort` binding enabled the events by default (ADR-0044 §1).
- `docs/security/THREAT_MODEL.md`, in the list that holds "No network calls in the auth loop" (line 20): one bullet saying that no irlume program enables telemetry in an ONNX Runtime, whichever runtime it loads: every program disables the provider's events in the environment it commits, `irlume`, `irlumed` and the tests of the three crates that load a model set the runtime's switch before it can initialize (ADR-0044 §1); the examples under `crates/irlume-auth/examples` do not set it, and none of them is shipped. This pull request still bundles Microsoft's official 1.28.1, and the bullet does not say otherwise.
- `docs/architecture/DEVELOPMENT.md`, at the end of "ONNX runtime (non-Nix)" (after line 118's code block): a paragraph naming `ORT_DISABLE_TELEMETRY` and saying what sets it and why.

- [ ] **Step 3: Run the checks these files need**

Run: `python3 scripts/check-agents-md.py && python3 -B scripts/ci/sync-docs.py --check && bash scripts/check-action-pins.sh && (zizmor .github/workflows || true) && (actionlint || true)`
Expected: the first three clean; note whether `zizmor` and `actionlint` are installed, and say so in the pull request if not.

- [ ] **Step 4: Run the repository gate**

Run, on this branch with `ORT_DYLIB_PATH` on Microsoft's 1.28.1: the eleven "Gate commands" of `AGENTS.md` (eleven when this was written), the feature-specific clippy, doc and test commands among them, and last `./scripts/run-tests-guarded.sh --min 2720 -- cargo test --workspace --locked`.
Expected: all pass. A test that fails because it configured an ONNX Runtime environment before irlume's loader is changed to go through the loader; no other failure is accepted.

- [ ] **Step 5: Commit, push, open the pull request**

```bash
git add .github/workflows/ci.yml scripts/README.md AGENTS.md CHANGELOG.md docs/security/THREAT_MODEL.md docs/architecture/DEVELOPMENT.md
git commit -s -m "docs(ort): describe the runtime gate, the build and the telemetry switch"
git push -u origin build/onnxruntime-132-tooling
```

Open the pull request from the template. Under Testing list the commands of Steps 3 and 4 with their results and the three gate outputs of Task 1, Step 6. The maintainer merges it.

### Task 6: The final archive, built from the merged commit

**Files:** none in the repository. Output in `/home/wisbfime/.local-tasks/irlume-ort-132-20261209/final/`.

- [ ] **Step 1: Build**

After pull request 2 merges: `git -C /home/wisbfime/archledger-gp/irlume fetch origin main`, a linked worktree at `origin/main` under `/home/wisbfime/.local-tasks/irlume-ort-132-20261209/final-src`, `bash scripts/fetch-models.sh` there, then `bash scripts/build-ort-runtime-container.sh /home/wisbfime/.local-tasks/irlume-ort-132-20261209/final 4` from that worktree: the rehearsal took 30 minutes with 4 threads, as the trial did with 8, and peaked at 10.33 GiB. The host must have 16 GiB free, the wrapper's cap for the container; check `free -g` first and wait for other work to finish.
Expected: exit 0; the last line is the sha256 of `out/onnxruntime-linux-x64-1.32.0.tgz`; about 30 minutes.

- [ ] **Step 2: Verify the result against the committed lists and the trial**

Run: `bash scripts/check-ort-runtime.sh /home/wisbfime/.local-tasks/irlume-ort-132-20261209/final/out/onnxruntime-linux-x64-1.32.0.tgz`
Expected: `7 checks ok` for the library and for the bridge. A failure at `imports-not-listed` or `exports-not-listed` means the rebuild differs from the trial: stop and bring the difference to the owner; the lists are not edited to make it pass.

Run, from that worktree, with `U` an empty directory holding the archive unpacked (`tar -xzf <the tgz> -C "$U"`): `ORT_DYLIB_PATH="$U/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so" cargo +1.88.0 test --locked -p irlume-vision --lib --no-run`, then the newest `target/debug/deps/irlume_vision-*` that is not a `.d` file with the same `ORT_DYLIB_PATH` and `--test-threads 1 the_recognizer_embedding_of_a_fixed_input_has_not_moved pad_vit_textured_fixture_frames_reproduce_recorded_scores`.
Expected: `2 passed`. The two tests print their numbers only through the throwaway print of Task 11, Step 4, which records them on this archive.

- [ ] **Step 3: Make the source snapshots from the checkout the build verified**

Nothing is downloaded for them. GitHub's generated archive of a commit is checked against nothing, and GitHub promises its bytes for no more than a year: they changed once without the commit changing (its changelog of 2023-01-30, and its update of 2023-02-21). An archive made from the checkout is the tree that was built, by construction.

Run: `git -C /home/wisbfime/.local-tasks/irlume-ort-132-20261209/final/src rev-parse HEAD`; `bash scripts/build-ort-runtime.sh --check-source /home/wisbfime/.local-tasks/irlume-ort-132-20261209/final/src`; `bash scripts/build-ort-runtime.sh --check-submodules /home/wisbfime/.local-tasks/irlume-ort-132-20261209/final/src`
Expected: `fab30a46491a40f5e4c968b80e8a59acbbb91b53`, then exit 0 twice.

Run, with `S` that checkout and `O` `final/out`: `git -C "$S" archive --format=tar.gz --prefix=onnxruntime-fab30a46491a40f5e4c968b80e8a59acbbb91b53/ -o "$O/onnxruntime-fab30a46491a40f5e4c968b80e8a59acbbb91b53.tar.gz" fab30a46491a40f5e4c968b80e8a59acbbb91b53`; the same in `$S/cmake/external/onnx` for `e1ac8e74b620bbdc7ba07f0440806bd93f651a28`, with the prefix `onnx-e1ac8e74b620bbdc7ba07f0440806bd93f651a28/`; and in `$S/cmake/external/libprotobuf-mutator` for `4373c81cd7d50a65f7fbd8dc3779c0c3b1dc9d72`, with the prefix `libprotobuf-mutator-4373c81cd7d50a65f7fbd8dc3779c0c3b1dc9d72/`.
Expected: three archives in `final/out/`, and for each `git get-tar-commit-id < <(gunzip -c <archive>)` prints the commit it was made from. The two submodules are part of what the build checked out and what `BUILD-INFO.txt` records: ONNX's source is compiled in, and a `git archive` of the commit holds neither.

- [ ] **Step 4: Record**

Write the commit built from, the sha256, the sizes, `BUILD-INFO.txt`, the gate output and the sha256 of the three snapshots into the evidence on the share (`/mnt/archledger-gp/artifacts/irlume/2026-12-09-onnxruntime-1.32.0-upgrade/final-build/`).
The work directory stays as it is until the inventory of licences (Task 11, Step 6) is taken from its build tree.

---

## Pull request 3: the pins, CI, the lanes and the notices

Branch `build/onnxruntime-132-pins` from `origin/main` after pull request 2 merges. It cannot pass CI before Task 12 publishes the release, so it is written and validated locally first and pushed in Task 12.

### Task 7: Move every pin

**Files:**
- Modify: `scripts/fetch-ort.sh` (lines 5 to 10 and 22 to 26), `.github/workflows/ci.yml` (240, 672), `asan.yml` (144), `coverage.yml` (130), `install-matrix.yml` (144), `flake.nix` (50, 56), `nix/module.nix` (113, 119), `packaging/fedora/irlume.spec` (2, 118), `packaging/debian/build-deb.sh` (8, 11, 35, 104), `scripts/build-ppa-source.sh` (24, 33, 37, 71)

**Interfaces:**
- Consumes: the archive's sha256 from Task 6 (`<digest>` below).

- [ ] **Step 1: Compute the Nix hash**

`sha256-$(echo "<digest>" | xxd -r -p | base64)`: the SRI form of the tarball's own sha256, which the parity script decodes and compares with the pin.

- [ ] **Step 2: Change the pins**

- `scripts/fetch-ort.sh`: `PINNED_VER=1.32.0`, `PINNED_SHA256=<digest>`; the header's example version; its sentence about the digest becomes: the archive is irlume's build (`scripts/build-ort-runtime.sh`), published on the dependency mirror.
- The five workflows: `ver=1.32.0`.
- `flake.nix` and `nix/module.nix`: `ortVersion = "1.32.0"`, the `hash` line; the comment above `ortVersion` no longer says "the exact upstream release".
- `packaging/fedora/irlume.spec`: `%global ort_ver 1.32.0`, the digest on line 118.
- `packaging/debian/build-deb.sh` and `scripts/build-ppa-source.sh`: `ORT_VER`, `ORT_SHA256`, and the condition that chooses the address in each (`if [ "$ORT_VER" = 1.28.1 ]`, line 104 of the first and line 71 of the second). With only the default moved, both scripts would fetch the pinned version from Microsoft's release, and the gate would refuse every Debian and PPA build of it. The pinned version comes from the mirror and any other from Microsoft's release, where the gate refuses it. The comment that gave `1.28.1` as the example of a misleading package name keeps that number, it describes the past.

- [ ] **Step 3: Verify against the local archive**

Run: `sed "s#https://github.com/archledger/irlume-ci-assets/releases/download/#file:///home/wisbfime/.local-tasks/irlume-ort-132-20261209/final/mirror/#" scripts/fetch-ort.sh > /tmp/opencode/fetch-ort-local.sh` after placing the archive at `final/mirror/onnxruntime-1.32.0-linux-x64/onnxruntime-linux-x64-1.32.0.tgz`; `bash /tmp/opencode/fetch-ort-local.sh 1.32.0`
Expected: `sha256 ok, unpacked`.

Run: `bash scripts/test-fetch-ort.sh`
Expected: `fetch-ort.sh test: OK` (it reads the version from the fetcher).

- [ ] **Step 4: Commit**

```bash
git add scripts/fetch-ort.sh .github/workflows flake.nix nix packaging/fedora/irlume.spec packaging/debian/build-deb.sh scripts/build-ppa-source.sh
git commit -s -m "build(ort): bundle ONNX Runtime 1.32.0 built without telemetry"
```

### Task 8: CI gates every fetch; parity covers them

**Files:**
- Modify: the five fetch sites; `scripts/check-packaging-parity.sh` (`ort_pin_of` at line 279, `ORT_PINNED_BY` at 305, `ORT_PIN_COUNT` at 322, `ort_sha_of` at 420, the exemption at 541)

- [ ] **Step 1: Write the failing check**

Run: `bash scripts/check-packaging-parity.sh 2>&1 | grep -c 'coverage.yml'`
Expected: `0`: the parity script does not know `coverage.yml` yet.

- [ ] **Step 2: Add the gate calls**

After each `bash scripts/fetch-ort.sh "$ver"`. The call takes the archive the fetcher downloaded and left in its working directory, not the directory it unpacked: CI then gates the file the packages bundle, as the design's 5.5 says, and the archive form is what checks the tarball's one top directory, its entries and its notices before anything reads the tree. The gate unpacks the archive itself and then checks the tree as the directory form does.

```bash
          bash scripts/check-ort-runtime.sh "$PWD/onnxruntime-linux-x64-${ver}.tgz"
```

and in `install-matrix.yml`, which fetches from `/tmp`:

```bash
              bash /src/scripts/check-ort-runtime.sh "/tmp/onnxruntime-linux-x64-${ver}.tgz"
```

The gate never meets Microsoft's archive in CI. These calls come with the pins: Task 7 has moved every fetch to irlume's archive, in the same pull request, before this task's commit. The gate refuses Microsoft's by design, with no `PROVENANCE` and with symbols off the lists.

- [ ] **Step 3: Extend the parity script**

- Add `.github/workflows/coverage.yml` to the workflow list of `ort_pin_of`, to `ORT_PINNED_BY`, to `ORT_PIN_COUNT` (1) and to the workflow list of `ort_sha_of`.
- `ort_pin_of()` for `packaging/debian/build-deb.sh` and `scripts/build-ppa-source.sh` prints the version of the condition that chooses the address beside the version of the default, and `ORT_PIN_COUNT` of each becomes 2. Today only the default is read, so a bump that moves the default and not the condition passes parity and fetches Microsoft's release for the pinned version.
- Add `scripts/check-ort-runtime.sh`, `scripts/test-check-ort-runtime.sh`, `scripts/build-ort-runtime.sh` and `scripts/build-ort-runtime-container.sh` to the exemption that lets `scripts/check-packaging-parity.sh` and `scripts/test-fetch-ort.sh` name the tarball without downloading it.
- A new block after the digest block: for each of the five workflows, the number of lines that are the whole gate call (`^[[:space:]]*bash[[:space:]]+([^[:space:]]*/)?scripts/check-ort-runtime\.sh[[:space:]]+"[^"]*onnxruntime-linux-x64-\$\{ver\}\.tgz"[[:space:]]*$`, under a `# shellcheck disable=SC2016` comment) equals the number of fetch calls; a `MISS` names the workflow and both counts. The rule for the lanes is added in Task 9, with the lane calls it requires.

- [ ] **Step 4: Verify**

Run: `bash scripts/check-packaging-parity.sh`
Expected: every line `ok` and exit 0. Then, as a negative check, comment out the gate call in `coverage.yml`, run again, expect a `MISS` naming it, and restore.

- [ ] **Step 5: Commit**

```bash
git add .github/workflows scripts/check-packaging-parity.sh
git commit -s -m "ci(ort): gate every fetched ONNX Runtime and cover coverage.yml in parity"
```

### Task 9: The lanes gate what they unpack and ship the notices

**Files:**
- Modify: `packaging/debian/build-deb.sh` (after line 114), `packaging/debian/nfpm.yaml` (after 108), `scripts/build-ppa-source.sh` (after line 82), `packaging/ppa/debian/rules` (lines 90 to 91), `packaging/ppa/debian/copyright` (lines 70 to 75), `packaging/fedora/irlume.spec` (comment 23 to 28, `%prep` after line 120, `%install` after 189, `%files` after 333), `flake.nix` and `nix/module.nix` (the `installPhase`)

- [ ] **Step 1: Gate after each unpack**

- `build-deb.sh`, after its `if [[ -n "$donor" ]]` block ends (line 126), where a runtime taken from a donor package and one downloaded are both staged: `bash "$REPO/scripts/check-ort-runtime.sh" "$STAGE/onnxruntime"`.
- `build-ppa-source.sh`, after the unpack into `$TREE/ort-prebuilt` and before the `include` directory is removed: `bash "$REPO/scripts/check-ort-runtime.sh" "$TREE/ort-prebuilt"`.
- `packaging/ppa/debian/rules`, before `cp -a ort-prebuilt/lib ...`: `bash scripts/check-ort-runtime.sh ort-prebuilt`.
- The spec, in `%prep` after `tar -xzf %{SOURCE1}`: `bash scripts/check-ort-runtime.sh onnxruntime-linux-x64-%{ort_ver}`.

What Fedora and Nix install is the library alone, as it is today with Microsoft's archive, which ships the bridge beside it too. Nothing in a package loads the bridge: the CPU provider is part of the library, and the bridge is for a provider built as a library of its own, which irlume does not load. Shown against the archive of the rehearsal: with the bridge removed from the tree, the smoke program and `irlume eval` create their session and run, and neither opens a file naming the bridge.

- [ ] **Step 2: Ship the notices beside the library**

- `nfpm.yaml`: three entries after the `lib/` one, `../../.deb-staging/onnxruntime/LICENSE`, `ThirdPartyNotices.txt` and `PROVENANCE` to `/opt/irlume/onnxruntime/<name>`.
- `debian/rules`: `install -m0644 ort-prebuilt/LICENSE ort-prebuilt/ThirdPartyNotices.txt ort-prebuilt/PROVENANCE debian/irlume/opt/irlume/onnxruntime/`.
- The spec: the three files into `%{buildroot}%{_datadir}/%{name}/onnxruntime/`; in `%files`, `%license` for `LICENSE` and `ThirdPartyNotices.txt` and a plain entry for `PROVENANCE`.
- Both Nix files: `mkdir -p $out/share/onnxruntime` and the three files copied there, before `runHook postInstall`.
- Both Nix files: the derivation gates the library it installs, after `autoPatchelfHook` may have rewritten it. That hook appends to `postFixupHooks`, which run after a derivation's own `postFixup`, so the gate goes in the phase after the fixup phase: `doInstallCheck = true;` and `installCheckPhase = '' mkdir -p gate/ort-runtime-symbols && cp <script> gate/ && cp <lists>/* gate/ort-runtime-symbols/ && bash gate/check-ort-runtime.sh $out/lib/libonnxruntime.so.${ortVersion} ''`, where `<lists>` and `<script>` are `${./scripts/ort-runtime-symbols}` and `${./scripts/check-ort-runtime.sh}` in `flake.nix`, and `${../scripts/ort-runtime-symbols}` and `${../scripts/check-ort-runtime.sh}` in `nix/module.nix`, which sits one directory down. The script and the lists are set beside each other first, since the gate reads the lists from beside itself and from nowhere else. The gate's file form is used, since the tree Nix installs holds the library alone. `nativeBuildInputs` gains `pkgs.binutils` and `pkgs.gawk`. The script and the lists become inputs of the derivation, so a change to either is a new build.
- The spec's comment at lines 23 to 28: the runtime is irlume's build from the unmodified upstream source with the telemetry provider left out, as `PROVENANCE` beside it says.

- [ ] **Step 3: Add the parity rule for the lanes**

In `scripts/check-packaging-parity.sh`, after the workflow gate rule: `packaging/debian/build-deb.sh`, `scripts/build-ppa-source.sh`, `packaging/ppa/debian/rules`, `packaging/fedora/irlume.spec`, `flake.nix` and `nix/module.nix` each name `scripts/check-ort-runtime.sh` at least once; a `MISS` names the file.

- [ ] **Step 4: Correct the PPA copyright**

`Files: ort-prebuilt/*`: `Copyright: the ONNX Runtime contributors and Microsoft Corporation`; `License: MIT and MPL-2.0`; the comment says it is ONNX Runtime 1.32.0 built by irlume from the unmodified upstream source with its telemetry provider left out, that Eigen (MPL-2.0) is compiled into it, that `PROVENANCE` beside the library names the commit, and the mirror's address.

- [ ] **Step 5: Verify**

Run: `bash scripts/check-packaging-parity.sh` (the lane rule of Step 3 passes now that the calls exist), `python3 scripts/test-package-service-hooks.py`, `python3 scripts/test-ppa-service-hooks.py`, `bash scripts/test-deb-container-build.sh`, `python3 -B packaging/debian/test-litert-backend-package.py`, `nix flake check --no-build --show-trace`, and `rpmspec -P packaging/fedora/irlume.spec` in a `fedora:44` container.
Expected: all pass. The Nix derivations' own gate first runs in Task 12, Step 6, when the archive is at its address; say so in the pull request.

- [ ] **Step 6: Commit**

```bash
git add packaging/debian packaging/ppa scripts/build-ppa-source.sh packaging/fedora/irlume.spec flake.nix nix scripts/check-packaging-parity.sh
git commit -s -m "packaging: gate the bundled ONNX Runtime in every lane and ship its notices"
```

### Task 10: The documents of pull request 3

**Files:**
- Modify: `docs/architecture/DEVELOPMENT.md` (66, 108 to 118, 298), `docs/security/REPRODUCIBILITY.md` (27, 208), `packaging/README.md` (63), `AGENTS.md` (64), `docs/architecture/RELEASING.md`, `CHANGELOG.md`, `crates/irlume-vision/src/lib.rs` (the comment at 3647)

- [ ] **Step 1: Update the text**

- `DEVELOPMENT.md` line 66: `onnxruntime **1.32.0**`; lines 108 to 118: "fetch irlume's build of it from the dependency mirror", the recipe with the new version and digest; line 298: the package ships `libonnxruntime.so.1.32.0`, irlume's build without the telemetry provider. The parity script requires the five exact strings it lists in `doc_needs`; keep each.
- `REPRODUCIBILITY.md` line 27: `| ONNX Runtime | 1.32.0, built by \`scripts/build-ort-runtime.sh\` from upstream commit `fab30a46491a`; archive sha256 (\`scripts/fetch-ort.sh\`) |`; line 208: `1.32.0`.
- `docs/security/THREAT_MODEL.md`: the bullet of pull request 2 opens with a new sentence: the bundled ONNX Runtime is irlume's build without Microsoft's telemetry provider, gated in the build, in CI and in every lane that bundles it (ADR-0044 §2).
- `packaging/README.md` line 63; `AGENTS.md` line 64; the comment at `lib.rs` line 3647 gains "and 1.32.0".
- `RELEASING.md`: a paragraph "Bundled ONNX Runtime" after the numbered list that ends at line 33, with the bump recipe: build, gate, sign, publish, move the pins, in that order, and a pointer to the design.
- `CHANGELOG.md`, under `### Changed`: the bundled ONNX Runtime is 1.32.0, built by irlume from the unmodified upstream source with Microsoft's telemetry provider left out, gated in the build, in CI and in every lane that bundles it (ADR-0044 §2).

- [ ] **Step 2: Verify**

Run: `python3 -B scripts/ci/sync-docs.py --check && python3 scripts/check-agents-md.py && bash scripts/check-packaging-parity.sh`
Expected: clean.

- [ ] **Step 3: Commit**

```bash
git add docs packaging/README.md AGENTS.md CHANGELOG.md crates/irlume-vision/src/lib.rs
git commit -s -m "docs(ort): describe the bundled ONNX Runtime 1.32.0"
```

### Task 11: Validation before anything is signed

On the branch of pull request 3, with `<ours>` the library unpacked from the final archive.

- [ ] **Step 1: The gates on three libraries**

Run: `bash scripts/check-ort-runtime.sh <ours>`; the same on Microsoft's 1.32.0 and 1.28.1 libraries.
Expected: all seven pass; the official 1.32.0 fails at `socket-import`, `imports-not-listed`, `telemetry-marker` and `telemetry-strings`; the official 1.28.1 fails at `imports-not-listed` only.

- [ ] **Step 2: The repository gate on the new library**

Run: the eleven "Gate commands" of `AGENTS.md` with `ORT_DYLIB_PATH=<ours>`, then `bash scripts/check-packaging-parity.sh`, `bash scripts/test-fetch-ort.sh`, `bash scripts/test-check-ort-runtime.sh`, `bash scripts/test-build-ort-runtime.sh`, `nix flake check --no-build --show-trace`, and the PPA source build with the archive placed first at `<build root>/onnxruntime-linux-x64-1.32.0.tgz`: `BUILDROOT=<build root> bash scripts/build-ppa-source.sh`.
Expected: all pass.

- [ ] **Step 3: Timing**

Run: `cargo +1.88.0 run --release --locked -p irlume-auth --example stage_bench` three times under 1.28.1 and three times under `<ours>`, on an otherwise idle machine.
Expected: the existing budget tests pass under `<ours>`; record both sets of medians in the pull request.

- [ ] **Step 4: Numbers over more than the pinned chip**

Build the vision crate's test binary with a throwaway print of each embedding's values (`cargo +1.88.0 test --locked -p irlume-vision --lib --no-run`; `git checkout -- crates/irlume-vision/src/lib.rs` and rebuild afterwards): the two recorded tests, plus the embeddings of the chips `chip(0)` to `chip(19)`, each run by the newest `target/debug/deps/irlume_vision-*` binary with `ORT_DYLIB_PATH` set to 1.28.1, to Microsoft's 1.32.0 and to `<ours>` in turn.
Expected: the recorded tests pass; record the largest absolute element difference between `<ours>` and each official binary over the 20 chips.

- [ ] **Step 5: The network trace**

Build `cargo +1.88.0 build --release --locked --bin irlume`. Use a non-face image and the two shipped models: `IRLUME_DEV=1 irlume eval --image <image> --det models/face_detection_yunet_2023mar.onnx --model models/glintr100.onnx`. `eval` is a developer tool and refuses without `IRLUME_DEV`; a refused run loads no model and proves nothing, so each trace is checked for the run having loaded the models. Each run inside `unshare -rn`, with `HOME` a fresh empty directory, `ORT_DYLIB_PATH` set to the library the row names (unset, both runs through irlume could load the same packaged runtime, and an empty trace would look the same), and `GITHUB_ACTIONS`, `TF_BUILD` and `ORT_RUNNING_UNIT_TESTS` unset, under `strace -f -e trace=network -o <log>`. That the named library is the one loaded is checked once per library by a run under `strace -e trace=openat`, whose log shows that library's path opened:

| Run | Library and program | Expected |
|---|---|---|
| positive control | Microsoft's 1.32.0, loaded by a throwaway copy of `scripts/ort-runtime-smoke.c` without the lines that set the switch, compiled against that library's headers (no irlume) | `deviceid` and `onnxruntime.db` appear under the throwaway home; a connect attempt is not required, since the program exits before the provider's first one |
| Microsoft's 1.32.0 through irlume | the same library, `irlume eval` | no such call; nothing written under `HOME` |
| ours | `<ours>`, `irlume eval` | no such call; nothing written under `HOME` |

If the positive control writes neither file under its home, the trace proves nothing: check the environment before drawing any conclusion. The control makes no network call in its short run, since the program exits before the provider's first attempt. To show that the trace can see an attempt, a throwaway copy of the smoke program that sleeps 40 seconds before it releases the environment is run the same way: it tries to connect, to the local resolver and to the name server, and in the empty namespace every attempt fails. The copy is not committed.

Measured once this way, on 2026-12-09, against the archive of the rehearsal (the branch of #1513 at `a5db6b52`): the two files under the control's home, 30 attempts to connect in the held control, and through irlume, for Microsoft's 1.32.0 and for ours alike, nothing under the home and no network call. The repository gate and the numbers of this task were run against the same archive then as well, and are recorded in the handoff.

- [ ] **Step 6: The inventory of licences**

Taken from the final build's work directory before it is removed (Task 6, Step 4). Five records: the ninja files of the build hold the link command of `libonnxruntime.so`, whose `LINK_LIBRARIES` name every library the link was given; `ninja -t deps` in the build directory names, for every object, each header it was compiled with, and a header under `vcpkg_installed/x64-linux/include/` names a component that is compiled in without a library of its own (Eigen is one, and no link line names it); `out/vcpkg-status` names every port vcpkg installed with its version; for an installed port, `vcpkg_installed/x64-linux/share/<port>/copyright` holds the licence text vcpkg installed with it, where the port provides one; and `ThirdPartyNotices.txt` names its components, each after a rule of underscores.

Write `LICENCES.txt`: one line for every port that a library of the link or a compiled header belongs to, with its version, its licence, and the component of `ThirdPartyNotices.txt` that names it; then the ports vcpkg installed that neither names, each with the reason it is there (tests, Python bindings, a provider not built, vcpkg's own). Those are not compiled in and need no notice.

Expected, from the reading of 2026-12-09 on the inputs of the trial and the rehearsal: twelve components are compiled in, Abseil, ONNX, Protocol Buffers, re2, FlatBuffers, nlohmann json, date, Eigen, Boost's mp11, SafeInt, the Guidelines Support Library and cpuinfo; each is named in the notices; Eigen alone is under MPL 2.0, whose source the release publishes. A compiled-in component the notices do not name, or one under a licence that asks for more than notices, stops the release: it goes to the owner before Task 12, and nothing is signed.

- [ ] **Step 7: Record**

Write all outputs to `/mnt/archledger-gp/artifacts/irlume/2026-12-09-onnxruntime-1.32.0-upgrade/validation/`, and `LICENCES.txt` also to `final/out/`, for the release directory of Task 12.

### Task 12: Sign, draft, verify, publish, then the lanes and the pull request

Performed by the agent the owner answered, never by a subagent. Each of the three first steps waits for the owner's explicit approval of that step, in the conversation, after it was named with its files.

- [ ] **Step 1: Assemble the release directory**

From `final/out/`: the archive, `BUILD-INFO.txt`, the Eigen archive, vcpkg's `status` file, `LICENCES.txt` (the inventory of Task 11, Step 6), `SOURCE-ACCESS.md` (the text of the 1.28.1 release's file, rewritten for irlume's build: the unmodified commit, the flag, where each companion file came from, that it is not Microsoft's binary), the three source snapshots of Task 6, Step 3, `LICENSE`, `ThirdPartyNotices.txt`; then `sha256sum` of all of them, names sorted, as `SHA256SUMS`. Also the release notes: what it is, that it is not an Irlume application release, and how to verify.

- [ ] **Step 2: Approval 1, then sign**

Name the files and the key (`C10B8492BD7F30C6`) to the owner and wait. Then `gpg --armor --detach-sign --local-user C10B8492BD7F30C6 SHA256SUMS` in the release directory and `gpg --verify SHA256SUMS.asc SHA256SUMS`.

- [ ] **Step 3: Approval 2, then the draft**

Name the repository, the release name, the target commit of the mirror repository (`4fe6523ee69aef37ee5c844a5fd67f05baa6f337` unless its `main` moved) and every asset with its digest to the owner and wait. Then `gh release create onnxruntime-1.32.0-linux-x64 --repo archledger/irlume-ci-assets --draft --target <commit> --title "ONNX Runtime 1.32.0 (Linux x64), built by Irlume without telemetry" --notes-file <notes>` with every asset. Record whether `git ls-remote https://github.com/archledger/irlume-ci-assets refs/tags/onnxruntime-1.32.0-linux-x64` shows the tag now or only after publication.

- [ ] **Step 4: Verify the draft**

`gh release download onnxruntime-1.32.0-linux-x64 --repo archledger/irlume-ci-assets --dir <fresh directory>`; `sha256sum --check --strict SHA256SUMS`; `gpg --verify SHA256SUMS.asc SHA256SUMS`; `bash scripts/check-ort-runtime.sh <directory>/onnxruntime-linux-x64-1.32.0.tgz`.
Expected: all pass. A mismatch is brought to the owner before anything is published.

- [ ] **Step 5: Approval 3, then publish**

Name the draft to the owner and wait. Then `gh release edit onnxruntime-1.32.0-linux-x64 --repo archledger/irlume-ci-assets --draft=false`, and confirm that `bash scripts/fetch-ort.sh 1.32.0` succeeds from a fresh directory.

- [ ] **Step 6: The lanes against the published release**

Run: `bash packaging/debian/build-deb-container.sh`, `nix build --no-link --print-out-paths .#default.cargoDeps .#onnxruntime-bin`, `nix build .#default --no-link --print-out-paths --show-trace`.
Expected: all succeed; the `.deb` contains `/opt/irlume/onnxruntime/LICENSE`, `ThirdPartyNotices.txt` and `PROVENANCE`.

- [ ] **Step 7: Push, then the camera identify**

`git push -u origin build/onnxruntime-132-pins` and open the pull request with the evidence of Tasks 6 and 11. CI fetches from the mirror and runs the gates. The maintainer runs or allows the camera identify against templates enrolled under 1.28.1 and merges.

## Self-review notes

Spec coverage: 5.1 to 5.3 (Tasks 2 and 6), 5.4 (Tasks 1 and 11), 5.5 (Tasks 8 and 9), 5.6 (Task 12), 5.7 (Task 7), 5.8 (Tasks 3 and 4), 5.9 (Tasks 5 and 10), 5.10 (Tasks 6 and 11), 5.11 (the order of the tasks). The design's 5.9 line about `REPRODUCIBILITY.md` lines 27 and 208 and the comment at `lib.rs` 3647 is Task 10.

## Correction after the final review of pull request 2 (2026-12-09)

The review replayed the build script's steps 4 to 9 against the trial's
build tree and found two lines the script could not finish with, both taken
from this plan and from the design: the notices file's name (the tree's file
is `ThirdPartyNotices.txt`) and the gate's argument (the archive's top
directory, not its parent). Both are fixed in the scripts and corrected
above. The gate also lists every ELF file below `lib/` and refuses what it
cannot read, as the design's "every ELF file" and "exactly" already said, and
the build script checks that the source is unmodified and that the
submodules are at their commits. Task 11's positive control rests on the
provider's files under the throwaway home: the smoke program exits before
the provider's first connect attempt.

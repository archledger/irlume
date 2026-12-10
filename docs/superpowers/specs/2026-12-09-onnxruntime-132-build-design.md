# Bundled ONNX Runtime 1.32.0 without telemetry: design

Date: 2026-12-09. Status: approved by the owner on 2026-12-09.

Evidence: the facts below come from the upstream source at tag `v1.32.0`
(commit `fab30a46491a40f5e4c968b80e8a59acbbb91b53`), from Microsoft's two
official Linux x64 archives (1.28.1 and 1.32.0), from this repository at
`f590124c`, from the source of the pinned `ort` crate, and from one trial
build. The document was corrected by a builder's check and by a review before
this version. The recon, the consultation, the review and the trial's log are
private evidence kept in the project's shared ledger and are not distributed
with the repository. This document carries the fact each decision depends on
and names its primary source, so anyone can re-derive it. Inferences and open
measurements are listed in section 9.

## 1. Intent

Every irlume package but Arch bundles an ONNX Runtime, and every CI job loads
one. Today that is Microsoft's official 1.28.1 binary, mirrored byte for byte.
The owner wants 1.32.0, and never again a build that fails because Microsoft's
repository is unavailable.

Microsoft's official Linux binaries have carried the 1DS telemetry provider
since 1.29. In 1.32.0 it is on by default: the archive's own `Privacy.md`
says "Telemetry is turned ON by default in the official builds", and
`onnxruntime/core/platform/telemetry_1ds.cc` names the collector
`https://mobile.events.data.microsoft.com/OneCollector/1.0`, an in-repo default
token, a persistent device id and a local cache. irlume was in no position to
notice: its pinned Rust binding enables the provider's events by default and
irlume never turns them off (section 3). That conflicts with
`docs/security/THREAT_MODEL.md` ("No network calls in the auth loop") and with
`docs/architecture/ROADMAP.md` ("No cloud components, telemetry, or account
systems"). The daemon's unit blocks network, but `irlume` run from a terminal
is not confined, and nothing in it stops the uploader.

So the runtime irlume bundles becomes irlume's own build of the 1.32.0 source
with the provider left out, published on the project's mirror, proven clean by
checks on the artifact itself, and irlume stops asking any runtime for
telemetry.

## 2. Goals, non-goals, anti-goals

Goals:

- G1 The library irlume publishes, bundles and loads in CI contains no
  telemetry provider: no transport, endpoint, token, device id or uploader.
  Gates on the built file prove it, in the build and again in CI; the recipe
  is not trusted on its own.
- G2 No irlume program enables telemetry in whichever runtime it loads: ours,
  Arch's distribution build, or a `ORT_DYLIB_PATH` of the user's choice. Three
  layers give that (5.8). It is proven for Microsoft's 1.32.0 and for ours.
- G3 Nothing that irlume's packages and CI consume depends on Microsoft's
  repository being available: each fetches the runtime from the mirror
  `archledger/irlume-ci-assets`, which is permanent. A rebuild of the runtime
  is the one exception: it clones the upstream repository at its tag and
  commit (5.1), and the mirror keeps a snapshot of that source (5.6).
- G4 irlume's behavior stays the same: API level 24 is served, the archive
  keeps upstream's layout and name, which the build checks path by path (5.1)
  and the pinned digest preserves, so every lane moves only a version and a
  digest; the recorded scores and embeddings stay within their tolerances,
  and the existing timing budgets hold.
- G5 Anyone can see what was built from which source with which recipe and
  toolchain, re-run the gates, and find the notices and the source of the
  parts whose licences require it: on the mirror release and inside every
  package. The inventory of 5.10 (8) is what shows that nothing compiled in
  is missing from either.
- G6 Every path by which a runtime reaches a package is gated, including the
  version override the packaging scripts keep.

Non-goals:

- A bit-reproducible build. As for the TFLite runtime, the recipe plus the
  published digest is the trust chain.
- Arch packages. They use the distribution's `onnxruntime`; G2 covers them.
- An offline rebuild. A rebuild needs the network once (the source at the
  pinned commit, vcpkg's ports and tools, Ubuntu's archive, PyPI, Kitware's
  release, the container registry). It never needs an upstream release asset
  of ONNX Runtime.
- Moving the `ort` crate (`=2.0.0-rc.13`, `api-24`), other architectures, or
  the GPU and NPU providers (ADR-0038, ADR-0039).

Anti-goals (a failure even if it works):

- Microsoft's binary with only a run-time switch.
- A patch to the upstream source.
- A gate that passes on Microsoft's 1.32.0, or one that asserts zero
  "telemetry" strings: a clean build keeps the no-op stub's strings.
- A trace of the official binary that runs on the maintainer's desktop with
  its real home directory, or inside CI.
- Presenting the result as Microsoft's binary, on the mirror or in a package.

## 3. Constraints

- **Source and ABI.** Tag `v1.32.0` is commit `fab30a46…`. `ORT_API_VERSION` is
  32 and `OrtApis::GetApi` serves levels 1 to 32
  (`onnxruntime/core/session/onnxruntime_c_api.cc`, lines 5048 to 5049), so
  API 24, which the pinned `ort` crate requests, is still served.
- **Microsoft's recipe.** `tools/ci_build/github/azure-pipelines/templates/c-api-linux-cpu.yml`
  builds `build.py --enable_lto --config Release --parallel --use_vcpkg
  --use_binskim_compliant_compile_flags --build_shared_lib`, plus Java, Node
  and an internal asset cache, in a CentOS 8 image. It passes no telemetry
  flag, and in the build driver telemetry defaults to on for native builds
  (`tools/ci_build/build_args.py`, lines 881 to 888).
- **What the flag does.** `--no_telemetry` becomes `-Donnxruntime_USE_TELEMETRY=OFF`
  (`build.py`, line 494). With it off, `cmake/onnxruntime_common.cmake`
  compiles neither the 1DS sources (lines 68 to 71 and 98 to 106) nor the
  `USE_1DS_TELEMETRY` definition (lines 197 to 208) nor the link of `mat`
  (line 296); `cmake/external/onnxruntime_external_deps.cmake` does not fetch
  the SDK (lines 11 to 14 and the block at line 1090); `build.py` lines 275 to
  276 add no vcpkg `telemetry` feature, the only place curl and mbedTLS enter
  (`cmake/vcpkg.json`, lines 106 to 118). The environment then uses the no-op
  class (`onnxruntime/core/platform/posix/env.cc`, lines 804 to 808), whose
  every method is empty and whose `IsEnabled()` returns false.
- **What a clean build keeps.** The no-op class and five strings that contain
  "telemetry": the two C API entry point names, the stub's type name and its
  two flush messages. The calls into it stay, and so do the C API entries
  `EnableTelemetryEvents` and `DisableTelemetryEvents`, for ABI. Microsoft's
  1.28.1 has four strings of its own.
- **Reference points.** Microsoft's official 1.32.0 imports the 22
  socket-related symbols listed in 5.4, and carries the collector address (3
  strings), 120 strings naming mbedTLS and 23 naming sqlite_master. Microsoft's
  official 1.28.1 imports none of those and has none of those strings. Both
  need eight libraries and export two entry points.
- **Toolchain.** `cmake/CMakeLists.txt` line 6 needs CMake 3.28 or newer and
  line 364 GCC 11.1 or newer. Microsoft pins CMake 3.31.8
  (`tools/ci_build/build_tool_info.json`), which PyPI does not carry; Kitware's
  release does, and its tarball's SHA-512 equals the `linux.x64` value in that
  file. Microsoft pins vcpkg `2026.07.29` in the same file, and the registry
  baseline `84297877a7c1a155661ea562462f1b72fab080d1` in
  `cmake/vcpkg-configuration.json`. vcpkg fetches its own tools regardless:
  in the trial CMake 4.4.0, ninja 1.13.2 and patchelf. So the source, its
  submodules, vcpkg's ports and the Python versions the recipe pins are fixed
  by the one commit; the recipe itself pins the container image by digest and
  CMake by version and hash; and three things are neither fixed nor verified
  before the build runs: Ubuntu's packages, `pip`, and the three Python
  packages the recipe names without a version. The build records the tools
  it used (5.1), and that is the accepted limit of its provenance, decided by
  the maintainer on 2026-12-09: those run inside the build container, which
  holds no credential, and what they could change is the archive, which is
  then gated, digested and signed, and fetched by that digest by everything
  that loads it. A rebuild is a deliberate act and gives a digest of its own.
- **Root is refused.** `build.py` stops when it runs as root unless it is told
  to allow that. Microsoft's image builds as an ordinary user; so does this
  recipe, with no override.
- **Floors.** The universal `.deb` advertises Ubuntu 22.04 and Debian 12
  (glibc 2.35 to 2.36, GLIBCXX 3.4.30). `scripts/build-tflite-runtime.sh`
  already guards `GLIBC_MAX="2.35"` and `GLIBCXX_MAX="3.4.30"`.
- **The binding turns telemetry on.** In `ort-2.0.0-rc.13/src/environment.rs`
  the environment builder's `telemetry` field defaults to `true` (line 482);
  `with_telemetry` (line 518) is the only way to change it; and at commit the
  builder calls `EnableTelemetryEvents` unless it was set to false (lines 633
  to 634). irlume never sets it: `load_ort` (`crates/irlume-vision/src/lib.rs`,
  line 673) drops the builder it gets, so the crate's default environment is
  created at the first session (line 848) with telemetry enabled. In the
  binding's own words the events cover the model producer name and version,
  the graph name and custom metadata, the execution provider names, error
  messages and run counts.
- **The switch, once seen, holds.** In `telemetry_1ds.cc` (lines 398 to 409)
  the provider stays off for the process once `ORT_DISABLE_TELEMETRY` was set
  at initialization, and `EnableTelemetryEvents` (line 565) cannot undo it.
  That is verified for 1.32.0 only. The same lines turn the provider off when
  `IsRunningInCI()` or `IsRunningUnitTests()` is true (`telemetry_environment.h`,
  lines 28 to 29 and 258 to 272: `TF_BUILD`, `GITHUB_ACTIONS`,
  `ORT_RUNNING_UNIT_TESTS`), so a trace taken in CI shows nothing for the
  wrong reason.
- **Arch.** Arch builds from source, and CMake's default for the option is
  off (`cmake/CMakeLists.txt`, line 181).
- **The loader does not write the process environment.**
  `ensure_ort_resolvable()` documents why (`crates/irlume-vision/src/lib.rs`):
  mutating it there is unsound once any other thread exists.
  `ORT_DISABLE_TELEMETRY` must be set before ONNX Runtime initializes and
  before any thread starts.
- **Repository rules.** Signing a file, creating a tag and creating or
  publishing a release need the maintainer's explicit approval for each named
  step (`AGENTS.md`, "Agents must not"). A change that makes a line of an
  `AGENTS.md` wrong fixes it in the same pull request. An environment variable
  the code reads or writes is described by a current guide.

## 4. Approaches considered

- **1 Build the unmodified source with `--no_telemetry`.** Chosen by the owner
  on 2026-12-09 after a consultation. The provider, its SDK, curl, mbedTLS and
  SQLite are neither compiled nor linked; the source stays upstream's at a
  named commit.
- **2 Microsoft's binary with `ORT_DISABLE_TELEMETRY=1`.** Rejected by the
  owner: the uploader stays in the file and the guarantee rests on a switch
  inside it.
- **3 Patch the source to delete the provider.** Rejected: it would remove
  nothing that ships beyond no-op stubs and a few log strings, touch about 15
  telemetry files, the session, environment and C API sources, about 10 build
  files, the vcpkg manifest and port, the build driver and about 16 test files,
  be rebased at every upgrade, and end "upstream source at commit X".
- **How irlume itself keeps telemetry off.** The entry-point switch alone
  was the first design. The review showed two gaps: the binding enables the
  events by default and irlume never disabled them, and about 19 examples,
  benches and tests load the runtime without passing through a program's
  `main`. Committing environment options with telemetry disabled in the one
  loader closes both, so the design has both (5.8).
- **Where the gate lives.** One script, `scripts/check-ort-runtime.sh`, used
  by the build, by CI, by the lanes that bundle the runtime, and by its own
  test. Copies in each place would drift. Its lists are read from beside it
  and from nowhere else: no variable of the environment replaces them, since
  a lane could inherit one and gate its runtime against lists nobody
  committed.
- **Denylist or allowlist for imports.** A list of network functions to
  refuse can never be complete. Every undefined symbol of the shipped
  libraries being on a committed list makes any new import at the next bump a
  finding. The allowlist is chosen.
- **How the gate's negative case is tested.** A test compiles tiny fixture
  libraries, one clean and one per violated gate. Downloading Microsoft's
  1.32.0 in CI was rejected: it would make CI depend on upstream and on a
  telemetry-bearing download. The run against Microsoft's two binaries is
  recorded once as evidence.
- **Build container.** `ubuntu:22.04` by digest, as the TFLite runtime does by
  tag. `ubuntu:24.04` would raise the glibc floor above Debian 12; Microsoft's
  image is not public.
- **CMake.** Kitware's release tarball at Microsoft's pinned version, checked
  by digest. The distribution's is 3.22; pip lacks the version.
- **Delivery.** Three pull requests: the design, the plan and the ADR; then the
  gate, the build scripts and the code that keeps telemetry off, which changes
  no pin, so CI still runs on 1.28.1; then the pins, CI, the lanes and the
  notices, which cannot pass CI before the mirror release exists, because every
  job fetches from the mirror. The first form of this design put the whole
  change into one pull request and built the artifact with a script nobody had
  reviewed. Split lets the script be merged, and so reviewed, before it builds
  what is published. The design and plan first, as for the LiteRT design
  (#1463).

## 5. The design

### 5.1 The build: `scripts/build-ort-runtime.sh`

Runs inside the container (5.2), on x86_64 only, and does, failing at the first
broken check:

1. Clone `https://github.com/microsoft/onnxruntime.git` at tag `v1.32.0` and
   refuse a `HEAD` other than `fab30a46491a40f5e4c968b80e8a59acbbb91b53`. A tag
   name alone proves nothing (#297 review). Every run clones afresh: a
   checkout left behind by an earlier run is removed, because `PROVENANCE`
   calls the source unmodified and a build leaves files in its tree. The
   new clone is checked all the same: no changed file, and no file the
   commit does not hold.
2. Check out the submodules the build reads, at the commits the superproject
   records: `cmake/external/onnx` and `cmake/external/libprotobuf-mutator`.
   `cmake/external/emsdk` is read by the WebAssembly build only. Their
   status is checked after that: each must be at the commit the source names.
   Whether a submodule's files are what that commit holds is left to the
   fresh clone, which is all the build uses.
3. Run `python3 tools/ci_build/build.py --build_dir <work>/build --config
   Release --parallel <threads> --skip_submodule_sync --use_vcpkg
   --use_binskim_compliant_compile_flags --build_shared_lib --enable_lto
   --no_telemetry --skip_tests --target onnxruntime --target
   onnxruntime_providers_shared` on a fresh, empty build directory, with a
   thread count the container wrapper passes (5.2). Only the library and the
   small providers bridge are built: with the default target, Microsoft's
   test programs were still linking 24 minutes after the library was done.
   Java, Node and the internal asset cache are left out. `build.py` clones
   vcpkg itself at the version the source pins.
4. Check the build tree: `CMakeCache.txt` holds
   `onnxruntime_USE_TELEMETRY:BOOL=OFF`; no generated build file under
   `CMakeFiles` mentions `USE_1DS_TELEMETRY`, `ORT_USE_TELEMETRY` or
   `ORT_TELEMETRY_USES_STATIC_CURL`; no object file of a 1DS source exists;
   no file under the project's build directory or vcpkg's installed tree is
   named like the SDK, curl, mbedTLS or SQLite. vcpkg's own port catalogue
   names all of those, so the search stops at those two trees. The search
   of the generated build files uses extended expressions: without them
   the pipes of its pattern are literal and nothing matches.
5. Take from the build tree and the source tree the files the install would
   write, into a staging directory, and assemble
   `onnxruntime-linux-x64-1.32.0/` with upstream's layout: 33 paths, the 34
   of Microsoft's official archive with `README.md` and `Privacy.md` left out
   and `PROVENANCE` added. `lib/` holds the library with its two links, the
   providers bridge, the four CMake package files and the pkg-config file;
   `include/` holds the 19 headers upstream ships, two of them under
   `core/providers/`; `LICENSE`, `ThirdPartyNotices.txt`, `VERSION_NUMBER`
   and `GIT_COMMIT_ID` complete it.
   `cmake --install` is not run: its script also installs a test runner that
   this build does not make, and stops there. The script refuses a staging
   tree whose paths differ from that list. `PROVENANCE` says this is irlume's
   build, not Microsoft's binary: the upstream commit, the unmodified source,
   the flag that left the provider out, and where the source snapshot is.
   Upstream's `Privacy.md` is left out on purpose: it describes telemetry that
   this library does not contain. Its `README.md` is left out for the same
   reason.
6. Check the staged tree with the gates (5.4), every ELF file in it, and
   the floors (5.3).
7. Pack it deterministically (sorted names, fixed owner and times) as
   `onnxruntime-linux-x64-1.32.0.tgz` and print its sha256. Beside it write
   `BUILD-INFO.txt`: the date, the commit, the submodules, every flag, the
   thread count, the vcpkg version and baseline, every tool vcpkg fetched for
   itself, the image digest, the CMake digest, the compiler, linker, CMake and
   Python versions, every Python package installed and its version, the
   duration and the peak memory.
8. Smoke-test the packed archive, not the build tree: unpack it into a clean
   directory, run the gates on what was unpacked, and compile
   `scripts/ort-runtime-smoke.c` against its headers, without linking the
   runtime.
   The program is committed so that the build and the trace of 5.10 run the
   same code: it sets the telemetry switch first, as every program does, then
   loads the library by its path with `dlopen`, as irlume loads it, asks for
   API level 24, creates an environment and a session from a shipped model
   (taking a dynamic first batch dimension as 1, as `glintr100.onnx` has, and
   refusing any other dynamic dimension), and runs it once; a library that
   gives no API table, lacks `GetApi` or `GetVersionString`, or returns a
   null version string makes it refuse.
   Linked into the program, the runtime would be mapped
   before `main` runs, and when it first read the switch would be its own
   affair: 1.32.0 reads it when its first environment is created, and the
   program does not depend on that. (The positive control of 5.10 is a
   throwaway copy without the lines that set the switch.) The packaging
   lanes download the archive from the release's address and cannot run
   before the release exists; this stands in for them.
9. Copy out of vcpkg's download cache the Eigen archive and vcpkg's installed
   status file, for the release (5.6).

The script is pinned by constants at its top, the way
`scripts/build-tflite-runtime.sh` does it, and states that the output is not
claimed bit-reproducible.

### 5.2 The container: `scripts/build-ort-runtime-container.sh`

`podman run --platform linux/amd64` of `docker.io/library/ubuntu@sha256:b682e31336cc8e0a73ed91ab32b7a95e32591c5ff09994490a20accf9b3600f9`
(`ubuntu:22.04` of 2026-11-17), mounting the repository's `scripts/` directory
read-only (the build script finds the gate and its symbol lists beside it),
the model weights read-only, and a work directory. The wrapper downloads
nothing: the weights are the repository's `models/` directory, which
`scripts/fetch-models.sh` has filled and which the wrapper checks against its
`SHA256SUMS` before it starts; `MODELS` names another directory, which the
wrapper resolves to its absolute path (podman takes a relative one for a
named volume and mounts it empty). It installs git, make, g++, python3 with pip, binutils, ninja,
pkg-config, curl, unzip, zip, tar, xz and time; the Python packages `build.py`
imports at Microsoft's pins (`numpy` 2.2.6, `sympy` 1.14, `protobuf` 6.33.6,
`onnx` 1.23.2, and `flatbuffers`, `packaging`, `psutil`); and CMake 3.31.8 from `https://github.com/kitware/cmake/releases/download/v3.31.8/cmake-3.31.8-linux-x86_64.tar.gz`,
sha256 `630615d8e98ac33eba7fbe472626dff5c899c85af3c024585ae109166a6909d0`.
In that image the compiler is g++ 11.4.0 with binutils 2.38, ninja is 1.10.1
and Python is 3.10.12. After installing, the script creates an ordinary user
and runs the build as that user. The wrapper takes the thread count as its
argument (default 8), limits the container to as many CPUs and hands the
count to the build script as `THREADS`, which passes it to `build.py`, so the
recipe gives the same parallelism on every host.
With 8 threads the trial peaked at 12.3 GiB under a 12 GiB cap, which it
touched repeatedly, so the wrapper gives the container 16 GiB. The script's
floor guards refuse an output that exceeds Debian 12 and Ubuntu 22.04
wherever it was built.

### 5.3 The floors

As in `scripts/build-tflite-runtime.sh`: no `GLIBC_` symbol version above
2.35 and no `GLIBCXX_` above 3.4.30 in the undefined symbols of every ELF
library the archive ships, the bridge beside the library. A library that
cannot be read is refused instead of being read as within the floors; one
that names no versioned symbol of a kind is within them, as the bridge
names no versioned libstdc++ symbol.

### 5.4 The gates: `scripts/check-ort-runtime.sh <archive or library>`

Each is a hard failure naming itself, and each is applied to every ELF file
in the archive, wherever it is: the library and the providers bridge. The
path given to the gate may not itself be a link (trailing slashes are
stripped before `-L`, so a directory link is refused whether or not it ends
with `/`). The gate lists every regular file of the tree, at any depth, and
refuses a file or a directory it cannot read, and a link in the tree must
lead to a file in it. The lanes unpack the whole archive, and with Microsoft's library put
where a header was, a gate that looked only below `lib/` passed the tree.
And `lib/libonnxruntime.so`, the name every consumer loads, has to lead to
the file that exports `OrtGetApiBase` (`runtime`): each file is checked
against the lists its own soname names, so an ELF of another kind under that
name would pass every other check and ship no runtime. Paths are listed
between NUL bytes, so a name that holds a newline cannot read as two other
paths and take an ELF out of the listing; and what the gate unpacks it
removes, refusal or not. The
PPA lane ships the whole `lib/` directory, so gating the library alone would
leave a file unchecked.

What the gate does not compare is the set of paths with upstream's. It proves
what a tree contains, and not that it contains nothing else: a tree with more
files passes if every file is readable, no ELF escapes its lists, and the
runtime is where its name leads. The layout is fixed one step earlier. The
build stages an explicit list of paths and refuses when the staged paths are
not exactly the 33 (5.1), and every fetch, in CI and in a lane, is compared
with the pinned digest of that archive: what a lane unpacks is what the build
made, or nothing the gate passes. A tree taken from a donor package is an
installed tree, `lib/` and the three notices, and the gate takes it as a
directory and checks what it contains.

1. No import of 22 named functions: accept4, bind, connect, freeaddrinfo,
   freeifaddrs, getaddrinfo, gethostname, getifaddrs, getpeername, getsockname,
   getsockopt, if_nametoindex, inet_pton, listen, poll, recv, recvfrom, select,
   send, sendto, setsockopt, socket. They are every socket-related symbol in
   the difference between Microsoft's two libraries: 1.28.1 has none, 1.32.0
   has all. The list is a floor that never changes, not a complete list of
   socket functions (`sendmsg`, `recvmsg`, `socketpair` and the name-resolution
   functions are not in it). Gate 2 is what holds every import, and putting
   one of those on a symbol list is a decision for the owner in the pull
   request of that bump, as the `README` beside the lists says.
2. Every undefined dynamic symbol is on the committed list for that file
   (`scripts/ort-runtime-symbols/`, one list per ELF library, named by its
   soname, and a `README` that says what may not be added): this build's, 416
   names for the library and 4 for the bridge. A library without a list
   fails, and so does a list that cannot be read; a soname that names a path
   has no list. Any import that appears at a bump is a
   finding to review, not a detail.
3. None of these strings: `events.data.microsoft.com`, `OneCollector`,
   `ORT_DISABLE_TELEMETRY`, `OneDsTelemetry`, `sqlite_master`, `mbedtls`,
   `CLIENT libcurl`, `SSL_CERT_FILE`, `Microsoft::Applications::Events`.
4. At most 8 lines containing "telemetry", counted without regard to case (a
   clean build has 5).
5. Every library ours needs is one of upstream's eight (libdl, librt,
   libpthread, libstdc++, libm, libgcc_s, libc and the loader). Ours needs
   five: libdl, librt and libpthread are part of libc since glibc 2.34, and
   the linker leaves out a library nothing needs.
6. The defined dynamic symbols are exactly the committed list for that file
   (`scripts/ort-runtime-symbols/<name>.exports`), besides the version node:
   `OrtGetApiBase` and `OrtSessionOptionsAppendExecutionProvider_CPU` for the
   library; `Provider_GetHost` and `Provider_SetHost` for the bridge.
7. `BIND_NOW` and a `GNU_RELRO` segment, and a `GNU_STACK` header that is
   not executable (a loader gives a library without the header an executable
   stack).

The trial library passes all seven: 0 of the 22 network symbols, 0 of the 9
markers, 5 telemetry lines, the two entry points exported, `BIND_NOW`, one
`GNU_RELRO` segment, no executable stack. It needs GLIBC up to 2.34 and
GLIBCXX up to 3.4.30. The trial's bridge passes them too, with no needed
library and no telemetry string.

Where the constants come from. Gates 1, 3 and 4 do not depend on this
build: they follow from what the upstream source compiles with telemetry off,
and they are accepted
only if they fail on Microsoft's 1.32.0 and pass on Microsoft's 1.28.1 and on
ours. Gate 7 does not depend on this build either, and it separates nothing:
it holds of any correctly linked library, passes on all three, and is
accepted only if the gate's test has a fixture that breaks it and fails it. Gates
2 and 6 are this build's lists, written once from a build that passed the
other gates and read in that build's pull request; both official binaries
fail gate 2, as they should, since they are not this build. Gates 5 and 6
compare our library with upstream's. A difference there is a finding to explain (a flag that
differs), never a constant to re-derive from our own output; if it cannot be
explained it goes to the owner as a named decision. The one the trial found is
gate 5's: fewer needed libraries, for the reason given there.

The size is printed, not gated: Microsoft's 1.28.1 is 24.3 MB and its 1.32.0
is 34.8 MB, so a clean build is expected well under 35 MB.

Link-time optimization stays, because upstream's recipe has it. If it does
not fit the memory a host can give, the host or the thread count gives way,
and dropping it would be the owner's decision.

`scripts/test-check-ort-runtime.sh` compiles a small shared library that
passes all seven gates and one variant per gate that breaks only that gate (a
socket function put on the list, a symbol that is not on the list, one marker
string, a ninth telemetry line, a library that is not on upstream's list, an
extra exported symbol, lazy binding), and asserts the verdict for each. It needs a C compiler and
binutils and no network.

### 5.5 CI, parity and the lanes

- After each of the five fetches (`ci.yml` lines 240 and 672, `asan.yml` 144,
  `coverage.yml` 130, `install-matrix.yml` 144), the step runs
  `scripts/check-ort-runtime.sh` on the archive it fetched, the `.tgz` the
  fetcher leaves beside what it unpacked, so CI tests the same file the
  packages bundle.
- The `check` job runs `scripts/test-check-ort-runtime.sh`.
- `scripts/check-packaging-parity.sh` requires one gate call per fetch call in
  a workflow, counted the way it counts the fetcher's digest calls, so a new
  lane cannot fetch without gating.
- The same script does not know `coverage.yml` today: the file is in neither
  `ORT_PINNED_BY` nor `ORT_PIN_COUNT`, nor in the list of workflows whose
  fetch calls it counts for the digest. It is added to all three. Until then
  one of the five `ver=` lines is checked by nothing.
- The Debian, PPA and Fedora lanes run the gate on the library they unpack.
  In `packaging/debian/build-deb.sh` the gate stands where its two staging
  branches join (line 126), so that a runtime taken from a donor package is
  gated like one downloaded. The donor of today, the released 0.16.0, carries
  Microsoft's 1.28.1, which fails the gate: an offline build from that donor
  stops there until a release that carries irlume's runtime is the donor. That
  is the intent, since the offline route must not bundle a runtime nobody
  gated; the donor is moved with the release that first carries the runtime.
  `packaging/debian/build-deb.sh` (lines 104 to 108) and
  `scripts/build-ppa-source.sh` (lines 71 to 76) keep an override: for any
  `ORT_VER` other than the pinned one they fetch Microsoft's own release, with
  a digest check only. For 1.29 or newer that would bundle the provider into
  the privileged daemon's package. A digest proves which bytes arrived; the
  gate proves what they contain.
- The Nix derivations of `flake.nix` and `nix/module.nix` gate the library
  they install, in the install-check phase: it runs after the fixup phase, in
  which `autoPatchelfHook` may rewrite the file. (That hook appends to
  `postFixupHooks`, which run after a derivation's own `postFixup`, so the
  gate would run too early there.) The script and the lists are inputs of
  the derivation and binutils a build input. A Nix build outside CI gates
  what it installs.
- The parity script requires that gate call in each of these six files.

### 5.6 The mirror release

`onnxruntime-1.32.0-linux-x64` on `archledger/irlume-ci-assets`, the name
every consumer already addresses, so only versions and digests move:

- `onnxruntime-linux-x64-1.32.0.tgz`: ours, with `LICENSE`,
  `ThirdPartyNotices.txt` and `PROVENANCE` inside.
- `SOURCE-ACCESS.md`: says it is irlume's build, not Microsoft's binary; the
  unmodified upstream commit; the flag; where each companion file came from.
- `onnxruntime-fab30a46491a40f5e4c968b80e8a59acbbb91b53.tar.gz`,
  `onnx-e1ac8e74b620bbdc7ba07f0440806bd93f651a28.tar.gz` and
  `libprotobuf-mutator-4373c81cd7d50a65f7fbd8dc3779c0c3b1dc9d72.tar.gz`: the
  source snapshot of the commit and of its two submodules, made with
  `git archive` from the checkout the build verified, each carrying the commit
  it was made from. Nothing is downloaded for them: GitHub's generated archive
  of a commit is checked against nothing.
- The Eigen source archive from vcpkg's cache, which is under MPL 2.0 and is
  compiled into the library; its source must stay available.
- `LICENSE`, `ThirdPartyNotices.txt`, `BUILD-INFO.txt`, and vcpkg's installed
  status file, which lists every port vcpkg installed, not only the ones
  compiled in.
- `LICENCES.txt`, the inventory of 5.10 (8): the libraries the link was
  given, each with its port, version and licence, and the component of
  `ThirdPartyNotices.txt` that names it.
- `SHA256SUMS` of all of these, and `SHA256SUMS.asc` signed with the release
  key, as the `tflite-runtime-v2.19.0` release is.

The release of 1.28.1 stays where it is: it is the rollback.

### 5.7 The pins

`scripts/fetch-ort.sh` is the one source of the version and the digest. The
others follow it and `scripts/check-packaging-parity.sh` holds them equal:
the five `ver=` lines; `flake.nix` and `nix/module.nix` (`ortVersion` and the
Nix hash); `packaging/fedora/irlume.spec` (`ort_ver`, the digest in `%prep`);
`packaging/debian/build-deb.sh` and `scripts/build-ppa-source.sh` (`ORT_VER`,
`ORT_SHA256`, and the mirrored-version test, which names 1.32.0 as the one
version fetched from the mirror).

### 5.8 Keeping telemetry off in irlume

Three layers, and each is needed:

1. The bundled runtime has no provider (5.1, 5.4).
2. irlume's loader asks any runtime for none. `load_ort`
   (`crates/irlume-vision/src/lib.rs`, line 673) commits environment options
   with `with_telemetry(false)` instead of dropping the builder, so the
   environment that the first session creates (line 848) calls
   `DisableTelemetryEvents`, never `EnableTelemetryEvents`. Every program,
   example and test that creates a session loads the runtime through this one
   function, and no process environment is written. One load creates none:
   `runtime_resolution()`, for `irlume doctor`, opens the library itself to
   read its version and creates no environment. In 1.32.0 the provider starts
   with the first environment and not at load, so the probe starts nothing:
   with nothing set in the environment, a probe of Microsoft's 1.32.0 writes
   nothing under a throwaway home and makes no network call. In `irlume` the
   switch is set before the probe runs (layer 3), and the one example that
   calls it is one of the examples below. A test pins the call; the
   repository's source-shape tests are the precedent.
3. The entry points set the documented switch. `fn main` of `irlume`
   (`crates/irlume-cli/src/main.rs`, line 160) and of `irlumed`
   (`crates/irlume-daemon/src/main.rs`, line 759) sets
   `ORT_DISABLE_TELEMETRY=1`, whatever the variable held, as its first
   statement, before any thread exists. It is the only suppression that is
   complete: Microsoft's document says a minimal event may be emitted before
   the API can be called.

What that proves: for Microsoft's 1.32.0, layer 3 keeps the provider off for
the process and layer 2 keeps irlume from enabling it even where layer 3 does
not run. For the binaries of 1.29 to 1.31 the switch was not checked; layers
1 and 2 hold there regardless of what any provider does with the API. Arch
builds from source with the option off; a distribution that turned it on is
covered by layers 2 and 3 in the same way as Microsoft's.

Where layer 3 does not run: only the two programs call it as the first
statement of `main`. The test binaries of the three crates that load a model
are covered like a program: the test helper of `irlume-vision`, of
`irlume-auth` and of `irlume-daemon` sets the switch as well, whatever it
held, before its first load, and every load of a model in their test binaries
passes through that helper; a test on the source holds each helper to that
order. In the vision crate a second test on the source reads every file of
the crate for a test that builds a session without the helper, since one
outside `lib.rs` does build one, the LiteRT comparison test: it calls the
helper first. The examples under `crates/irlume-auth/examples` have their own entry
points and get layers 1 and 2 only: with a runtime that has the provider,
one of them can let the provider's single initialization event through
before layer 2's call. No shipped binary is in that position.

### 5.9 Documents and notices

- `CHANGELOG.md`, under `Changed`: the bundled runtime is 1.32.0, built by
  irlume without Microsoft's telemetry provider, and no irlume program enables
  telemetry in a runtime.
- `docs/security/THREAT_MODEL.md`: a bullet beside "No network calls in the
  auth loop" saying what the three layers do. Its sentence that the bundled
  runtime is irlume's build joins it with the third pull request, when it is
  true.
- `docs/security/REPRODUCIBILITY.md`: the runtime row of "Pinned inputs" and
  the two places that describe the runtime as the upstream archive (lines 27
  and 208).
- `docs/architecture/DEVELOPMENT.md`: lines 66, 108 to 118 and 298. The
  archive is no longer "the original upstream archive".
- `scripts/fetch-ort.sh`'s header and `packaging/fedora/irlume.spec`'s comment
  at line 23: neither says any more that the archive is Microsoft's release.
- `packaging/ppa/debian/copyright`, the stanza `Files: ort-prebuilt/*` (lines
  70 to 75): today it reads "Copyright: Microsoft Corporation" and "Prebuilt
  ONNX Runtime release binaries". For irlume's build that is no longer so.
- Every lane installs the runtime's `LICENSE`, `ThirdPartyNotices.txt` and
  `PROVENANCE` beside the library: Fedora (which today copies only
  `lib/libonnxruntime.so*`), the universal `.deb` and the PPA (which stage only
  `lib/`), and Nix (which exposes only `lib/`). The TFLite lane already
  installs `LICENSE.tensorflow` and `PROVENANCE` beside its library; this is
  the same. Under MIT the notice travels with the binary, and under MPL 2.0
  the source of Eigen must stay available, which `PROVENANCE` points to.
- `packaging/README.md` line 63, `scripts/README.md` (three new scripts and
  the test), `AGENTS.md` line 64 and its "When you touch" rows.
- `docs/architecture/RELEASING.md`: how a runtime version is bumped: build,
  gate, sign, publish, move the pins.

### 5.10 Validation

The validation is ordered by what each step can run against. Recorded in the
evidence and summarized in the pull request.

Before the mirror release is signed:

1. The archive smoke test of 5.1, which the build script runs itself.
2. The gates on our archive (all seven pass), on Microsoft's 1.32.0 (fails
   gates 1, 2, 3 and 4) and on Microsoft's 1.28.1 (fails gate 2 only).
3. The repository gate with `ORT_DYLIB_PATH` on our library: every command of
   the "Gate commands" block of `AGENTS.md` (eleven when this was written:
   fmt, clippy and doc, also for the `litert-backend`, `ir-only-evaluation`
   and `capture-timing` features; the tests of two of those features;
   `cargo build --release --locked`; and `./scripts/run-tests-guarded.sh
   --min 2720 -- cargo test --workspace --locked`), and its row for
   `irlume-vision` features, `cargo check -p irlume-vision --all-features
   --locked`.
4. The packaging checks that do not download the archive:
   `bash scripts/check-packaging-parity.sh`, `bash scripts/test-fetch-ort.sh`,
   the gate's own test, `nix flake check --no-build`, the PPA source build with
   the tarball placed in its build root, and `rpmspec -P`.
5. Numbers, under one pass rule: the existing tests are the rule and nothing
   else is. The two that matter most are
   `the_recognizer_embedding_of_a_fixed_input_has_not_moved` (a chip generated
   from source; drift as `1 - cosine` at most 1e-6, because a moved embedding
   degrades every stored template) and
   `pad_vit_textured_fixture_frames_reproduce_recorded_scores` (the tree's
   textured fixtures; within 1e-4). A three-way run of the same synthetic
   inputs under 1.28.1, Microsoft's 1.32.0 and ours records the largest
   differences as evidence and adds no ceiling; the inputs are the pinned
   chip, the two PAD fixtures and at least 20 further chips generated from
   other seeds. No real capture is used. If a test fails under our library,
   the work stops there and goes to the owner with the attribution: the same
   test under Microsoft's 1.32.0 says whether the version or our build moved
   it. No limit is widened and no recorded value is regenerated to make the
   build green; both are the owner's decisions, as the test's own comment says.
6. Timing: the same timing example before and after on the same machine, with
   the existing budget tests passing under the new library.
7. The network trace, as three runs of one named program that creates
   sessions: a program of irlume's own whose `main` loads models without a
   camera, so that all three layers of 5.8 are in play. The runs happen in a
   throwaway home directory and inside an empty network namespace
   (`unshare -rn`), outside CI and with `ORT_RUNNING_UNIT_TESTS` unset, so
   nothing leaves the machine and no device id is written in a real home:
   - Microsoft's 1.32.0, loaded by a throwaway copy of
     `scripts/ort-runtime-smoke.c` without the lines that set the switch, and
     without irlume: the positive control. (The program as committed sets the
     switch, as every program does, and then loads the library by its path.) The provider's files, `deviceid` and
     `onnxruntime.db`, must appear under the throwaway home, or the trace
     proves nothing. The program exits before the provider's first connect
     attempt, so a connect attempt is not required of this run.
   - Microsoft's 1.32.0 through irlume: no connect attempt, and no file
     written under the home directory.
   - Ours through irlume: the same, and no socket call that is not
     `AF_UNIX`.
8. The inventory of licences, taken from the final build's tree before it is
   removed: the libraries the link of the library was given and the headers
   its objects were compiled with (the build's dependency log, `ninja -t
   deps`, which names the components compiled in without a library of their
   own, Eigen among them), each with the port that provided it, its version
   and licence, and the component of `ThirdPartyNotices.txt` that names it.
   It is published as `LICENCES.txt` beside the archive (5.6). A compiled-in
   component the notices do not name, or one under a licence that asks for
   more than notices, stops the release before anything is signed and goes
   to the owner.

After the release is published and before the pull request is pushed: the
Debian container build and `nix build .#onnxruntime-bin`, which download from
the release's address. If an archive has to be replaced after publication,
that is a new named approval and the checksum files are regenerated; nothing
outside the pull request names the asset until it merges.

Before the pull request is merged: a real camera identify on a maintainer
machine, with the owner's go-ahead for that machine, against templates
enrolled under 1.28.1 and not re-enrolled. That is the property at risk: an
enrolled face keeps matching under the new runtime.

### 5.11 Delivery order and approvals

1. A pull request with this design, its plan and ADR-0044. The maintainer
   merges it.
2. A pull request with the gate script and its test, the symbol lists, the
   build scripts, and the three layers of 5.8 with their tests and documents.
   It changes no pin: CI still fetches 1.28.1 and runs the workspace's tests
   on it. No workflow calls the runtime gate in this pull request: the gate
   refuses Microsoft's archive by design, with no `PROVENANCE` and with
   symbols off the lists, and meets only irlume's, with the pins of the
   third pull request (7). The maintainer merges it. From then on every
   irlume program keeps telemetry off in any runtime it loads.
3. The final archive is built once, from the merged commit and by the merged
   script. Its gates, its smoke test and the numbers of 5.10 (5) are recorded.
4. Three named approvals, one step each, performed by the agent the maintainer
   answered:
   1. Sign `SHA256SUMS`, the list of every file to be published.
   2. Create the mirror release as a draft with every asset, signature
      included. This creates the tag `onnxruntime-1.32.0-linux-x64` in the
      mirror repository at its `main` head (`4fe6523ee69aef37ee5c844a5fd67f05baa6f337`
      when this was written).
   3. Publish the draft.
5. Between the second and the third approval, with nothing to approve: the
   draft's assets are downloaded again, compared with `SHA256SUMS`, and put
   through the gates. Only a draft that matches is published.
6. The Debian and Nix lanes run against the published release.
7. A third pull request moves the pins, adds the gate calls to CI and to the
   lanes, and updates the notices and the documents. Its CI fetches from the
   mirror and runs the gates. The maintainer merges it after the camera
   identify.

The script that produced the artifact was merged, and so reviewed, before the
artifact was built. What ties the published bytes to it is that CI and the
lanes gate the downloaded file itself.

The repository's rule on releases is written for irlume's own releases. It is
applied to the mirror repository in the same way here (section 7).

Nightly builds carry the new runtime from their next build after the third
pull request merges. Release packages carry it from the next irlume release.

Rollback: revert the third pull request; the pins return to 1.28.1, whose
mirror release stays. The new release on the mirror is never deleted while a
package names it.

## 6. Left to the builder

The exact form of the symbol list (with or without symbol versions); the
fixture sources of the gate's test; the wording of `PROVENANCE`; tar's exact
flags; how the Nix hash is derived; test names; which camera-free command the
trace uses; how each lane installs the three notice files; the wording of each
document within the facts above.

## 7. Decisions already taken

- By the owner: the bundled runtime is irlume's own build with the telemetry
  removed (2026-12-09); not Microsoft's binary with a switch; no source patch,
  after the consultation; the mirror is permanent; the gates of 5.4 and 5.5
  and the second guard are part of the work.
- The repository's rule on releases is written for irlume's own releases.
  opencode applies it to the mirror repository as well: each of the four
  steps of 5.11 is put to the owner for a named approval before it is
  performed, and the owner's approval of this document approves none of them.
- By opencode, put to the owner with the plan, since both were found while
  planning: delivery in three pull requests instead of two (4, 5.11), and the
  absolute network check kept as its own gate beside this build's symbol list
  (5.4), because a list of this build's symbols cannot pass on Microsoft's
  binaries.

## 8. Calls made by opencode

- The guard sits at the entry points, not in the loader: the loader's own rule
  forbids writing the process environment there. This corrects an earlier
  statement to the owner. After the review it is the third of three layers,
  because the binding enables telemetry by default and most loaders of the
  runtime never pass through a `main`.
- The gate's negative case is tested with compiled fixtures, not with a
  download of Microsoft's binary.
- The release carries the source snapshot and the Eigen archive, as the 1.28.1
  release does, although the source is unmodified and public.
- The size is reported and not gated.
- Three pull requests, the design and plan first, following #1463: then the
  gate, the build scripts and the code that keeps telemetry off; then the
  pins, CI, the lanes and the notices.
- No offline mirror of the build's own inputs.
- After the builder's check:
  - The pass rule for numbers is the existing tests alone; a failure is a
    stop for the owner with the attribution, and no recorded value moves
    without the owner.
  - The build script smoke-tests its own packed archive before publication,
    and the Debian and Nix lanes run after publication and before the pull
    request is pushed.
  - The thread count is the container wrapper's argument, passed to
    `build.py`, rather than a bare `--parallel` that takes every CPU.
  - The camera identify gates the merge, not the mirror release: the release
    is a build dependency and reaches users only through a package.
- After the trial:
  - The recipe builds only the library and the providers bridge. The default
    target spent 24 more minutes on Microsoft's test programs. The archive is
    assembled from the build tree, since `cmake --install` stops at a test
    runner this build does not make.
  - Gate 4 is "every library of ours is one of upstream's", not equality:
    ours needs five of upstream's eight, because libdl, librt and libpthread
    are part of libc since glibc 2.34.
  - The build-tree search for the SDK, curl, mbedTLS and SQLite covers the
    project's build directory and vcpkg's installed tree only, because
    vcpkg's port catalogue names all four. The generated build files replace
    the compile-commands file, which this build does not write.
  - The container gets 16 GiB: 8 threads peaked at 12.3 GiB under a 12 GiB
    cap.
- After the review:
  - The loader commits environment options with telemetry disabled (5.8,
    layer 2). Before, irlume relied on the entry-point switch alone while its
    own binding turned the events on.
  - Gate 2 is an allowlist of every undefined symbol, beside the fixed floor
    of the 22 socket functions (gate 1): a denylist alone missed `sendmsg`,
    `recvmsg`, `socketpair` and the name-resolution functions, and the floor
    alone would not refuse them; gate 2 does.
  - The gates cover every ELF file in the archive.
  - The Debian, PPA and Fedora lanes gate what they unpack, because two of
    them keep an override that fetches Microsoft's release.
  - `coverage.yml` is added to the parity script's lists.
  - The archive carries `PROVENANCE`, omits upstream's `Privacy.md`, and the
    lanes install the notices beside the library.
  - The trace runs in a throwaway home and an empty network namespace, outside
    CI, with a positive control.
  - The signature precedes the release, the release is a draft until its
    assets were downloaded back and gated, and the tag's creation is a named
    step.
  - The three-way comparison uses at least 20 generated chips besides the
    pinned one.
  - After the pull request's review (14 threads, each verified against the
    files):
  - Gate 1 is a floor of 22 names, not a complete list of socket functions;
    gate 2 holds every import, and a socket, name-resolution or event-poll
    function is added to a list only by the owner's decision.
  - The Nix derivations gate the runtime too.
  - The wrapper hands the thread count to the build script as `THREADS` and
    mounts the repository's `models/` instead of downloading the weights.
  - Microsoft's official 1.32.0 is expected to fail the symbol-list gate as
    well as the other three.
  - The Debian gate stands after the donor branch and the download branch
    join.
  - The threat model's sentence about the bundled runtime waits for the third
    pull request.
  - The test helpers of the vision, auth and daemon crates set the switch,
    and the design says where layer 3 does not run.
  - Found while starting the build scripts: upstream's archive has 19
    headers, two of them nested, and not 17; the archive is assembled from
    the build tree because `cmake --install` needs a test runner this build
    does not make; upstream's `README.md` is left out with its `Privacy.md`.
  - An ADR is not required by the repository's rules: no guarantee is
    weakened, and the change is not among the posture changes they list; the
    TFLite runtime build has none. A short one is drafted with the change all
    the same, because irlume becoming the builder of native code that runs in
    the privileged daemon is a decision worth a record. The owner can decline
    it.

## 9. Measurements and open items

All on one x86-64 machine, with the vision crate's tests built in the debug
profile and each library loaded in turn through `ORT_DYLIB_PATH`. The inputs
are synthetic: a chip generated from source and the tree's two textured
fixtures. No capture was used.

Under the trial library (a throwaway run of the recipe of 5.1, before the two
targets of step 3 were named, in the container of 5.2, 8 threads, a 12 GiB
cap):

- All 121 tests pass (4 ignored).
- The pinned embedding is identical to the pinned vector: largest element
  difference 0, `1 - cosine` 1.1e-16, against a limit of 1e-6.
- The two PAD scores are 0.496063083 and 0.466777980, equal to Microsoft's
  1.32.0 values to every printed digit; 1.28.1 gives 0.496063054 and
  0.466777951. The limit is 1e-4.
- The library was linked 30 minutes 34 seconds after the build started. With
  the default target, Microsoft's test programs then linked for 24 more
  minutes, until the trial was stopped.
- Peak memory 12.3 GiB, at the cap, which the build touched 812,381 times
  without a kill.
- Size 28,924,576 bytes; 416 undefined dynamic symbols. GCC 11.4.0 is the
  only compiler named in it.
- The build tree: telemetry off in the cache; 0 of 3,242 generated build
  files with a telemetry definition; no object file of a 1DS source; no SDK,
  curl, mbedTLS or SQLite file in the project's build directory or in vcpkg's
  installed tree.

Under Microsoft's official binaries, measured before the trial:

- All 121 tests pass under 1.28.1 and under 1.32.0.
- The pinned embedding is the same under both: `1 - cosine` 1.1e-16 and the
  largest element difference 0.
- The PAD scores differ from the recorded values by at most 8.9e-8 under
  1.32.0 and 6.0e-8 under 1.28.1.

So neither the version nor this compiler moves irlume's numbers on this
machine.

Still open:

- On the final archive, built by the committed script: the same tests and
  numbers with the 20 further chips, the timings of 5.10 (6), the network trace
  of (7), and the Debian and Nix lanes.
- Whether the binaries of 1.29 to 1.31 honor `ORT_DISABLE_TELEMETRY`, and
  whether Arch's package turns the option on: no source or binary at hand.
  Layers 1 and 2 do not depend on either.
- Read on 2026-12-09, before the final build: by the link list that
  upstream's build gives the library
  (`cmake/external/onnxruntime_external_deps.cmake`, lines 650 to 652) and
  by the library's own strings, twelve external components are compiled
  into it: Abseil, ONNX, Protocol Buffers, re2, FlatBuffers, nlohmann json,
  date, Eigen, Boost's mp11, SafeInt, the Guidelines Support Library and
  cpuinfo. Each is named in `ThirdPartyNotices.txt`, and by the licence of
  the port that provided it, Eigen alone is under MPL 2.0; the others are
  under Apache 2.0, BSD, MIT or Boost terms, which ask for notices and no
  more.
  The link line of the final build is the record (5.10 (8)).
- Whether any default vcpkg port pulls curl transitively: the artifact gates
  would catch it.

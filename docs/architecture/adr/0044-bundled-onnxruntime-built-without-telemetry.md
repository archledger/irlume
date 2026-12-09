# ADR-0044: The bundled ONNX Runtime is irlume's build without telemetry

## Status

Proposed 2026-12-09. It depends on ADR-0038 and ADR-0039 (only the CPU
provider is built or loaded) and on ADR-0040 (every bundled runtime stays a
pinned, digest-verified input); it amends nothing. The reasoning and the
measurements are in the
[design](../../superpowers/specs/2026-12-09-onnxruntime-132-build-design.md),
and the steps in its
[plan](../../superpowers/plans/2026-12-09-onnxruntime-132-build.md).

## Context

Every package but Arch bundles an ONNX Runtime, and so does every CI job
that runs the tests or builds a package.
At the time of this decision it is Microsoft's official 1.28.1 binary,
mirrored byte for byte on the project's dependency mirror. Microsoft's official Linux
binaries have carried the 1DS telemetry provider since 1.29, on by default:
the 1.32.0 archive's own `Privacy.md` says so, and its library imports the
socket functions and carries the collector's address. The provider keeps a
device identifier and a local cache and sends events to Microsoft over HTTPS.

irlume was not in a position to notice. The pinned `ort` binding enables the
provider's events by default when it creates the runtime environment, and
irlume never turned them off. The daemon's unit denies network, which
prevents it there; `irlume` run from a terminal is not confined.

`docs/security/THREAT_MODEL.md` promises no network calls in the
authentication loop, and `docs/architecture/ROADMAP.md` rules out telemetry.
Upstream's repository also became unavailable for 18 days in November 2026,
which blocked hosted CI until the dependency mirror was introduced.

## Decision

### 1. irlume enables telemetry in no runtime it loads

1. The loader in `irlume-vision` commits the runtime environment itself with
   telemetry disabled, so the binding's default is never used. It refuses a
   process in which another environment was configured first.
2. `irlume` and `irlumed` set `ORT_DISABLE_TELEMETRY` to `1` as the first
   statement of `main`, before any thread exists. It is the only suppression
   upstream documents as complete. The test helpers of the vision, auth and
   daemon crates, the three whose test binaries load a model, set the same
   variable before their first load, so a test run against a self-chosen
   runtime is covered like a program.
3. These hold for whichever runtime is loaded: the one irlume bundles, a
   distribution's build, or a `ORT_DYLIB_PATH` of the user's choice. That is
   the scope of this decision: the two shipped programs and the test binaries
   of the workspace. The examples under `crates/irlume-auth/examples` have
   their own entry points and keep the first two layers only; no shipped
   binary is like them.

### 2. The bundled runtime is irlume's build, with the provider left out

1. It is built from the unmodified upstream source at a named tag and commit
   with upstream's own Linux x64 CPU flags and its `--no_telemetry` flag, in
   a pinned `ubuntu:22.04` container, by `scripts/build-ort-runtime.sh`. The
   source is never patched.
2. Microsoft's official binary is not bundled with only a run-time switch.
3. Gates on the artifact prove the result: no import of the 22 named socket
   functions, every imported and exported symbol exactly on a committed list
   (so no other socket function enters without the owner's decision), no telemetry marker, no needed
   library beyond upstream's, hardened linking. They run in the build, in CI
   on every fetched archive and in every lane that bundles the runtime, on
   every ELF file of the archive.
4. The archive is published on the dependency mirror
   `archledger/irlume-ci-assets`, signed, with its source snapshots (the
   commit and its two submodules), the Eigen source compiled into it, the
   notices, a provenance file and an inventory of what was compiled in and
   under which licence. Its licence
   notices and provenance are installed beside the library in every
   package.
5. Every lane that bundles the runtime gates what it unpacks, including an
   explicit version override.

### 3. What a bump may change

A later bump of the runtime follows the same route: build, gate, sign,
publish, move the pins. It may add a name to a symbol list or accept a new
needed library only as a reviewed change in its own pull request. It never
widens the limit of the embedding gate or regenerates a recorded value; a
moved embedding is a release decision.

## Consequences

- No shipped program of irlume, and no test binary of its workspace, enables
  telemetry in an ONNX Runtime, whatever runtime a machine provides. For
  Microsoft's 1.32.0 the provider stays off once the switch was seen; for the
  binaries of 1.29 to 1.31 that was not checked, and the loader's own setting
  holds there regardless.
- irlume builds and publishes native code that runs inside the privileged
  daemon. The build is not bit-reproducible, and Ubuntu's packages and three
  Python packages of it are not pinned: the recipe, the
  published digest and the gates on the published file are the trust chain,
  as for the TFLite runtime.
- A rebuild that imports or exports one new symbol, or needs one more
  library, fails its gate until the list is reviewed.
- Arch packages keep using the distribution's `onnxruntime`.
- The mirror holds every runtime version a package names; a release there is
  never deleted while a package pins it.

## Acceptance tests

- `crates/irlume-vision/src/lib.rs`: `load_ort_commits_the_environment_with_telemetry_disabled`
  and `only_a_builder_irlume_committed_is_accepted`.
- `crates/irlume-common/src/process.rs`: `third_party_telemetry_is_denied_whatever_the_variable_held`.
- `crates/irlume-cli/src/main.rs` and `crates/irlume-daemon/src/main.rs`:
  `main_denies_third_party_telemetry_before_anything_else`.
- `crates/irlume-vision/src/lib.rs`, `crates/irlume-auth/src/lib.rs` and
  `crates/irlume-daemon/src/main.rs`:
  `the_test_helper_sets_the_telemetry_switch_before_any_load`.
- `scripts/check-ort-runtime.sh`, covered by `scripts/test-check-ort-runtime.sh`
  on compiled fixtures; it must fail on Microsoft's official 1.32.0 and pass
  on irlume's build.
- `scripts/build-ort-runtime.sh`, covered by `scripts/test-build-ort-runtime.sh`.
- `scripts/check-packaging-parity.sh`: one gate call per fetch call in every
  workflow, and a gate call in every lane that unpacks the archive.
- The release's `LICENCES.txt`: every component compiled into the library of
  the final build, by its link line or by the headers its objects were
  compiled with, is named in `ThirdPartyNotices.txt`, and only Eigen is under
  a licence that asks for its source.
- The recorded numbers: `the_recognizer_embedding_of_a_fixed_input_has_not_moved`
  and `pad_vit_textured_fixture_frames_reproduce_recorded_scores` pass under
  the bundled runtime.

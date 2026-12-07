# EdgeFirst TFLite 0.11.2 and flate2 1.1.11 dependency update

Date: 2026-12-07. Tracking issue: #1103.

## Source identity and scope

The published `edgefirst-tflite` and `edgefirst-tflite-sys` 0.11.2 packages
replace the reviewed `0.11.1` registry pin described in
[tflite-0.11.1-audit.md](tflite-0.11.1-audit.md).

Both crates.io archives verify against `.cargo_vcs_info.json` commit
`f16dfefe4642703bc4462216f8a77491eaaa4d8f`, the target commit of annotated
upstream tag `v0.11.2` (tag object `efb84f2b29505412e02b37fe5b14b9a340d23513`):

| Package | SHA-256 |
|---|---|
| `edgefirst-tflite` 0.11.2 | `ed0d4d671158bc464ce314e7776b4353128971944084caff4442490c7dccefe8` |
| `edgefirst-tflite-sys` 0.11.2 | `bdb6766e6c972f39299529f70eaea8233985d5c67a2dee11debea02426e60bad` |
| `flate2` 1.1.11 | `626d4928326b646e70f65ed36fc7cf9f206bdb68a0019ee7c6b4709da4e084c4` |

Sources:
- [Wrapper package](https://crates.io/crates/edgefirst-tflite/0.11.2)
- [Sys package](https://crates.io/crates/edgefirst-tflite-sys/0.11.2)
- [Reviewed upstream tree](https://github.com/EdgeFirstAI/tflite-rs/tree/f16dfefe4642703bc4462216f8a77491eaaa4d8f)
- [Upstream compare](https://github.com/EdgeFirstAI/tflite-rs/compare/v0.11.1...v0.11.2)

## Delta from 0.11.1

Direct comparison of every member inside the published `edgefirst-tflite` and
`edgefirst-tflite-sys` `.crate` archives (`0.11.1` vs `0.11.2`) establishes that
only three packaging metadata files changed in each archive:

- `.cargo_vcs_info.json` (Git revision updated to `f16dfefe4642703bc4462216f8a77491eaaa4d8f`)
- `Cargo.lock`
- `Cargo.toml` (`version` updated from `0.11.1` to `0.11.2`, plus `edgefirst-tflite-sys = "0.11.2"` inside `edgefirst-tflite`)

Every Rust source file, `build.rs`, FlatBuffers module, `README.md`, and
`LICENSE` (`Apache-2.0`) in both `edgefirst-tflite` and `edgefirst-tflite-sys`
is byte-identical between `0.11.1` and `0.11.2`. Upstream `v0.11.1...v0.11.2`
code changes live solely in `crates/tflite-delegate/` and
`examples/delegate_bench/`, neither of which Irlume depends on or enables.

The Rust 1.88 minimum, edition 2021, license (`Apache-2.0`), default-off feature
set (`default-features = false`), FlatBuffers layout guard, XNNPACK
construction, and C-API buffer ownership in `TfliteSession` are unchanged.

## Lockfile and flate2 update

- Select `edgefirst-tflite = "=0.11.2"` with `default-features = false` in
  `crates/irlume-vision/Cargo.toml`.
- Update root `Cargo.lock` strictly for `edgefirst-tflite` (`0.11.1 -> 0.11.2`),
  `edgefirst-tflite-sys` (`0.11.1 -> 0.11.2`), and `flate2` (`1.1.10 -> 1.1.11`,
  bug-fix release fixing sync flush across buffer boundaries and write-decoder
  incomplete stream handling). Cargo also updated `tempfile`'s optional
  `getrandom` dependency edge (enabled by default on Unix, Windows, and WASI)
  from already-locked `getrandom 0.3.4` to already-locked `getrandom 0.4.3`,
  adding zero new crates.
- Update `fuzz/Cargo.lock` for `flate2` (`1.1.10 -> 1.1.11`) only.
- Refresh the tracked per-crate CycloneDX SBOMs (`crates/*/irlume-*.cdx.json`)
  with `scripts/refresh-tracked-sboms.py` (`cargo-cyclonedx 0.5.9`) so they
  match the current `Cargo.lock`, leaving `Cargo.lock` unchanged.
- Retain `zip 9.2.2` (`>= 9.0.5` floor), unchanged `libc 0.2.191`, and all
  existing graph guards in `irlume-vision::tflite_dependency_graph_tests` and
  `cargo-deny`. Keep vendoring, archive, DMA-BUF, and custom-delegate paths
  disabled; the packaged TFLite runtime and model weights are unchanged.

## Qualification

On this update (Rust 1.88.0 + packaged `/usr/share/irlume/tflite/libtensorflowlite_c.so`):

- All 7 tests in `irlume-vision::tflite_dependency_graph_tests` pass, verifying
  exact registry `0.11.2` versions and checksums in `Cargo.lock`, `zip >= 9.0.5`,
  and absence of `irlume-vision` / `edgefirst-tflite*` / `zip` from `fuzz/Cargo.lock`.
- Full `cargo +1.88.0 test -p irlume-vision --locked`: 121 passed, 0 failed
  (4 runtime `pinned_*` tests ignored without runtime env overrides).
- All 4 enforced `#[ignore]` runtime tests (`pinned_landmarker_mesh_serves_landmarks_via_facemesh`,
  `pinned_mesh_session_retains_the_owned_allocation`,
  `pinned_mesh_reaches_c_api_without_rewriting`, and
  `pinned_full_range_reaches_c_api_without_rewriting`) pass via
  `./scripts/run-tests-guarded.sh --require ...` against the packaged
  `libtensorflowlite_c.so` and SHA-256 verified models (`blaze_face_full_range.tflite`
  and `models/face_landmarks_detector.tflite`).
- `cargo +1.88.0 fmt --all -- --check`, `cargo +1.88.0 check -p irlume-vision --all-features --locked`,
  workspace `cargo +1.88.0 clippy --locked --all-targets -- -D warnings`,
  `irlume-vision` `--all-targets --all-features` clippy, `litert-backend` /
  `ir-only-evaluation` clippy and rustdoc, `capture-timing` tests,
  `cargo deny check advisories bans licenses sources` (root), and
  `cargo deny --manifest-path fuzz/Cargo.toml check advisories` all pass.
- `scripts/check-agents-md.py`, `scripts/ci/sync-docs.py --check`,
  `scripts/check-action-pins.sh`, `scripts/test-release-sbom.py`, and
  `scripts/research/1379-lab-capture/test_guards.py` all pass.

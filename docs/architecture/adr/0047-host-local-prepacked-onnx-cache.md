# ADR-0047: Host-local prepacked ONNX model cache

## Status

Accepted 2026-12-17. It depends on ADR-0043 (machine-wide inference backend
selection; `packaging/systemd/irlumed.service` stays unchanged so stock-unit
admission remains intact) and ADR-0044 (bundled ONNX Runtime built without
telemetry; output bit-identity gates stay unchanged). It amends nothing.

## Context

`irlumed` stays resident between authentications and keeps all active ONNX
Runtime sessions loaded in memory (`face_detection_yunet_2023mar.onnx`,
`glintr100.onnx`, `blaze_face_short_range.onnx`, `liveness_vit.onnx`, and
`flir.onnx`, plus the TFLite landmarker `face_landmarks_detector.tflite`).
When `Backend::LiteRt` is active (ADR-0043), ONNX sessions are not built and
this cache does not apply.

Before this change, `irlumed` read every monolithic `.onnx` file into a heap
`Vec<u8>` (`HashedModel`) and loaded it via `SessionBuilder::commit_from_memory`
at `GraphOptimizationLevel::Level3` (`ORT_ENABLE_LAYOUT = 3`) with default CPU
prepacking enabled. On an 8-core Ryzen 7 5700G host running Linux 7.3.7 and
system ONNX Runtime `1.29.0`, live resident `irlumed` peaked at `VmHWM = 1,340.3 MiB`
and held `VmSwap = 1,080.0 MiB` of dirty private anonymous heap pinned in zram/swap
because the kernel cannot cleanly drop anonymous pages. In an isolated five-model
benchmark, steady-state `RssAnon` was `822.2 MiB` (`1,766 ms` load time), with
`glintr100.onnx` (`249 MiB`) and `liveness_vit.onnx` (`328 MiB`) accounting for
99.5% of all ONNX weight bytes (the remaining three ONNX models total under `2.0 MiB`).

Empirical profiling across 26 loading modes on `glintr100.onnx`, 13 modes on
`liveness_vit.onnx`, and 8 five-model stacks revealed four constraints that
rule out naive approaches:

1. **Naive external-data ONNX saves 0 MiB steady-state `RssAnon`.** At
   `Level3`, `NchwcTransformer` rewrites ~200 MiB of `glintr100` convolution
   weights into CPU-ISA-specific NCHWc blocked heap tensors, and MLAS prepacks
   `fc.weight` (`49 MiB`) plus `liveness_vit`'s 73 `MatMul`/`Gemm` tensors
   (`~324 MiB`) back onto the anonymous heap (`629.5 MiB` `RssAnon` vs `622.5 MiB`
   trimmed baseline, with only `0 MiB` of `glintr100.onnx.data` and `1 MiB` of
   `liveness_vit.onnx.data` remaining mapped).
2. **`libc::malloc_trim(0)` immediately reclaims ~200 to 227 MiB of dead heap**
   left behind by protobuf deserialization, dropped `HashedModel` buffers, and
   graph optimization (`822.2 -> 622.5 MiB` `RssAnon`, bit-exact).
3. **ORT C API and `api-24` traps:** `AddExternalInitializersFromFilesInMemory`
   copies unconditionally into heap on ORT `<= 1.29`, and
   `session.use_external_initializer_file_buffers_directly` does not exist in
   ORT `1.29.0`. `AddInitializer` is zero-copy only at `GraphOptimizationLevel::Disable`;
   at full optimization ORT's optimizer (`initializer.cc`) bypasses `AddInitializer`
   and reads external files directly from disk, reopening a TOCTOU hole. Sealed
   `memfd` moves weights into `RssShmem` (tmpfs), which is not disk-evictable.
4. **Linux `MAP_PRIVATE` is not an immutable snapshot.** Clean read-only PTEs
   map directly to the shared page cache without triggering copy-on-write, so
   file-backed `mmap` must stay strictly gated on root-only inode and ancestor
   trust, strengthened opportunistically with Linux `fs-verity`.

### Verified measurements (`GraphOptimizationLevel::Level3`, `opt=3`)

Per-model qualification against both Arch system ORT `1.29.0` (`2e2543fbe9`)
and `irlume`'s pinned bundled telemetry-free ORT `1.32.0` (`fab30a4`, ADR-0044):

| Runtime | Model (`opt=3`) | `prepacked_0` | Data size | Load time (base -> cached) | Steady `RssAnon` (base -> cached) | `RssFile` (cached) | Bit-exact vs baseline |
|---|---|---|---:|---:|---:|---:|---|
| Arch ORT `1.29.0` | `glintr100.onnx` | Yes | 297.5 MiB | 711.2 ms -> 69.1 ms (10.3x) | 275.0 MiB -> 22.9 MiB (-91.7%) | 269.0 MiB | Yes (`0.00e+00`) |
| Arch ORT `1.29.0` | `liveness_vit.onnx` | Yes | 651.4 MiB | 914.1 ms -> 261.9 ms (3.5x) | 355.1 MiB -> 26.9 MiB (-92.4%) | 347.8 MiB | Yes (`0.00e+00`) |
| Bundled ORT `1.32.0` | `glintr100.onnx` | Yes | 297.5 MiB | 766.1 ms -> 67.4 ms (11.4x) | 271.9 MiB -> 19.1 MiB (-93.0%) | 269.6 MiB | Yes (`0.00e+00`) |
| Bundled ORT `1.32.0` | `liveness_vit.onnx` | Yes | 651.4 MiB | 940.1 ms -> 185.1 ms (5.1x) | 352.3 MiB -> 21.9 MiB (-93.8%) | 349.1 MiB | Yes (`0.00e+00`) |

Full five-model daemon stack (`yunet` + `glintr100` + `blaze` + `liveness_vit` + `flir`, Arch ORT `1.29.0`):

| Variant | Load all (ms) | Post-load `VmRSS` | Post-infer `RssAnon` | Post-infer `RssFile` (`PrivClean`) | `glintr100` parity (15-run med) | `liveness_vit` parity (15-run med) |
|---|---:|---:|---:|---:|---|---|
| Baseline (in-memory) | 1,766 | 846.0 MiB | 822.2 MiB | 24.6 MiB (16.2 MiB) | Reference (`83.7 ms`) | Reference (`142.8 ms`) |
| Phase 0 (`malloc_trim(0)`) | 1,776 | 624.5 MiB | 622.5 MiB (-24.3%) | 24.8 MiB (16.3 MiB) | Bit-exact (`0.00e+00`) | Bit-exact (`0.00e+00`) |
| Phase 1 (prepacked cache) | 412 | 47.0 MiB | 42.4 MiB (-94.8%) | 601.4 MiB (591.5 MiB) | Bit-exact (`0.00e+00`, `86.5 ms`) | Bit-exact (`0.00e+00`, `129.9 ms`) |

## Decision

### 1. Shipped `models-v1` weights stay monolithic and portable

`/usr/share/irlume/models/glintr100.onnx` and `liveness_vit.onnx` remain
unchanged portable monolithic `.onnx` artifacts. `irlumed` derives host-local
pre-optimized graphs and prepacked external initializers on demand beneath
`/var/cache/irlume/onnx/<cache_key>/` (`model.onnx`, `model.onnx.data`, and
`receipt.json`).

### 2. Strict manifest-only caching boundary

Only `ModelRole::Recognizer` (`glintr100.onnx`) and `ModelRole::RgbPad`
(`liveness_vit.onnx`) whose SHA-256 matches `models/SHA256SUMS`
(`role.accepts(source_sha256)`) may enter the cache. Small models (`yunet`,
`blaze`, `flir`, optional `adapter`, under `2.0 MiB` total) and all
unmanifested custom weights (`!role.accepts(source_sha256)`, permitted only
when `IRLUME_MODELS_STRICT=0`) always stay on `HashedModel` +
`commit_from_memory` and never write to `/var/cache/irlume`.

On warm startups where `<cache_key>` already exists, `irlumed` stream-hashes
the source model in a 256 KiB buffer (`VerifiedRecognizer::StreamVerified`) so
the 249 MiB / 328 MiB source files never allocate heap buffers. If a cache-hit
load fails and falls back to reading the source path into `HashedModel`,
`irlumed` re-verifies `role.accepts(model.sha256())` and `strict` on the newly
read `HashedModel`, closing any check-vs-fallback TOCTOU window.

### 3. Deterministic NUL-delimited cache key and crate boundaries

`crates/irlume-vision` gains zero new dependencies; it exposes only
`ort_runtime_identity()` (retaining `GetVersionString()` and
`GetBuildInfoString()` in `ORT_VERDICT`) and `Embedder` / `PadVit`
`export_prepacked_model` and `load_from_prepacked_file` helpers sharing
`heavy_pool()`. All SHA-256 hashing, `receipt.json` serialization, `flock`,
`fstatvfs`, protobuf wire validation, and `fs-verity` orchestration live in
`crates/irlume-daemon/src/onnx_cache.rs`.

The 64-hex `<cache_key>` is the SHA-256 of the NUL-delimited tuple:

```text
"irlume-onnx-cache-v1\0"
  || role_tag ("recognizer" | "rgb_pad") || "\0"
  || source_model_sha256 || "\0"
  || ort_version_string || "\0"
  || ort_build_info_string || "\0"
  || cpu_isa_fingerprint || "\0"
  || "L3-prepack-ext-1024-v1"
```

`cpu_isa_fingerprint` captures the host architecture plus sorted ISA flags
relevant to NCHWc and MLAS kernels (`x86_64`: `sse4.2`, `avx`, `avx2`, `fma`,
`f16c`, `avxvnni`, `avxvnniint8`, `avx512f`, `avx512bw`, `avx512dq`, `avx512vl`,
`avx512vnni`, `avx512bf16`, `avx512fp16`, `amx_tile`, `amx_bf16`, `amx_int8`;
`aarch64`: `neon`, `fp16`, `dotprod`, `i8mm`, `bf16`, `sve`). Any model, ORT,
or CPU change derives a fresh key and prunes stale sibling entries of the same
`role_tag` and leftover `.tmp-*` staging directories under `flock(LOCK_EX)`.

### 4. Zero-TOCTOU trust walk, `UMask=0027` hygiene, locking, and opportunistic `fs-verity`

1. **Trusted root walk:** `open_root_ancestors_and_cache` walks `/`, `/var`,
   `/var/cache`, and `/var/cache/irlume` component-by-component with
   `openat(..., O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, enforcing
   `uid == 0 && (mode & 0o022) == 0` on ancestors and strict
   `uid == 0 && (mode & 0o077) == 0` on `/var/cache/irlume` and every
   descendant directory and file. When `/var/cache/irlume` is absent or fails
   this walk (non-systemd or unprivileged runs), `irlumed` falls back cleanly
   to in-memory `HashedModel`.
2. **`UMask=0027` hygiene:** Every created directory (`onnx/`, `.tmp-*`) uses
   mode `0700` (tightening an existing `0750` `onnx/` via `fchmod`),
   `.build.lock` uses mode `0600`, and exported `model.onnx`, `model.onnx.data`,
   and `receipt.json` are locked down to mode `0400` via verified `O_NOFOLLOW`
   fds before atomic publication.
3. **Locking and atomic publication:** Cache hits hold `flock(LOCK_SH)` on
   `/var/cache/irlume/onnx/.build.lock` across `open_root`, digest or
   `fs-verity` verification, and ORT `commit_from_file`. Misses acquire
   `flock(LOCK_EX)`, check `fstatvfs` (`>= 1,536 MiB` available), export into
   `.tmp-<role>-<pid>-<nonce>/`, drop the exporter and source buffer and call
   `malloc_trim(0)`, validate the `model.onnx` protobuf wire format to prove
   `prepacked_0` is present and every `TensorProto.external_data` `"location"`
   entry equals `"model.onnx.data"`, compute SHA-256, `fchmod(0600)`, `fsync`,
   attempt `FS_IOC_ENABLE_VERITY` (`block_size = fstatvfs.f_bsize`, treating
   `EINVAL | EOPNOTSUPP | ENOTTY` as `fsverity: null`) +
   `FS_IOC_MEASURE_VERITY`, `fchmod(0400)`, write `receipt.json`
   (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600 -> fsync -> 0400`), atomically
   `renameat` into `<cache_key>`, and `fsync` `onnx/`. Existing `<cache_key>`
   files are never overwritten or truncated in place.
4. **Watchdog heartbeat:** Post-panic `rebuild_engine_from_config` passes
   `note_worker_progress` into heavy cache builds before and after export so
   slow storage cannot trip `WatchdogSec=90s`.
5. **Kill switch and `irlume doctor` reporting:** `IRLUME_MODEL_CACHE=0` or
   `model_cache=0` in `/etc/irlume/settings.conf` disables caching cleanly.
   `Response::Health` carries an additive optional `model_cache` summary
   (`Active`, `Disabled`, `Fallback`, `Unknown`; omitted under `Backend::LiteRt`)
   that non-root `irlume doctor` renders as the conditional `model-cache` check
   without directly statting `/var/cache/irlume`.

### 5. Provisioning without modifying `packaging/systemd/irlumed.service`

ADR-0043's `backend_systemd` admission pins the exact `irlumed.service` unit
digest (`STOCK_SERVICE`) and refuses non-empty `CacheDirectory`. Because
`ProtectSystem=full` already leaves `/var` writable (matching
`/var/lib/irlume`), `packaging/systemd/irlumed.service` remains byte-identical.
`/var/cache/irlume` is provisioned as `d /var/cache/irlume ~0700 root root -`
in `packaging/tmpfiles.d/irlume.conf` and `nix/module.nix`, confined in both
AppArmor profiles (`usr.bin.irlumed`, `usr.local.bin.irlumed`) with
`/var/cache/ r,`, `/var/cache/irlume/ rw,`, and `/var/cache/irlume/** rwk,`
(no `m` permission), and removed on package removal/purge across Debian, PPA,
Arch, Arch-git, and Fedora packaging.

### 6. Rejected alternatives

| Rejected option | Evidence against it |
|---|---|
| Naive external-data `.onnx` + `commit_from_file` (`Level3`) | 0 MiB steady-state `RssAnon` reduction (`629.5 MiB` vs `622.5 MiB` trimmed baseline); `NchwcTransformer` and MLAS prepacking copy weights back onto anonymous heap. |
| `AddExternalInitializersFromFilesInMemory` | Copies buffers onto heap on ORT `<= 1.29` (`RssAnon = 287 MiB`); `session.use_external_initializer_file_buffers_directly` is absent in ORT `1.29.0`. |
| Monolithic `.onnx` or `.ort` in sealed `memfd` | Moves weights into `RssShmem` (tmpfs), which is not disk-evictable and keeps pinning RAM/swap under pressure. |
| `AddInitializer` with `Level3` / `All` | ORT's optimizer bypasses `AddInitializer` and reads external files from disk, reopening a TOCTOU defect. |
| Shipping pre-baked `Level3` `.ort` or prepacked `.onnx.data` | Breaks cross-CPU ISA portability (`com.microsoft.nchwc` and MLAS hashes) and couples `models-v1` archives to exact ORT builds. |
| `CacheDirectory=irlume` in `irlumed.service` | Breaks ADR-0043 `backend_systemd` `STOCK_SERVICE` admission; `tmpfiles.d` + `ProtectSystem=full` requires zero unit changes. |
| `chattr +i` (`FS_IMMUTABLE_FL`) on cache files | Breaks package removal/cleanup and requires `CAP_LINUX_IMMUTABLE`. |

## Consequences

- Steady-state five-model `RssAnon` drops by ~94.8% (`822.2 -> 42.4 MiB`,
  `47.0 MiB` idle pre-auth `VmRSS`), shifting `~591 MiB` into clean
  kernel-evictable `RssFile` with zero swap pinning, >4x faster warm daemon
  starts (`1,766 -> 412 ms`), and 100% bit-exact outputs (`0.00e+00`).
- Local disk usage under `/var/cache/irlume/onnx/` is `~950 MiB` (`297.5 MiB`
  for `glintr100` + `651.4 MiB` for `liveness_vit`), bounded to one generation
  per heavy role by stale-key pruning, guarded by the `1,536 MiB` free-space
  floor, toggleable via `IRLUME_MODEL_CACHE=0` / `model_cache=0`, and removed
  automatically on `irlume uninstall` and Debian, Ubuntu PPA, Arch, and Fedora
  package removal/purge. On NixOS, `nix/module.nix` provisions
  `/var/cache/irlume` via a `tmpfiles.d` `d` rule with no expiry age, so
  disabling the NixOS module does not delete the cache automatically; remove
  `/var/cache/irlume` manually (or run `irlume uninstall`) after disabling the
  module if desired.
- Live root remains the trust boundary (a live root attacker could modify
  `receipt.json` to set `fsverity: null`); opportunistic `fs-verity` adds
  defense-in-depth by making verified weight inodes kernel-immutable and
  Merkle-verifying every page fault and post-eviction re-fault.

## Acceptance tests

- `crates/irlume-vision/src/lib.rs`: `ort_runtime_identity_returns_non_empty_version_and_build_info`,
  `prepacked_export_rejects_path_traversal_external_data_names`,
  `prepacked_heavy_models_match_memory_load_bit_for_bit`,
  `only_the_vit_and_the_recognizer_build_on_the_heavy_pool`, and
  `heavy_models_answer_bit_identically_at_every_pool`.
- `crates/irlume-auth/src/lib.rs`:
  `load_with_embedder_and_with_vit_pad_session_preserve_space_and_pad`.
- `crates/irlume-daemon/src/onnx_cache.rs`:
  `open_root_rejects_loose_ancestors_loose_leaf_and_symlinks`,
  `umask_0027_group_readable_subdir_tightens_to_0700_and_artifacts_lock_to_0400`,
  `protobuf_validator_accepts_prepacked_and_rejects_traversal_or_missing_prepack`,
  `cache_key_is_nul_delimited_and_changes_on_every_field`,
  `stale_key_pruning_removes_old_same_role_and_tmp_while_keeping_other_roles`,
  `fstatvfs_free_space_guard_triggers_clean_fallback`, and
  `end_to_end_real_model_cache_export_warm_reload_is_bit_exact`.
- `crates/irlume-daemon/src/main.rs`:
  `model_cache_kill_switch_reads_env_and_settings_conf`,
  `cache_fallback_re_verifies_source_against_strict_policy`,
  `manifest_only_rule_keeps_unmanifested_custom_models_out_of_cache`,
  `build_engine_from_config_caches_heavy_models_fires_heartbeat_and_reports_health`,
  `recognizer_bytes_are_released_before_auxiliary_sessions`, and
  `glibc_arenas_are_trimmed_after_pad_models_load`.
- `crates/irlume-common/src/lib.rs`:
  `health_model_cache_status_round_trips_and_defaults_none_for_old_daemons`.
- `crates/irlume-cli/src/doctor/mod.rs` and `crates/irlume-cli/tests/machine_api.rs`:
  `format_model_cache_status_covers_all_states`,
  `every_doctor_check_id_is_documented_and_every_documented_id_exists`, and
  `doctor_model_cache_check_renders_daemon_health_summary`.
- `crates/irlume-cli/tests/backend_systemd.rs`: full ADR-0043 admission suite
  passing with byte-identical `packaging/systemd/irlumed.service`.
- `scripts/check-packaging-parity.sh`, `apparmor_parser -QK`,
  `scripts/test-package-service-hooks.py`, and `scripts/test-ppa-service-hooks.py`.

## Amendment 2026-12-23: `MatMulNBits` ORT `>= 1.32.0` prepack gate and ViT prepack self-test

Testing 8-bit `MatMulNBits` (`accuracy_level=4`) graphs on ONNX Runtime
`1.29.0` (`Intel N100`) uncovered a prepack-reload defect: raw in-memory loads
scored `50/50` valid outputs, whereas loading the exported external prepacked
`.onnx` + `.onnx.data` files returned `NaN`. The same prepacked artifacts
reloaded cleanly and matched bit-for-bit across hosts under ONNX Runtime
`1.32.0`.

Two layers of protection are added so prepacked caching stays fail-safe across
both `models-v1` and future `MatMulNBits`-bearing `models-v2` weights:

1. **ONNX Runtime `>= 1.32.0` version gate for `MatMulNBits` graphs:**
   `ort_supports_matmul_nbits_prepack` enforces strict SemVer 2.0 comparison
   against `1.32.0` (accepting `1.32.0+build` and `1.32.1-rc.1`, failing closed
   on `1.32.0` pre-releases and malformed version strings). Node scanning
   inspects `NodeProto.op_type` (field `4`) across the root graph, nested
   subgraphs (`AttributeProto.g` / `AttributeProto.graphs`), `TrainingInfoProto`
   (`initialization` / `algorithm`), and `FunctionProto` (`node` /
   `attribute_proto`):
   - **Pre-export fast check (`onnx_proto_has_matmul_nbits`):** skips tensor
     payload bytes in O(1) so ORT `< 1.32.0` hosts reject `MatMulNBits` source
     graphs before creating `.tmp-*` staging directories, writing exported
     weights, or consuming the verified in-memory source buffer.
   - **Post-export defense-in-depth (`inspect_exported_artifact`):** rejects
     publishing any staged artifact whose exported graph contains `MatMulNBits`
     on ORT `< 1.32.0`.
   - **Warm-hit legacy purge (`verify_cached_entry`):** on ORT `< 1.32.0`,
     re-validates cached `model.onnx` and rejects and purges any pre-existing
     `MatMulNBits` cache entry before `load_prepacked` is invoked (zero
     additional work on ORT `>= 1.32.0`).
2. **Cold-build finite-output self-test (`PadVit::verify_prepacked_output`) and
   fail-closed logit validation (`vit_p_spoof`):**
   Before publishing a freshly exported ViT prepacked cache entry
   (`load_or_build_cached_with_verify`), `irlumed` runs one deterministic
   textured `64x64` synthetic RGB frame through `PadVit::verify_prepacked_output`
   and rejects any error, non-finite value, or out-of-range score outside
   `[0.0, 1.0]`. Running the probe on cold builds prior to `rename_at` blocks
   corrupt cache entries from ever being published for a `(model, ORT version,
   ORT build, CPU ISA)` tuple while preserving ADR-0047's `47.0 MiB` idle
   pre-auth `VmRSS`, `412 ms` warm startup, `IRLUME_MODEL_PREFETCH=0`, and `2x
   MemAvailable` RAM headroom guard on warm hits. In parallel, `vit_p_spoof`
   requires exact 2-logit output and rejects non-finite logits or scores on
   every inference instead of returning `Ok(NaN)`.

Additional acceptance tests:
- `crates/irlume-vision/src/lib.rs`:
  `vit_p_spoof_rejects_non_finite_and_bounds_valid_logits`,
  `pad_vit_verify_prepacked_output_accepts_finite_and_rejects_corrupt_logits`,
  and `prepacked_heavy_models_match_memory_load_bit_for_bit` (exercising
  `PadVit::verify_prepacked_output` on the real model).
- `crates/irlume-daemon/src/onnx_cache.rs`:
  `ort_supports_matmul_nbits_prepack_enforces_1_32_floor`,
  `protobuf_validator_detects_matmul_nbits_in_graph_subgraphs_and_functions`,
  `load_or_build_cached_rejects_matmul_nbits_below_ort_1_32_and_accepts_at_1_32`,
  and `cold_build_verify_staged_failure_prevents_publish_and_warm_hit_skips_reverify`.


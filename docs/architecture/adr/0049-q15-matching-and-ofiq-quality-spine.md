# ADR-0049: Q15 constant-time matching and BSI OFIQ quality spine

## Status

Accepted (2026-12-27; PR 1A + PR 1B implemented; cross-ISA `AVX2`/`aarch64`
parity and live hardware qualification pending prior to `v0.22.0` release cut). It builds on ADR-0001 (clean-BOM PAD
strategy), ADR-0004 (per-enrollment IR calibration and provenance), ADR-0015 (no
third-party model lane), ADR-0016 (SecureDark IR path), ADR-0017 (immutable
templates at auth), ADR-0025 (single template-key unseal), ADR-0030 (no score or
threshold leakage), ADR-0038 and ADR-0039 (CPU-only determinism), and ADR-0046
(`Request::VerifyTest`). PR 1A landed the pure-Rust primitives, telemetry hooks,
and offline ablation harnesses; PR 1B activates constant-time Q15/Q30 scoring
in production matching (`best_rgb` and `ir_match_in`) alongside `SO(512)`
cross-spectral rescue, bumping `irlume-decision-fingerprint/2` to
`irlume-decision-fingerprint/3`.

## Context

Post-`v0.21.0` work identified two foundation gaps alongside the cross-spectral
ridge hubness addressed in the ADR-0004 2026-12-27 addendum:

1. **Non-constant-time floating-point matching and winner allocation:**
   `THREAT_MODEL.md` requires no-early-exit template matching, yet
   `irlume_vision::align::cosine` computes IEEE-754 `f32` multiply-accumulates
   (subject to subnormal timing variance and cross-ISA FMA rounding drift) and
   `ir_match_in` clones `p.name` inside a secret-dependent branch during the
   profile scan loop.
2. **Unstandardized quality telemetry and 2D head-pose heuristics:**
   `FaceQualityMetrics` previously recorded only whole-bbox Laplacian variance,
   `p90 - p10` luma spread, and 5-point inter-ocular distance, while
   `head_pose` relied on 2D landmark ratios despite frozen AuraFace degrading
   faster under pitch than yaw (`-0.0113/deg` vs `-0.0063/deg`). Future
   quality-conditioned scoring and exposure/alignment work require standardized
   ISO/IEC 29794-5 covariates and metric 3D head pose without adding neural
   weights or violating `deny.toml`.

## Decision

### 1. Constant-time Q15/Q30 matching primitives (`crates/irlume-vision/src/align.rs`)

- **Clean-BOM dependency scope:** Promote `subtle = "2.6"` (already resolved to
  `2.6.1` in `Cargo.lock`, BSD-3-Clause) into `[workspace.dependencies]` and add
  `subtle.workspace = true` solely to `irlume-vision` and `irlume-auth`. Keep
  `irlume-core`, `irlume-common`, and `fuzz/Cargo.lock` unchanged, with zero new
  `[[package]]` entries in `Cargo.lock`.
- **Fixed-point format and analytical error bound:**
  - `Q15_SCALE = 32_767` (`i16::MAX`), `Q30_SCALE = Q15_SCALE * Q15_SCALE`
    (`1_073_676_289`), `Q30_MIN = -Q30_SCALE`, and `Q15_MAX_DIM = 4096`.
  - `quantize_q15(unit: &[f32]) -> Option<Q15Embedding>` rejects empty or
    non-finite slices, clamps finite coordinates to `[-1.0, 1.0]`, and rounds
    each coordinate by `round(v * 32767.0)` to `i16` strictly in memory (zero
    on-disk template format change).
  - `dot_q30(a: &[i16], b: &[i16]) -> i64` returns `Q30_MIN` on length mismatch
    or `a.len() > Q15_MAX_DIM`, accumulates `(a[i] as i64) * (b[i] as i64)`
    across the full slice without zero-skipping, and branchlessly clamps to
    `[Q30_MIN, Q30_SCALE]` via `subtle`. For `d = 512` unit embeddings, the
    analytical worst-case cosine error is `< 1.38e-3` (RMS `< 3.5e-4`).
  - `threshold_q30(tau: f32) -> i64` maps floating-point thresholds via
    `ceil(tau * Q30_SCALE)` so integer discretization never relaxes an operating
    threshold, and maps non-finite inputs to unreachable `Q30_SCALE + 1` (fail
    closed).
- **Branchless winner selection:**
  - `ct_gt_i64` and `ct_ge_i64` apply the exact order-preserving signed-to-unsigned
    bijection `(x as u64) ^ (1u64 << 63)` with `subtle::ConstantTimeGreater`.
  - `ct_select_best_q30(probe: &[i16], templates: &[(usize, &[i16])]) -> (i64, usize, Choice)`
    scans every `(owner_idx, tmpl)` without early exit, updating `best_score`,
    `best_owner`, and `has_winner` via `subtle::ConditionallySelectable` under
    strict `>` (`ct_gt_i64`) so Irlume's first-winner tie-break invariant holds
    with zero heap allocations inside the loop.
- **PR 1A baseline verification and release disassembly audit:**
  - `q15_parity_audit --pairs 100000` (synthetic `SplitMix64` Box-Muller unit
    vectors on `S^511`, seed `0x51a7e21590b4c3d1`): max `|dot_q30/Q30 - cosine| = 5.22e-5`
    (limit `< 1.38e-3`), RMS `1.24e-5` (limit `< 3.5e-4`), `100,000/100,000`
    strict first-winner tie-break matches, and deterministic little-endian Q30
    SHA-256 `d925b864a3649b20bf8a430106ed7b78f77c43a0895aa70d62a117abf4ed738f`.
  - Release `x86_64` disassembly audit (`CARGO_PROFILE_RELEASE_STRIP=none cargo +1.88.0 build --release --locked -p irlume-auth --example q15_parity_audit`, matching `[profile.release]` `opt-level = 3`, `lto = true` while retaining symbol names stripped by default `strip = true`, inspected via `objdump -d -C`):
    - `irlume_vision::align::dot_q30` compiles the inner dot product to a
      4-way unrolled integer `movswq`/`imul`/`add` loop (plus integer tail) and
      the `[Q30_MIN, Q30_SCALE]` clamp to `subtle::ConstantTimeGreater`
      bit-folding (`shr`/`or`/`not`/`and`) plus `subtle::black_box` and
      masked `neg`/`xor`/`and`/`xor` updates, with zero value-dependent
      branches and zero floating-point/XMM instructions.
    - Inlined `ct_select_best_q30` and `ct_gt_i64` inside `q15_parity_audit::main`
      likewise execute `(x as u64) ^ (1u64 << 63)` (`xor $0x8000000000000000`),
      bit-folding, `subtle::black_box`, and `neg`/`and`/`xor` conditional
      selection with zero secret-dependent conditional jumps and zero
      floating-point instructions.

### 2. MIT-licensed BSI OFIQ zero-ML quality covariates (`crates/irlume-vision/src/quality.rs`)

- **License provenance:** Deterministic ISO/IEC 29794-5 covariates ported from
  `BSI-OFIQ/OFIQ-Project` (Copyright (c) 2024 Federal Office for Information
  Security, Germany, MIT License), carrying zero neural network weights (no
  BiSeNet segmentation model).
- **Covariates in `OfiqQualityMetrics`:** Computes in-memory only (not serialized
  into `FaceScan`, `SecondaryStore`, or `schemas/machine-api-v1.schema.json` in
  Phase 1) over the normalized 256-bin BT.601 luma histogram (or raw grey for
  `ch == 1`) inside the inner-face mask:
  - `luminance_mean_q` (via `ofiq_luminance_mean_q`): `round(100 * sig(mu, 0.2, 0.05) * (1 - sig(mu, 0.8, 0.05)))`
    where `sig(x, x0, w) = 1 / (1 + exp((x0 - x) / w))`;
  - `luminance_var_q` (via `ofiq_luminance_var_q`): `round(100 * sin((60 * var / (60 * var + 1)) * pi))`;
  - `under_exposure_q` (via `ofiq_under_exposure_q`): `round(120 * (0.832 - sig(r_under, 0.92, 0.05)))`
    for luma fraction `r_under` in `[0, 25]`;
  - `over_exposure_q` (via `ofiq_over_exposure_q`): `round(clamp(1 / (r_over + 0.01), 0, 100))` for
    luma fraction `r_over` in `[247, 255]`;
  - `dynamic_range_q` (via `ofiq_dynamic_range_q`): `round(clamp(12.5 * H, 0, 100))` over Shannon
    entropy `H = -sum h_i log2(h_i)`;
  - `illumination_uniformity_q` (via `ofiq_illumination_uniformity_q`): `round(clamp(100 * overlap^0.3, 0, 100))`
    from left/right cheek (LMZ/RMZ) histogram intersection;
  - Multi-scale focus (`sharpness_lap_k1_mean`, `sharpness_lap_k3_mean`,
    `sharpness_lap_k5_mean`, `sharpness_sobel_mean`) on a 3x3 Gaussian-smoothed
    `112x112` aligned luma chip inside the inner-face mask;
  - Optional `pose_3d: Option<Pose3D>`.
- **Deterministic masks:** When >= 468 MediaPipe `FaceMesh` landmarks are
  present and rasterize cleanly, builds `112x112` masks from the 36-vertex face
  oval (`OFIQ_FACE_OVAL`), excluding the eye (`OFIQ_LEFT_EYE`, `OFIQ_RIGHT_EYE`)
  and inner-lip (`OFIQ_INNER_LIP`) contours, and splits LMZ/RMZ cheeks along the
  `[6, 4, 152]` midline between orbital (`119`, `348`) and mouth (`61`, `291`)
  landmarks. When `FaceMesh` is absent or unavailable, falls back to a canonical
  5-point ellipse and left/right cheek rectangles on the `112x112` chip.

### 3. Apache-2.0 MediaPipe 33-vertex `oDLT+LOST` 3D PnP (`crates/irlume-vision/src/pnp.rs`)

- **Model provenance:** `RIGID_SKULL_BASIS` embeds the 33 rigid skull landmarks
  and weights from Google MediaPipe (`google-ai-edge/mediapipe`:
  `mediapipe/modules/face_geometry/data/geometry_pipeline_metadata_landmarks.pbtxt`
  and `canonical_face_model.obj`, Copyright 2020 The MediaPipe Authors,
  Apache-2.0).
- **Coordinate frame and solver:** Maps MediaPipe coordinates via
  `(X_w, Y_w, Z_w) = (X_mp, -Y_mp, -Z_mp)` into the OpenCV pinhole camera frame
  (`+X` right, `+Y` down, `+Z` forward, `R = R_z(roll) * R_y(yaw) * R_x(pitch)`)
  and runs the 7-step pure-`f64` zero-dependency `oDLT+LOST` solver (`solve_odlt_lost`,
  with `CameraIntrinsics::default_for_frame` setting `fx = fy = 0.9 * max(W, H)`,
  `cx = W/2`, `cy = H/2`): Hartley normalization, Shot 1 weighted `66x12` DLT
  via One-Sided Jacobi SVD, inverse-depth weights, Shot 2 weighted DLT, weighted
  `SO(3)` Procrustes plus one Rodrigues step, LOST translation solve, and ZYX
  Euler extraction with `OfiqHeadPoseQuality` (`ofiq_pose_score = round(100 * max(0, cos(angle))^2)`)
  and `arcface_pose_utility`.
- **Fail-closed bounds:** Rejects `< 468` landmarks, invalid intrinsics,
  inter-ocular distance `<= 1e-3`, depth outside `(10.0, 300.0) cm`, non-finite
  outputs, or `reproj_rms_px > 0.25 * iod_px`.

### 4. Single-call telemetry cadence and PR 1A isolation (`crates/irlume-auth/src/lib.rs`)

- `Assessment.ofiq_quality` and privacy-bounded `IRLUME_LOG=debug` summaries
  (`ofiq(rgb): ...`) execute at most once per materialized or
  speculative-accepted Live RGB frame after settled RGB PAD
  (`verdict == Verdict::Live`, finite `rgb_pad`, and
  `vit_scores.len() >= VIT_PAD_VOTE_N`, reusing `RescueMeshCache` when BlazeFace
  rescue already ran `FaceMesh`) and once per saved enrollment scan. Under an
  active authentication or identification request deadline
  (`authentication_deadline.is_some()` or `identification_control.is_some()`),
  optional RGB OFIQ/PnP/`FaceMesh` telemetry is skipped completely so optional
  telemetry can never consume request budget or push a valid settled frame past
  `DeadlineExpired`.
- Never runs on PAD-pending samples `0..3`, spoof/refusal verdicts, or
  `position_report` framing ticks.
- Enrollment gating (`frontal_signals(pitch_neutral)` and
  `ENROLL_MIN_LAPLACIAN_VAR = 15.0`) and all authentication grant paths remain
  unchanged in PR 1A.

### 5. Empirical Gates 2-4, PR 1B activation, and production disassembly audit

**Gate 2 timing amendment (2026-12-27, maintainer-approved):** The PR 1A draft
criterion required bit-exact `q30_sha256` parity across baseline `x86_64`,
`AVX2`, and `aarch64` before PR 1B activation. Because the `x86_64` portion of
Gate 2 (max delta `5.68e-5 < 1.38e-3`, `0 / 102,520` decision flips,
`102,520 / 102,520` tie-break parity, and integer-only branchless release
disassembly) passed while `AVX2`/`aarch64` cross-host verification is scheduled
for the pre-release qualification lane, PR 1B activates Q15/Q30 scoring on
`main` and moves the cross-ISA `q30_sha256` / disassembly parity criterion to a
required pre-`v0.22.0` release gate (never waived).

Phase 1A empirical validation on Archhost (`x86_64`, `rustc 1.88.0`, ONNX Runtime
`1.32.0`, packaged TFLite `libtensorflowlite_c.so`, production YuNet + AuraFace +
FaceMesh weights) completed Gates 1, 3, and 4, AFLW2000-3D PnP validation, and
the `x86_64` portion of Gate 2:

1. **Gate 2 (`q15_parity_audit` - `x86_64` complete; `AVX2`/`aarch64` cross-ISA parity pending):**
   Across `102,520` real AuraFace pairs (`2,520` Oulu-CASIA RGB-NIR + `100,000`
   CBSR NIR), maximum `|dot_q30/Q30 - f32|` was `5.68e-5` (`5.56e-5` Oulu-CASIA,
   `5.68e-5` CBSR, limit `< 1.38e-3`), RMS delta was `1.26e-5` (`1.27e-5`
   Oulu-CASIA, `1.26e-5` CBSR, limit `< 3.5e-4`), with `0 / 102,520` decision
   flips across `0.55`, `0.60`, and `0.635`, and `102,520 / 102,520` tie-break
   parity (`x86_64` `q30_sha256`:
   `611d88eccbc42344ba7dcd1367fe7c70b30027bb011d65412096a9513483111a` for
   Oulu-CASIA, `7524f2c120fae316aba41770f2215694aa6530088615bbb5e3ff656f84f7ce43`
   for CBSR NIR, and
   `d925b864a3649b20bf8a430106ed7b78f77c43a0895aa70d62a117abf4ed738f` for
   `100,000` synthetic `S^511` pairs). Bit-exact `q30_sha256` and disassembly
   parity across explicit baseline `x86_64`, `AVX2`, and `aarch64` builds
   remains a required pre-`v0.22.0` release gate.
2. **Gate 3 (`norm_quality_audit`):** AuraFace `pre_norm` achieved genuine
   `r = +0.702` / `rho = +0.681` and impostor `r = +0.007` on CFP-W + LFW RGB
   (`3,785` genuine / `564,926` impostor; `r = +0.546` Oulu-CASIA RGB; `r = +0.310`
   CBSR NIR). On CBSR NIR (`5,280` genuine / `455,040` impostor), `ofiq_over_q`
   reached `rho = +0.478` (`r = +0.336`), directly capturing NIR specular
   washout, while canonical `ofiq_under_q` saturated at constant `100` due to
   its `x0 = 0.92` knee (informing Phase 2 not to rely on `ofiq_under_q` alone).
3. **Gate 4 (`pitch_anchor_ablation`, CFP-W + LFW `865` posed frames, `2,261` genuine / `371,419` impostor pairs):**
   Stock 5-point `ARCFACE_REF_112` (`stock5`) beat both `coplanar4` (`-0.0026`
   to `-0.0240` gen delta, `+0.0007` to `+0.0019` imp delta) and `pnp5`
   (`-0.0085` to `-0.0308` gen delta) on genuine similarity in every pitch bin
   (`<10 deg`, `10-20 deg`, `20-30 deg`, `>30 deg`), while `pnp5` impostor
   cosine delta was `+0.0025` to `+0.0126` across `<10 deg`, `10-20 deg`, and
   `20-30 deg` and `-0.0184` on the single-frame `>30 deg` bin (`n = 1` frame,
   `5` genuine pairs). `align_to_arcface` and `ARCFACE_REF_112` are retained
   unchanged.
4. **AFLW2000-3D PnP ground-truth audit (`474` solved faces via YuNet + TFLite `FaceMesh` + `solve_odlt_lost`):**
   Auth envelope (`|yaw| <= 35 deg`, `|pitch| <= 25 deg`, `n = 353`) achieved
   mean MAE `3.59 deg` (`yaw 3.26 deg`, `pitch 4.64 deg`, `roll 2.88 deg`);
   all `474` solved faces achieved mean MAE `5.17 deg` (`yaw r = +0.9624`).

**PR 1B production activation and recorded `x86_64` Rust 1.88.0 digests:**

- `best_rgb` and `ir_match_in` (`crates/irlume-auth/src/identity_arms.rs`) score
  templates and centroids via `quantize_q15`, `dot_q30`, and `ct_select_best_q30`,
  resolving the single winning profile name only after the constant-time loop
  completes (eliminating `p.name.clone()` inside template scoring loops).
- `irlume-decision-fingerprint/3` SHA-256 (`x86_64` GNU Rust 1.88.0):
  `5628422cd390aa6f13baf9100aef14d5ea66a965defe0ee6f945d953fc37992b`.
- Updated `arm_grid_fingerprint()` SHA-256 for Q15/Q30 scoring and
  cross-spectral arms (from
  `16edf23e552e480c8a92d99247078c676c989f576b3213e6afaa4cda6a12796d` to
  `0b94b98fe8ddb7dab16619bb6c7a98ee53e4cc708388168dec5a35254daab754`).
- `identity-characterization-v2` (4,682 cases):
  `9ad1f087abe6b7360504f41434ece4f9f51f67bf9dfa35150cd436264776d674`.

**Production `irlumed` and `ir_only_evaluation` release disassembly audit (`CARGO_PROFILE_RELEASE_STRIP=none`, `opt-level = 3`, `lto = true`, inspected via `objdump -d -C`):**

- `irlume_vision::align::dot_q30` (standalone at `0x810c10` in `irlumed`,
  `0x303fd0` in `ir_only_evaluation`): compiles the inner product to a 4-way
  unrolled integer `movswq`/`imul`/`add` loop plus scalar integer tail, and the
  `[Q30_MIN, Q30_SCALE]` clamp to `subtle::ConstantTimeGreater` bit-folding
  (`shr`/`or`/`not`/`and`), `subtle::black_box`, and masked `neg`/`xor`/`and`/`xor`
  updates, with zero FP/XMM instructions, zero heap allocations, and zero
  value-dependent conditional jumps.
- `irlume_vision::align::ct_select_best_q30` (standalone at `0x810e60` in
  `irlumed`, `0x304220` in `ir_only_evaluation`): scans every `(owner_idx, &[i16])`
  entry without early exit, calling `dot_q30` and executing `ct_gt_i64` via
  `xor $0x8000000000000000`, bit-folding, `subtle::black_box`, and masked
  `neg`/`xor`/`and`/`xor` updates for score, owner index, and `has_winner`, with
  zero secret-dependent conditional jumps, zero FP/XMM instructions, and zero
  heap allocations.
- `best_rgb`: inlined into `irlume_auth::Engine::authenticate_qualified_assessment`
  (`0x27b0d0` in `irlumed`, calling `ct_select_best_q30` at `0x27c23e`) and
  `ir_only_evaluation`; pre-quantizes RGB templates, delegates scoring to
  `ct_select_best_q30`, and allocates the single winning profile `String` only
  after `ct_select_best_q30` returns.
- `irlume_auth::identity_arms::ir_match_in` (standalone at `0x2f4720` in
  `irlumed`, `0x0be4e0` in `ir_only_evaluation`): delegates template and raw
  centroid scoring to `ct_select_best_q30` (`0x2f68c9`, `0x2f7397`, `0x2f75e3` in
  `irlumed`; `0x0c07f7`, `0x0c1277`, `0x0c14c6` in `ir_only_evaluation`) and
  cross-spectral centroid scoring to `dot_q30` (`0x2f6d74` in `irlumed`;
  `0x0c0c88` in `ir_only_evaluation`) with inlined `ct_gt_i64`
  (`xor $0x8000000000000000` + bit-folding + `subtle::black_box` +
  `neg`/`xor`/`and`/`xor`), keeping winner `String` allocation and `q30_to_f32`
  conversion outside every template and centroid scoring loop (resolving the
  raw best-template winner immediately after the raw-template
  `ct_select_best_q30` pass, before the raw-centroid `ct_select_best_q30` pass,
  and resolving the raw-centroid and cross-spectral winners after their
  respective scoring passes complete).

Cross-ISA `q30_sha256` / disassembly parity (explicit baseline `x86_64`, `AVX2`,
and `aarch64`) and live hardware dark/lit qualification remain open release gates
prior to `v0.22.0` release cut.

## Consequences

- **Clean BOM and zero dependency bloat:** `subtle = "2.6.1"` (already locked
  in `Cargo.lock`) is wired strictly into `irlume-vision` and `irlume-auth`;
  `Cargo.lock` adds zero new crates and `fuzz/Cargo.lock` stays unchanged.
- **Constant-time scoring activated with downgrade-safe formats:** Production
  matching (`best_rgb` and `ir_match_in`) now scores templates and centroids
  using Q15/Q30 constant-time primitives and `SO(512)` cross-spectral rescue,
  pinning `irlume-decision-fingerprint/3`, `identity-characterization-v2`
  (4,682 cases), and the updated `arm_grid_fingerprint()`
  (`16edf23e552e480c8a92d99247078c676c989f576b3213e6afaa4cda6a12796d` ->
  `0b94b98fe8ddb7dab16619bb6c7a98ee53e4cc708388168dec5a35254daab754`) for
  Q15/Q30 scoring and cross-spectral arms. Legacy
  `align::cosine` stays available for dev tools and offline examples, and
  `IrCalibration`, `SecondaryProfileScans`, `schemas/machine-api-v1.schema.json`,
  `ARCFACE_REF_112` alignment, and enrollment frontality/blur gating remain
  unchanged for `<= v0.21.0` downgrade safety (with `SecondaryStore`
  deriving `ir_calibs_v2` in memory via `derive_isometric_calibs`).
- **In-memory Phase 1 telemetry and bounded `FaceMesh` cost:** `OfiqQualityMetrics`
  and `Pose3D` remain strictly in-memory / `IRLUME_LOG=debug` (`dlog!`)
  telemetry in Phase 1 (never serialized on disk or in `machine-api-v1`); when
  no authentication or identification request deadline is active, `FaceMesh`
  runs at most once on a materialized or speculative-accepted Live RGB frame
  after RGB PAD settles (or reuses BlazeFace rescue landmarks), falling back
  cleanly to 5-point masks when `mesh` is absent, while deadline-bound
  authentication/identification requests skip optional RGB telemetry completely.
- **Reversibility and remaining pre-ship scope:** `FaceProfile.ir_calibs_v2` is
  strictly additive (`#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]`)
  and Q15 quantization runs strictly in memory over existing `f32` templates,
  so rolling back to raw `f32` matching or `<= v0.21.0` leaves stored
  enrollments intact. Cross-ISA `q30_sha256` / disassembly parity (explicit
  baseline `x86_64`, `AVX2`, and `aarch64`) and live maintainer hardware
  dark/lit qualification remain open release gates before `v0.22.0` release cut.

## Acceptance tests

- `cargo +1.88.0 test --locked -p irlume-vision` (Q15 parity/clamp/tie-break,
  OFIQ transfer/mask bounds, `oDLT+LOST` recovery/cheirality/bounds).
- `cargo +1.88.0 test --locked -p irlume-auth --features ir-only-evaluation --lib --examples`
  (single-call `FaceMesh` gating, settled-PAD telemetry gate, rescue reuse,
  and all 4 offline ablation unit suites).
- `cargo +1.88.0 run --release --locked -p irlume-auth --example q15_parity_audit -- --pairs 100000`
  (max delta `< 1.38e-3`, RMS `< 3.5e-4`, 100,000/100,000 tie-break matches,
  bit-exact `q30_sha256`).
- Release disassembly check via `CARGO_PROFILE_RELEASE_STRIP=none` + `objdump -d -C`
  verifying zero secret-dependent branches or floating-point instructions in
  `dot_q30` and `ct_select_best_q30`.
- `cargo deny check advisories bans licenses sources` and
  `cargo deny --manifest-path fuzz/Cargo.toml check advisories`.

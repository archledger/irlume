# ADR-0049: Q15 constant-time matching and BSI OFIQ quality spine

## Status

Proposed (2026-12-27; PR 1A foundation landed; PR 1B activation gated on offline
ablations). It builds on ADR-0001 (clean-BOM PAD strategy), ADR-0004
(per-enrollment IR calibration and provenance), ADR-0015 (no third-party model
lane), ADR-0016 (SecureDark IR path), ADR-0017 (immutable templates at auth),
ADR-0025 (single template-key unseal), ADR-0030 (no score or threshold leakage),
ADR-0038 and ADR-0039 (CPU-only determinism), and ADR-0046 (`Request::VerifyTest`).
PR 1A lands the pure-Rust primitives, telemetry hooks, and offline ablation
harnesses with zero production authentication-decision changes and keeps
`irlume-decision-fingerprint/2` byte-identical.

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
  active authentication or identification request deadline, fresh synchronous
  `FaceMesh` inference is skipped (reusing `RescueMeshCache` when already
  computed, otherwise using the sub-millisecond pure-CPU 5-point OFIQ fallback)
  so optional telemetry can never push a valid settled frame past
  `DeadlineExpired`.
- Never runs on PAD-pending samples `0..3`, spoof/refusal verdicts, or
  `position_report` framing ticks.
- Enrollment gating (`frontal_signals(pitch_neutral)` and
  `ENROLL_MIN_LAPLACIAN_VAR = 15.0`) and all authentication grant paths remain
  unchanged in PR 1A.

### 5. PR 1A to PR 1B promotion criteria

PR 1B may activate Q15 constant-time production scoring (replacing `f32` inner
loops and secret-dependent `p.name.clone()`) and isometric cross-spectral
calibration only after all four offline gates in `crates/irlume-auth/examples/`
are recorded on maintainer hardware and public/self-captured corpora:

1. **Gate 1 (`calib_ablation`):** Tufts FAR `<= 4.86e-5` at equal or lower FRR
   relative to uncalibrated raw IR, Gram orthogonality error `< 1e-6`, and
   pinned `LIT_CROSS_SPECTRAL_BASE`, `DARK_CROSS_SPECTRAL_BASE`, and
   `MAX_SECONDARY_ANGLE_RAD`.
2. **Gate 2 (`q15_parity_audit` + release disassembly):** Max `|dot_q30/Q30 - cosine| < 1.38e-3`,
   RMS `< 3.5e-4`, zero added false accepts at `FMR = 1e-4..1e-5`, bit-exact
   `q30_sha256` across `x86_64` AVX2, baseline `x86_64`, and `aarch64`, and
   verified branchless/zero-FP inner loops in release disassembly.
3. **Gate 3 (`norm_quality_audit`):** Empirical AuraFace pre-normalization L2
   norm vs OFIQ quality and genuine/impostor separation on RGB/NIR corpora
   (input to Phase 3).
4. **Gate 4 (`pitch_anchor_ablation`):** Empirical `stock5` vs `coplanar4` vs
   `pnp5` cosine curves across yaw/pitch bins (input to any future alignment
   ADR; production `align_to_arcface` stays untouched in Phase 1).

## Consequences

- **Clean BOM and zero dependency bloat:** `subtle = "2.6.1"` (already locked
  in `Cargo.lock`) is wired strictly into `irlume-vision` and `irlume-auth`;
  `Cargo.lock` adds zero new crates and `fuzz/Cargo.lock` stays unchanged.
- **Zero PR 1A regression risk:** Legacy `align::cosine`, `IrCalibration`,
  enrollment frontality/blur gating, `SecondaryStore`, `schemas/`, and
  `irlume-decision-fingerprint/2` remain unchanged while all telemetry and
  ablation tooling ships for empirical measurement.
- **Bounded auth cost when `mesh` is loaded:** `FaceMesh` runs at most once on
  a materialized Live RGB frame after RGB PAD settles (or reuses BlazeFace
  rescue landmarks), and falls back cleanly to 5-point masks when `mesh` is
  absent.
- **Reversibility:** Until PR 1B lands, telemetry sits in memory/debug logs and
  all new primitives are isolated from production decision arms.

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

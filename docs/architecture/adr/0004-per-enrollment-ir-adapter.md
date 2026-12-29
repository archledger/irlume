# ADR-0004: Retire the shipped IR adapter; adapt per enrollment on-device

**Status:** Accepted and DONE. Direction set 2026-07-15; the per-enrollment
calibration is built and live (`crates/irlume-core/src/calib.rs`, fitted at
enroll, applied at match whenever no global adapter is loaded). `ir_adapter.onnx`
was removed from the repo, from all four packagers, from `SHA256SUMS`, and from
the systemd/install-script defaults on 2026-07-15, so raw AuraFace + calibration
is now the shipped default. The engine keeps the optional `--adapter` /
`IRLUME_IR_ADAPTER` hook so a user can supply their own clean-licensed adapter,
but none ships.
**Date:** 2026-07-15

## Context

`ir_adapter.onnx` (a 512→512 residual MLP applied to IR embeddings on both
the template and probe side) has two problems, one legal, one structural.

**Legal.** Both shipped versions (v1 and v3) were trained on AuraFace
embeddings of the CBSR NIR (OTCBVS dataset 07) and Oulu-CASIA NIR academic
datasets, whose grants cover education and research use only. By the same
standard this project applies to third-party weights (ADR-0002's Silent-Face
analysis), the adapter's weights carry that restriction, which conflicts
with the commercial freedom GPLv3 promises downstream. The
[models/README.md](../../../models/README.md) provenance claim was corrected on
2026-07-14 (`03d1a51`); this ADR records the remediation decision.

**Structural.** A global adapter is trained once and runs on every install,
so it must improve recognition for faces and cameras it has never seen. A
2026-07-15 experiment measured how hard that is. An adapter of the same
architecture ("v5") was trained on 1,137 license-clean self-captured
embedding pairs (2 identities, 12 lighting/distance/eyewear conditions, one
consumer Hello camera) and evaluated two ways:

| Evaluation | raw AuraFace | v5 |
|---|---|---|
| Held-out lighting conditions, trained identities | 3.41% EER | 0.61% EER |
| CBSR NIR, 197 unseen identities | 0.77% EER | 1.00% EER |
| Tufts NIR-NIR, 110 unseen identities | 1.43% EER | 1.53% EER |
| Tufts cross-spectral (RGB enroll, NIR verify) | 0.90% EER | 0.97% EER |

The same weights that cut error by 5x for the people in the training set
made every stranger slightly worse off. The shipped v3 shows the same
pattern on the datasets it never saw (Tufts NIR-NIR 1.43% → 1.53%). Small-
cohort adapters personalize; they do not generalize. Growing the cohort
enough to change that would need a consented multi-hundred-person capture
program, which is out of reach and, per the measurements below, unnecessary.

Two more measurements close the case for removal:

1. With IR templates enrolled (which irlume stores by default), matching raw
   IR probes against raw IR templates scores within 0.07 EER points of the
   adapter path on data the adapter never trained on (Tufts: 0.69% raw
   templates vs 0.62% adapted). The global adapter's honest value to a
   stranger is at most that margin.
2. The per-condition win above (3.41% → 0.61%) shows where the adapter idea
   actually pays: adapted to the specific person and camera it serves.

## Decision

1. **Stop shipping `ir_adapter.onnx`.** The engine already runs without it
   (raw IR embeddings, `IR_MATCH_THRESHOLD`). Embedding-space tagging
   (`e6c23f5`) makes the transition fail loud: templates recorded under the
   adapter no longer match a raw pipeline, and the dark path answers
   "re-enroll to refresh dark unlock" instead of scoring garbage.
2. **Replace global adaptation with per-enrollment calibration, on-device.**
   At enroll (or first logins), fit a small correction from the user's own
   scans, in the spirit of the per-user IR liveness floors that already
   exist. Candidate forms, cheapest first:
   - a closed-form linear map (least-squares / orthogonal Procrustes) from
     the user's IR embeddings toward their RGB anchor: no ML runtime, a few
     hundred floats of state, solvable in Rust;
   - the residual-MLP form of this experiment, if the linear map measurably
     underperforms it (requires an on-device training story).
   Any fitted correction is per-user state derived from consented local
   data: nothing ships, nothing is redistributed, no license surface exists.
3. **FAR guard.** A correction fitted only on genuine data can drag
   impostors closer along with the owner. Before any per-enrollment
   calibration is enabled by default, it must show non-inflated FAR against
   an impostor set (the project's self-captured cross-identity data and the
   public benchmarks used above), and it must never relax the operating
   threshold on its own.

## Consequences

- The model BOM becomes fully clean: YuNet (MIT), AuraFace (Apache-2.0),
  MediaPipe FaceMesh (Apache-2.0), algorithmic liveness, no adapter.
- Existing enrollments keep working until the removal release; then dark
  unlock asks for one re-enroll (bright-path RGB matching is unaffected).
- Strangers to the old training set lose nothing measurable; the ~0.07-point
  margin returns, better, once per-enrollment calibration lands.
- The 2026-07-15 self-captured dataset (1,137 pairs and growing) becomes the
  validation bed for the calibration feature and for any future revisit of a
  global adapter, should a large consented cohort ever exist.

## Compatibility correction (2026-09-06)

Before tagging was introduced in `e6c23f5`, both raw and adapted IR scans
existed. An absent `ir_space` therefore means unknown provenance, not raw.
The original startup migration assumed the pipeline had not changed; later
raw-only retagging still could not establish what produced those scans.

Matching and new calibration fits now require an explicit matching IR tag.
Startup no longer writes guessed tags. Untagged scans retain their RGB data
and stored IR data, but cannot supply IR identity evidence. Capture fresh
scans into the existing profile to restore compatible IR templates.

A cached calibration does not record its source pairs. While a profile has
untagged IR for the requested recognizer, its cached calibration is withheld;
known IR templates still use raw matching. Adding known scans alone does not
remove that conservative restriction while unknown scans remain. Other
recognizers and other profiles retain their calibrations.

This correction cannot identify scans already tagged by an older automatic
migration, or attribute cached fits after their original scans were removed.
It preserves the stored format and existing explicit tags; it does not claim
to reconstruct missing historical provenance. The legacy retag API remains
a no-op, and the old startup marker only caches compatibility notices.

## Amendment 2026-12-27: Isometric SO(512) calibration and ir_calibs_v2

**Status:** Accepted (PR 1A + PR 1B implemented; cross-ISA `AVX2`/`aarch64`
parity, Tufts NIR-RGB cross-check if re-acquired, and live maintainer hardware
qualification pending prior to `v0.22.0` release cut). PR 1A landed the
foundation (`crates/irlume-core/src/calib.rs`, `crates/irlume-core/src/storage.rs`,
`crates/irlume-auth/examples/calib_ablation.rs`), and PR 1B activated
`ir_calibs_v2` lifecycle management, in-memory `SecondaryStore` isometric
derivation, and `SO(512)` cross-spectral rescue with pinned Gate 1 constants
(`irlume-decision-fingerprint/3`).

### 1. Angular Central Gaussian ridge hubness proof

Legacy per-enrollment ridge regression solves
`W = (A^T A + lambda I)^(-1) (A^T B + lambda I) = I + M N` at fixed
`RIDGE_LAMBDA = 0.5` and renormalizes `y = (x W) / ||x W||_2`. Because `W` is
non-orthogonal (`sigma_max ~ 1.339`, `sigma_min ~ 0.453`, `det W ~ 0.2875`),
pushing a uniform impostor distribution `u_{S^511}` through `x -> (x W) / ||x W||_2`
induces an Angular Central Gaussian (ACG) pushforward density whose Jacobian
concentrates unrelated impostors around the enrolled user's RGB centroid
`mu_B` (`+34` to `+50` log-density, a `10^14` to `10^21`-fold local density
spike). That hub explains the 1.36x-1.50x Tufts FAR inflation measured in ADR-0016
(`6.60e-5` best-of-N and `7.30e-5` centroid at `0.635` vs `4.86e-5` uncalibrated
at `0.60`). Constraining cross-spectral calibration strictly to `R in SO(512)`
(`R^T R = I`, `det R = +1`) guarantees `||x R||_2 = 1` and `|det R| = 1`, so
the pushforward density satisfies `p_R(y) = u_{S^511}(y)` everywhere on
`S^511` with zero hubness.

### 2. IR-vs-IR isometry cancellation proof

For any exact orthogonal rotation `R in SO(512)` and unit IR embeddings
`x_IR, t_IR in S^511`:

```text
<R x_IR, R t_IR> = x_IR^T R^T R t_IR = <x_IR, t_IR>
```

and for any normalized IR template centroid `mu_IR`:

```text
<R x_IR, (sum_j R t_j) / ||sum_j R t_j||_2> = <R x_IR, R mu_IR> = <x_IR, mu_IR>
```

Applying `R` to both probe and IR template in IR-vs-IR matching therefore
cancels identically. Accordingly, PR 1B separates hub-free same-spectrum
IR-vs-IR matching (`raw_best` and provenance-gated `raw_centroid`) from
cross-spectral isometric IR-to-RGB rescue (`cross_best` and `cross_centroid`),
which rotates only the IR probe via `y = R x_IR` and scores against enrolled RGB
templates and the RGB centroid.

### 3. Isometric constructions landed in PR 1A

`crates/irlume-core/src/calib.rs` adds zero-dependency `f64` `IsometricCalibration`
(`GeodesicTransportV1` and `ProcrustesSubspaceV1`) via `fit_isometric` and
`fit_isometric_with_caps` while keeping `IrCalibration` and `fit` intact:

- `3 <= n < 8` (`MIN_FIT_PAIRS = 3`, `PROCRUSTES_MIN_PAIRS = 8`): rank-2 geodesic
  parallel transport between spherical means `(p, q)` with small-sample angular
  shrinkage `theta_tilde = min((n / (n + 0.5)) * theta, max_primary_rad)`
  (`GEODESIC_SHRINK_LAMBDA = 0.5`, `MAX_PRIMARY_ANGLE_RAD = pi / 2`), rejecting
  antipodal means (`theta > pi - 1e-4`).
- `8 <= n <= 30` (`MAX_FIT_PAIRS = 30`): Modified Gram-Schmidt with column
  pivoting QR (`r <= min(2n, d)`), projected Tikhonov cross-covariance
  `M_sub = B_tilde^T A_tilde + lambda I_r` (`PROCRUSTES_LAMBDA = 0.5`),
  One-Sided Jacobi SVD with `det > 0` orientation enforcement, skew-symmetric
  Cayley principal-angle clamping (`MAX_PRIMARY_ANGLE_RAD = pi / 2`,
  `MAX_SECONDARY_ANGLE_RAD = pi / 4`) with double-`lambda` retry and clean
  fallback to `GeodesicTransportV1` on rank deficiency (`r < 2`) or persistent
  Cayley singularity, and `IsometricCalibration::is_valid` enforcing finiteness,
  dimension, rank, orthogonality, and `det > 0.99`.
- Measured PR 1A synthetic baseline (`calib_ablation --synthetic`): max Gram
  orthogonality error `6.42e-8` (limit `< 1e-6`), max unit norm error `3.34e-8`.

### 4. Downgrade-safe `FaceProfile.ir_calibs_v2` storage

`crates/irlume-core/src/storage.rs` adds `FaceProfile.ir_calibs_v2: BTreeMap<String, IsometricCalibration>`
annotated with `#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]`,
alongside `calib_v2_for` and `set_calib_v2_for`:

- Legacy `IrCalibration`, `FaceProfile.ir_calib`, `FaceProfile.ir_calibs`, and
  `SecondaryProfileScans` (`#[serde(deny_unknown_fields)]`) stay untouched so
  downgrading to `<= v0.21.0` ignores `ir_calibs_v2` without deserialization
  errors and retains legacy calibration matching behavior (falling back to raw
  IR matching only when no usable legacy calibration exists).
- `calib_v2_for` enforces the exact 2026-09-06 zero-untagged-IR provenance
  guard as `calib_for`: any scan with `ir.is_some()` and `ir_space.is_none()`
  in the target recognizer space withholds v2 calibration without mutating
  stored profile state.

### 5. Gate 1 empirical measurements and PR 1B activation

**Corpus amendment (2026-12-27, maintainer-approved):** The PR 1A draft Gate 1
bar originally listed Tufts NIR-RGB alongside CBSR NIR and the maintainer
multi-condition corpus. Because the local Tufts NIR-RGB archive was no longer
available on the qualification host, PR 1B Gate 1 cross-spectral FAR/FRR
evaluation was executed on Oulu-CASIA NIR-VIS (`79` non-twin subjects,
`421,044` non-twin impostor trials) plus CBSR NIR (`25,280` impostor trials)
under the same `<= 4.86e-5` FAR bar at equal or lower FRR, while retaining
live maintainer multi-condition hardware dark/lit qualification (and a Tufts
NIR-RGB cross-check if re-acquired) as open pre-`v0.22.0` release-qualification
items.

Gate 1 (`calib_ablation`) established the empirical operating parameters on
Archhost (`x86_64`, `rustc 1.88.0`, ONNX Runtime `1.32.0`, production YuNet +
AuraFace `glintr100.onnx` weights):

- **Oulu-CASIA NIR-VIS (79 non-twin subjects after isolating twin/duplicate pair `P001`/`P043`, `2,484` paired embeddings, `Strong` lit enroll vs `Weak`/`Dark` probe, `421,044` total non-twin impostor trials across `n = 3, 8, 15`):**
  - `iso_ir_to_rgb_best_of_n` (`n = 3` executes rank-2 `GeodesicTransportV1`
    with no secondary subspace angle cap; `n = 8, 15` execute
    `ProcrustesSubspaceV1` with the `45 deg` secondary cap) produced
    `0 / 421,044` false accepts (`FAR = 0.0`) at `tau = 0.635` across
    `n = 3, 8, 15` (FRR `8.68%` at `n = 3`, `2.32%` at `n = 8`, `1.15%` at
    `n = 15`).
  - `combined_rescue_best_of_n` cut FRR by `10%` to `13%` relative at `n = 3..8`
    (`3.65%` vs `4.18%` raw IR at `n = 3, tau = 0.600`; `6.59%` vs `6.85%` at
    `n = 3, tau = 0.635`; `0.70%` vs `0.86%` at `n = 8, tau = 0.600`; `1.46%` vs
    `1.62%` at `n = 8, tau = 0.635`; `1.89%` vs `2.11%` at `n = 8, tau = 0.650`;
    equal `0.15%` FRR at `n = 15, tau = 0.635`) with zero FAR inflation over raw
    IR (`0.0` at `n = 3`, `1.4e-5` at `n = 8`, `3.9e-5` at `n = 15` at
    `tau = 0.635`).
  - `legacy_ridge_ir_best_of_n` inflated FAR `2.1x-5.0x` (and centroid
    `6.6x-7.9x`) over raw IR, failing the `<= 4.86e-5` threshold at
    `n = 15, tau = 0.635` with `FAR = 7.9e-5`.
  - Secondary principal-angle cap `theta_sec` sensitivity (80 subjects,
    `n = 15`): `45 deg` (`MAX_SECONDARY_ANGLE_RAD = std::f64::consts::FRAC_PI_4`)
    matched `90 deg` (`1.14%` FRR at `tau = 0.635`), whereas `15 deg` over-clamped
    and doubled `iso_ir_to_rgb` FRR (`2.42%`).
  - Exact isometry held across all fitted calibrations: `max_gram_orth_err = 8.69e-8`
    (`< 1e-6`) and `max_unit_norm_err = 5.51e-8`.
- **CBSR NIR pure IR-vs-IR check (80 subjects, `n = 8` enroll, 320 genuine / 25,280 impostor trials):** `0.63%` FRR and `0.0` FAR (`0 / 25,280`) at `tau = 0.635`.

PR 1B pins and activates these constants and runtime behaviors:

- **Pinned constants:** `LIT_CROSS_SPECTRAL_BASE = 0.635` and
  `DARK_CROSS_SPECTRAL_BASE = 0.650` (`crates/irlume-core/src/lib.rs`), and
  `MAX_SECONDARY_ANGLE_RAD = pi / 4` (`crates/irlume-core/src/calib.rs`).
- **Auth matching & daemon lifecycle:** `ir_match_in`, `lit_verdict`, and
  `dark_verdict` (`crates/irlume-auth/src/identity_arms.rs`) score raw IR-vs-IR
  arms separately from `SO(512)` cross-spectral rescue (`CrossSpectralBest`,
  `CrossSpectralCentroid`) using `calib_v2_for` (or bounded on-the-fly
  `fit_isometric` when `ir_calibs_v2` is absent and the untagged-IR provenance
  guard is clear); `irlumed` (`crates/irlume-daemon/src/main.rs`) refreshes and
  forgets `ir_calibs_v2` alongside `ir_calibs`.
- **In-memory `SecondaryStore` derivation:** `SecondaryProfileScans` remains
  unchanged on disk (`#[serde(deny_unknown_fields)]`), while
  `ScopedProfileView.ir_calibs_v2` is derived in memory via
  `derive_isometric_calibs` (`crates/irlume-core/src/multi_camera/views.rs`).
- **IR evaluation schemas:** `ir_only_evaluation` emits schema 5 (accepting
  schemas 1..5 in `scripts/ir-evaluation/harness.py`), and
  `ir_request_evaluation` emits schema 2 (accepting schemas 1..2 in
  `scripts/ir-evaluation/request_contract.py`), recording `cross_spectral_best`
  and `cross_spectral_centroid` under `identity_acceptance`.
- **Pending pre-ship qualification:** Live maintainer multi-condition hardware
  dark/lit qualification, cross-ISA `AVX2`/`aarch64` parity, and a Tufts NIR-RGB
  cross-check (if re-acquired) remain open prior to `v0.22.0` release cut.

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

## Amendment 2026-12-27 (PR 1A draft): Isometric SO(512) calibration and ir_calibs_v2

**Status:** PR 1A draft foundation landed (`crates/irlume-core/src/calib.rs`,
`crates/irlume-core/src/storage.rs`, `crates/irlume-auth/examples/calib_ablation.rs`).
Production authentication continues using legacy `IrCalibration` and preserves
`irlume-decision-fingerprint/2` unchanged until PR 1B passes Gate 1 on Tufts,
CBSR, and maintainer multi-condition corpora.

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

### 5. Gate 1 PR 1B promotion bar

Before PR 1B activates `ir_calibs_v2` writes or cross-spectral IR-to-RGB rescue,
`calib_ablation` across Tufts NIR-RGB, CBSR NIR, and the maintainer
multi-condition corpus must establish:

- Tufts cross-spectral / combined FAR `<= 4.86e-5` at equal or lower FRR
  relative to uncalibrated raw IR;
- Gram orthogonality error `< 1e-6` across every fitted `IsometricCalibration`;
- Pinned empirical constants for `LIT_CROSS_SPECTRAL_BASE`,
  `DARK_CROSS_SPECTRAL_BASE`, and `MAX_SECONDARY_ANGLE_RAD`.

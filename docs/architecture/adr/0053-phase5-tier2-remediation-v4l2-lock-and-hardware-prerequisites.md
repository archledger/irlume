# ADR-0053: Phase 5 Tier-2 active optics remediation, opt-in V4L2 manual lock, and hardware deferral

## Status

Accepted (2026-12-30). Amends [ADR-0001](0001-liveness-pad-strategy.md).
Builds on [ADR-0008](0008-privacy-bounded-diagnostics.md),
[ADR-0013](0013-ship-pad-models-default-on.md),
[ADR-0017](0017-no-adaptive-enrollment.md),
[ADR-0018](0018-owner-opt-in-privileged-consent-waiver.md),
[ADR-0019](0019-fail-closed-pad-availability.md),
[ADR-0020](0020-managed-concurrent-pad-collection.md),
[ADR-0027](0027-decision-before-stream-teardown.md),
[ADR-0049](0049-q15-matching-and-ofiq-quality-spine.md),
[ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md), and
[ADR-0051](0051-phase3-early-spoof-short-circuit-and-shadow-remediation.md).

## Context

Phase 5A introduced the isolated Tier-2 optical foundation
(`crates/irlume-core/src/tier2_challenge.rs`,
`crates/irlume-vision/src/tier2_photometry.rs`,
`crates/irlume-auth/src/tier2_shadow.rs`, and
`crates/irlume-auth/examples/phase5_ablation.rs`). While all five synthetic
ablation gates passed inside CPU latency budgets, real-corpus audits exposed
two failing gates (`Gate 5.2` planar artifacts from synthetic irradiance on
2D portraits and `Gate 5.4` crowd-face iris landmark NME) and an independent
audit plus 2023-2026 standards/literature review identified concrete math,
state-machine, protocol, and harness defects alongside three hard deployment
constraints:

1. `irlumed` is a headless uid-0 systemd daemon restricted to
   `AF_UNIX AF_NETLINK` with zero Wayland, X11, DRM, portal, or ambient-light
   sensor dependencies; `pam_irlume` executes inside lockscreens, `polkit`,
   `sudo`, and TTY contexts with no display ownership.
2. Zero real display-lit RGB challenge captures and zero real visible-step
   human NIR pupillary light reflex (PLR) traces exist in qualification
   evidence. Published screen-flash studies show ambient SNR degrades sharply
   above indoor levels (`~1,000 lux`), WCAG 2.2 SC 2.3.1 / ITU-R BT.1702-3
   require strict opt-in (`<= 3 Hz`, `reduced-motion` compliance, and avoiding
   night-color red shift), and full-face `340x340` to `640x480` NIR webcams
   yield `6-14 px` pupil diameters where 1 px quantization error rivals real
   constriction amplitude.
3. Zero-flash Track 2.2 near-field NIR photometry
   ([ADR-0050](0050-phase2-nir-lockin-and-nearfield-photometry.md)) already
   protects paired and SecureDark authentication paths with zero display flash.

## Decision

### 1. Remediate all Phase 5A math, FSM, protocol, and harness defects

- `crates/irlume-core/src/tier2_challenge.rs`:
  - Switch rolling-shutter top/bottom ratio drift to relative drift with a
    `1.0` floor (`|tb - prev_tb| / max(tb, prev_tb, 1.0)`) so dark-chin frames
    (`bot_luma_lin` small) do not blow up while preserving `< 1.0` forehead
    tolerances, and add a per-hold `hold_anchor_luma` guard rejecting
    cumulative AE drift past `3.0 * max_steady_luma_drift`.
  - Add `TIER2_MAX_PRESENTATION_DELAY_MS = 250` and
    `observe_frame_with_presentation_offset`, enforcing raw timestamp
    monotonicity, dropout gaps, flash recording, exposure charging, and
    cooldown anchors while requiring monotonically non-decreasing
    `effective_dt`.
  - Split `UnifiedClrAndSpecDiff` in `flash_offsets_for` so its second
    brightening transition records at `TransitionToB`
    (`b0 + 2*r + 2*hold + r/2`).
  - Add `complete_early` strictly scoped to `RampDown | BaselinePost`.
  - In `PlrTraceAnalyzer::analyze`, require `baseline.len() >= 2`, populate
    `ambient_lux_known: bool` on all early and final returns, apply a 2-pass
    impulse filter (endpoint spikes against BOTH adjacent points at
    `1.5 * PLR_MAX_IMPULSE_DELTA = 0.525` before an interior 3-point median
    filter at `0.35`, preventing large interior spikes from contaminating clean
    neighbors), and re-verify count, onset, end coverage, and peak-window
    presence after filtering.
  - In `combine_tier2_evidence`, propagate `SpecDiff`'s abstain reason when
    `C_LR` abstains with `CueUnavailable`.
- `crates/irlume-vision/src/tier2_photometry.rs`:
  - Validate 478-point iris geometry on every baseline and flash frame in
    `evaluate_corneal_eye`, align frames via nearest-pixel sampling around each
    frame's validated iris center, abstain `AbstainEyeClosed` if any frame
    closes, and abstain `AbstainLegacy468` if any coordinate falls out of
    bounds (no clamping).
  - Add bounded `DisplayGeometryCm` (OpenCV camera frame `+X` right, `+Y`
    down, `+Z` forward; `width_cm in [10, 150]`, `height_cm in [8, 100]`,
    `|camera_offset_{x,y}_cm| <= 100`) to `SplitScreenClrConfig`, and include
    clamped `(tx, ty)` head translation in `evaluate_split_screen_clr`.
  - Symmetrize the `SpecDiff` Z-axis directional-ambient guard
    (`rz.abs() && sz.abs()`), label un-pumped asymmetric single-side `C_LR`
    background loss as `BackgroundUnavailable` (reserving `AeGainPumpExceeded`
    for `> config.max_bg_gain_dev`), and compare `EqualFluxNeutral` mirror-step
    classification against `config.min_nose_dipole_equal_flux`.
- `crates/irlume-auth/src/tier2_shadow.rs`:
  - Thread `scheduler.timing()` into `evaluate_plr_trace` and
    `resolve_plr_onset_ms` so short-hold `SpecDiffWhite` and
    `UnifiedClrAndSpecDiff` cannot synthesize PLR corroboration unless
    `settle_ms + hold_steady_ms >= PLR_PEAK_MAX_MS` with an explicit onset.
  - Enforce pairwise NIR monotonicity (aborting scheduler and falling through
    to `evaluate_plr_trace`) and gap timeouts (`FrameDropoutTimeout`) on
    NIR-only `OpportunisticPlrStep` runs.
  - Close runs cleanly via `complete_early` during `RampDown | BaselinePost`,
    falling back to `abort(..., CallerAborted)` earlier.
  - Keep `tier2_shadow.rs` strictly ASCII, non-serialized, free of `unsafe`,
    `#[allow]`, `#[expect]`, `.unwrap(`, `.expect(`, and `panic!(`, and keep
    `crates/irlume-auth/src/lib.rs` limited to `pub mod tier2_shadow;`.
- `crates/irlume-auth/examples/phase5_ablation.rs`:
  - Remove tautological `100%` glare/small-iris `pass` predicates and
    zero-denominator `1.0` fallbacks in `eval_cbsr_nir_real` and
    `eval_oulu_casia_nir_real`, reporting raw affected/open fractions honestly.
  - Update the `192`-state combiner truth table, separate Gate 5.5's
    `UnifiedClrAndSpecDiff` and `OpportunisticPlrStep` latency benchmarks, and
    add deterministic `--synthetic` regression checks for all remediations.

### 2. Add a PAM/setuid-safe default-OFF opt-in valve

Add `irlume_common::config::tier2_challenge_enabled()` backed by
`client::secure_env("IRLUME_PHASE5_TIER2")` and `truthy(...)`. It defaults to
`false` and fails closed to `false` on unset, empty, unrecognized, or
non-UTF-8 values, per WCAG 2.2 SC 2.3.1 photosensitive safety.

### 3. Add an opt-in V4L2 manual AE/AWB/gain lock primitive

Add `pub const V4L2_CID_GAIN: u32 = 0x0098_0913;` and an opt-in
[ADR-0027](0027-decision-before-stream-teardown.md)-aligned non-clobbering RAII
`ManualCaptureLockGuard<'a>` (`RgbCamera::lock_manual_controls`,
`ManualLockTarget`, `ManualLockReport`) in `crates/irlume-camera/src/lib.rs`.
It switches `V4L2_CID_EXPOSURE_AUTO -> 1` and `V4L2_CID_AUTO_WHITE_BALANCE ->
false` before re-querying companion controls that clear
`V4L2_CTRL_FLAG_INACTIVE`, restores in order (companion integer controls while
skipping `EXPOSURE_ABSOLUTE` if `EXPOSURE_AUTO` already left manual mode ->
`EXPOSURE_AUTO` -> `EXPOSURE_AUTO_PRIORITY` -> `AUTO_WHITE_BALANCE`) with
`lease.require_restore_fd` and `still_ours` equality checks, and sanitizes
every `dlog!` with `camera_text(...)` without unverified restore claims.
`ManualCaptureLockGuard` is currently scoped to pre-stream / non-streaming
opt-in callers (do not call `RgbCamera::session()` while holding it); stream-
bound `capture_shutdown::Producer` quiescence is enforced and unit-tested on
the internal `restore_manual_capture_lock_with` helper and awaits wiring to an
opt-in stream session entry point during hardware qualification.
`V4L2_CID_AUTOGAIN` locking is deferred to future hardware qualification.
Default `open_rgb`, `open_ir`, and PAM capture paths never call this primitive.

### 4. Formally defer active Tier-2 activation and headless display work

Do not add Wayland/X11/DRM/portal code to `irlumed` or `pam_irlume`, do not add
`Request::Tier2StepUp` IPC, and do not enable active `C_LR`, `SpecDiff`, or
full-face NIR PLR auth gating until a consenting desktop client and attended
hardware qualification exist. Prerequisites and the reconciled `hold_steady_ms
= 70` timing table are recorded in
[`2026-12-30-phase5b-tier2-remediation-and-hardware-prerequisites.md`](../../pad-results/2026-12-30-phase5b-tier2-remediation-and-hardware-prerequisites.md).

## Consequences

- Production authentication (`Engine`, `authenticate`, `enroll`, `identify`,
  `open_rgb`, `open_ir`, wire protocol, schemas, and PAM) is unchanged.
- All Phase 5A math, FSM, protocol, and harness defects are closed with unit
  and synthetic ablation regression coverage.
- Controlled active-optics hardware experiments can opt into non-clobbering
  V4L2 AE/AWB/gain lock without altering default capture behavior.
- Active screen-flash and NIR PLR authentication gating stay strictly off until
  real display-lit and visible-step human hardware data meet qualification
  gates.

## Acceptance tests

- `cargo test --locked -p irlume-common --lib tier2_challenge`
- `cargo test --locked -p irlume-core --lib tier2_challenge`
- `cargo test --locked -p irlume-vision --lib tier2_photometry`
- `cargo test --locked -p irlume-camera --lib manual`
- `cargo test --locked -p irlume-auth --lib tier2_shadow`
- `cargo test --locked -p irlume-auth --example phase5_ablation`
- `cargo run --release --locked -p irlume-auth --example phase5_ablation -- --gate all --synthetic`

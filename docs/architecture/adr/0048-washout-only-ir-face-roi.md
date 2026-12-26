# ADR-0048: Washout-only native-IR face-AE ROI

## Status

Accepted 2026-12-18. It builds on ADR-0013 (shipped PAD models default-on),
ADR-0016 (dark authentication route), ADR-0020 (managed concurrent PAD
collection and deferred identity), ADR-0021 (rate-evidence amortization and
retained probe bursts), ADR-0027 (post-decision stream teardown), ADR-0029
(passive enumeration and zero startup probes), ADR-0031 (descriptor-attested
YUYV IR endpoints), and ADR-0046 (`Request::VerifyTest` parity). It amends
nothing and requires no P3 model re-qualification or kernel patches.

## Context

Windows Hello IR cameras (`#1399` HP/Chicony `04f2:b6bf`, ASUS `3277:0059`,
NexiGo `3443:c803`, Lenovo/Chicony `04f2:b7bf`) routinely omit standard UVC
exposure sliders (`V4L2_CID_EXPOSURE_AUTO` / `V4L2_CID_EXPOSURE_ABSOLUTE`) on
their infrared endpoints. Instead, their firmware exposes UVC 1.50 Camera
Terminal control `CT_REGION_OF_INTEREST_CONTROL` (`CS = 0x14`, `bmControls`
bit 21), which mainline Linux `>= 6.15` surfaces natively through `uvcvideo`
as the V4L2 compound controls:

- `V4L2_CID_UVC_REGION_OF_INTEREST_RECT` (`0x0098_1ae1`, `V4L2_CTRL_TYPE_RECT`,
  16-byte `v4l2_rect`: `left`, `top`, `width`, `height`)
- `V4L2_CID_UVC_REGION_OF_INTEREST_AUTO` (`0x0098_1ae2`,
  `V4L2_CTRL_TYPE_BITMASK`, bit 0 = `V4L2_UVC_REGION_OF_INTEREST_AUTO_EXPOSURE`)

At close range (`~30 cm`), active 850 nm IR illumination combined with dark
backgrounds drives global IR auto-exposure upward until the user's face clips
(`ir_saturated_frac > 0.10`), causing `Verdict::Uncertain` refusals and
flattening `pad_ir` features (`#221`, `#237`). Steering `CT_REGION_OF_INTEREST`
onto the inner face core instructs firmware auto-exposure to meter directly on
the clipped skin and lower exposure monotonically downward.

Live Linux `7.3.x` fleet spikes across three cameras (`3443:c803`, `3277:0059`,
`04f2:b7bf`) and kernel source inspection established six concrete hardware and
driver constraints that govern this design:

1. **Dynamic post-`STREAMON` bounds on multi-resolution RGB:** ASUS `3277:0059`
   shrinks `GET_MAX` and `GET_DEF` from `1920x1080` to `640x480` on
   `VIDIOC_STREAMON`, rejecting pre-stream coordinates with `-ERANGE`. IR
   interfaces are single-resolution (`640x400`, `640x360`, `400x400`, `340x340`), and ROI
   bounds must still be queried strictly after `STREAMON`.
2. **Non-zero `GET_MAX` offsets and broken `GET_MIN`:** Chicony `04f2:b7bf`
   advertises `max_rect = (left=240, top=0, width=1440, height=1080)` and an
   overscan initial `CUR`. ASUS `3277:0059` reports `MIN == MAX` on `ROI_RECT`.
   Probes must never query or gate on `V4L2_CTRL_WHICH_MIN_VAL`.
3. **Stale `ROI_AUTO` bits and disabled endpoints:** NexiGo `3443:c803` IR
   boots with `ROI_AUTO CUR = 0x10` while `MAX = 0x01`, causing single-control
   (`count = 1`) `ROI_RECT` writes to fail with `-EINVAL`. Its RGB endpoint
   marks `ROI_AUTO` `V4L2_CTRL_FLAG_DISABLED` and returns `-EIO` on `ROI_RECT`
   `GET_CUR`. Every commit must be an atomic `count = 2` transaction
   (`ROI_RECT` + `ROI_AUTO`), and capability probing must inspect `ROI_AUTO`
   first.
4. **Zero bounds clamping in mainline `uvcvideo`:** `uvc_set_rect()` casts
   signed `left`/`top` and `left + width - 1` directly to `u16` without lower
   or upper validation, so negative or zero dimensions wrap to `0xffff`.
   Userspace must clamp and assert every coordinate before `VIDIOC_S_EXT_CTRLS`.
5. **Measured convergence speed:** On ASUS `3277:0059` IR, mid-stream
   `VIDIOC_S_EXT_CTRLS` completes in `0.70` to `0.96 ms`, and IR luma settles
   by `-18.7` luma units across `18` lit frames (with a firmware eye-safety
   blanking cliff around `~6 s` of continuous streaming).
6. **Biometric PAD threat model (Policy A rejection):** Triggering IR ROI on
   bare `SpoofNoIrFace` using an RGB face box is unsafe: steering IR exposure
   onto a dark phone screen or paper print drives firmware AE upward,
   amplifying faint 850 nm red-channel bleed and exposing close-range stereo
   parallax. Restricting ROI strictly to washout-only native-IR detections
   ensures AE moves monotonically downward (reducing exposure), rescuing close
   live users while improving `pad_ir` spoof separation.

## Decision

### 1. Washout-only native-IR trigger policy (INV-1, INV-2, INV-3, INV-8)

IR Face-AE ROI is **native-IR only and default-on** (master rollback valve
`IRLUME_IR_FACE_ROI=0`; proactive Round-1 rollback valve
`IRLUME_IR_FACE_ROI_PROACTIVE=0`, see
[Amendment 2026-12-25: Proactive Round-1 native-IR face-AE ROI](#amendment-2026-12-25-proactive-round-1-native-ir-face-ae-roi)).
Zero ROI ioctls run on passive enumeration (`ListCameras`,
`CaptureModeStatus`, ADR-0029), enrollment, or one-shot authentication when IR
is not clipping.

`ir_washout_roi_candidate` admits a washout ROI retry **if and only if all** of
the following hold on an assessment:

- **INV-1 (No Spoof / No Unmeasurable / Clipping Required):**
  `verdict == Verdict::Uncertain`, `stale_pair_reason.is_none()`,
  `ir_ceiling_known == true`, and raw unsubtracted
  `ir_saturated_frac > irlume_liveness::IR_SATURATED_FRAC_MAX` (`0.10`).
  `Verdict::Live`, all `Verdict::Spoof` classes (including `SpoofNoIrFace`),
  and `ExposureUnmeasurable` formats (`Y16`, unattested `YUYV`, Phase A `MJPG`)
  never trigger ROI.
- **INV-2 (No PAD Failure Confounding):** Neither `rgb_pad` nor `ir_pad`
  recorded a PAD execution failure (`Unavailable`, `InferenceFailed`, or
  non-finite score).
- **INV-3 (Single Unambiguous Native-IR Face):** `ir_count == 1` (including
  BlazeFace rescue when primary YuNet misses a hard-clipped face), valid finite
  `ir_top` bounding box, and `0.12 <= face_frac <= 0.75`.
- **INV-8 (Exclude Single-Shot `SecureDark`):** `rgb_top.is_some()` is
  required (checked on the RGB face detection, not `embedding.is_some()`,
  because ADR-0020 defers ArcFace inference on `PresenceRefused`). Single-shot
  ADR-0016 dark-IR auth (`!has_rgb && has_ir`) never triggers ROI.

Raw brightness for the optical no-op circuit breaker is always computed on the
raw unsubtracted IR frame (`ir_stats.saturation_frame.as_deref().unwrap_or(&ir.data)`)
so `IRLUME_IR_AMBIENT_SUBTRACT=1` cannot confound room-light drift with ROI
exposure reduction.

### 2. Scope limited to single-streaming-interface native IR

v1 applies exclusively to `IrSession`. RGB ROI is explicitly out of scope.
Before issuing any ROI control probe on an IR camera, `irlume-camera` verifies
via the existing `uvc_descriptor` parser that the IR interface's
`VideoControlFunction` owns **exactly one** streaming interface
(`streaming_interfaces.len() == 1`), guaranteeing that a Camera Terminal ROI
write cannot perturb a sibling RGB stream sharing the same Camera Terminal.

### 3. Kernel-header-independent UAPI and hardened V4L2 compound protocol

`crates/irlume-camera/src/ir_roi.rs` defines the Linux `>= 6.15` UAPI constants
(`0x0098_1ae1`, `0x0098_1ae2`, `V4L2_CTRL_TYPE_RECT = 0x0107`,
`V4L2_CTRL_TYPE_BITMASK = 8`, `WHICH_CUR/DEF/MAX_VAL`) and `#[repr(C)] struct RoiRect`
(`size == 16`, `align == 4`) explicitly so builds on `< 6.15` kernel headers
compile identically without feature flags.

Lazy post-`STREAMON` probe sequence (gated by `lease.require_endpoint`,
`PrivacyBoundary::RequireReleased`, and `capture_shutdown::check_capture`):

1. `VIDIOC_QUERY_EXT_CTRL(ROI_AUTO)` first: require `BITMASK`, active/writable
   flags (`DISABLED | READ_ONLY | INACTIVE | GRABBED == 0`), and
   `(maximum & 0x1) != 0`.
2. `VIDIOC_QUERY_EXT_CTRL(ROI_RECT)`: require `RECT`, `HAS_PAYLOAD`,
   active/writable flags, `elem_size == 16`, `elems == 1`.
3. `VIDIOC_G_EXT_CTRLS` (`count = 2`: `ROI_RECT` + `ROI_AUTO`) for `MAX_VAL`,
   `DEF_VAL`, and `CUR_VAL`. Never query `MIN_VAL`. Validate `max_auto & 0x1 != 0`,
   `max_rect.left >= 0`, `max_rect.top >= 0`, `max_rect.width >= 32`,
   `max_rect.height >= 32`, and inclusive `right`/`bottom <= 0xffff`.

Any unsupported errno (`ENOTTY`, `EINVAL`, `EIO`, `EACCES`, `EPIPE`) or invalid
bounds marks session ROI `Unsupported`/`CircuitBroken` without failing
authentication.

### 4. Inner-face skin inset and strict userspace clamping

`compute_inner_face_roi(norm_bbox, max_rect)`:

- Validates all four normalized coordinates finite and `0.0 <= x0 < x1 <= 1.0`,
  `0.0 <= y0 < y1 <= 1.0`.
- Insets `12.5%` horizontally and `10%` vertically to isolate the central
  forehead/cheeks skin core (`75% x 80%`) from dark NIR corners.
- Maps into `max_rect` honoring non-zero `max_rect.left`/`max_rect.top`
  offsets, enforces a defensive floor `max(32, 8% of max_rect)` (capped to
  `max_rect`), rounds to even pixels, and applies shift-before-shrink clamping.
- Hard-verifies `roi_rect_fits_bounds(rect, max_rect)` (`left >= max_rect.left`,
  `top >= max_rect.top`, `width >= 1`, `height >= 1`,
  `left + width <= max_right`, `top + height <= max_bottom`, inclusive
  `right`/`bottom <= 0xffff`) before any `VIDIOC_S_EXT_CTRLS` call.

### 5. Atomic commit, readback confirmation, and `#426` non-clobbering RAII restore (INV-5)

Every ROI write executes an atomic `count = 2` `VIDIOC_S_EXT_CTRLS(CUR_VAL)`
setting `(ROI_RECT = target_rect, ROI_AUTO = 0x1)`:

- On `-ERANGE`, re-query live `MAX_VAL` once, recompute `target_rect`, and
  retry once; a second `-ERANGE` or any other ioctl error trips the session
  circuit breaker without failing auth.
- Immediately read back `CUR_VAL` (`count = 2`) and confirm
  `read_rect == target_rect && (read_auto & max_auto) == (0x1 & max_auto)`.
  On mismatch, immediately attempt best-effort undo to `displaced` (falling
  back to live `DEF_VAL` on `-ERANGE`) and trip the circuit breaker.
- `IrRoiRestore` lives inside `IrSession` after `stream` and before
  `_session_slot` (ADR-0027 post-decision teardown). Before `STREAMON`,
  `IrSession` opportunistically reclaims and restores any orphaned crash record
  under `/var/lib/irlume/ir-roi/` (even when `IRLUME_IR_FACE_ROI=0` disables
  new ROI applications; zero ioctls when no `*.json` file exists). Restore
  requires `producer.is_quiescent()`, `lease.require_restore_fd`, and readback
  equality with `(applied_rect, applied_auto & max_auto)` (`#426`
  non-clobbering). If restoring `displaced` hits `-ERANGE`, fall back once to
  live `DEF_VAL`. Confirmation requires post-restore `CUR_VAL` to match the
  sent restore target (`displaced` or `DEF_VAL` fallback).
- Inside `IrSession::stop_after_privacy_refusal`, best-effort restore runs
  after `teardown_ir_after_privacy_refusal` confirms producer quiescence,
  leaving any un-restored `Applied` crash record on disk for the next
  un-shuttered session to reclaim.

### 6. Lock-protected `/var/lib/irlume/ir-roi/` crash recovery

To recover from `SIGKILL` or daemon crash without racing another process or
deadlocking `StreamMode`, `ir_roi.rs` stores per-camera two-phase JSON records
(`Prepared` -> `Applied`, mode `0600`, atomic temp-file rename without `fsync`)
under `/var/lib/irlume/ir-roi/<filing_key>.json`, serialized by a non-blocking
`flock(LOCK_EX | LOCK_NB)` on a stable inode
`/var/lib/irlume/ir-roi/<filing_key>.lock` (mirroring `stream_record.rs`):

- Contended lock skips ROI silently (`RoiApplyOutcome::Contended`). An
  unavailable lock/store skips ROI (`store_unavailable`) rather than mutating
  camera ROI without crash-recovery state.
- Write #2's `Prepared` record preserves Write #1's confirmed pair
  (`previous_applied_*`) alongside the pending target and original `displaced`.
- An existing `Applied` or interrupted `Prepared` record matching
  `(descriptor_sha256, interface_number)`:
  - If `restore_attempts >= 3` (`MAX_RESTORE_ATTEMPTS`), log a warning, keep
    the spent record, and stop further ROI writes on that camera.
  - If live `CUR` matches an attributable pair (the confirmed `applied` pair,
    an interrupted `Prepared` target whose SET reached the camera before
    `Applied` was published, or Write #1's `previous_applied` pair when
    Write #2 crashed before its SET ran) and differs from `displaced`, reclaim
    `displaced` so recovery/drop restores the original pre-crash value.
  - Otherwise (Write #1 `Prepared` whose SET never ran, camera reset on
    reboot/replug, or another tool moved ROI), unlink the stale record cleanly
    with zero writes.
- Both AppArmor profiles (`packaging/apparmor/usr.bin.irlumed` and
  `packaging/apparmor/usr.local.bin.irlumed`) and
  `scripts/check-packaging-parity.sh` add `/var/lib/irlume/ir-roi/*.lock rwk,`.
  `irlumed.service`, SELinux, `tmpfiles.d`, and `doctor` wire schemas remain
  unchanged.

### 7. Inter-burst controller, settle drain, and auth/enroll parity (INV-4, INV-7)

ROI writes happen strictly **between** bursts (never mid-burst, preserving
ambient subtraction and ADR-0031 §4 YUYV alternation):

- **Session controller (`IrWashoutRoiSession`):** Hard cap `MAX_ROI_WRITES_PER_ATTEMPT = 2`;
  Write #2 requires spatial deadband (`IoU < 0.75 || center_shift > 0.12`) and
  cooldown (`>= 450 ms`); optical no-op breaker trips if Write #1 fails to
  improve clipping (`new_sat >= prev_sat - 0.01`) and raw brightness
  (`new_raw_bright >= prev_raw_bright - 3.0`).
- **Probe/vote invalidation and paired settle drain (`drain_pair_for_roi_settle`):**
  Immediately after `RoiApplyOutcome::Applied`, clear retained probe frames on
  both `RgbSession` and `IrSession` (ADR-0021), clear `vit_scores`, and drain
  both streams non-stalling until `12` `Lit` frames (with `UVCM` metadata) or
  `24` total IR frames (without `UVCM`), hard-capped at
  `min(1_200 ms, remaining_deadline / 3)` (with deadline-bounded IR readiness
  waits so a stalled IR stream stops at the settle deadline rather than
  entering the 5-second dequeue timeout) and `28` IR frames. Skip ROI when
  `remaining_deadline < settle_cap + costliest_sample`. Cancellation, deadline
  expiry, privacy refusal (running `stop_after_privacy_refusal`), and transport
  errors propagate immediately. (Amended 2026-12-24 and 2026-12-25; see
  [Amendment 2026-12-24](#amendment-2026-12-24-closed-loop-early-settle-exit)
  and
  [Amendment 2026-12-25](#amendment-2026-12-25-rgb-tail-retention-during-roi-settle)
  below.)
- **Integration points:**
  - Managed concurrent authentication and `Request::VerifyTest` (ADR-0046) in
    `crates/irlume-auth/src/managed_pad.rs`.
  - Fresh-pair callers via `assess_with_fresh_pair_finish` (`roi_retry: Option<FreshPairRoiBudget<'_>>`):
    concurrent `irlume enroll` (`capture_scan_loop`) and non-managed concurrent
    `authenticate_once` allow one in-session washout ROI retry when deadline
    permits; standalone one-shot `assess_prepared` passes `None`.

### 8. Share-safe diagnostics (INV-6)

Diagnostics emit only coarse, non-PII labels (`roi_applied`, `roi_restored`,
`roi_circuit_breaker=erange|eio|noop|unsupported|readback_mismatch|spent_record|store_unavailable|store_unreadable|store_corrupt|store_conflict|store_write_failed`). Raw or normalized face
coordinates are never emitted outside privileged debug logs.

**Amended 2026-12-24 (Trace Schema 8):** Diagnostic traces record each
`apply_face_roi` attempt and each post-proactive `SettleExisting` settle drain
via the share-safe `ir_face_roi` event (closed outcome enum
`applied`/`disabled`/`unsupported`/`rejected`/`contended`/`circuit_broken`,
where `circuit_broken` reports hardware/store breaker outcomes from
`apply_face_roi` rather than session-level optical no-op skips in
`IrWashoutRoiSession`, a post-proactive `SettleExisting` drain emits a reactive
`applied` event carrying settle counts without issuing a second V4L2 write so
up to 3 `applied` events can appear across a 2-write attempt, and optional
settle frame counts are populated on every non-error
`drain_pair_for_roi_settle` return for reactive `applied` events, including
drains bounded by the settle deadline or 28-frame ceiling, and omitted on
proactive events or on error, cancellation, or unwind) and wall-clock
`ir_face_roi_settle` stage timing around `drain_pair_for_roi_settle`. Neither
record carries face coordinates, raw brightness, or biometric scores,
preserving INV-6. `irlume trace summary` renders `ir-face-roi:` alongside
`stages:` (labeling reactive `applied` events with omitted counts
`Applied (settle incomplete)`, and proactive events `Applied (proactive)` or
`<Outcome> (proactive)` via the optional schema-8 `proactive: true` field added
in [Amendment 2026-12-25](#amendment-2026-12-25-proactive-round-1-native-ir-face-ae-roi)).

## Consequences

- **Positive:** Close-range washout on Windows Hello IR cameras lacking manual
  exposure sliders is rescued automatically with `0 ms` overhead on healthy
  unlocks, full `VerifyTest` and enrollment parity, and clean cross-process
  crash recovery.
- **Negative / Costs:** Washout retries incur one bounded settle drain
  (`<= 1.2 s`, `<= 28` IR frames) after an ROI write, and AppArmor deployments
  add one lock-file rule (`/var/lib/irlume/ir-roi/*.lock rwk,`).
- **Neutral:** Older Linux kernels (`< 6.15`) and non-ROI cameras (such as
  Logitech BRIO `046d:085e`) compile cleanly and short-circuit on the first
  lazy probe with zero behavioral change.

## Acceptance tests

- `crates/irlume-camera/src/ir_roi.rs`: compile-time `RoiRect` layout (`16 B`,
  align `4`), inner-face inset and Chicony `left=240` offset clamping, edge
  shift-before-shrink and wraparound prevention, `ROI_AUTO`-first disabled
  endpoint probe, ASUS `MIN == MAX` acceptance without querying `MIN_VAL`,
  NexiGo `AUTO CUR=0x10` atomic `count = 2` commit, `-ERANGE` live `MAX`
  refresh and `DEF` restore fallback, readback mismatch immediate undo,
  `flock(LOCK_EX | LOCK_NB)` contention skip, `Prepared -> Applied` crash
  reclaim, post-reboot stale unlink, `MAX_RESTORE_ATTEMPTS = 3` cap, and
  quiescence/lease restore gates.
- `crates/irlume-camera/src/lib.rs` and `crates/irlume-camera/src/drain_retention_tests.rs`:
  `IrSession` drop-order, `pending_roi_settle_sensor_bbox` lifecycle,
  `stop_after_privacy_refusal`, and `drain_pair_for_roi_settle` RGB-only tail
  retention structural tests plus `sample_grey8_roi_luma` and
  `drain_pair_for_roi_settle` metadata/fallback/closed-loop-convergence/
  ceiling/RGB-retention/age-trimming/skew/error-clearing unit tests.
- `crates/irlume-auth`: INV-1..INV-8 policy tests (rejecting `SpoofNoIrFace`,
  `SecureDark`, `ExposureUnmeasurable`, stale pairs, PAD failures, multi-face,
  and out-of-range `face_frac`; accepting clipped `Uncertain` including
  BlazeFace rescue with raw brightness; verifying write cap, deadband,
  cooldown, no-op breaker, probe/ViT clear, settle drain, and `enroll`/
  `authenticate_once`/`assess_prepared` scoping).
- `scripts/check-packaging-parity.sh`: AppArmor lock-rule parity across
  `usr.bin.irlumed` and `usr.local.bin.irlumed`.

## Amendment 2026-12-24: Closed-loop early settle exit

Amends §7 (`drain_pair_for_roi_settle`) while keeping the original `12` `Lit` /
`24` IR / `28` frame / `min(1_200 ms, remaining_deadline / 3)` ceilings as the
fail-closed fallback bound:

- When `apply_face_roi` returns `RoiApplyOutcome::Applied`, `IrSession` records
  the single-use rotated sensor-coordinate face bbox (cleared on non-`Applied`,
  `stop_after_privacy_refusal`, and `recover()`, and consumed via `.take()` by
  `drain_pair_for_roi_settle`).
- On `Grey8` streams with a known clipping ceiling (`255` full-range / `235`
  limited-range), `drain_pair_for_roi_settle` samples raw face ROI mean luma
  and clipped pixel fraction in place (`sample_grey8_roi_luma`, zero
  allocation, honoring padded strides and sensor rotation).
- `RoiSettleTracker` exits early once clipping clears to `<= 0.05` (half of
  `IR_SATURATED_FRAC_MAX`), mean luma stays `>= 25.0`, and two consecutive lit
  observations stabilize within `[-3.0, +1.5]` luma units after a minimum
  pipeline-lag floor (`>= 4` `Lit` frames with `UVCM` metadata, or `>= 3`
  completed three-frame brightest-of-window samples without `UVCM`, resetting
  on the four-frame metadata fallback).
- Fail-closed guards: strictly adjacent `Dark`/`Lit` inversion (`>= 20.0` luma)
  disarms early exit permanently for that settle; clipped `Dark` or
  unclassified frames break the `UVCM` clean streak; any frame exceeding `0.05`
  clipping inside a non-`UVCM` three-frame window vetoes convergence for that
  window even when a higher-mean clean frame is selected; absent/non-finite
  stats reset active streak/window state; and non-`Grey8` formats or
  non-converging streams fall back unchanged to the §7 fixed ceilings.

## Amendment 2026-12-25: RGB tail retention during ROI settle

Amends §7 (`drain_pair_for_roi_settle`). Because §2
(`has_single_streaming_interface()`) restricts ROI writes to single-stream IR
VideoControl functions that cannot perturb the independent RGB stream,
discarding RGB frames non-retaining during settle forces Sample 2 to pay a full
cold `RGB_BURST = 5` wait (`~671 ms` at `7.45 fps` on `04f2:b6bf`) even when
fresh post-ROI RGB frames were just validated during settle:

1. **Defensive entry clear and RGB-only tail retention:**
   `drain_pair_for_roi_settle` clears retained frames on both `RgbSession` and
   `IrSession` at entry via `finish_roi_settle` (in addition to callers'
   pre-settle clears) and drains ready RGB frames through
   `RgbSession::discard_frame_retaining()` instead of `discard_frame()`.
   Retention reuses the ADR-0021 `DrainRetention` ring (bounded to
   `RGB_BURST = 5`, front-trimmed by `MAX_RETAINED_FRAME_AGE = 500 ms`,
   rollback valve `IRLUME_DRAIN_RETENTION=0`) while
   `RoiSettleSummary.rgb_frames` continues counting every drained RGB frame.
2. **IR remains strictly non-retaining:** IR frames during settle continue
   through `IrSession::discard_frame_for_roi_settle` (`TrackedStream::next()`),
   so Sample 2 always captures a fresh post-convergence IR burst.
3. **Fail-closed cleanup and control precedence:** Any cancellation, deadline
   expiry, IR privacy refusal, RGB/IR transport or continuity error, or panic
   unwind inside `drain_pair_for_roi_settle` clears retained frames on both
   streams before returning or unwinding. RGB and IR control checks merge via
   `paired_processing::merge_checks` (`Preempted` takes precedence over
   `DeadlineExpired`).
4. **Iteration-0 freshness trimming and cross-spectrum skew:** Before a burst
   commits its first contributor (`burst_started == false`),
   `TrackedStream::pop_retained_probe_frame` front-trims any leading drain frame
   that crossed `MAX_RETAINED_FRAME_AGE` (`500 ms`) after
   `take_retained_probe_frames` (falling back cleanly to fresh dequeues if all
   expired), while preserving the fail-closed `TimedOut` refusal once
   `burst_started == true` so non-contiguous runs cannot be spliced mid-burst.
   With `MAX_RETAINED_FRAME_AGE = 500 ms`, retained RGB frames (including
   4-retained + 1-fresh bursts on `7.45 fps` cameras) remain well within
   `MAX_CROSS_SPECTRUM_SKEW` (`3 s`) against Sample 2's fresh IR burst.

## Amendment 2026-12-25: Proactive Round-1 native-IR face-AE ROI

Amends §1, §7, and §8 while preserving ADR-0019 fail-closed PAD, Policy A
rejection (INV-1..INV-8), `#426` non-clobbering restore, and crash recovery.

Empirical traces on HP/Chicony `04f2:b6bf` (`#1399`) showed that Round 1
typically starts clean (`ir_saturated_frac = 0.001..0.039`, casting Vote 1
`RgbPadPending`) before global full-frame auto-exposure overshoots `~0.53 s`
later on Round 2 (`0.178..0.251`, `Uncertain`). Waiting for Round 2 to wash out
discards Vote 1, pays a reactive settle drain, and restarts the 5-vote RGB PAD
streak from zero (`2.7-3.4 s` lost), while an A/B series on `04f2:b6bf`
confirmed firmware honors `CT_REGION_OF_INTEREST_CONTROL`.

1. **Rollback valves:** `IRLUME_IR_FACE_ROI_PROACTIVE=0` disables proactive
   Round-1 ROI while leaving reactive washout-only ROI active.
   `IRLUME_IR_FACE_ROI=0` disables all native-IR Face-AE ROI, including
   proactive, with zero proactive probes or writes.
2. **Scoped Round-1 admission:** Limited strictly to managed concurrent
   authentication and `Request::VerifyTest` (enrollment and one-shot
   `authenticate_once` stay washout-only). `ir_proactive_roi_candidate` admits
   a candidate on Round 1 (`writes == 0`, `!proactive_attempted`,
   `circuit_broken.is_none()`, `vit_scores_len == 0`) if and only if all hold:
   - `IRLUME_IR_FACE_ROI_PROACTIVE` and `IRLUME_IR_FACE_ROI` are enabled;
   - Outcome is `OutcomeKind::RgbPadPending` (clean `Verdict::Live` visible+IR
     pair waiting on remaining RGB PAD votes; never `Spoof`, `SpoofNoIrFace`,
     `Uncertain`, `NoFace`, `BelowThreshold`, `Granted`, or `SecureDark`);
   - `stale_pair == false`, `ir_ceiling_known == true`;
   - Neither `rgb_pad` nor `ir_pad` recorded a PAD failure, `rgb_pad` is
     `Pending` or finite `Score < VIT_PAD_THRESHOLD`, and `ir_pad` passed below
     `IR_PAD_THRESHOLD`;
   - Single unambiguous native-IR face (`ir_count == 1`, finite `ir_top` bbox,
     `0.12 <= face_frac <= 0.75`, with full-frame INV-3 verification if
     `ir_used_roi` is ever true);
   - Raw unsubtracted `0.0 <= ir_saturated_frac <= IR_SATURATED_FRAC_MAX`.
3. **Fire-and-forget between Round 1 and Round 2:** Issues only the `~1 ms`
   atomic `CT_REGION_OF_INTEREST` commit (`ir.apply_face_roi`). Never clears
   `vit_scores`, `speculative_candidate`, retained probe frames, or
   `tracked_roi`, and never runs `drain_pair_for_roi_settle` (preserving Vote 1
   so converging cameras grant in 5 rounds total; non-ROI cameras return
   `Unsupported` once on Round 1 and trip the session circuit breaker with zero
   further probes).
4. **Proactive-to-reactive transition safety net:** A proactive `Applied` write
   records `writes = 1` with `washout_baseline = None` so a subsequent
   mid-convergence clipped Round 2 (`Uncertain`, `sat > 0.10`) never falsely
   trips `roi_circuit_breaker=noop` against Round 1's clean saturation:
   - If the face stayed within spatial deadband (`IoU >= 0.75 && shift <= 0.12`),
     `IrWashoutRoiSession::plan_reactive` runs `SettleExisting` (one bounded
     `drain_pair_for_roi_settle` with `IrSession::refresh_pending_roi_settle_bbox`,
     clearing votes/probes/tracked ROI without issuing a redundant second V4L2
     write), records that clipped round as `washout_baseline` in place while
     preserving Write #1's ROI box, write timestamp, and Write #2 budget, and
     emits a reactive `ir_face_roi` (`outcome: applied`, `proactive: false`)
     event carrying settle counts alongside `ir_face_roi_settle` timing.
   - If the face shifted past deadband after the `450 ms` cooldown,
     `plan_reactive` issues Write #2 (`ApplyAndSettle`) and records the clipped
     baseline.
   - Any subsequent clipped round after `washout_baseline` is set applies the
     existing optical no-op breaker (`new_sat >= prev_sat - 0.01` and
     `new_raw_bright >= prev_raw_bright - 3.0`).
5. **Trace Schema 8 backward-compatible flag:** `TraceEventKind::IrFaceRoi`
   is emitted for each `apply_face_roi` attempt and for a post-proactive
   `SettleExisting` settle drain (which emits a reactive `applied` event with
   settle counts without issuing a second V4L2 write, so up to 3 `applied`
   events can appear across a 2-write attempt). It adds an optional
   `proactive: bool` (`#[serde(default, skip_serializing_if = "is_false")]`),
   omitted on all reactive events and always paired with omitted settle counts
   on proactive events. `irlume trace summary` renders proactive events as
   `Applied (proactive)` (or `<Outcome> (proactive)`) rather than
   `Applied (settle incomplete)`, while reactive interrupted settles keep
   `Applied (settle incomplete)`.

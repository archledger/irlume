# ADR-0021: Bounded reuse of delivered-rate evidence across capture sessions

## Status

Accepted; implemented in #717 and shipped in v0.13.0
(`crates/irlume-camera/src/rate_amortization.rs`). Amendment after ship: a
probe miss now escalates to a 15-delta window before the full 30-delta fill,
and amortization was extended to the concurrent pair fill; see
`CONTINUITY_PROBE_ESCALATED_DELTAS`.

## Context

A sequential capture pair cannot stream RGB and IR at once, so every
authentication attempt pays, per stream and serially: open, negotiate, the
role startup flush, and a 30-delta delivered-rate observation window whose
frames are all discarded (~2.1-2.7 s per stream at the ~15 fps fleet floor).
Measured on the BRIO sequential pair, full authentication is ~10.7 s of which
only ~1.9 s is the IR evidence burst; the rate windows paid twice, serially,
are the dominant contributor (~4-6 s).

`rate_gate`'s own contract states what the window is: TRANSPORT-HEALTH
evidence (a degraded USB link, a starved stream, a demoted schedule), not
the anti-injection control; camera identity is pinned by `verify_pinned` at
open, and an injected stream can deliver any rate it likes, floor included.
Independent of any reuse, the per-frame path already judges `meets_floor`
on EVERY dequeued frame after the fill, sliding the 30-delta ring through
the whole burst, with a typed BelowFloor refusal on failure.

Prior measurement (the slice-8 design) found five- and ten-delta windows
INVALID as sole admission evidence. This ADR does not propose judging from
five deltas alone.

## Decision

A capture session may skip the 30-delta fill and admit on a continuity
probe when ALL of the following hold:

1. The same node and stream role, in this same process, previously
   completed a full 30-delta window that met its floor.
2. That completion is no older than the staleness bound: 5 minutes
   originally, 24 hours since the 2026-09-22 amendment below.
3. No invalidating event occurred for that key since: a stream recovery
   epoch, a dequeue I/O error, or a failed probe all remove the entry.
4. The role startup flush still runs (the probe measures THIS session).
5. A probe of exactly 5 positive deltas, judged by the same exact integer
   `meets_floor` arithmetic used everywhere else, clears the same floor
   with the same tolerance. On probe failure the session escalates to a
   15-delta window (shipped amendment) and then falls back to the full
   30-delta fill, and the cached entry is invalidated.

After a probe admission, every subsequent dequeued frame continues to be
judged per-frame by the sliding ring exactly as before; the ring simply
starts at 5 entries and grows during the burst. Reported evidence carries
the honest window count (5, then growing), and no downstream consumer
gates on the count (the auth path reads sequence-gap evidence only).

The reuse can be disabled with `IRLUME_RATE_AMORTIZATION=0` as the rollback
valve.

## Security and correctness argument

- The gate being amortized is transport health, not identity or
  anti-injection (identity stays per-open via `verify_pinned`).
- Freshness becomes bounded-staleness: the probe confirms the current
  session delivers above floor for its first ~5 deltas, and the per-frame
  sliding judgment covers the rest of the burst. A degradation that begins
  after the probe produces a typed BelowFloor refusal on the next judged
  frame, the same enforcement a burst always had.
- Five deltas alone were measured insufficient as SOLE evidence; here they
  are a continuity confirmation of a prior full window, and the sole
  evidence path (no cache hit) is unchanged at 30.
- A stream that cannot clear the probe re-pays the full fill, so the change
  cannot turn a failing stream into a passing one; it can only shorten the
  machinery of streams that are currently delivering at floor.

## Consequences

- On the second and later sequential attempts per process, per-stream
  machinery drops from ~2.7 s to ~0.4-1.0 s (flush plus probe), cutting
  full sequential authentication by roughly 4-5 s.
- The first attempt per process is unchanged (full fills populate the
  cache).
- The cache is process-local memory keyed by node path and role; a
  replugged or re-pinned camera is caught by `verify_pinned` at open, and
  error-path invalidation removes stale entries aggressively.

## Amendment 2026-09-22: staleness bound raised to 24 hours

Measured on the NexiGo N930W pair on archhost with the schema 4 trace
stages: back-to-back attempts admit on the probe and spend about 2.2 s in
rate establishment (the IR stream's start-up), while an attempt 9 minutes
after the previous one found the cache expired and spent 3.8 s re-paying
the full 30-delta fill. Unlocks after more than five minutes away are the
common case, so the 5-minute bound made the amortization miss most real
unlocks.

The security argument above does not depend on the bound's value: a
session is admitted by its own probe (5 deltas, escalating to 15) through
the same floor arithmetic, every later frame is judged by the sliding ring,
a failed probe re-pays the full fill and invalidates the entry, and camera
identity is re-pinned at every open. The bound only states how long ago the
stream's full shape was last observed in this process. It is now 24 hours,
a working day of unlocks; the entry is still removed by every invalidating
event and by a daemon restart, and `IRLUME_RATE_AMORTIZATION=0` still
disables reuse.

## Amendment 2026-10-05: parked buffers before paired admission

Native capture may park at most two ERROR-marked startup buffers before delivering
a sound frame, provided the original ring retains capacity. Those buffers stay
unviewed and unrequeued until teardown. The paired startup fill may consume only
this exact operation-specific pending return before any observation, prior health
admission or recovery epoch. Companion cancellation, deadline, endpoint, privacy
and producer checks run between every attempt. A Parked return counts neither as
a sound startup flush nor as delivered-rate evidence.

Handling a Parked return prevents this stream's continuity-probe admission. Once
both preparation workers have finished and joined, any handled Parked revokes
both streams' cached completions, prior readiness and windows. One additional
bounded fill on the same serviced streams owes a fresh sound seed and full
30-delta window on both sides after the last Parked. A second pending phase is
not admitted. A failed Parked preparation or fresh phase also revokes both sides
before returning its original refusal. The same role floors and subsequent
sliding judgments remain in force. Other Interrupted returns, uncertain queue or
start failures, third startup errors, post-sound corruption, exhausted rings and
authority refusals remain terminal; no hidden restart or device replacement occurs.

This corrects the paired startup policy's propagation of a pending return that
adaptive single-stream warm-up already handles. It does not establish why a device
reported ERROR, qualify concurrent split capture or enable split authentication
(#995; ADR-0032).

## Amendment 2026-10-09: held-side faults invalidate their rate evidence explicitly

The held-pair failover change (#1033) ends in-place stream recovery on the
held concurrent pair path. The recovery epoch was the only invalidation that
path performed: it revoked the faulted role's amortization entry as a side
effect of renegotiating the broken stream. The failover now revokes that
entry explicitly instead. Every capture fault the capture call itself
returns (the `denoised`/`capture_with_stats` callbacks), other than
Preempted or DeadlineExpired, calls `invalidate_rate_evidence` on the
faulted role's session before the pair fails over (both on the
`assess_full_with_finish` held pair and on the managed collector's pair),
revoking exactly the cache entry the recovery epoch revoked, keyed by that
session's own amortization key. The below-floor refusal case named in #1033
is covered by that explicit call when it surfaces from the capture call. A
fault the pair folds in after the callback returned successfully (a
drain-phase continuity, rate or privacy failure) does not reach the explicit
call; that gap existed before #1033 as well (those paths never recovered
either) and the fallback's probe re-measures this session, so it stays
recorded here rather than closed by this change. Both
held sessions are then discarded; the mandatory sequential fallback's fresh
one-shot session for the faulted role re-pays the full 30-delta fill, while
the healthy role's cached entry stays valid and its fallback session may
still admit on the probe, as before.

One-shot capture paths are unchanged. Their pre-existing invalidation gaps
remain out of scope here: a fill-time hard fault returned from
`next_discarded` and a fill-time `observe_success` failure (also
`next_discarded`) do not invalidate the amortization entry. Neither was
introduced by this change.

## Amendment 2026-12-11: end parked preparation once both streams observe a sound frame

Amends the 2026-10-05 parked-buffer preparation phase: when either stream
handles a pre-observation `Parked` return during the paired preparation phase,
both preparation windows are unconditionally revoked before the fresh post-park
fill. Waiting for a full 30-delta preparation pass before discarding it doubles
startup time on slow-RGB cameras (measured at ~8.6 s on a 7.46 fps RGB stream in
#1399). Once any `Parked` buffer has been handled in the preparation pass and
both streams have observed at least one sound (non-corrupt, successfully
delivered) frame, the preparation pass exits early without admitting probes or
recording completions; both streams are still revoked before the fresh pass owes
the full 30-delta post-park window on both sides.

## Amendment 2026-12-12: allow a fresh continuity probe after parked preparation

This replaces the unconditional cache revocation and full refill in the
2026-10-05 and 2026-12-11 amendments. A bounded `Parked` return before the
first observation tells us nothing about the rate of subsequent frames.
Requiring both streams to repeat a full measurement can be expensive:
#1399 reports 4.89 s in rate establishment. That trace does not establish
whether Irlume parked a buffer.

After both workers join, discard both preparation windows, probe admissions
and trace records. Keep the original streams and continuity trackers. A fast
worker can finish a full window before its peer reports `Parked`, so neither
worker may publish a completion until the pair finishes a successful pass
without a parked buffer. Date each window when its worker finishes so the
wait for its peer cannot extend the 24-hour limit.

Run one fresh pass. Each stream repeats its startup flush, checks its own
node and role in the process-local cache and takes a new seed. Only a still
valid full window from before preparation, at most 24 hours old, permits a
5-delta probe. Widen it to at most 15 deltas if needed. A miss revokes that
entry and starts a fresh 30-delta window. Missing or stale entries and
`IRLUME_RATE_AMORTIZATION=0` require the full window directly. Only a full
window that meets the floor can renew an entry, including one completed
while draining for the other stream.

If parked preparation or the fresh pass fails, revoke both admissions and
both cache entries and return the error. Count a parked return even if the
post-dequeue control check reports cancellation or an expired deadline;
the control error still takes precedence. A second pending phase also fails.
The two-buffer limit, per-frame sliding floor checks, device pinning and
required anti-spoofing samples still apply. `RateEvidence` describes the
fresh pass; its offset includes the time spent in preparation.

## Amendment 2026-12-14: renew IR from a completed verification

A short probe can grow into a full window while the managed collector is
already capturing and draining the pair. Use that measurement for a later
IR startup. This changes neither the current admission nor the evidence
required for a match.

1. Only a stored, qualified concurrent pair on the first managed attempt
   of an ordinary verification can contribute. Require a live grant after
   a completed RGB PAD vote in exactly five validated pairs, with no
   presence retry, fallback or runtime demotion. A dark grant without
   that vote does not renew IR. This covers
   service-less verification, greeters and screen unlocks. Credential
   release, privileged prompts and forced schedules do not renew IR.
2. IR must have entered on a continuity probe. RGB must also have entered
   on a probe, or passed its own mandatory stale full window both when
   first ready and at startup completion. In that case ordinary startup
   records RGB and the new record is a read-only prerequisite. Neither
   role may substitute a newer record for the one that admitted its probe.
3. Both streams must finish with 30 positive intervals at their usual
   floors. Neither may have a corrupt observation or a recovery epoch.
   IR must have no sequence loss. RGB may have gaps already counted at
   its own admission, but no further loss, including while draining for
   IR. Preserve the original counts. A parked preparation contributes no
   rate window or admission. Date the measurement at the last successful
   checked dequeue, never at grant or publication.
4. Carry only a one-use transport update through normal decision delivery
   and RGB-first teardown (ADR-0027). A channel send is not a socket write.
   The worker publishes only after final engine success and confirmation
   of a complete, admitted live reply and a successful retry reset. It
   never waits for the writer. A late acknowledgement loses the update.
5. Recheck both controls, the rollback switch and the identity and age of
   both records. Under the cache lock replace only the IR timestamp. If
   either entry expired, was removed or was replaced, even at the same
   instant, do nothing. Contention or an unconfirmed shutdown also skips
   the update. No image, template, score or account identifier enters
   this cache. The next request still pins the cameras, flushes and
   measures both streams. The 24-hour limit, probe escalation, sliding
   checks and password fallback are unchanged.

In a controlled BRIO comparison with simulated cache ages, two ordinary
starts after expiry measured 30 intervals on each role. The corresponding
renewed starts measured 30 RGB and 5 IR intervals and reached rate readiness
466 and 462 ms earlier. Both follow-ups still measured 5 and 5. These were
two comparisons of the private experiment, not a desktop unlock guarantee.

## Amendment 2026-12-16: retain validated post-flush probe frames and opt-in parallel pair startup

Once paired rate establishment passes its full continuity probe (5 deltas,
escalating to 15) or full 30-delta floor check with zero parked startup
buffers, discarding the already-validated post-flush frames forces Sample 1 to
wait for another full RGB and IR burst. On warm repeats, paired authentication,
enrollment, and verify-test sessions may now retain a bounded ring of those
post-flush frames for reuse in Sample 1 without altering the ADR-0021
admission barrier, floor arithmetic, parked-buffer rules, or ADR-0031 checks:

1. **Bounded raw-payload retention:** `TrackedStream` keeps at most `IR_BURST`
   (10) raw V4L2 payload buffers for IR after its 5-frame startup flush and at
   most `RGB_BURST` (5) raw V4L2 payload buffers for RGB strictly after AE
   warm-up settles (`1 + ae_warmup` discards skipped first). Frames are stored
   as raw V4L2 payload bytes, never pre-decoded pixels, so attested YUYV IR
   streams (`ADR-0031` section 4) still inspect every retained and fresh frame
   through `YuyvContentLatch::observe` before decode in contiguous sequence
   order.
2. **Metadata correlation and fail-closed clearing:** While retaining IR probe
   frames, `establish_pair_rate` drains kernel metadata on every dequeue
   (`drain_bounded(0)` during startup flush and `drain_bounded(32)` post-flush)
   so the 8-buffer kernel metadata ring never overflows, then retains only the
   timestamps matching the buffered frames. Any parked startup buffer, corrupt
   frame, stream error, privacy refusal, admission reset, stream recovery,
   warm-up discard, `disable_rate_amortization`, age over 500 ms, or
   `IRLUME_RETAINED_PROBE_BURST=0` clears retained frames immediately and falls
   back to fresh capture. When RGB still owes AE warm-up discards at
   `capture_pair_with`, retained IR frames are cleared so RGB and IR stay
   aligned in wall time. Diagnostic sessions keep probe retention disabled.
3. **Opt-in parallel pair startup with one-shot RGB-first fallback:**
   `establish_pair_rate` keeps RGB-first activation (`PairStartupOrder::RgbBeforeIr`)
   as the default for all unprofiled, single-interface, and split pairs
   (`ADR-0032`). Opting in with `IRLUME_PARALLEL_STREAM_START=1` (or a future
   profile opt-in on distinct USB streaming interfaces) selects
   `PairStartupOrder::ParallelWithRgbFallback`, skipping the blocking
   RGB-before-IR prime so both streams start concurrently during paired rate
   establishment. If a recoverable UVC startup error (`ENOSPC`, `EIO`,
   `EBUSY`, `EPIPE`, `TimedOut`, `WouldBlock`) occurs before both streams
   deliver a sound frame, the pair is recorded in a process-local blocklist,
   both sessions recover, and one sequential `RgbBeforeIr` pass runs; all later
   requests for that pair in the daemon process start RGB-first directly.
   Privacy refusals, deadline expiration, cancellation, unconfirmed shutdowns,
   and lease errors never trigger fallback. `IRLUME_PARALLEL_STREAM_START=0`
   forces RGB-first startup unconditionally.

## Amendment 2026-12-18: retain validated frames from a clean post-park pass

Amends the 2026-12-16 retention amendment for cameras whose driver consistently
parks a bounded `V4L2_BUF_FLAG_ERROR` startup buffer before the first sound
frame (for example `04f2:b6bf` in #1399, which parks 1 IR startup buffer on
every concurrent start).

When a bounded startup park happens during RGB priming (`start_rgb_before_ir`)
or during Pass 1 of paired rate establishment, the parked buffer is isolated
before any completed window is admitted, Pass 1's windows, admissions, and
retained frames are cleared, and the fresh paired pass starts from a clean
flush (`startup_flush`) with fresh continuity and rate windows. Requiring zero
historical parks across earlier passes disabled probe retention permanently on
these cameras even though the completed pass itself had zero parked buffers,
forcing Sample 1 to pay a full fresh RGB and IR burst after Pass 2 (about
671 ms cold and 268-402 ms warm on `04f2:b6bf` at 7.45 fps concurrent RGB).

1. **Completed-pass park gate:** Probe-frame retention is now gated on zero
   parked startup buffers inside the completed paired pass itself (`parked == 0`
   on both streams during that pass), rather than on `parked_startup_buffers == 0`
   across earlier priming or discarded Pass 1 preparation. Priming never retains
   frames, any park during Pass 1 clears both streams' retained rings before
   Pass 2 starts, and Pass 2 runs its fresh IR startup flush (draining metadata
   to zero) before retaining any post-flush Pass 2 frames.
2. **Preserved fail-closed invariants and telemetry:** Every other 2026-12-16
   clearing rule stays unchanged: any park inside Pass 2 fails closed and clears
   both rings, any corrupt observation in priming, Pass 1, or Pass 2 leaves
   `tainted_by_corruption` set for the session, both streams re-check
   `current_window_meets_floor()` at Pass 2 exit before metadata retention and
   again in `take_retained_probe_frames`, `AE_WARMUP` discards, `YuyvContentLatch`,
   `MAX_RETAINED_FRAME_AGE` (500 ms), live privacy boundary checks, and
   `IRLUME_RETAINED_PROBE_BURST=0` all continue to apply, and `RateEvidence`
   continues to report the priming and Pass 1 `parked_startup_buffers` count.

## Amendment 2026-12-19: default parallel pair startup for distinct streaming endpoints

Amends clause 3 of the 2026-12-16 amendment: non-split UVC pairs whose fd-bound
descriptors prove distinct streaming endpoints now default to
`PairStartupOrder::ParallelWithRgbFallback`, removing the blocking RGB-before-IR
prime (~213-400 ms on measured Logitech BRIO and ASUS Zenbook UX5406SA pairs)
without relying on manual env opt-in or per-model profile files:

1. **Three distinct-streaming-endpoint topologies:** Default parallel startup
   activates only when both `RgbCamera` and `IrCamera` carry fd-bound USB
   descriptor context and satisfy one of:
   - distinct physical USB devices (`rgb.usb_devpath != ir.usb_devpath`, for
     example ThinkPad T480 dual USB modules or an external webcam plus internal
     IR camera),
   - distinct VideoControl interfaces on the same USB device (`rgb.vc_interface
     != ir.vc_interface`, for example ASUS `3277:0059` and NexiGo `3443:c803`),
     or
   - the same VideoControl interface on the same USB device whose active
     configuration `VC_HEADER.baInterfaceNr[]` lists at least two distinct
     VideoStreaming interfaces (`vc_streaming_interface_count >= 2`, for example
     Logitech BRIO `046d:085e` VC 0 owning VS 1 and VS 2).
   Missing USB context, non-UVC/virtual devices, missing or malformed
   VideoControl descriptors (`vc_streaming_interface_count == 0` on either
   side), and shared single-VS functions remain `RgbBeforeIr` by default.
2. **Symmetric profile opt-out and preserved safety boundaries:** An explicit
   schema-v2 profile setting `parallel_stream_start = false` on either the RGB
   or IR device selects `RgbBeforeIr` (unless overridden by
   `IRLUME_PARALLEL_STREAM_START=1`). Split pairs (`ADR-0032`),
   `IRLUME_PARALLEL_STREAM_START=0`, and process-blocklisted pairs are clamped
   unconditionally to `RgbBeforeIr`. On an unprofiled camera that hits a
   recoverable startup error before both streams observe a sound frame, the
   existing once-per-process `recover_both()` (cleanly restoring and re-enabling
   the IR emitter) + `PARALLEL_STARTUP_BLOCKLIST` + one-shot `RgbBeforeIr`
   fallback handles recovery in place and keeps all later requests in that
   daemon process on `RgbBeforeIr`. Privacy refusals, cancellations, deadlines,
   shutdown faults, and lease errors never trigger fallback, and
   `enforce_pair_retention_skew_guard` continues clearing retained IR frames
   whenever RGB still owes AE warm-up discards.

## Amendment 2026-12-19: inter-vote drain retention during paired processing

Between consecutive votes of the 5-sample RGB PAD vote (`VIT_PAD_VOTE_N = 5`),
`irlume_camera::process_pair_while_draining` already runs two scoped threads
draining the held `RgbSession` and `IrSession` while CPU inference (YuNet,
ViT-PAD, and IR assessment) runs on Sample `k`. Previously, every validated
frame dequeued during that ~200-400 ms inference window was discarded, forcing
Sample `k + 1` to wait serially after inference for another concurrent
`RGB_BURST` (5 frames) / `IR_BURST` (10 frames) capture window.

Retaining the freshest bounded raw-payload tail from those already-validated
drain dequeues overlaps Sample `k + 1`'s camera capture directly behind
Sample `k`'s inference with zero changes to model weights, thresholds, burst
sizes, or PAD voting:

1. **Dedicated `DrainRetention` ring with recycled payload slots:**
   `TrackedStream` carries a `DrainRetention` ring (`RGB_BURST = 5` for RGB,
   `IR_BURST = 10` for IR) strictly separate from `ProbeRetention`. Ordinary
   `TrackedStream::next()` calls clear both rings, while
   `drain_pair_frame_retaining` preserves `DrainRetention` across consecutive
   drain dequeues and reuses the evicted oldest `Vec<u8>` buffer on ring
   overwrite to avoid steady-state full-frame heap churn.
2. **Metadata correlation and attested-emitter parity:**
   `IrSession::discard_frame_retaining` drains kernel metadata via
   `log.drain_bounded(MAX_RETAINED_META)` (`32` entries, exceeding both the
   8-buffer kernel ring and `IR_BURST = 10`), and `capture_with_stats_inner`
   consumes those retained records through `begin_ir_burst_metadata` ->
   `begin_burst_preserving_retained()`. On attested YUYV IR streams
   (`ADR-0031` section 4), `discard_frame_retaining` verifies
   `self._mode.still_active()` both before and after each dequeue and clears
   the ring immediately if the emitter control moved, and every consumed raw
   payload still passes through `YuyvContentLatch::observe` in contiguous
   sequence order before decode. `IrSession::discard_frame_with_illumination`
   also drains bounded to `MAX_RETAINED_META`.
3. **Fail-closed invalidation and independent rollback:**
   Every retained frame must satisfy `sequence.gap() == 0`, no sequence or
   timestamp discontinuity, `TimestampClock::Monotonic`, positive floor-passing
   `DeliveredRateEvidence`, RGB `ae_warmup_satisfied()`, and per-frame
   freshness `<= MAX_RETAINED_FRAME_AGE` (500 ms; older leading frames are
   front-trimmed so only the fresh contiguous tail is consumed). Recheck
   age at each drain-frame delivery. If a frame expires after selection,
   refuse the burst to avoid skipping a contributor mid-sequence. Any transport,
   continuity, privacy, lease, cancellation, or deadline error (or panic unwind
   in `process_pair_while_draining`), any stream recovery epoch advance, any
   washout ROI `clear_retained_probe_frames()`, or any corrupt observation
   clears retention immediately (with corruption tainting the session). Every
   popped retained frame still passes `pop_retained_probe_frame`
   (`control.check_io()` and `check_dequeue_boundary()` / `V4L2_CID_PRIVACY`).
   `IRLUME_DRAIN_RETENTION=0` disables inter-vote drain retention independently
   of `IRLUME_RATE_AMORTIZATION` and `IRLUME_RETAINED_PROBE_BURST`.
4. **Honest P3 inference boundary (Tier 2.2):**
   This change leaves `RGB_BURST = 5`, `IR_BURST = 10`, `VIT_PAD_VOTE_N = 5`,
   `heavy_pool()`, and `liveness_vit.onnx` completely untouched. Replacing or
   quantizing `liveness_vit.onnx` (for example via own-rig distillation or
   static INT8/QDQ quantization) remains gated on clean-BOM model weights and
   full P3 FMR/IAPAR qualification before shipping.

## Amendment 2026-12-20: first-frame watchdog expiry ends parallel startup

Clarifies clause 3 of the 2026-12-16 amendment and clause 2 of the first
2026-12-19 amendment. While an authentication window is active, a first-frame
startup watchdog (`IRLUME_FIRST_FRAME_TIMEOUT_MS`, 5 s by default, clipped by
the window) bounds each stream's wait for its first sound frame. Its expiry
is a typed `FirstFrameTimedOut` boundary, not one of the recoverable UVC
startup errors those clauses list:

1. **No fallback on watchdog expiry:** A `ParallelWithRgbFallback` startup
   that ends in this expiry does not run `recover_both()`, does not add the
   pair to `PARALLEL_STARTUP_BLOCKLIST` and does not retry `RgbBeforeIr`; the
   request fails with `StartupTimedOut`. Silence alone does not show that the
   startup order caused it, and a second watchdog budget would extend the wait
   on a camera that delivers nothing.
2. **Recoverable errors keep the fallback:** A recoverable startup error the
   driver reports before both streams observe a sound frame (for example
   `ENOSPC`, `EIO`, `EBUSY` or `EPIPE`) keeps the one-shot `RgbBeforeIr`
   fallback and the process-local blocklist.
3. **Operator action for order-sensitive pairs:** A pair that stays silent
   only when both streams start together can therefore time out again on
   later requests. `IRLUME_PARALLEL_STREAM_START=0` starts RGB first for such
   devices and keeps the watchdog. `IRLUME_FIRST_FRAME_TIMEOUT_MS=0` disables
   the watchdog and restores the multi-window warm-up budget and the
   timeout-driven fallback. Startup order is separate from the capture
   schedule: neither setting switches a pair between concurrent and
   sequential capture.
4. **Cooperative bound:** The watchdog clips poll waits and is checked when
   driver calls return. It does not interrupt a blocked driver call, so it
   gives no absolute wall-clock bound.

## Amendment 2026-12-22: credit clean Pass-1 discards toward Pass-2 startup flush

Amends clause 1 of the 2026-12-18 amendment. When Pass 1 exits early because
only one stream parked a startup buffer (for example RGB parking during cold
auto-exposure on Logitech BRIO `046d:085e`) while the peer stream stayed open
without restarting or parking, Pass 2 no longer duplicates the peer's already
completed `STREAMON` startup flush:

1. **Fail-closed Pass-2 flush credit (`pass2_startup_flush_count`):** Before
   and after Pass 1, `establish_concurrent_rate_with_obs_hooks` snapshots each
   stream's observation count, sound observation count, sequence span sum,
   recovery-epoch flag, and corruption-taint flag (`Pass1StreamSnapshot`). A
   stream credits its clean Pass-1 sound observations toward
   `startup_flush(role)` only when it did not park during priming or Pass 1,
   neither entered nor held a pending recovery epoch, had zero corruption taint
   and zero corrupt dequeues, and observed a contiguous Pass-1 sequence span
   with zero dropped frames (`sequence_span_sum` delta equals `observations`
   delta). Any ambiguity, underflow, park, recovery, corruption, or sequence
   gap fails closed to the full `startup_flush(role)`. Every stream still
   discards at least `startup_flush(role)` clean post-`STREAMON` frames before
   Pass 2's fresh rate window begins.
2. **Explicit Pass-1 to Pass-2 metadata boundary reset:** Even when a clean IR
   peer owes zero additional Pass-2 startup flushes,
   `establish_concurrent_rate_with_obs_hooks` invokes each stream's dequeue
   observation hook with a `None` boundary marker after resetting Pass-1
   admissions and retained rings and before Pass 2 begins.
   `run_concurrent_pair_rate_with_rgb_hook` drains IR metadata
   (`ir_meta.drain_bounded(0)` and `ir_uvch.drain()`) on that boundary marker
   without calling the RGB pass hook, preserving full Pass-1/Pass-2 metadata
   and retention isolation.

## Amendment 2026-12-23: fd-scoped IR-first STREAMON for Logitech BRIO paired rate startup

Amends clause 1 of the first 2026-12-19 amendment for fd-bound Logitech BRIO
(`046d:085e`) shared VideoControl (`VC 0 -> VS [1, 2]`) pairs under `uvcvideo`.
Direct V4L2 measurements on Logitech BRIO show that RGB `VIDIOC_STREAMON`
blocks in hardware/firmware for 812-862 ms across all negotiated formats, IR
`VIDIOC_STREAMON` takes 238-248 ms serialized behind VC 0, simultaneous
`VIDIOC_STREAMON` on both interfaces can fail with `-EIO` in firmware, and
starting RGB before IR parks an error-marked RGB startup buffer (`rgb err=1`)
on 6/6 trials (`1590-1622 ms` to both streams ready) whereas issuing IR
`VIDIOC_STREAMON` immediately before starting RGB yields `err=0` on both
streams and overlaps IR's first-frame settle behind RGB's `STREAMON`
(`1362-1372 ms`, `-246 ms` mean):

1. **Fd-scoped `PairStartupOrder::IrBeforeRgbWithFallback`:**
   `UsbStreamEndpointInfo` derives `brio_ir_first_endpoint` from the already
   collected fd-bound `FdCameraContext` (`brio_ir_reopen_endpoint(ctx)` and
   `vc_streaming_interface_count >= 2`). When both RGB and IR share the same
   `usb_devpath` and `vc_interface` and both match `brio_ir_first_endpoint`,
   `resolve_pair_startup_order` selects `IrBeforeRgbWithFallback`.
2. **Pre-dequeue `start_streaming` with live privacy/lease enforcement:**
   `establish_pair_rate_target` calls `TrackedStream::start_streaming()` on IR
   before `run_concurrent_pair_rate()` spawns both drain threads.
   `CameraStateStream::start_streaming` enforces `check_dequeue_boundary()`
   (endpoint lease and `V4L2_CID_PRIVACY`) strictly before and after
   `MmapCapture::prepare_wait` (`VIDIOC_QBUF` + `VIDIOC_STREAMON`) without
   waiting for or dequeuing a frame, while anchoring IR's first-frame watchdog
   deadline and preserving post-first-dequeue format and evidence verification.
3. **Preserved overrides, fallback, and non-fallback boundaries:**
   Split pairs (`ADR-0032`), `IRLUME_PARALLEL_STREAM_START=0`, process-local
   blocklist entries, and schema-v2 `parallel_stream_start = false` opt-outs on
   either endpoint still resolve to `RgbBeforeIr`. Explicit
   `IRLUME_PARALLEL_STREAM_START=1` still selects `ParallelWithRgbFallback`.
   A recoverable UVC error during IR `start_streaming` or before both streams
   observe a sound frame triggers the same `recover_both()`, blocklist, and
   one-shot `RgbBeforeIr` fallback; privacy refusals, cancellations, deadlines,
   first-frame watchdog expiry, shutdown faults, and lease errors never trigger
   fallback or blocklisting.

## Amendment 2026-12-24: empirical zero-transient IR startup flush on warm probes

Amends item 4 of the original decision (`The role startup flush still runs`):
`rate_gate::startup_flush(StreamRole::Ir) = 5` exists solely to exclude the
4-frame `STREAMON` rate transient measured on NexiGo N930W IR (`14.018 fps`
at flush-0 in `docs/research/2026-08-22-startup-flush-fleet-measurement.md`),
whereas cameras such as ASUS `3277:0059` deliver steady `15.000 fps` from
frame 0 (`0` sequence gaps). Paying 5 unconditional IR flush frames on every
warm continuity probe adds `333 ms` at 15 fps directly to the critical path.

1. **Empirical measurement on cold full fills (zero device tables):** During a
   clean cold full 30-delta IR fill (zero parked startup buffers, zero corrupt
   observations, zero sequence gaps, no recovery epoch, and no adaptive slide
   or startup recheck), the stream also judges the first 5 inter-frame deltas
   spanning frames `0..=5` through the exact same integer `meets_floor`
   arithmetic (`15 fps @ 97%`). Only when both the 5-delta startup window and
   the full 30-delta window clear the floor does the process-local
   `(node, StreamRole::Ir, StreamContract)` cache entry record
   `startup_flush_settled = true`. Cameras with slow initial frames (such as
   NexiGo N930W) or startup buffer parks (such as `04f2:b6bf`) fail this check
   automatically and retain the full 5-frame flush.
2. **Fail-closed warm probe admission and revocation:** On a warm repeat
   (`Reuse::Recent` with `startup_flush_settled == true`, fresh stream epoch,
   and zero priming parks), both paired concurrent Pass 1 and single-stream IR
   continuity probes skip the 5-frame flush (`0` flush frames; single-stream
   also retains the already-validated warm-up seed) while still running the
   full 5-delta (escalating to 15-delta) continuity probe, per-frame sliding
   30-delta ring, device pinning, and metadata/clipping burst gates. If a warm
   zero-flush probe escalates past 5 deltas or encounters a parked buffer,
   `startup_flush_settled` is revoked immediately so subsequent starts restore
   the 5-frame flush; a full probe miss invalidates the cache entry and pays a
   fresh 30-delta fill as before. `IrRateRenewal` preserves the renewed entry's
   `startup_flush_settled` state, and Pass 2 after any parked Pass 1 never
   uses the empirical zero-flush bypass: it falls back to
   `pass2_startup_flush_count` (full 5-frame flush if IR parked or saw any
   fault/gap, or the remaining uncompleted portion of the 5-frame flush if only
   RGB parked).
3. **Rollback valve:** `IRLUME_ADAPTIVE_IR_FLUSH=0` disables zero-flush IR
   warm probes independently while leaving 24-hour rate amortization active;
   `IRLUME_RATE_AMORTIZATION=0` disables both.

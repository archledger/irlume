# ADR-0045: Bounded RGB MJPEG decoding and USB 2.0 concurrent qualification scope

## Status

Accepted for Phase 1 (2026-12-16); Phase 2 deferred pending per-camera RGB PAD
and latency qualification. Depends on ADR-0007 (context-bound capture
qualification), ADR-0013 and ADR-0019 (PAD availability and fail-closed
guarantees), ADR-0023 (per-camera profile layer), and ADR-0031 (IR exposure
ceilings). Amends nothing.

## Context

irlume's RGB capture path previously accepted only uncompressed `YUYV` and
`NV12` (`DECODABLE_RGB`). That creates two separate limitations:

1. **MJPG-only RGB webcams fail at capture.** Some UVC RGB webcams advertise
   only `V4L2_PIX_FMT_MJPEG` (`MJPG`) and reject `YUYV`/`NV12`. `classify()`
   labels them `Role::Rgb`, `census` flags them as undecodable, and capture
   refuses them.
2. **USB 2.0 concurrent-capture bandwidth.** Windows Hello's `UVC-CPV2FaceAuth`
   commonly pairs compressed `MJPG` RGB (such as `1280x720@30`) with `L8` IR so
   both streams fit inside USB 2.0 isochronous bandwidth concurrently, whereas
   uncompressed `YUYV + GREY` can saturate USB 2.0 links and force sequential
   capture.

Because `irlumed` runs privileged and consumes untrusted bytes from external USB
devices, decoding compressed JPEG frames requires a memory-safe pure-Rust
parser, explicit input and output bounds, fail-closed corruption handling, and
continuous fuzzing.

Separately, MJPG-only IR streams (`KSDATAFORMAT_SUBTYPE_MJPG_IR`) face two
independent blockers: upstream Linux `drivers/media/common/uvc.c` does not map
`KSDATAFORMAT_SUBTYPE_MJPG_IR` to a V4L2 format, and lossy DCT quantization has
no measured IR sensor clipping or exposure ceiling (ADR-0031 §4).

## Decision

### 1. Pure-Rust bounded RGB MJPEG decoder (`crates/irlume-camera/src/mjpg.rs`)

1. RGB `MJPG` decoding uses `zune-jpeg` (`>= 0.5.17`, `MIT OR Apache-2.0 OR Zlib`,
   `default-features = false, features = ["std"]`), pulling zero C/FFI libraries
   into `irlumed` and compiling under `zune-jpeg`'s `#![forbid(unsafe_code)]`
   when `irlumed` is built without `x86`/`neon` features. Runtime options
   additionally set `DecoderOptions::new_safe().set_use_unsafe(false)` so unsafe
   SIMD paths remain disabled even under workspace feature unification.
2. Hard input and output ceilings bound every frame before allocation:
   - `MIN_MJPG_FRAME_BYTES = 4` (empty or trivial payloads fail at dequeue).
   - `MAX_MJPG_FRAME_BYTES = 16 MiB` (16,777,216 bytes).
   - `MAX_MJPG_WIDTH = 4096`, `MAX_MJPG_HEIGHT = 4096`, and
     `MAX_MJPG_PIXELS = 4096 * 2160` (8,847,360 pixels, about 25.3 MiB of RGB8).
3. A strict pre-decode marker pass inspects framing up to `SOS` (`0xFF 0xDA`):
   - Requires `SOI` (`0xFF 0xD8`) at byte 0 and rejects truncated or out-of-bounds
     marker segments, duplicate `SOI`/`SOF`, premature `EOI`, and tiny
     malformed `APP0` segments (`length` in `3..=6`).
   - Accepts only Baseline DCT (`SOF0`) and Extended Sequential DCT (`SOF1`),
     rejecting Progressive DCT (`SOF2`), Lossless, Arithmetic, and Hierarchical
     frames (UVC 1.5 Motion-JPEG payload specification §2.1 mandates baseline
     DCT).
   - Requires a single interleaved 3-component scan (`Ns = 3`, `Ls = 12`) with
     sequential DCT scan parameters (`Ss = 0`, `Se = 63`, `Ah = Al = 0` per
     ITU-T T.81 Table B.3) and sets `jpeg_set_max_scans(1)`, preventing
     multi-scan full-image coefficient buffering and nonconforming sequential
     scan headers.
   - Requires power-of-two horizontal component sampling factors (`1`, `2`, or
     `4`, covering standard UVC 4:4:4, 4:2:2, 4:2:0, and 4:1:1 subsampling);
     legal-but-unsupported horizontal factor `3` layouts are outside Phase 1
     support (`zune-jpeg` requires power-of-two horizontal upsampling) and are
     reported explicitly as `UnsupportedSampling` rather than malformed input.
   - When no `DHT` (`0xFF 0xC4`) segment appeared before `SOS`, splices the
     standard 420-byte ISO/IEC 10918-1 (ITU-T T.81) Annex K `DHT` segment
     (Tables K.3, K.4, K.5, and K.6) immediately before `SOS`. This supports
     UVC webcams that omit both `DHT` and `APP0 AVI1\0`.
   - Validates `DRI` (`0xFF 0xDD`) restart intervals and `RST0..=RST7` modulo-8
     ordering and exact count against the `SOF` MCU count, keeps `EOI`
     (`0xFF 0xD9`) while stripping trailing USB payload bytes past `EOI`, and
     rejects unexpected in-scan markers or incomplete restart intervals before
     decoding.
4. Header and output validation run in `strict_mode(true)` with
   `ColorSpace::RGB` output:
   - Decoded dimensions must match the negotiated V4L2 `(width, height)`
     exactly, `info.components` must equal `3`, and `input_colorspace()` must be
     `YCbCr` or `RGB` (rejecting 1-component grayscale and 4-component CMYK/YCCK
     frames on an RGB stream).
   - Truncated bitstreams, premature `EOI`, bad markers, `V4L2_BUF_FLAG_ERROR`,
     and decode errors fail closed with `Error::Hardware`; partial frames are
     never zero-filled or grey-filled.

### 2. V4L2 provenance and qualification contracts for `MJPG`

1. `PayloadLayout` (`crates/irlume-camera/src/frame_provenance.rs`) accepts
   `MJPG` with any driver-reported `bytesperline` (`0` per V4L2 for compressed
   formats, or a non-zero driver estimate), enforces
   `MIN_MJPG_FRAME_BYTES <= bytes_used <= MAX_MJPG_FRAME_BYTES` plus bounded
   negotiated geometry, and leaves uncompressed `YUYV`/`NV12`/`GREY`/`Y16`
   strict stride checks unchanged. `ValidatedFormatIdentity` still freezes the
   exact driver-echoed `stride` and `image_size` for stream-drift detection.
2. `AcceptedStream::validate` (`crates/irlume-camera/src/capture_qualification.rs`)
   permits `stride == 0` exclusively when `fourcc == "MJPG"`, while still
   requiring `image_size > 0` and exact `stride` matching against the live
   negotiated stream.

### 3. Phase 1 selection precedence (`[YUYV, NV12, MJPG]`)

1. `DECODABLE_RGB` is ordered `[YUYV, NV12, MJPG]`.
2. Cameras offering `YUYV` or `NV12` continue negotiating uncompressed frames
   unchanged, preserving all existing behavior and saved ADR-0007 capture
   qualifications.
3. MJPG-only RGB webcams become decodable and no longer trigger `census`'s
   `undecodable_rgb` warning. RGB nodes offering only unsupported formats (such
   as `RGB3` or `BGR3`) still fail capture cleanly and warn in `census`.

### 4. Phase 2 scope: USB 2.0 concurrent `MJPG + GREY` qualification (deferred)

Phase 1 does not prefer `MJPG` over `YUYV` or `NV12` on dual-stream cameras.
Preferring `MJPG` RGB to gain USB 2.0 concurrent-capture headroom under
ADR-0007 and ADR-0023 is deferred to Phase 2 and requires:

1. Live-hardware RGB PAD stability evidence comparing `YUYV` against `MJPG`
   capture on dual-stream hardware (extending the offline JPEG quality 20 study
   in `docs/research/2026-10-21-vit-dim-room-cue-evaluation.md`, which measured
   a `+0.011` median shift and `0.0%` 5-median refusals).
2. Live startup and AE-warmup latency comparison between `YUYV` and `MJPG` on
   target hardware (some modules exhibit different startup latency or idle
   geometry under `MJPG`).
3. Context-bound ADR-0007 qualification binding the exact negotiated `MJPG`
   contract before authorizing concurrent capture.

### 5. MJPG-only IR remains out of scope (amended 2026-12-17 for opt-in IR Phase A lab capture)

In the initial Phase 1 design, `IR_CANDIDATES` did not include `MJPG` and
MJPG-only IR endpoints remained refused until upstream Linux `uvcvideo` maps
`KSDATAFORMAT_SUBTYPE_MJPG_IR` and recorded hardware evidence establishes a
measurable IR exposure and clipping ceiling under ADR-0031 §4. See the
2026-12-17 amendment below for the default-off IR Phase A lab capture gate
(`IRLUME_IR_MJPG=1`), which preserves fail-closed credential refusal until IR
Phase B hardware PAD and exposure-ceiling qualification completes.

### 6. Continuous fuzzing

`mjpg_to_rgb` is covered by a dedicated `fuzz/fuzz_targets/mjpg_decode.rs`
target with checked-in seeds under `fuzz/seeds/mjpg_decode/`, registered in
`fuzz/Cargo.toml` and the `fuzz` job of `.github/workflows/ci.yml`
(`scripts/ci/test-fuzz-targets-contract.py`).

## Consequences

- MJPG-only RGB webcams work out of the box on the RGB convenience tier (and in
  paired setups if paired with a supported IR sensor) without pulling any C
  decoder into `irlumed`.
- Existing `YUYV` and `NV12` cameras see zero format change and zero
  qualification invalidation.
- `fuzz/Cargo.lock` gains `zune-jpeg` and `zune-core` (both pure Rust, already
  present in root `Cargo.lock` with zero RUSTSEC advisories and allowed
  licenses).
- The `fuzz` CI job runs one additional 45-second target (`mjpg_decode`).

## Phasing

- **Phase 1 (this ADR's initial implementation):** Bounded `mjpg_to_rgb`,
  `PayloadLayout` and `AcceptedStream` support for `MJPG`, `[YUYV, NV12, MJPG]`
  fallback order, `census` parity, and `mjpg_decode` fuzz target.
- **Phase 2 (separate PR with hardware evidence):** Optional ADR-0007 /
  ADR-0023 qualification of `MJPG + GREY` concurrent schedules on USB 2.0
  hardware.

## Acceptance tests

- `mjpg::tests::annex_k_dht_segment_length_matches_wire_header`
- `mjpg::tests::baseline_dhtless_missing_eoi_and_zero_padded_uvc_frames_decode_identically`
- `mjpg::tests::decoded_output_preserves_rgb_channel_order_not_bgr`
- `mjpg::tests::truncated_and_premature_eoi_bitstreams_fail_closed`
- `mjpg::tests::rejects_progressive_mismatch_non_rgb_and_out_of_bounds_inputs`
- `frame_provenance::tests::mjpg_layout_allows_zero_stride_and_enforces_byte_and_geometry_bounds`
- `capture_qualification::tests::accepted_stream_allows_zero_stride_only_for_mjpg`
- `tests::rgb_format_choice_prefers_yuyv_then_nv12_then_mjpg_else_none`
- `census::tests::an_mjpg_only_rgb_node_is_supported_under_bounded_mjpg_decode`
- `census::tests::an_rgb_node_without_decodable_formats_is_supported_with_limits`
- `scripts/ci/test-fuzz-targets-contract.py` covering `mjpg_decode`

## Amendment 2026-12-16: Phase 2 per-camera schema v2 preference wiring

Phase 2 runtime preference wiring is implemented through ADR-0023 schema v2
profiles without changing default `[YUYV, NV12, MJPG]` precedence for
unprofiled cameras or shipping speculative `cameras.d/*.toml` files ahead of
device measurements:

1. **Bus-speed-scoped RGB format preference:** A schema v2 profile may declare
   `[capture].preferred_rgb_format` (`"YUYV"`, `"NV12"`, or `"MJPG"`) with an
   optional `preferred_rgb_bus_speed` (`"any"`, `"usb2"`, or `"usb3"`).
   `choose_rgb_format_with_preference` promotes the preferred fourcc ahead of
   `DECODABLE_RGB` only when both decodable and advertised by the node.
2. **Single shared negotiation and fallback path:** Both
   `RgbCamera::open_uvc_with_format` (`VIDIOC_S_FMT`) and `negotiated_stream`
   (`VIDIOC_TRY_FMT`, used by `irlume doctor`) route through
   `negotiate_rgb_stream_via` and `profiles::runtime_profiles()`. Explicit
   diagnostic `--rgb-format` overrides always take precedence without silent
   fallback, the hardware-verified Logitech BRIO `800x600 YUYV` concurrent
   endpoint stays preserved unless explicitly overridden, and any driver error
   or fourcc mismatch on a profile-preferred format logs and falls back cleanly
   to the compiled `DECODABLE_RGB` order.
3. **Qualification and evidence gates unchanged:** Every negotiated format
   still passes ADR-0007 context-bound capture qualification,
   `RuntimePairContract` validation, and delivered-rate floors. Per-camera
   `cameras.d/` entries remain gated on recorded `--concurrent --compare-formats`
   and RGB PAD stability evidence per section 4 above. See the 2026-12-25
   amendment below for the `IRLUME_PROFILE_RGB_FORMAT=0` rollback valve and
   passive `irlume doctor` profile reporting.

## Amendment 2026-12-17: Opt-in IR MJPG lab capture gate (IR Phase A / IR Phase B)

To enable safe hardware evidence collection on MJPEG-delivering infrared
sensors without weakening default camera classification or credential release,
section 5 is amended into two explicitly named IR phases (distinct from the
RGB USB 2.0 Phase 2 concurrency work in section 4 and the 2026-12-16
amendment):

1. **IR Phase A (default-off lab capture gate, `IRLUME_IR_MJPG=1`):**
   - `IR_CANDIDATES` appends `IrPixel::MjpgLuma` at lowest priority after
     `YUYV`, decoded through bounded pure-Rust `mjpg_to_luma()` under the same
     safe `zune-jpeg` options, pixel/byte caps, and `mjpg_decode` fuzz target
     as RGB `MJPG`.
   - With `IRLUME_IR_MJPG` unset or falsy (default), `IrPixel::MjpgLuma` is
     never selected and `[MJPG]`-only nodes behave identically to Phase 1.
   - With `IRLUME_IR_MJPG=1`, `IrPixel::MjpgLuma` is selectable in two cases:
     (a) `[MJPG]`-only nodes passively attested via USB descriptors (single-VS
     `KSDATAFORMAT_SUBTYPE_MJPG_IR` without overlapping ordinary non-IR `MJPG`,
     or ADR-0031 §1 MS-XU `0x06` without colour Processing Unit controls)
     synchronized across `classify_node`, `census`, `lease`, and fd-bound
     negotiation, and (b) `GREY`/`MJPG` IR nodes falling back to `MJPG` when
     higher-priority grey formats are rejected by the driver.
   - `clipping_white_level(IrPixel::MjpgLuma, _)` returns `None`, so
     credential release remains refused as `exposure_refusal` (exposure
     unmeasurable) throughout IR Phase A.
2. **IR Phase B (deferred, requires hardware evidence):**
   - Authorizing credential release or default enablement for `MJPG` IR
     requires recorded hardware PAD stability evidence and a measurable
     exposure and clipping ceiling under ADR-0031 §4.

## Amendment 2026-12-25: Profile RGB format rollback valve and doctor reporting

Amends the 2026-12-16 Phase 2 preference wiring to add an operator rollback
switch and passive diagnostic reporting without shipping any `cameras.d/*.toml`
files (section 4 hardware PAD and latency gates remain unchanged):

1. **Operator rollback valve (`IRLUME_PROFILE_RGB_FORMAT=0`):** Setting
   `IRLUME_PROFILE_RGB_FORMAT=0` skips schema v2
   `[capture].preferred_rgb_format` (logging via `dlog!` when an active profile
   preference is suppressed) and falls through cleanly to automatic USB 2.0
   `NV12` bandwidth selection and the compiled `[YUYV, NV12, MJPG]` order,
   leaving explicit `--rgb-format` overrides and Logitech BRIO quirk
   preservation unaffected.
2. **Passive `irlume doctor` reporting (`camera-profiles`) and `ContextChanged`
   guidance:** `irlume doctor` and `irlume doctor --json` passively summarize
   loaded v1/v2 `cameras.d/` counts, ignored files and reasons (keeping valid
   future `schema_version > 2` files at `info` per ADR-0023 §1 while warning on
   malformed/rejected files or directory read errors), and the selected RGB
   camera's format-preference source without opening `/dev/video*`. When
   `capture-mode` observes `unqualified_context_changed` (such as a negotiated
   fourcc change between `YUYV` and `MJPG`), `doctor` reports `info` and
   directs the operator to `sudo irlume camera-tune`.

## Amendment 2026-12-25: Phase 2 diagnostics latency and RGB format PAD comparison tooling

Adds the section 4 evidence-collection instruments needed before any per-camera
`cameras.d/*.toml` profile may promote `MJPG` RGB:

1. **Per-role startup and warmup telemetry in `irlume camera diagnostics`:**
   `CameraStreamRateEvidence` gains strictly additive optional fields
   (`startup_ms`, `ae_warmup_frames`, `ae_warmup_ms`), surfaced in human output
   (including `--compare-formats` summary lines), `--json`, and
   `schemas/machine-api-v1.schema.json`. `startup_ms` sums this role's own
   device open, session setup, and stream-start-to-first-sound-frame phases
   (excluding interleaved peer-role open/setup in concurrent diagnostics), while
   `ae_warmup_frames` and `ae_warmup_ms` measure RGB AE warmup or IR startup
   flush before steady-state rate measurement; all three are omitted when
   unmeasured or on older daemons.
2. **Paired `YUYV`-vs-`MJPG` RGB PAD and cosine helper:**
   `crates/irlume-auth/examples/rgb_format_pad_compare.rs` captures alternating
   `YUYV` and `MJPG` bursts through `irlume_camera::RgbCamera::open_with_format`,
   verifies fd-bound `CameraEndpoint` identity continuity across every capture
   so a reassigned device path fails closed, evaluates YuNet detection,
   `PadVit` (`liveness_vit.onnx`), and ArcFace (`glintr100.onnx`) embeddings,
   and prints a share-safe aggregate report of latency, `p_spoof` drift, and
   cross-format cosine similarity without emitting raw frames, raw embeddings,
   usernames, or device paths. Section 4 hardware evidence gates remain
   unchanged and no `cameras.d/*.toml` files ship here.

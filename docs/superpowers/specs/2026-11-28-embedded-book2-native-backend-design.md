# Book 2 native backend: offline lab slice

**Status:** Approved 2026-11-29 for planning rungs 1 to 3 of the [delivery ladder](#9-delivery-ladder), offline only; that approval accepts no later rung. The owner chose the approach on 2026-11-28 ([option 1](#approaches)) and on 2026-11-29 allowed changes to this design if implementation or research finds a better route. Amended 2026-11-30 by the owner's decision of 2026-11-29: rung 2 is delivered in stages ([section 9](#9-delivery-ladder)). It does not authorize a guest run outside a reviewed plan, device access, a product code path, packaging, PAM, enrollment, credential use, publication or any request to the reporter.

**Baseline:** [Irlume `792121a5`](https://github.com/archledger/irlume/commit/792121a51a5985dc52e6df1673702b8c0a8a744e); [ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md) (the G0 class choice); the [experimental design](2026-11-27-embedded-book2-experimental-design.md) (supervised sequential split); the [lab boundary design](2026-11-28-embedded-book2-lab-boundary-design.md) (ownership, stop evidence, B01 to B12). B01 to B03 passed for discovery only, with no buffers or streaming, on a tree identical to `792121a5`. Pins: Linux v7.3.5 (`988117cc`), libcamera v0.8.0 (`df8e348d`) with the lab patch, QEMU 11.1.3, Meson 1.9.1, Rust 1.88. The simulated graph keeps B03's synthetic sensor names, port order, control ranges and frame sizes until an approved passive inventory of the exact Book 2 exists ([B03 README](../../../scripts/research/1379-lab-discovery/README.md)). The reporter's [sanitized topology](https://github.com/archledger/irlume/issues/1379#issuecomment-7085840883) only tells which roles exist: rear, front and IR sensors on one `ipu3-cio2` media device, and `ipu3-imgu` on a second one. It is an observation, not an inventory.

## Intent and scope

ADR-0042 requires a reviewed design of the exact supervised backend before any real adapter work ([Phasing](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md#phasing)). This is that design, for a **non-granting lab backend proven offline**: processed front RGB through the pinned libcamera IPU3 pipeline, and IR through a native CIO2 multi-planar `ip3y` adapter, run strictly one after the other under one owner. It gives a later, separately approved exact-unit trial (B12, G3q) a reviewed candidate, and a later product integration code that is already tested. The code follows irlume's product rules so that move is mechanical, but nothing in this slice reaches the product.

Goals:

- A per-operation RGB helper that captures one bounded burst of processed NV12 front frames and exits.
- A Rust IR adapter that captures one bounded burst of OV7251 frames in `ip3y`, keeps all 10 bits, arms the strobe only for a listed burst with fresh clearance, and leaves it disarmed and the graph restored.
- One operation owner that runs a single route, `RGB → IR → RGB` or `IR → RGB → IR` under one reservation, and turns every unknown into a durable hold.
- A streaming simulator in the existing disposable guest, so B04 to B11 run against the pinned libcamera IPU3 handler and IPA, changed only by the reviewed lab patch, and the pinned kernel's V4L2, media-controller and vb2 code.

Non-goals: any change under `crates/`, `packaging/`, `nix/` or the PAM stack; daemon wiring; AppArmor or SELinux changes; packaging a private libcamera; enrollment, matching or credential release; a device run; concurrent capture; the rear camera; an IR-only route; upstream kernel or libcamera changes.

Anti-goals, which fail the slice even if every test passes:

- An API success (`STREAMOFF` returning 0, `Camera::stop()` returning) or a helper's own report counted as stop evidence.
- A strobe write of 1 without fresh supervisor clearance and a durable per-arm record, a write of 1 while the sensor is idle, or an armed burst that ends without disarming while still streaming.
- A lab receipt, fixture or binary reachable from admission, PAM, matching or keyring code.
- Pixel data in receipts or logs, or a simulated result described as hardware evidence.

## Approaches

| Option | Shape | Trade-off |
| --- | --- | --- |
| **1. Selected by the owner on 2026-11-28** | A short-lived C++ helper linked only to the private libcamera v0.8.0 build runs the RGB phase and exits; the worker then runs IR itself through a Rust adapter on raw ioctls. | No new crates, reuses the reviewed C++ lab worker, and the strobe stays with the emitter owner. A later product step must widen the daemon's AppArmor and SELinux profiles for subdevice nodes and media-link writes. |
| 2. Rust RGB helper | The same boundary in Rust on the `libcamera` crate 0.8.0. | Same isolation, Rust only. The crate calls itself experimental, has open defects (a leaked descriptor per plane, `data()` returning the whole plane, a camera handle that is not `Send`) and needs an audit note. |
| 3. Two helpers | The C++ RGB helper plus a separate Rust IR helper. | The daemon profile stays narrow, but frames and the strobe control cross IPC, which moves arming away from the emitter owner and adds a protocol to verify. |

Rejected:

- libcamera inside irlumed, through bindings or a shim of our own. Every fatal log calls `std::abort()` and a second `CameraManager` is fatal ([camera_manager.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/camera_manager.cpp#L306-L326)); the device lock is a `lockf` record lock that any close of the same file by the process drops ([media_device.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/media_device.cpp#L144-L169)); and a blocked call would wedge the only worker.
- PipeWire or GStreamer: discovery would start outside the reservation, with no owned kill handle.
- One helper for both phases: it would re-implement irlume's MPLANE, provenance and emitter rules in C++, and turn "no manager thread survives into IR" back into a claim instead of a process-exit fact.

## 1. Components

New code lives under `scripts/research/1379-lab-capture/`; existing lab components are extended in place.

| Component | Language and home | Role |
| --- | --- | --- |
| Lab worker | Rust: a standalone crate with its own workspace and lockfile, depending only on `libc` (already in irlume's lockfile) | Stands in for irlumed's single worker: the operation, journal, IR adapter, helper launcher and typed lab receipts |
| RGB helper | C++, linked only to the pinned lab libcamera | One RGB burst per process |
| Guest supervisor | The C++ PID 1 from B01 to B03, extended | Reservation, device policy, launching the worker, per-arm clearance, the observer channel |
| Simulator | `book2_lab_sim`, extended in place | Streaming CIO2, ImgU and sensors; a modeled emitter, cutoff and detector; stage records and one-shot faults |
| Lab libcamera patch | The B03 patch and guard, extended | Threaded IPA only; bound graph and listed effects at discovery, configure, start and stop |
| Runner and verifier | Python, extending the B03 runner | Builds, boots, collects receipts, checks every case twice |

Rules:

- The worker crate follows irlume's conventions: SPDX headers, MSRV 1.88, a `// SAFETY:` comment on every unsafe block, documented errors, and no panic across an FFI boundary. It copies the product code it needs (the topology reader in `crates/irlume-camera/src/media_graph.rs`, the Stage A `ip3y` decoder and journal) with the origin noted, and never edits the product file.
- B11 guards run as host tests: `git diff --exit-code` against `main` over every product path the slice must not touch, and a check that no workspace crate depends on the lab crate. Lab receipt types exist only in the lab crate.
- Receipts carry metadata and digests, never pixel data. All frames in this slice are synthetic.

## 2. The operation

One operation is one reservation, one durable unresolved-attempt record and one named schedule: a single route, `RGB → IR → RGB` or `IR → RGB → IR`. Before the first possible effect the worker receives the reservation from the supervisor, checks the passive baseline and the expected graph, and writes and fsyncs the attempt record. Each phase has its own generation.

The supervisor starts at most one worker per reservation and issues every per-arm clearance; the worker never clears itself. Each IR burst the schedule lists as armed needs fresh clearance and its own durable per-arm record, written and fsynced before the strobe write that arms it. The second burst in `IR → RGB → IR` never reuses the first one's clearance or record.

A phase may start only when the previous phase's holder is gone and the observer's stop records for it are complete ([section 6](#6-evidence-and-holds)). After each phase the worker re-reads both media graphs and compares them with the expected record for that point. A missing, stale, duplicate or contradictory record, a timeout, a worker or helper death, or a graph mismatch ends the schedule with a hold: no next phase, no retry, no release. A hold survives process exit and restart (B10). After a worker death the supervisor records the hold and starts no further operation in that boot, and a follow-up start must find the unresolved attempt and refuse. This slice has no command that clears a hold. A clean, bounded refusal may still restore and release under the active reservation. At the end the worker restores the graph, verifies the final state, releases once and resolves the attempt record.

## 3. RGB phase

The worker owns the spawn contract:

- A fixed absolute helper path in a root-owned directory, with owner and mode checked before exec.
- An empty environment except `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3`, with `HOME` and `XDG_CONFIG_HOME` pointing at a controlled empty directory, because six variables and a user configuration file can change libcamera's module paths and IPA isolation ([global_configuration.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/global_configuration.cpp#L93-L125)).
- An explicit argv (contract id, mode, frame budget, deadline) and exactly three inherited descriptors: a `SOCK_SEQPACKET` control socket, a stderr pipe and one output memfd. The worker creates the memfd, sizes it to the contract maximum and seals it against growing and shrinking before the spawn; once the pidfd has reported the helper's exit, and before it reads one byte, it seals the memfd against writing and further sealing, and a seal that fails holds.
- In the child before exec: `close_range`, `RLIMIT_CORE` 0 and `PR_SET_PDEATHSIG(SIGKILL)`. The worker tracks the child with `pidfd_open` and kills it through the pidfd at the deadline.

The helper drops the capabilities a root exec re-grants, sets `PR_SET_DUMPABLE` to 0, and installs Landlock (device ioctls limited to the reserved nodes) and a seccomp filter with no fork, exec, inet sockets or ptrace. It starts a fresh `CameraManager` and requires exactly one camera: the reserved front camera, the only one the lab patch registers (B03's front case expects one). It checks that camera's ID, `Location` and `Model` against the contract, acquires it, and configures one Viewfinder NV12 stream at the class's fixed mode, accepting only a `Valid` validation. It allocates four buffers. The initial controls go in the first request, because the IPU3 handler ignores controls passed to `start()` ([ipu3.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/pipeline/ipu3/ipu3.cpp#L721)). It captures until its convergence rule holds or the frame budget runs out, and copies the frames and per-frame metadata into the memfd. Then it stops, releases, drops every reference, destroys the manager and exits 0. Every burst uses a fresh manager: a configuration is valid only for the start that follows it, and repeated starts in one manager accumulate signal connections ([ipu3.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/pipeline/ipu3/ipu3.cpp#L480-L719)).

Use one fixed sensor mode per class. In the lab the contract's synthetic modes stand in. On the real unit, start with 1280x960 NV12 from the full 2592x1944 sensor mode and keep 640x480 from the binned mode as the measured alternative; G3q data decides between them. The IPA has no OV5693 tuning file and reports no `AeState`, so the helper decides convergence itself, for example from a stable `ExposureTime` times `AnalogueGain` over several frames. `SensorTimestamp` on IPU3 is `CLOCK_MONOTONIC` when the pinned driver services the completion's interrupt (`ipu3-cio2.c:558`, `:586`), not when the frame completed; record it as that.

The worker reads the memfd only after the pidfd reports the exit, checks the format version and every bound, then re-reads the graph. The helper's exit status and stop report are claims: `stopDevice()` returns nothing and folds ImgU and CIO2 stop failures into one warning ([ipu3.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/pipeline/ipu3/ipu3.cpp#L769-L801)).

The lab guard keeps B03's bounds: refusal before proxy construction unless the IPA route is threaded, the bound-graph check before `disableLinks` and initialization, and registration of only the reserved port and ImgU pipe, with no rear or IR sensor probing and no ImgU index chosen by convention ([lab boundary design, section 1](2026-11-28-embedded-book2-lab-boundary-design.md#1-reserve-the-graph-before-discovery)). The reviewed patch must also cover `configure()`, which still resets every ImgU link including the unreserved pipe, and start and stop, so each effect is either listed in the contract or refused before it happens.

## 4. IR phase

The IR route needs one mutable media link (the OV7251 source pad to its receiver's sink pad, as the contract names them), two ACTIVE subdevice formats and one multi-planar video format with one plane. In order:

1. Read the topology and bind each node: the descriptor's `st_rdev` must equal the topology's device node, the OV7251 link must be mutable, and the receiver-to-CIO2 link must be enabled and immutable.
2. Preflight the strobe: `V4L2_CID_FLASH_STROBE_OE` must be a boolean from 0 to 1 with default 0, and its current value must be 0. A value of 1 is unresolved optical state, so the worker holds ([ADR-0041, section 9](../../architecture/adr/0041-admission-first-embedded-ir.md#9-optical-evidence-is-device-specific-and-independently-qualified)). Find the gain control at runtime: mainline OV7251 uses `V4L2_CID_GAIN`, the reporter's backport `V4L2_CID_ANALOGUE_GAIN`.
3. Write and fsync an undo record holding the prior link and formats.
4. Enable the link. Set the contract's sensor format (ACTIVE; the reporter reports 640x480 `Y10_1X10`), then the receiver's sink format, and read back the receiver's source pad. Set exposure and gain only after the sensor format, because an ACTIVE format change resets them.
5. Set the CIO2 node's format: multi-planar capture, `ip3y`, one plane. Require the driver's sizes, `DIV_ROUND_UP(width, 50) * 64` bytes per row (832 bytes and a `sizeimage` of 399,360 for 640x480), and that the driver kept `ip3y`, since its `try_fmt` silently substitutes an unknown code ([ipu3-cio2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L1095-L1124)). Read it back before `STREAMON` and after the burst, because `s_fmt` has no busy check.
6. Request four MMAP buffers, map each plane, queue every buffer, then `STREAMON`. Queue first: vb2 starts the driver only once a buffer is queued. The strobe still reads 0, so the start cannot arm.
7. Only for a burst the schedule lists as armed: obtain fresh clearance from the supervisor, write and fsync the per-arm record, then write the strobe control 1 while streaming. Never write 1 while the sensor is idle.
8. Dequeue with bounded first-frame and per-frame deadlines and validate each buffer: dequeued successfully with `ERROR` clear (vb2 clears `DONE` before `VIDIOC_DQBUF` returns, [videobuf2-v4l2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/common/videobuf2/videobuf2-v4l2.c#L845-L850)), one plane, `bytesused - data_offset == sizeimage`, strictly increasing sequence numbers with gaps counted. Order and pair frames by sequence, never by timestamp, because all buffers completed in one interrupt share one timestamp.
9. Stop. If this burst armed, write the strobe control 0 **while still streaming** and read it back; a burst that did not arm makes no OFF write ([ADR-0041, section 10](../../architecture/adr/0041-admission-first-embedded-ir.md#10-complete-safe-teardown-before-returning-a-final-embedded-outcome)). Check that no other CIO2 port is active, then `STREAMOFF`, unmap and `REQBUFS(0)`. Restore the link only if it is still in the state this operation set, then close. Delete the undo record only after every readback matches.

The arming rules are this phase's safety rules. The reporter's backport reapplies every cached control, the strobe included, before setting the streaming bit, writes only software standby at stop, and returns success without any I2C access when a control is written while the sensor is idle ([stream start and stop](https://github.com/antoine79/surface-ir-camera/blob/0126416f472674c47f652f4062ca4e69db4e70a8/kernel/backport/ov7251.c#L1371-L1428), [idle write](https://github.com/antoine79/surface-ir-camera/blob/0126416f472674c47f652f4062ca4e69db4e70a8/kernel/backport/ov7251.c#L1070-L1073)). A 1 written while idle is only cached and arms the next stream that any client starts, and a 1 left in place at stop does the same. Arming only while streaming and disarming before `STREAMOFF` keeps the armed window inside the stream. A control readback returns the driver's cache, so it is a consistency check only; in the lab, the receipt for each register write comes from the simulator.

After a worker or helper death there is no self-recovery. At the next start, an unresolved attempt, an undo record or a strobe value of 1 means unresolved state: the worker writes nothing, restores nothing and holds, pending a separately reviewed attended recovery that this slice does not include ([lab boundary design, section 3](2026-11-28-embedded-book2-lab-boundary-design.md#3-keep-recovery-and-optical-qualification-separate), B08 and B10).

Decode `ip3y` as 25 ten-bit samples per 32-byte chunk: one little-endian 256-bit word per chunk, with the top six bits of byte 31 as padding ([pixfmt-yuv-luma.rst](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/Documentation/userspace-api/media/v4l/pixfmt-yuv-luma.rst?plain=1#L56-L66)). A 640-pixel row is 26 chunks. Keep all 10 bits in `u16`. Start from the Stage A decoder, which already covers this geometry.

## 5. Handover

The 7.3.5 CIO2 driver drives every port through DMA channel 0, and its stop path aborts frames on all four ports ([ipu3-cio2.h](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.h#L306), [ipu3-cio2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L523-L551)). The kernel does not refuse a second port's start, so the worker allows one holder at a time, checks that no other port is active before any stop, and never pre-stages the next phase.

- RGB to IR: after the helper exits, require no holder of the ImgU or front video nodes, ImgU not streaming, and the links and formats the contract lists for the end of the RGB phase. Then start IR.
- IR to RGB: IR fully stopped and restored, then a fresh helper, whose discovery the lab patch bounds to the reserved front port and pipe.
- The receiver's and sensor's ACTIVE formats persist after IR; the expected-state record lists them or marks them as not checked.

The simulator does not model sensor power timing, so this slice requires no positive sensor power-off between phases. On the real unit that requirement would add the sensors' 1000 ms autosuspend to each handover; G3q decides whether it applies.

## 6. Evidence and holds

Receipts come only from the observer's stage records, never from API results or from helper or worker reports. Each record binds boot, stack, graph, operation, reservation, phase, queue and stop generation, and a sequence number in its producer's epoch. The producer emits a terminal stage bitmap after the path closes, so "not reached" is stated, not inferred from silence. Observer loss, a sequence gap, an overflow or a record from the wrong source is a hold.

Before the next phase, every stage the phase could reach needs a positive record or the producer's explicit "not reached":

- **IR phase:** receiver off, from the instrumentation's readback of the receiver enables; DMA halted for this stop, from the halt poll's success; sensor standby, from the sensor model's record of the standby write; software drain and release (no buffer owned by the driver, mappings and descriptors gone); and, for an armed burst, the modeled detector's OFF record.
- **RGB phase:** the same CIO2 and sensor stages for the front port, each ImgU pipe's stop stages as the model emits them, the helper's exit, and release.

On the real stock kernel no source can positively attest ImgU stop, receiver off, DMA halt, sensor standby or emitter OFF. ImgU and CIO2 log only on failure, and `STREAMOFF` returns 0 even after a DMA-halt timeout. That is why the lab design's first producer seam is an instrumented CIO2 driver ([lab boundary design, section 2](2026-11-28-embedded-book2-lab-boundary-design.md#2-collect-stop-evidence-at-the-source)), and why this slice tests that seam on real driver code ([section 7](#7-simulator)). Optical OFF has no software source at all. In the lab the emitter, cutoff and detector are modeled and labeled as such, and no lab result counts as optical evidence.

## 7. Simulator

Extend `book2_lab_sim` in place. The graph keeps B03's synthetic layout, and B01 to B03 rerun as regression: the ported code must produce B03's discovery effect records unchanged, and any difference is a reviewed change to B03's expected effects, stated in the rung 2 pull request.

- **CIO2 and CSI-2 receivers:** port the pinned `ipu3-cio2.c` queue, format, link-validation, stream start and stop, event and interrupt-completion code. Change only the hardware access layer (MMIO, interrupts, PCI and power management) and add the reviewed instrumentation: stage records at the seam's edges and a readback of the receiver enables after the disable writes. Keep the instrumentation as its own patch, so the same patch can later apply to the lab kernel's real driver, and mark every other change. The seam then attaches to the real code's edges: receiver-disable entry and readback, the DMA-halt poll outcome with its real 4 ms poll and 2 s timeout, the all-port abort, and the terminal bitmap. The port also brings the real `try_fmt` rules, `FRAME_SYNC` events and shared-channel behavior that libcamera and the adapter depend on. The driver is GPL-2.0, so the module becomes GPL-2.0 only and its SPDX header must say so.
- **ImgU:** a behavioral model of the pinned `ipu3-imgu` interface: two pipes with input, parameters, output, viewfinder and statistics nodes, using the real formats and UAPI struct sizes from `drivers/staging/media/ipu3/include/uapi/intel-ipu3.h`. It keeps the real rule that a pipe starts only when every enabled node is streaming ([ipu3-v4l2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/staging/media/ipu3/ipu3-v4l2.c#L423-L502)). Output is a deterministic transform of the input. Statistics must pass the IPA's checks, such as its AWB assertion, because the lab build may keep assertions live.
- **Sensors:** OV5693, OV8865 and OV7251 subdevices with B03's synthetic names, formats and control ranges. The OV7251 strobe follows the backport's behavior: cached while idle, reapplied before streaming, not cleared at stop.
- **Emitter, cutoff and detector:** a modeled emitter lit by the strobe, a modeled independent end-of-emission cutoff and a modeled calibrated detector, all outside the worker's control and reported through the observer channel. The supervisor reads the cutoff and detector state before each clearance.
- **Faults:** one-shot commands in the existing root-only debugfs `control` file, outside the worker's device grant. They cover a DMA halt acknowledged, late or never; a receiver disable without readback; a sensor start failing after a partial effect; a start failure at each libcamera stage; dropped, errored, stalled or repeated frames; observer loss; owner loss or restore mismatch; and, for B09, an absent, stale or unrelated optical receipt, a missing cutoff, an unlisted burst, and a duplicate or reused per-arm record. Arm faults on driver events, not on time.

## 8. Tests

**Rung 1, host only:**

- the decoder: round trip, edge widths, padding and extent refusals, and a property or fuzz target;
- compile-time UAPI struct-size assertions;
- the IR adapter state machine on a fake ioctl layer, where each step's failure ends in the right restore or hold, including the arming order and the no-OFF-write rule for an unarmed burst;
- the helper launcher against a fake helper: deadline kill, abnormal exit, and seal and bound checks;
- the operation schedule, per-arm records and the refusal of a follow-up start;
- the B11 guards.

**Rung 2, in the disposable guest:** B04 to B11 as the lab boundary design defines them, each case twice in a fresh emulator with a new receipt directory as B03 did, plus the B01 to B03 cases as regression. Every fault case must end in a hold, not a release, when its proof is missing. Outcomes are judged from stage records, not return codes.

**Rung 3, CI:** an independent second build and a regression guard, not the reference proof, which stays the local exact-head run. One job on the hosted `ubuntu-24.04` runner with QEMU in TCG mode, triggered only by changes to the lab directories and not a required check, runs a defined subset of the cases once each. The B01 to B03 scripts assume an Arch host, QEMU 11.1.3 and Meson 1.9.1, which the hosted image does not ship, so the rung 3 plan chooses a pinned toolchain (for example through the repository's Nix flake or a digest-pinned container), keys caches on input hashes, and prints the accelerator and tool versions it got. Workflow changes follow the repository's action-pin, zizmor and actionlint checks.

## 9. Delivery ladder

| Rung | Work | Approval needed before it starts |
| --- | --- | --- |
| 0 | This design | Owner approval |
| 1 | Host-only code and tests | An approved implementation plan |
| 2 | Streaming simulator, guest runs, B04 to B11 | An approved plan whose scope covers building and booting the guest |
| 3 | CI lane | An approved plan and workflow review |
| 4 | G1 review of the exact instrumented stack and of independent bounded safety | Owner |
| 5 | B12 as G3q on the exact unit | Separate owner approval, the reporter's consent to that exact run, an approved exact boot, an independent end-of-emission cutoff and a calibrated detector; neither of the last two exists today |

Rungs 1 and 3 each get their own plan and pull request, and each reruns its proof at its exact head. Rung 2 is delivered in stages, by the owner's decision of 2026-11-29, each stage with its own plan and pull request and its proof at its own head, main green throughout: stage A the streaming simulator of [section 7](#7-simulator), proven by its own guest tests with B01 to B03 rerun unchanged; stage B the RGB side (the C++ helper, the lab libcamera patch extended to configure, start and stop, the guest supervisor launching the helper), proven by the RGB phases of B04 and by B05; stage C the whole operation in the guest (a worker binary built from the rung 1 crate, both orders, per-arm clearance, the observer channel and stage records), proven by B04 to B11. This design is not taken at face value: each stage's plan and pull request state every change that research, testing or evidence showed to be better. Section 7's fault list is divided by producer: the kernel-side faults belong to stage A, a start failure at each libcamera stage to stage B, and observer loss, owner loss, restore mismatch and the optical receipt injections of B09 to stage C. This document lands with the first plan's pull request unless the owner prefers it alone.

Stage A's decisions, confirmed or changed by its execution on 2026-11-30:

- **Pad flags.** The ported driver keeps its pad flags, `MEDIA_PAD_FL_MUST_CONNECT` included, so its receiver and video sink pads are `SINK | MUST_CONNECT`, and a stream on a port whose sensor link is disabled fails with `ENOLINK` as on the real driver. Both graph-record parsers, the lab's C++ one and the rung 1 crate's, name such a pad `must-connect-sink`. Plain `sink` and `source` keep their meaning, any other flag has no record and is refused, and a record that names a must-connect pad plain `sink` does not match it.
- **The port boundary's lifecycle lines.** Three changes of the port touch the driver's lifecycle and no stream: the HAL's base function takes a reference to the platform device that is never released, so a descriptor that outlives a re-registration can still name it; `mutex_destroy` is a no-op in the lab driver, so a close after removal finds its lock; and the probe allocates with `kzalloc`, since the simulator never frees an instance a descriptor may still name, and enables runtime power management, which a platform device starts without.
- **Interrupts and DMA.** Each sensor owns one hard frame timer; the DMA owns no timer and keeps only state. A frame is delivered in its timer's callback: at the frame end the DMA walks the driver's FBPT from the entry at its read pointer as the hardware does, halts at an entry without `VALID`, writes the frame through that entry's pages, and raises the completion interrupt. Every 8-byte word of a frame carries the sensor's frame number and the word's offset, so a repeated or short frame differs from a fresh complete one. A write that clears `DMA_EN` halts the DMA at once, late or never, and the driver's own 4 ms poll with its 2 s timeout judges which.
- **Raw spinlocks.** State the hard frame timer shares is locked with `raw_spin_lock_irqsave`. The guest is built with `PROVE_LOCKING` and `PROVE_RAW_LOCK_NESTING`, under which lockdep refuses a plain `spinlock_t` taken in a hard interrupt context that is not threaded.
- **Section 7's faults by producer.** Stage A makes the kernel-side faults: the DMA halt faults, the receiver that stays enabled after its disable, a failed sensor start and a failed sensor stop, the four frame faults (dropped, short, repeated and stalled; the short frame is stage A's form of an errored frame, because the pinned driver completes every frame `DONE` and sets `ERROR` for none, so the closest real fault is a short frame, which it only logs), and the modeled cutoff and detector faults. Stage B makes a start failure at each libcamera stage and B06's ImgU firmware and rollback fixtures. Stage C makes observer loss, owner loss, restore mismatch and the injected optical receipts of B09.
- **Evidence and development runs.** A guest run is evidence only from a build whose record lists all four images. An explicit development switch admits a kernel-only build and stamps the run in three places: a file in the receipt directory, the receipt's first line and the runner's final line. An incremental build directory is refused either way.
- **Repeated rule lines.** A stream expectation may repeat the rule line of one port. Each occurrence's frame records form one contiguous block at its place, and the rule is judged once per stream, over the union of that stream's blocks. Every occurrence but the one on a stream's last block carries `ends <kind> <seq>`, naming its block's last frame record, and the `done` sequence restarts at each stream.
- **The instrumentation checker.** The tool's check of the patch text is a floor during development, not the guarantee that a patch changes no behavior of the driver. That guarantee is the line-by-line review of every patch change.
- **The ImgU model.** Where the pinned `ipu3-imgu` driver decides, the model follows it. A stream-on while the device streams fails with `EBUSY`, device-wide, before the node is looked at ([ipu3-v4l2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/staging/media/ipu3/ipu3-v4l2.c#L481-L486)). Only one case can reach that rule, because vb2 returns 0 for a stream-on repeated on a streaming queue ([videobuf2-core.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/common/videobuf2/videobuf2-core.c#L2311-L2314)) and the first stream-off stops the device: `imgu-pipe` also opens pipe 0's input node, allocates one buffer there and calls stream-on after pipe 1 has started; the model records `imgu 0 streamon input busy` and the worker's report carries `busy=16`, and the verifier requires both. Output-type buffers, the input and the parameters, are completed unstamped, sequence 0 and timestamp 0, as the pinned driver leaves them ([ipu3.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/staging/media/ipu3/ipu3.c#L555-L563)), and the worker requires it. `S_FMT` is refused where the pinned driver refuses it, an odd size is rounded up to even, every queue, the input included, is clamped as `imgu_css_queue_init` clamps it ([ipu3-css.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/staging/media/ipu3/ipu3-css.c#L145-L148)), and a nonzero parameters payload short of the size completes `ERROR`.
- **Corrections to the CIO2 model.** A frame ends a readout after its actual start, not after its scheduled one, so a late start does not shorten the readout; missed starts are skipped, not counted. The FBPT entry's `VALID` bit is cleared after its frame and byte count are written. A `replace` command with no free CIO2 slot is refused before the unregister, so the current instance stays.
- **The ImgU model's limits.** Its output and viewfinder frames are a synthetic transform of the input, its statistics are constants, and it has no firmware, so it never refuses for want of one as the driver can. No case checks the statistics content or reaches the dummy capture buffer. A registration that fails halfway unwinds nothing, as the simulator's other failure paths do. In one place the model is stricter than the pinned driver: it refuses a buffer whose first entry's offset is not zero.
- **Receipts name their judges.** From the second proof on, every receipt's `verified.txt` names, after its nonce line, the SHA-256 of the six files that judged it, taken after the verdict: the stream verifier, the runner, the three contract files and the boot runner whose serial helpers both verifiers use. A host test re-verifies every receipt of a proof directory and requires one set of judging files across its rounds. The stream verifier asserts the two driver lines the lab's README states, and the runner's refusal for another virtual machine after a run states how the guest exited.

## 10. Open items

| Item | Settled by |
| --- | --- |
| The exact unit's topology, front camera ID, rotation and mirroring | An approved passive inventory |
| Whether the reporter's libcamera loaded the IPA threaded or isolated | G1 |
| Whether the receiver readback after the disable writes shows a stopped receiver on real hardware | G1 |
| The helper's exact syscall and ioctl set for seccomp and Landlock | Rung 2 enumeration |
| Whether `MEDIA_IOC_SETUP_LINK` needs a write-opened descriptor (the daemon profile grants media nodes read only) | Rung 2, then the product design |
| ImgU acceptance of the chosen sizes, image quality, AE convergence and real latencies | G3q |
| Whether CIO2 zeroes `ip3y` padding, and how a short DMA appears | G3q |
| STROBE pad level in standby and at power-up, and the emitter driver part | Authorized documentation and calibrated measurement, before any non-arming device stage |
| An independent end-of-emission cutoff and a calibrated detector | A reviewed physical design, before any arming |
| Whether OV5693 and OV7251 share a rail or GPIO | An approved inventory |
| Product integration: a supervisor-owned embedded component, a new backend kind, profile changes and packaging of the private libcamera | A separate design after rung 3 |

## Left to the builder

- the memfd layout and its version, the control-socket messages and the helper's exit codes;
- deadlines, frame budgets and the convergence rule;
- crate and module layout;
- the worker's guest credentials, as long as they match what B01 to B03 proved for the discovery worker, plus only the nodes the IR route needs, and the helper gets fewer rights than the worker;
- the simulator's internal structure, buffer allocator and frame patterns;
- the exact port boundary in `ipu3-cio2.c`, within the rule that only the hardware access layer and the reviewed instrumentation change;
- the subset of cases rung 3 runs.

## Decisions after the final review

The owner took these five decisions on 2026-11-29, after rung 1's final review. The crate's README states how the code follows them.

1. **The RGB helper's frames carry strictly increasing sequence numbers.** In the memfd's file order each frame's sequence is greater than the one before it; a gap is a lost frame, and timestamps are not compared. This is step 8's rule for IR frames and nothing more. CIO2 numbers a buffer when its frame completes and advances the count for every completed frame, with or without a buffer queued to receive it ([ipu3-cio2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L588-L595)), and resets it at each stream start ([ipu3-cio2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L1000)); libcamera numbers the requests queued over one capture session and asserts the count is 0 at each start ([camera.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/camera.cpp#L662-L670), [camera.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/camera.cpp#L1410)); and [step 8](#4-ir-phase) orders by sequence, never by timestamp.
2. **A clearance expires.** The window of `clearance-ms` from `arm-request` must still be open when the arm record is written and again when the strobe is written; a closed window refuses the burst without arming. Step 7's "fresh clearance" is bounded by this window.
3. **`arm-recorded` carries the SHA-256 of the bytes of the `arm.<ordinal>` record**, so the supervisor can later hash the record and compare.
4. **A hold owes no receipt.** A receipt exists only for a phase that passed its after-phase checks; a hold's evidence is the attempt record, the arm records and the hold reason.
5. **The reservation parser stays the line-for-line port of the C++ one** until the supervisor writes reservations. Its leniency (leading zeros, most bytes in names, any number as the IR bus code) is accepted until then.

## Corrections after the pull request's review

A correction after the pull request's review: the pinned driver stamps a buffer when it services the interrupt (`ktime_get_ns()` at [ipu3-cio2.c:558](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L558), written to each buffer of the pass at [:586](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L586)) and only then hands it to vb2 ([:593](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L593)), whose done list alone makes a buffer visible to a poll ([videobuf2-core.c:1207](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/common/videobuf2/videobuf2-core.c#L1207)). No stamp, and no poll before the strobe write, can therefore place a frame that completed before the write but was serviced after it. The rule compares no timestamp: the hardware fills a buffer only after the worker has queued it, so a frame counts as armed only if its buffer was queued after the strobe write. A frame from a buffer queued before the write is counted as pre-arm and requeued, which moves that buffer into the armed era, so at most four frames, one per buffer, are set aside after the write. The one residual is a frame from a buffer queued after the write: it completed after the write but may have been exposed partly before it. The first such frame is set aside as `partial`; excluding every such frame needs the sensor's exposure and readout times and belongs to the next rung.

A correction after the pull request's review: every topology read of the IR phase must report the topology version the CIO2 media node's `bind-media` record reserved before an id from that read is used, as the operation's graph reads already must (`scripts/research/1379-lab-discovery/lab/lab_contract.cpp:556-558` requires it of the C++ contract), because a re-registered graph can render the same records with other identities. Step 1 compares the version when it reads the topology and refuses before any node is opened; the link's readback in step 4, the read the restore after a refusal makes before its write, and the read in step 9 before the link is restored hold on another version, so no link is written by an id from a changed graph.

A correction after the pull request's review: after step 9 restores the IR link, the operation compares both complete graphs again with the graph expected for the phase, the IR link at its `link` record, so that a link another client changed after the first after-phase comparison holds before the phase's receipt is written.

A correction after the pull request's review: after the worker sends `arm-recorded`, it first checks that no supervisor line is waiting and only then judges the clearance window (decision 2) immediately before the strobe write, so a second answer that arrives while the window closes holds, unarmed, and the stop that follows drains the stream as for any hold at clearance.

A correction after the pull request's review: the memfd was sealed against growing, shrinking and further sealing before the spawn. That fixed its size, but `F_SEAL_SEAL` also made the later `F_SEAL_WRITE` impossible (`memfd_add_seals` returns `EPERM` once `F_SEAL_SEAL` is set, [mm/memfd.c:283-286](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/mm/memfd.c#L283-L286)), so the image was unchanged at the parse only while no process but the exited child held the file; the pidfd tracks that child alone, and only the helper's own filter, which forbids `fork`, kept a descendant from holding descriptor 4. The order is now: `F_SEAL_GROW | F_SEAL_SHRINK` before the spawn, and `F_SEAL_WRITE | F_SEAL_SEAL` after the exit, before the parse. From then on a write through any descriptor fails with `EPERM` and so does a new writable shared mapping ([mm/shmem.c:3282-3285](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/mm/shmem.c#L3282-L3285), [mm/memfd.c:374-394](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/mm/memfd.c#L374-L394)); a shared mapping that can still be made writable, or a pinned page, makes the seal itself fail with `EBUSY` ([:294-303](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/mm/memfd.c#L294-L303)), and a seal on sealing the helper added makes it fail with `EPERM`; either failure holds the RGB phase as output that cannot be trusted (`helper-malformed-output`). The helper can now add seals of its own, which it could not before; each only forbids more, or makes the worker's seal fail and the phase hold.

A correction after the pull request's review: when the worker restores the graph at the end, each link write follows a fresh read of that media node's topology, which must report the version its `bind-media` record reserved, and takes the link, its pads and their ids from that read; another version holds `graph-mismatch` and writes nothing. The restore had checked the version once per node and then written every link with the ids of that one read, so a graph re-registered in between could make them name another link; the IR phase's reads already followed this rule.

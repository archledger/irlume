# Book 2 native backend: offline lab slice

**Status:** Draft for owner review, 2026-11-28. The owner chose the approach on 2026-11-28 ([option 1](#approaches)). Approval of this document would allow planning rungs 1 to 3 of the [delivery ladder](#9-delivery-ladder), offline only. It does not authorize a guest run outside a reviewed plan, device access, a product code path, packaging, PAM, enrollment, credential use, publication or any request to the reporter.

**Baseline:** [Irlume `792121a5`](https://github.com/archledger/irlume/commit/792121a51a5985dc52e6df1673702b8c0a8a744e); [ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md) (the G0 class choice); the [experimental design](2026-11-27-embedded-book2-experimental-design.md) (supervised sequential split); the [lab boundary design](2026-11-28-embedded-book2-lab-boundary-design.md) (ownership, stop evidence, B01 to B12). B01 to B03 passed for discovery only, with no buffers or streaming, on a tree identical to `792121a5`. Pins: Linux v7.3.5 (`988117cc`), libcamera v0.8.0 (`df8e348d`) with the lab patch, QEMU 11.1.3, Meson 1.9.1, Rust 1.88. The graph to model is the reporter's [sanitized topology](https://github.com/archledger/irlume/issues/1379#issuecomment-7085840883): `ipu3-cio2` on one media device with OV8865 (rear) on CSI-2 port 0, OV5693 (front) on port 1, OV7251 (IR) on port 2 and nothing on port 3, and `ipu3-imgu` on a second media device.

## Intent and scope

ADR-0042 requires a reviewed design of the exact supervised backend before any real adapter work ([Phasing](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md#phasing)). This is that design, for a **non-granting lab backend proven offline**: processed front RGB through the pinned libcamera IPU3 pipeline, and IR through a native CIO2 multi-planar `ip3y` adapter, run strictly one after the other under one owner. It gives a later, separately approved exact-unit trial (B12, G3q) a reviewed candidate, and a later product integration code that is already tested. The code follows irlume's product rules so that move is mechanical, but nothing in this slice reaches the product.

Goals:

- A per-operation RGB helper that captures one bounded burst of processed NV12 front frames and exits.
- A Rust IR adapter that captures one bounded burst of OV7251 frames in `ip3y`, keeps all 10 bits, and leaves the strobe disarmed and the graph restored.
- One operation owner that runs a single route, `RGB → IR → RGB` or `IR → RGB → IR` under one reservation, and turns every unknown into a durable hold.
- A streaming simulator in the existing disposable guest, so B04 to B11 run against the unmodified libcamera IPU3 handler and IPA and the pinned kernel's V4L2, media-controller and vb2 code.

Non-goals: any change under `crates/`, `packaging/`, `nix/` or the PAM stack; daemon wiring; AppArmor or SELinux changes; packaging a private libcamera; enrollment, matching or credential release; a device run; concurrent capture; the rear camera; an IR-only route; upstream kernel or libcamera changes.

Anti-goals, which fail the slice even if every test passes:

- An API success (`STREAMOFF` returning 0, `Camera::stop()` returning) or a helper's own report counted as stop evidence.
- Any path that can start an OV7251 stream with the strobe armed before a durable per-arm record exists, or that ends a burst without disarming while still streaming.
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
| Guest supervisor | The C++ PID 1 from B01 to B03, extended | Reservation, device policy, launching the worker, the observer channel |
| Simulator | `book2_lab_sim`, extended in place | Streaming CIO2, ImgU and sensors with stage records and one-shot faults |
| Lab libcamera patch | The B03 patch and guard, extended | Threaded IPA only; bound graph and listed effects at discovery, configure, start and stop |
| Runner and verifier | Python, extending the B03 runner | Builds, boots, collects receipts, checks every case twice |

Rules:

- The worker crate follows irlume's conventions: SPDX headers, MSRV 1.88, a `// SAFETY:` comment on every unsafe block, documented errors, and no panic across an FFI boundary. It copies the product code it needs (the topology reader in `crates/irlume-camera/src/media_graph.rs`, the Stage A `ip3y` decoder and journal) with the origin noted, and never edits the product file.
- B11 guards run as host tests: `git diff --exit-code` against `main` over every product path the slice must not touch, and a check that no workspace crate depends on the lab crate. Lab receipt types exist only in the lab crate.
- Receipts carry metadata and digests, never pixel data. All frames in this slice are synthetic.

## 2. The operation

One operation is one reservation, one durable unresolved-attempt record and one named schedule: a single route, `RGB → IR → RGB` or `IR → RGB → IR`. Before the first possible effect the worker receives the reservation from the supervisor, checks the passive baseline and the expected graph, and writes and fsyncs the attempt record. Each phase has its own generation. Each IR burst that may arm the strobe gets its own durable per-arm record, written and fsynced before its `STREAMON`; the second burst in `IR → RGB → IR` never reuses the first one's clearance.

A phase may start only when the previous phase's holder is gone and the observer's stage records for its stop are complete and positive. After each phase the worker re-reads both media graphs and compares them with the expected record for that point. A missing, stale, duplicate or contradictory record, a timeout, a worker or helper death, or a graph mismatch ends the schedule with a hold: no next phase, no retry, no release. A hold survives process exit and restart (B10), and this slice has no command that clears one. A clean, bounded refusal may still restore and release under the active reservation. At the end the worker restores the graph, verifies the final state, releases once and resolves the attempt record.

## 3. RGB phase

The worker owns the spawn contract:

- A fixed absolute helper path in a root-owned directory, with owner and mode checked before exec.
- An empty environment except `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3`, with `HOME` and `XDG_CONFIG_HOME` pointing at a controlled empty directory, because six variables and a user configuration file can change libcamera's module paths and IPA isolation ([global_configuration.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/global_configuration.cpp#L93-L125)).
- An explicit argv (contract id, mode, frame budget, deadline) and exactly three inherited descriptors: a `SOCK_SEQPACKET` control socket, a stderr pipe and one output memfd. The worker creates the memfd, sizes it to the contract maximum and seals it against growing, shrinking and further sealing before the spawn.
- In the child before exec: `close_range`, `RLIMIT_CORE` 0 and `PR_SET_PDEATHSIG(SIGKILL)`. The worker tracks the child with `pidfd_open` and kills it through the pidfd at the deadline.

The helper drops the capabilities a root exec re-grants, sets `PR_SET_DUMPABLE` to 0, and installs Landlock (device ioctls limited to the reserved nodes) and a seccomp filter with no fork, exec, inet sockets or ptrace. It starts a fresh `CameraManager`, requires exactly the expected two cameras on the `ipu3` handler, and picks the front one by its firmware-node ID, `Location` and `Model`. It acquires the camera and configures one Viewfinder NV12 stream at the class's fixed mode, accepting only a `Valid` validation, then allocates four buffers. The initial controls go in the first request, because the IPU3 handler ignores controls passed to `start()` ([ipu3.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/pipeline/ipu3/ipu3.cpp#L721)). It captures until its convergence rule holds or the frame budget runs out, and copies the frames and per-frame metadata into the memfd. Then it stops, releases, drops every reference, destroys the manager and exits 0. Every burst uses a fresh manager: a configuration is valid only for the start that follows it, and repeated starts in one manager accumulate signal connections ([ipu3.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/pipeline/ipu3/ipu3.cpp#L480-L719)).

Use one fixed sensor mode per class. Start with 1280x960 NV12 from the full 2592x1944 sensor mode, and keep 640x480 from the binned mode as the measured alternative; G3q data decides between them. The IPA has no OV5693 tuning file and reports no `AeState`, so the helper decides convergence itself, for example from a stable `ExposureTime` times `AnalogueGain` over several frames. `SensorTimestamp` on IPU3 is `CLOCK_MONOTONIC` at DMA completion; record it as that.

The worker reads the memfd only after the pidfd reports the exit, checks the format version and every bound, then re-reads the graph. The helper's exit status and stop report are claims: `stopDevice()` returns nothing and folds ImgU and CIO2 stop failures into one warning ([ipu3.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/pipeline/ipu3/ipu3.cpp#L769-L801)).

The lab guard keeps B03's refusal before proxy construction unless the IPA route is threaded, and its bound-graph check before `disableLinks` and initialization. The reviewed patch must also cover `configure()`, which still resets every ImgU link including the unreserved pipe, and start and stop, so each effect is either listed in the contract or refused before it happens. Stock discovery also probes the rear sensor and opens its lens subdevice ([ipu3.cpp](https://github.com/libcamera-org/libcamera/blob/df8e348d64b4932a0676256ed24f0da3ee9438bc/src/libcamera/pipeline/ipu3/ipu3.cpp#L848-L898)); the contract lists those effects or the patch bounds them.

## 4. IR phase

The IR route needs one mutable media link (OV7251 pad 0 to `ipu3-csi2 2` pad 0), two ACTIVE subdevice formats and one multi-planar video format with one plane. In order:

1. Read the topology and bind each node: the descriptor's `st_rdev` must equal the topology's device node, the OV7251 link must be mutable, and the receiver-to-CIO2 link must be enabled and immutable.
2. Preflight the strobe: `V4L2_CID_FLASH_STROBE_OE` must be a boolean from 0 to 1 with default 0, otherwise refuse. Find the gain control at runtime: mainline OV7251 uses `V4L2_CID_GAIN`, the reporter's backport `V4L2_CID_ANALOGUE_GAIN`.
3. Write and fsync an undo record holding the prior link, the formats and "strobe may be armed".
4. Enable the link. Set the sensor format (ACTIVE, 640x480 `Y10_1X10`), then the receiver's sink format, and read back the receiver's source pad. Set exposure and gain only after the sensor format, because an ACTIVE format change resets them.
5. Set the CIO2 node's format: multi-planar capture, `ip3y`, one plane. Require `bytesperline` 832 and `sizeimage` 399,360 for 640x480, and that the driver kept `ip3y`, since its `try_fmt` silently substitutes an unknown code ([ipu3-cio2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L1095-L1124)). Read it back before `STREAMON` and after the burst, because `s_fmt` has no busy check.
6. Request four MMAP buffers, map each plane, queue every buffer, write the per-arm record if the strobe will be armed, then `STREAMON`. Queue first: vb2 starts the driver only once a buffer is queued.
7. Dequeue with bounded first-frame and per-frame deadlines and validate each buffer: `DONE` with `ERROR` clear, one plane, `bytesused - data_offset == sizeimage`, strictly increasing sequence numbers with gaps counted. Order and pair frames by sequence, never by timestamp, because all buffers completed in one interrupt share one timestamp.
8. Disarm **while still streaming**: write the strobe control 0, then `STREAMOFF`, unmap, `REQBUFS(0)`, restore the link and close. Delete the undo record only after every readback matches.

The disarm order is this phase's safety rule. The reporter's backport reapplies every cached control, the strobe included, before setting the streaming bit, writes only software standby at stop, and returns success without any I2C access when a control is written while the sensor is idle ([stream start and stop](https://github.com/antoine79/surface-ir-camera/blob/0126416f472674c47f652f4062ca4e69db4e70a8/kernel/backport/ov7251.c#L1371-L1428), [idle write](https://github.com/antoine79/surface-ir-camera/blob/0126416f472674c47f652f4062ca4e69db4e70a8/kernel/backport/ov7251.c#L1070-L1073)). A cached 1 therefore re-arms the next stream from any client. When the worker starts and finds an undo record, it writes strobe 0, restores the link, reads both back, and only then clears the record. A control readback returns the driver's cache, so it is a consistency check only; in the lab, the receipt for the register write comes from the simulator.

Decode `ip3y` as 25 ten-bit samples per 32-byte chunk: one little-endian 256-bit word per chunk, with the top six bits of byte 31 as padding ([pixfmt-yuv-luma.rst](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/Documentation/userspace-api/media/v4l/pixfmt-yuv-luma.rst?plain=1#L56-L66)). A 640-pixel row is 26 chunks. Keep all 10 bits in `u16`. Start from the Stage A decoder, which already covers this geometry.

## 5. Handover

The 7.3.5 CIO2 driver drives every port through DMA channel 0, and its stop path aborts frames on all four ports ([ipu3-cio2.h](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.h#L306), [ipu3-cio2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L523-L551)). The kernel does not refuse a second port's start, so the worker allows one holder at a time and never pre-stages the next phase.

- RGB to IR: after the helper exits, require no holder of the ImgU or front video nodes, ImgU not streaming, and the links libcamera leaves behind (front sensor link enabled, OV7251 link disabled, ImgU links as `configure()` left them). Then start IR.
- IR to RGB: IR fully stopped and restored, then a fresh helper. Its stock `match()` would reset links again, which the lab guard must bound.
- The receiver's and sensor's ACTIVE formats persist after IR; the expected-state record lists them or marks them as not checked.

The simulator does not model sensor power timing, so this slice requires no positive sensor power-off between phases. On the real unit that requirement would add the sensors' 1000 ms autosuspend to each handover; G3q decides whether it applies.

## 6. Evidence and holds

Receipts come only from the observer's stage records, never from API results or from helper or worker reports. Each record binds boot, stack, graph, operation, reservation, phase, queue and stop generation, and a sequence number in its producer's epoch. The producer emits a terminal stage bitmap after the path closes, so "not reached" is stated, not inferred from silence. Observer loss, a sequence gap, an overflow or a record from the wrong source is a hold.

On the real stock kernel no source can positively attest ImgU stop, receiver off, DMA halt, sensor standby or emitter OFF. ImgU and CIO2 log only on failure, and `STREAMOFF` returns 0 even after a DMA-halt timeout. That is why the lab design's first producer seam is an instrumented CIO2 driver ([lab boundary design, section 2](2026-11-28-embedded-book2-lab-boundary-design.md#2-collect-stop-evidence-at-the-source)), and why this slice tests that seam on real driver code ([section 7](#7-simulator)). Optical OFF has no software source at all. In the lab the emitter is modeled and labeled as such, and no lab result counts as optical evidence.

## 7. Simulator

Extend `book2_lab_sim` in place so B01 to B03 stay green as regression.

- **CIO2 and CSI-2 receivers:** port the pinned `ipu3-cio2.c` queue, format, link-validation, stream start and stop, event and interrupt-completion code. Change only the hardware access layer (MMIO, interrupts, PCI and power management) to a register model, and mark every change. The B06 producer seam then attaches to the real code's edges: receiver-disable entry, the DMA-halt poll outcome with its real 4 ms poll and 2 s timeout, the all-port abort, and the terminal bitmap. The port also brings the real `try_fmt` rules, `FRAME_SYNC` events and shared-channel behavior that libcamera and the adapter depend on. The driver is GPL-2.0, so the module becomes GPL-2.0 only and its SPDX header must say so.
- **ImgU:** a behavioral model of the pinned `ipu3-imgu` interface: two pipes with input, parameters, output, viewfinder and statistics nodes, using the real formats and UAPI struct sizes from `drivers/staging/media/ipu3/include/uapi/intel-ipu3.h`. It keeps the real rule that a pipe starts only when every enabled node is streaming ([ipu3-v4l2.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/staging/media/ipu3/ipu3-v4l2.c#L423-L502)). Output is a deterministic transform of the input. Statistics must pass the IPA's checks, such as its AWB assertion, because the lab build may keep assertions live.
- **Sensors:** OV5693, OV8865 and OV7251 subdevices with the #1379 names, formats and controls. The OV7251 strobe follows the backport's behavior (cached while idle, reapplied before streaming, not cleared at stop), and a modeled emitter records whether each frame was lit.
- **Faults:** one-shot commands in the existing root-only debugfs `control` file, outside the worker's device grant. They cover a DMA halt acknowledged, late or never; a receiver disable without readback; a sensor start failing after a partial effect; a start failure at each libcamera stage; dropped, errored, stalled or repeated frames; observer loss; and owner loss or restore mismatch. Arm faults on driver events, not on time.

## 8. Tests

**Rung 1, host only:**

- the decoder: round trip, edge widths, padding and extent refusals, and a property or fuzz target;
- compile-time UAPI struct-size assertions;
- the IR adapter state machine on a fake ioctl layer, where each step's failure ends in the right restore or hold;
- the helper launcher against a fake helper: deadline kill, abnormal exit, and seal and bound checks;
- the operation schedule and per-arm records;
- the B11 guards.

**Rung 2, in the disposable guest:** B04 to B11 as the lab boundary design defines them, each case twice in a fresh emulator with a new receipt directory as B03 did, plus the B01 to B03 cases as regression. Every fault case must end in a hold, not a release, when its proof is missing. Outcomes are judged from stage records, not return codes.

**Rung 3, CI:** one job on the hosted `ubuntu-24.04` runner with QEMU in TCG mode as the reference accelerator, caches keyed on input hashes, and the accelerator printed in the log. Workflow changes follow the repository's action-pin, zizmor and actionlint checks.

## 9. Delivery ladder

| Rung | Work | Approval needed before it starts |
| --- | --- | --- |
| 0 | This design | Owner approval |
| 1 | Host-only code and tests | An approved implementation plan |
| 2 | Streaming simulator, guest runs, B04 to B11 | An approved plan whose scope covers building and booting the guest |
| 3 | CI lane | An approved plan and workflow review |
| 4 | G1 review of the exact instrumented stack and of independent bounded safety | Owner |
| 5 | B12 as G3q on the exact unit | Separate owner approval, the reporter's consent to that exact run, an approved exact boot, an independent end-of-emission cutoff and a calibrated detector; none of the last two exists today |

Rungs 1 to 3 each get their own plan and pull request, and each reruns its proof at its exact head. This document lands with the first plan's pull request unless the owner prefers it alone.

## 10. Open items

| Item | Settled by |
| --- | --- |
| Front camera firmware-node ID, rotation and mirroring on the #1379 unit | An approved passive inventory |
| Whether the reporter's libcamera loaded the IPA threaded or isolated | G1 |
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
- the exact port boundary in `ipu3-cio2.c`, within the rule that only the hardware access layer changes.

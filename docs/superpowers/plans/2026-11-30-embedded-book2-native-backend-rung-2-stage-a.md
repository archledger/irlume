# Book 2 Native Backend, Rung 2, Stage A Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the disposable guest's simulator stream: the pinned `ipu3-cio2` driver ported with only its hardware access layer changed and instrumented at its stop seams, streaming sensors that behave as the reporter's OV7251 backport does, a modeled emitter, end-of-emission cutoff and detector, and a behavioral ImgU. Prove each in the guest, and rerun B01 to B03 unchanged.

**Architecture:** The lab CIO2 driver is the pinned source, produced at build time from the pinned tree plus two patches. The port patch may change only what [the port boundary](#the-port-boundary) lists, and a host test enforces that on the patch text. The instrumentation patch must apply to the pristine pinned files as well as to the ported ones, and every build checks it. The simulated hardware is a register block behind `readl` and `writel`, a DMA engine that walks the driver's own FBPT and LOP tables in hard interrupt context, a simulated interrupt line and one frame timer per streaming sensor. Kernel producers write text records into the existing effects log. The supervisor gains stream cases that launch a stream worker under a capture ioctl allowlist, and the host verifier judges stage records exactly and frame records by rule.

**Tech Stack:** Linux `988117cc` (v7.3.5) built with KASAN and lockdep for a QEMU 11.1.3 TCG guest with one vCPU and 1 GB; `IRQ_SIM`, software nodes and `v4l2-async`, `videobuf2-dma-sg`; C++20 static guest programs; Python 3 with `unittest`; libcamera v0.8.0 (`df8e348d`) for the B03 regression only.

**Spec:** [Book 2 native backend design](../specs/2026-11-28-embedded-book2-native-backend-design.md): sections 6, 7, 8, 9 and "Left to the builder", the owner's decisions of 2026-11-29 (rung 2 is delivered in stages, and the design is questioned and adjusted on evidence), and [the lab boundary design](../specs/2026-11-28-embedded-book2-lab-boundary-design.md), section 2 (the producer seam) and B06.

"Stage A" below is the first stage of rung 2. It is not the Stage A of `scripts/research/1379-stage-a/`, which is the interface witness of 2026-11-27.

## Global Constraints

- Stage A changes `scripts/research/1379-lab-discovery/`, the graph-record writer and parser of `scripts/research/1379-lab-capture/` (Task 2) and its README (Task 12), this plan, and the design's Status line and section 9. Nothing under `crates/`, `packaging/`, `nix/` or `.github/` changes. No push to GitHub, pull request or reporter contact.
- The commit of this plan carries the amendment of the design's section 9 (rung 2 delivered in stages), so that the owner approves the plan and the amendment together. Task 12 extends that amendment with what execution confirmed or changed.
- Stage A builds, tests and boots on archhost, and waits for the other workstream: nothing is compiled, built or booted while a virtual machine of any account runs there. Task 1 only fetches and records, so it may run before. Before a build run `pgrep -f '(^|/)qemu-system-x86_64( |$)'`; a process id printed means stop and wait. The name is matched in full because the kernel truncates process names to 15 characters, so `pgrep -x qemu-system-x86_64` can never match. The build script and the runner make the same check themselves and refuse. The LiteRT live-run guest belongs to another session.
- Scratch only under `/tmp/opencode`, which is memory-backed, so what is written there is RAM: require at least 8 GiB free there, `MemAvailable` of at least 12 GiB, and one build at a time. Every proof run uses a fresh scratch and the full build; the incremental and kernel-only modes are for development and are not evidence.
- The guest is built and booted only under this plan, with no device and no passthrough, as `run_discovery.py` invokes QEMU (`-nodefaults -no-user-config -nic none`).
- Pins: Linux [`988117cc1bb17338c586a4e21ade88b5397eac33`](https://github.com/gregkh/linux/tree/988117cc1bb17338c586a4e21ade88b5397eac33), libcamera [`df8e348d64b4932a0676256ed24f0da3ee9438bc`](https://github.com/libcamera-org/libcamera/tree/df8e348d64b4932a0676256ed24f0da3ee9438bc) (tag `v0.8.0`), QEMU 11.1.3, Meson 1.9.1.
- The lab CIO2 driver is the pinned `ipu3-cio2.c` and `ipu3-cio2.h` plus `cio2-port.patch` and `cio2-instrumentation.patch`, produced by `lab_cio2.py` at build time. Nothing edits the materialized files by hand.
- B03 stays as it is. `contract/expected-effects.txt`, the 23 cases and their event tuples do not change. `contract/front.contract` changes only by the eight `must-connect` tokens of Task 2 and `kernel-discovery.config` only by lines this plan names. Any other need to change one stops the task and is reported.
- Records, receipts and logs carry metadata only, never pixel bytes. Every frame is synthetic. A record of the modeled emitter, cutoff or detector has the kind `model-optics` and is never optical evidence.
- From Task 3 on every file under `kernel/book2-lab-sim/` carries `// SPDX-License-Identifier: GPL-2.0-only` (`#` for Kconfig and Makefile), because the module then contains the GPL-2.0 CIO2 code.
- A fault is armed by a supervisor write and fires at a matching driver event: the next one, or the one its ordinal names. Nothing fires at a time.
- Check the pinned source each task cites. If a pinned fact disagrees with this plan, stop and report it rather than coding around it.
- Commit with `git commit -S -s` (one owner DCO), naming the files, with a `test(research):` or `docs(research):` subject and no other trailer.

## Review Focus

- A model more forgiving than the hardware would pass where the device refuses. The first two frames of a stream go to dummy entries and the buffers get sequences 2 to 5 (`ipu3-cio2.c:941-945`); an entry without `VALID` halts the DMA (`:917-929`); a disabled sensor link fails `STREAMON` with `ENOLINK` (`mc-entity.c:878-887`) (Task 5's cases `stream-ir` and `empty-entry`, Task 6 `disabled_link_refuses_streamon`).
- A port edit outside the port boundary, and instrumentation that no longer fits the pristine driver (Task 3 `port_changes_only_the_boundary`, Task 3 `instrumentation_removes_no_statement`, the build's `check-pristine`).
- A descriptor that outlives its registration, as B03's replace cases hold: the driver's removal destroys mutexes and drops the last device reference, and a lockdep guest panics on the later close (Task 3 `port_keeps_locks_and_the_device_alive`, Task 4 Step 7).
- A record of no process read as a worker's act (Task 5 `non_task_records_carry_the_kernel_role`, Task 5 `b03_cases_refuse_the_kernel_role`).
- A short frame that passes every check a client has. The pinned driver leaves `bytesused` at `sizeimage` when fewer bytes arrived (`ipu3-cio2.c:578-593`), so the lab's frame words are the only witness (Task 9 `short_frame_keeps_bytesused`).

## File Map and Commands

Paths are relative to `scripts/research/1379-lab-discovery/` unless they start with `1379-lab-capture/`.

| Path | Responsibility |
| --- | --- |
| `lab_cio2.py`, `test_lab_cio2.py` | Produces the lab driver from the pinned files and the two patches; the host checks on the patch text; `check-pristine` |
| `kernel/book2-lab-sim/cio2-port.patch`, `cio2-instrumentation.patch` | The two patches |
| `kernel/book2-lab-sim/ipu3-cio2.c`, `ipu3-cio2.h` | Never in the repository: materialized into the build's tree copy |
| `kernel/book2-lab-sim/book2_lab_hw.h` | The functions the port patch calls: register access, the base address, the interrupt line, removal and registration |
| `kernel/book2-lab-sim/book2_lab_cio2_hw.c` | The register block, the DMA engine and the simulated interrupt |
| `kernel/book2-lab-sim/book2_lab_log.c`, `book2_lab_log.h` | The effects log, the node counters, link records and the debugfs files; the only lab code the instrumentation patch calls |
| `kernel/book2-lab-sim/book2_lab_sensor.c` | Sensor streaming and frame timing, the OV7251 strobe, the emitter, cutoff and detector |
| `kernel/book2-lab-sim/book2_lab_imgu.c` | The behavioral ImgU |
| `kernel/book2-lab-sim/book2_lab_sim.c`, `Kconfig`, `Makefile` | The graph assembly, the control file, object and symbol selection |
| `lab/stream_requests.h` | The capture requests the stream worker's filter admits |
| `guest/stream_worker.cpp` | The capture client of the stream cases |
| `guest/discovery_supervisor.cpp` | The stream cases: grants, launch, fault arming, the observer files |
| `contract/expected-stream.txt`, `verify_stream.py`, `test_verify_stream.py` | Stream case expectations, the stream verifier and its tests |
| `run_discovery.py`, `test_run_discovery.py` | The stream cases in the case table; tests |
| `build_discovery_guest.sh` | Materialization, the pristine check, the snapshot list, the kernel-only and incremental modes |
| `1379-lab-capture/src/topology.rs`, `src/reservation.rs`, `fixtures/reservation/` | The graph-record writer and parser of the rung 1 crate (Task 2) |
| `README.md` | What the simulator streams, the cases, the limits |

Commands assume the worktree root, `lab=scripts/research/1379-lab-discovery`, `S=scripts/research/1379-lab-capture`, a fresh `SCRATCH=$(mktemp -d /tmp/opencode/book2-r2a.XXXXXXXX)` and the prerequisites of Task 1: `linux` is the pinned Linux tree on memory-backed storage, `libcamera` the libcamera checkout, `meson` the private Meson 1.9.1 and `PATH` holding the private `bc`.

```sh
g++ -std=c++20 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
    "$lab/lab/test_lab_contract.cpp" "$lab/lab/lab_contract.cpp" -o "$SCRATCH/test_lab_contract"
"$SCRATCH/test_lab_contract"
python3 -B -m unittest discover -s "$lab" -p 'test_*.py'
python3 -B "$lab/lab_cio2.py" check-pristine "$linux" "$SCRATCH/pristine"
MESON="$meson" bash "$lab/build_discovery_guest.sh" "$linux" "$libcamera" "$SCRATCH/build"
python3 -B "$lab/run_discovery.py" "$SCRATCH/build" "$SCRATCH/r-$case" "$case"
```

Development only: `build_discovery_guest.sh --kernel-only ...` builds the kernel and `sim.cpio` without libcamera, and `BOOK2_LAB_INCREMENTAL=1` reuses the tree copy and the kernel build directory beside an existing build directory.

`cargo +1.88.0` gates of the crate, as its README lists them, run after Task 2 and Task 12.

## Formats

### The effect log

The envelope does not change: `<seq> <instance> <tgid> <text>`, one `dropped <n>` header, 8192 records of at most 111 characters. One rule is added. A record written by no process, in interrupt context or on a kernel thread (`!in_task() || (current->flags & PF_KTHREAD)`), stores `tgid` `-1`, and the supervisor prints its role as `kernel`. The B03 verifier does not know that role and refuses it.

### Records

The existing kinds (`open`, `release`, `fmt`, `sel`, `ctrl`, `link`, `link-failed`, `control`) keep their text. New records:

| Kind | Text | Written by |
| --- | --- | --- |
| `fmt` | `fmt ipu3-csi2_<p> <pad> active 0x<code> <w>x<h>` and `fmt ipu3-cio2_<p> video 0x<fourcc> <w>x<h> <bytesperline> <sizeimage>` | instrumentation, at the two `set_fmt` sites |
| `stage` | see [Stage records](#stage-records) | instrumentation |
| `sensor` | `sensor <label> stream-on`, `standby`, `stream-on failed`, `standby failed`, `strobe cached=<v> write=<on or off>` | sensor model |
| `model-optics` | `model-optics emitter <lit or dark>`, `model-optics detector <on or off>`, `model-optics detector calibrated`, `model-optics cutoff <engaged, released or missing>` | optics model |
| `dma` | `dma <port> frame <seq> start`, `dma <port> frame <seq> done slot <n> bytes <b>`, `dma <port> halted empty-entry` | CIO2 model, in interrupt context |
| `fault` | `fault <name> fired` | whichever model fires it |
| `imgu` | see [The ImgU model](#the-imgu-model) | ImgU model, on a kernel thread |

### Stage records

The instrumentation emits `stage cio2 <port> <gen> <stage> [detail]`. `<port>` is the queue's index. `<gen>` is `q->lab_gen`, a field the instrumentation patch adds to `struct cio2_queue`, incremented at each entry of `cio2_vb2_start_streaming`, which also clears `q->lab_bitmap`; the stop of that start carries the same number. Each stop stage sets its pair of bits in the bitmap: for stage `i`, bit `2*i` when it was reached and is as expected, bit `2*i + 1` when it was reached and is not, both clear when it was not reached.

| Bit | Stage record | Site |
| --- | --- | --- |
| 0 | `sensor-stop returned` | after the `s_stream(0)` call in `cio2_vb2_stop_streaming` (`ipu3-cio2.c:1043-1044`) |
| 1 | `receiver-disable enter` | the first statement of `cio2_hw_exit` |
| 2 | `receiver-readback ok`, or `receiver-readback stuck irqmask=<v> irqen=<v> csirx=<v> mipibe=<v>` | after the four disable writes, reading them back |
| 3 | `dma-halt ok`, or `dma-halt timeout` | after the poll |
| 4 | `all-port-abort frf=0x<v0>,0x<v1>,0x<v2>,0x<v3> fopn=0x<hex>` | after the abort loop, reading the four `PXM_FRF_CFG` registers and `PBM_FOPN_ABORT` back |
| 5 | `buffers-returned <n> queued`, or `<n> error` | the first statement of `cio2_vb2_return_all_buffers` (`:795-808`), with `atomic_read(&q->bufs_queued)` and the state that is its argument |
| 6 | `pipeline-stop` | after `video_device_pipeline_stop` on each of its two paths: in the stop after `pm_runtime_put` (`:1049-1050`), in the failed start after the call (`:1028`) |

The `lab_gen` hook follows the blank line after the declarations of `cio2_vb2_start_streaming` (`:998`), because the declaration above it is one the port changes.

The start has one stage outside the bitmap: `sensor-start ok`, or `sensor-start error <n>`, after the `s_stream(1)` call (`:1017-1019`). The pinned stop discards the value of its call, and the core returns 0 for a failed stop (`v4l2-subdev.c:489-492`), so stage 0 has only `returned`.

The terminal record is `stage cio2 <port> <gen> terminal 0x<bitmap>`, emitted at the end of `cio2_vb2_stop_streaming` and after the buffer return of every failed-start path (`:1031`). A stage with both bits clear is "not reached", stated by the producer.

| Exit | Bitmap |
| --- | --- |
| a stop with every stage as expected | `0x1555` |
| a start refused at pipeline start (`ENOLINK`, `EPIPE`, `EINVAL` from link validation), where `video_device_pipeline_stop` is never called (`:1008-1010`): stage 5 only | `0x0400` |
| a failed sensor start: stage 0 clear, the rest as expected | `0x1554` |
| `halt-never` | `0x1595` |
| `receiver-stuck` | `0x1565` |
| `sensor-stop-fail`: the driver sees a returned call, so `0x1555` | `0x1555` |

### Control commands and observer files

Existing commands keep their meaning. The control buffer is 32 bytes, so each of these fits.

| Command | Effect |
| --- | --- |
| `fault <name>`, `fault <name> <n>` | Arms one fault of the table below. Without a number it fires at the next matching event; with one, at the event the number names in the table. It records `fault <name> fired`, then disarms unless its row says it lasts |
| `cutoff engage`, `cutoff release` | The modeled independent end-of-emission cutoff |
| `detector calibrate` | From then on the detector records each emitter transition, and records `model-optics detector calibrated` once |

| Fault | Fires at | Effect |
| --- | --- | --- |
| `dma-halt-late` | the next write that clears `DMA_EN` | `DMA_HALTED` appears at the fourth read of `CDMAC0` after the request |
| `dma-halt-never` | the same | `DMA_HALTED` never appears |
| `receiver-disable-stuck` | the next write of 0 to `MIPIBE_ENABLE` | the register keeps 1 |
| `sensor-start-fail` | the next `s_stream(1)` | the strobe register first takes the cached value, as the backport does (`ov7251.c:1401-1410`), then `sensor <label> stream-on failed`: the sensor stays powered and in standby, no streaming bit is written, the call returns `-EIO`, and nothing writes a `standby` record afterwards |
| `sensor-stop-fail` | the next `s_stream(0)` | the standby write is refused: `sensor <label> standby failed`, and the sensor keeps streaming |
| `dma-empty-entry <s>` | the end of the sensor's frame number `<s>` | that entry is made `VALID` clear first, so the DMA meets it and halts |
| `frame-drop <s>` | the start of the sensor's frame number `<s>` | neither a start nor an end is delivered for that frame |
| `frame-short <s>` | the end of frame `<s>` | the last 64 bytes of the frame are not written |
| `frame-stall <s>` | the start of frame `<s>` | no frame from `<s>` on, until the queue stops |
| `frame-repeat <s>` | the end of frame `<s>` | the frame's words are those of frame `<s - 1>` |
| `cutoff-missing` | the next `cutoff engage` | `model-optics cutoff missing`; the cutoff does not engage |
| `detector-absent` | the next emitter transition | lasting: from then on the detector writes no record, until `detector calibrate` |

The four frame faults name the sensor's frame number, which counts from 0 at each `s_stream(1)` and is therefore fixed before a stream starts. The design's "errored" frame has no fault of its own: the pinned driver completes every frame `DONE` and sets `ERROR` for none, so the closest real fault is `frame-short`, which it only logs.

Two read-only files join `effects` and `open_counts`. `ports` has one line per port, `<port> sensor=<streaming, standby or off> receiver=<0 or 1> backend=<0 or 1>`. `model-optics` has one line, `emitter <lit or dark> detector <on or off> calibrated <0 or 1> cutoff <engaged or released> strobe <0 or 1> seq <n>`, where `<n>` is the log sequence number of the last optics record.

### The CIO2 model

`book2_lab_cio2_base()` returns a constant `void __iomem *` with no memory behind it. An address is that base plus a register offset; `book2_lab_cio2_readl` and `book2_lab_cio2_writel` index a register block of 0x1800 bytes with that offset.

| Register | Behavior |
| --- | --- |
| any other | a write stores, a read returns the stored value |
| `CIO2_REG_INT_STS` | write one to clear. At a frame start the model sets `CIO2_INT_IOS_IOLN(CIO2_DMA_CHAN)`, at a frame end `CIO2_INT_IOC(CIO2_DMA_CHAN)`, each when `CIO2_REG_INT_EN` has the bit, and raises the interrupt with `irq_set_irqchip_state(irq, IRQCHIP_STATE_PENDING, true)` |
| `CIO2_REG_CDMAC0(CIO2_DMA_CHAN)` | bit `DMA_HALTED` reads 1 while halted. A write with `DMA_EN` set and a nonzero `CDMABA` latches the FBPT page and the entry count (`FBPT_LEN` plus one), sets the read pointer to 0 and clears the halt. A write with `DMA_EN` clear abandons any frame in flight, returns the read pointer to 0, stops delivering and halts at once, late or never. The model walks no table while the DMA is disabled. `cio2_hw_init` writes a zero base before this register (`ipu3-cio2.c:482-497`), and a zero base is never latched or followed |
| `CIO2_REG_CDMARI(CIO2_DMA_CHAN)` | the low 8 bits read as the read pointer |

Sensors own the frame timers; the DMA owns no timer and keeps only state. Frame delivery runs in the timer's callback, in hard interrupt context, on one vCPU, so `cio2_vb2_buf_queue` with interrupts disabled (`ipu3-cio2.c:930`) excludes it. The callback forwards with `hrtimer_forward_now`, so a callback that overruns its period skips the periods it missed instead of bunching them.

At a frame start of a streaming sensor on port `p`, the frame passes only if pipe `p`'s `CSIRX_ENABLE` and `MIPIBE_ENABLE` are 1 and the DMA is enabled and not halted; otherwise the frame is lost and nothing is recorded. At the frame end the model writes the frame, records `dma <port> frame <seq> done slot <n> bytes <b>`, and raises the completion interrupt. With two enabled receivers, as in `shared-channel`, every frame goes through the one channel into the latched table in the order the frames end; the record names the receiving port. That is a lab decision, not a hardware fact.

The DMA walks the driver's tables as the hardware does. For the entry at the read pointer: `VALID` clear halts the DMA and records `dma <port> halted empty-entry`; `VALID` set means clear it, then write the frame through `entry[0].first_entry.first_page_offset` and the pages of `entry[1].second_entry.num_of_pages`, taken in order from the subentries' `lop_page_addr` pages and never beyond that count, set `second_entry.num_of_bytes`, and advance the pointer. A page is reached with `kmap_local_pfn`, after `pfn_valid`. A dummy entry, whose subentries all name one page, is written once.

The frame's length is the sensor's active format: `DIV_ROUND_UP(width, 50) * 64 * height` bytes. Two counters give a frame its numbers. The sensor's frame number `s` counts the frames it has started since it began streaming and is in the frame's words. The DMA sequence `<seq>` counts the frame ends the DMA has delivered for that queue since the DMA was last enabled, and equals the sequence the driver stamps (`ipu3-cio2.c:588, 595`). A dropped frame moves `s` and not `<seq>`; a repeated frame brings an old `s` with a new `<seq>`. Every little-endian 8-byte word at offset `o` of frame `s` is `(u64)s << 40 | (((o >> 3) * 0x9e3779b97f4a7c15) & 0xffffffffff)`. The frame is written whole, so a repeated or short frame differs from a fresh complete one.

Where the buffers land is the pinned driver's own arithmetic and the plan does not bend it. Before a stream the read pointer is 0, so the first buffer queued goes to slot 2 and the next three to slots 3, 4 and 5 (`:932-945`); the first two frames go to dummy entries and advance the driver's sequence to 2. Four buffers queued before `STREAMON` are dequeued with sequences 2, 3, 4 and 5. A queue's second stream is a lab decision, because the hardware's pointer across a re-enable is not known: the model returns the pointer to 0 at the disable, and every stream of a case begins with `REQBUFS` 0 and a new `REQBUFS`, which makes every entry a dummy one again (`:835-841`). Every stream then places its buffers in slots 2 to 5 and numbers its frames from 0.

State shared with the accessors is taken under `spin_lock_irqsave`. `KASAN_SANITIZE_book2_lab_cio2_hw.o := n` keeps the frame fill out of the KASAN checks; the fill writes pages vb2 allocated with `__GFP_ZERO`.

### The sensor model

Each simulated sensor has a streaming flag and one `hrtimer` set up with `hrtimer_setup`, `CLOCK_MONOTONIC` and `HRTIMER_MODE_REL_HARD`, the idiom of `drivers/iio/trigger/iio-trig-hrtimer.c`. Its period comes from the controls: line time `(width + V4L2_CID_HBLANK) / V4L2_CID_PIXEL_RATE`, frame period `(height + V4L2_CID_VBLANK)` line times. A frame starts at each period and ends `height` line times later, its readout, so start and end are 7.7 ms apart on the IR sensor and 31 ms on the front. Exposure is not modeled in stage A.

`s_stream(1)` starts the timer, the first frame starting one period later, so no frame record can precede `sensor-start ok`. Every sensor then records `sensor <label> stream-on`; only the OV7251 writes `sensor <label> strobe cached=<c> write=<on or off>` before it, from Task 5 on with the cache at 0 (the control itself arrives in Task 10). `s_stream(0)` records `sensor <label> standby` and stops the timer. On the sim OV7251 an ACTIVE `set_fmt` resets exposure and gain to their defaults and `VBLANK` to its default, as the backport does (`ov7251.c:1270-1296` at `0126416f`); the pinned drivers only re-range, and the RGB sensors follow them. None of it writes a record, and the setups write `VBLANK` after their formats. The sensors keep B03's names, formats and control ranges, gain ids included, and expose `V4L2_CID_LINK_FREQ`, which `cio2_csi2_calc_timing` reads (`ipu3-cio2.c:322`). `V4L2_CID_VBLANK` is writable to its maximum, which makes a frame period of about 1.05 s; the front cases set it, because one front frame is 6469632 bytes.

No lab client may call `s_stream` twice at the same level: the pinned core warns (`v4l2-subdev.c:484-485`) and the guest panics on a warning.

### The OV7251 strobe and the optics model

The sim OV7251 gains `V4L2_CID_FLASH_STROBE_OE`, boolean, 0 to 1, default 0, on the sensor's control handler, as the backport registers it (`ov7251.c:1685-1687` at `0126416f`). Its readback is the cached value. The model keeps the cached value and the strobe register bit.

| Input | State | Model |
| --- | --- | --- |
| write `v`, value differs | not streaming | no register write: `sensor <label> strobe cached=<v> write=none`; the value is cached |
| write `v`, value differs | streaming | the register takes `v`: `sensor <label> strobe cached=<v> write=<on or off>` |
| write the cached value | either | no strobe record; the `ctrl` record of every control set is still written |
| `s_stream(1)` | either | the register takes the cached value, then the streaming bit: `sensor <label> strobe cached=<c> write=<on or off>` before `stream-on` |
| `s_stream(0)` | streaming | the standby register only; the strobe register and the cache stay |

Not modeled, and stated in the README: the backport's `0xaa` pattern, which lights alternate frames; the 1 s autosuspend; a failed strobe write; system resume.

The emitter is lit exactly while its sensor streams and the strobe register is set and the cutoff is not engaged. Each transition records `model-optics emitter <lit or dark>`. While calibrated, the detector records `model-optics detector <on or off>` at each transition. `cutoff engage` records `model-optics cutoff engaged` and darkens the emitter; `cutoff release` records `model-optics cutoff released` and lets the emitter return to its natural state.

### The ImgU model

The model honors this contract, read from the pinned `ipu3-v4l2.c`, `ipu3-css.c` and `intel-ipu3.h` and from libcamera v0.8.0's `pipeline/ipu3/{ipu3,imgu,frames}.cpp`.

| Object | Contract |
| --- | --- |
| media device and links | unchanged from B03: driver name `ipu3-imgu`, the output link enabled and immutable, the other four links disabled until enabled; a link setup sets that node's enabled flag, and the input link's enabling is what makes a pipe enabled |
| subdevice | `set_fmt` on pads 0 to 4 forces code `MEDIA_BUS_FMT_FIXED`, clamps source pads to 2..4480 by 2..34004 and sink pads to 0..5120 by 0..38404; `set_selection` on pad 0 accepts `CROP` and `COMPOSE` and stores them verbatim; the mode control stays |
| input | `VIDEO_OUTPUT_MPLANE`, the four packed Bayer formats, one plane, `bytesperline = DIV_ROUND_UP(width, 50) * 64`, `sizeimage = height * bytesperline` |
| output, viewfinder | `VIDEO_CAPTURE_MPLANE`, NV12, `bytesperline = ALIGN(width, 64)`, `sizeimage = 3 * height * bytesperline / 2`; output rounds width to 8 and height to 4, viewfinder to 2 and 1, each by `DIV_ROUND_CLOSEST(max(32, v), a) * a`; width and height are first clamped to 32..4224 and 32..3136 and made even |
| parameters, 3a stat | `META_OUTPUT` and `META_CAPTURE`; set and try format return the stored format; `buffersize` is `sizeof(struct ipu3_uapi_params)`, which the pinned driver asserts to be 39328 (`ipu3-css.c:1873`), and `sizeof(struct ipu3_uapi_stats_3a)`, taken from the pinned header, which the Makefile adds to the include path |
| queues | `videobuf2-dma-sg`, `VB2_USERPTR | VB2_MMAP | VB2_DMABUF`, `min_queued_buffers` 0, buffer count clamped to 1..32, one plane, plane payload forced to the format size |
| stream on | `EBUSY` while the device is streaming, a flag both pipes share; `EINVAL` for a disabled node; nothing starts until every enabled node of every enabled pipe is streaming, then the pipe starts |
| a frame | one input buffer drives one frame: at most one parameters buffer, consumed and completed `DONE` at submission, and one output, one viewfinder and one statistics buffer, a user's or an internal dummy; capture buffers carry a monotonic timestamp and a sequence that starts at 1 per node; records `imgu <pipe> frame <in> out=<seq> vf=<seq> stat=<seq>` |
| output content | the transform of the input is fixed: each little-endian 8-byte word at offset `o` of the viewfinder frame and of the output frame's Y plane is the input's word at `o` when `o` is inside the input, else 0, xor `o >> 3`; every word of a UV plane is `0x8080808080808080` |
| stream off | the first stops the whole device; each node's own `STREAMOFF` returns only that node's held buffers, with `ERROR` |
| statistics | `stats_3a_status.awb_en` is 1, the only value the IPA asserts on (`ipu3/algorithms/awb.cpp:423`); every AWB cell holds `Gr = R = B = Gb = 64`, `sat_ratio = 0`, so AWB and AGC find more than ten zones with green at least 16; the first 256 entries of `af_raw_buffer.y_table` hold 100, 100 |

Other records: `imgu <pipe> enable <node> <0 or 1>`, `imgu <pipe> streamon <node> waiting <n>`, `imgu <pipe> start`, `imgu <pipe> stop`. The model accepts any geometry that passes the clamps; the real driver can also refuse a format for want of a firmware binary, which a model cannot reproduce.

### The port boundary

The port patch changes exactly this, each hunk carrying a `lab:` comment:

1. `ipu3-cio2.h`: `struct pci_dev *pci_dev;` becomes `struct device *dev;` with `int irq;` beside it. The `struct pci_dev;` forward declaration goes.
2. Every `&cio2->pci_dev->dev` becomes `cio2->dev` and every `cio2->pci_dev->irq` becomes `cio2->irq`: 19 lines, which change no behavior.
3. After the includes, `#include "book2_lab_hw.h"` and:

   ```c
   /* lab: simulated MMIO; see book2_lab_hw.h */
   #undef readl
   #define readl(addr) book2_lab_cio2_readl(addr)
   #undef writel
   #define writel(value, addr) book2_lab_cio2_writel((value), (addr))
   /* lab: instances are never freed, so no lock is ever destroyed and a
    * descriptor that outlives the registration can still lock it. */
   #define mutex_destroy(lock) do { } while (0)
   ```

   x86 declares both register names as plain macros beside the inline functions (`arch/x86/include/asm/io.h:75,85`), hence the `undef`. The poll expands to `readl(addr)` at its use site (`include/linux/iopoll.h:227-228`), so the DMA halt poll keeps its real 4 ms interval and 2 s timeout. Every line of `cio2_hw_init` and `cio2_hw_exit` then stays as pinned except the one that names the device (`:525`). The mutex line is a lifecycle change: the driver's removal calls `mutex_destroy` (`:1625, :1783`), and the guest's lockdep would panic on a close that follows (`videobuf2-v4l2.c:1141-1147`).
4. `cio2_pci_probe` becomes `cio2_probe` on `struct platform_device`: `kzalloc` instead of `devm_kzalloc`, because the simulator never frees an instance while a descriptor may still name it; the PCI calls go; the base and the interrupt line come from the HAL; `pm_runtime_enable(dev)` is added, because a platform device starts with runtime power management disabled and `pm_runtime_resume_and_get` would return `EACCES` (`drivers/base/power/runtime.c:797-805`). The DMA mask call stays and addresses the platform device. The two `ipu_bridge` calls stay: with `CONFIG_IPU_BRIDGE` off they are stubs (`include/media/ipu-bridge.h:171-179`).
5. `cio2_pci_remove` becomes `cio2_remove`. Its first statement is the HAL's `book2_lab_cio2_removed`, which cancels the frame timers, so nothing of the model touches the tables and dummy pages the driver then frees; its last is `pm_runtime_disable(dev)`, after the pinned pair that forbids and resumes. The interrupt line is managed by devres, which releases it after the driver's own interrupt action. The PM callbacks take the device they are given.
6. The PCI driver tail becomes a platform driver named `CIO2_NAME` with an `id_table` of `book2-lab-cio2`, so the device name and `bus_info` do not change and `MEDIA_IOC_DEVICE_INFO` reports `ipu3-cio2` through the core's fallback (`mc-device.c:64-68`); `int book2_lab_cio2_register(void)` registers it. The `MODULE_DEVICE_TABLE` line goes.

The HAL's `book2_lab_cio2_base` takes a reference to the platform device that is never released, so a descriptor that outlives the registration can still name it: without that reference, `vb2_video_unregister_device` drops the last one (`videobuf2-v4l2.c:1273-1288`) and the late close of `replace-during-discovery` reads freed memory under KASAN.

The pad flags stay, `MEDIA_PAD_FL_MUST_CONNECT` included. A stream on a port whose sensor link is disabled therefore fails with `ENOLINK` (`mc-entity.c:878-887`), as on the real driver.

### Stream cases

Each case is a fresh emulator and a fresh receipt directory. The supervisor grants the case's routes to the worker, calibrates the detector where the case says so, writes `canary`, launches `/lab/stream-worker <case>` and answers the worker's requests until its report line. A route is the chain from a sensor through its receiver to its video node, plus the media device.

| Route | Nodes |
| --- | --- |
| IR | the CIO2 media device, `ov7251 4-0060`, `ipu3-csi2 1`, `ipu3-cio2 1` |
| front | the CIO2 media device, `ov5693 2-0036`, its receiver and video node, found through the link, because `front_port` may be 3 |
| ImgU | the ImgU media device, `ipu3-imgu 1` and its five nodes |

Every fault is armed before the `STREAMON` it belongs to, so no case depends on a request outrunning the frame timer. "The IR setup" is: `REQBUFS` 0; enable the link; sensor format `Y10_1X10` 640x480 and the receiver's sink format; `VBLANK` 3000, a period of 55.7 ms; video format `IPU3_Y10`, 832 bytes per line, 399360 bytes; `REQBUFS` 4; four buffers queued before `STREAMON`. Every case that streams dequeues sequences 2 to 5 before its next step unless its row says otherwise, so a normal stop records `buffers-returned 0 error`. `FRAME_SYNC` keeps one event per subscriber, on the receiver's node (`ipu3-cio2.c:1202, 614`; `v4l2-event.c:118-121, 235-236`): the worker subscribes there before `STREAMON`, polls that node with the video node, and dequeues each event as it arrives.

| Case | Routes | What the worker does | Proves |
| --- | --- | --- | --- |
| `stream-ir` | IR | the IR setup; four dequeues with poll; read every `FRAME_SYNC` event; `STREAMOFF` | the one-LOP fill, sequences 2 to 5, an event for each, every stop stage as expected |
| `stream-front` | front | the front sensor's `SBGGR10_1X10` 2592x1944, `VBLANK` at its maximum, 3328 bytes per line, 6469632 bytes; otherwise as `stream-ir` | the two-LOP fill |
| `try-fmt` | IR | six `TRY_FMT` calls on the video node | the pinned `try_fmt` rules |
| `link-validate` | IR | four refused starts, each from `REQBUFS` 0 with one buffer queued and its own generation: link disabled; receiver left at its default with the video format set to the receiver's default, 1936x1096; receiver sink set to the sensor's format with video format 1296x972; receiver sink `SBGGR10` with both sizes 640x480 and video `IPU3_Y10`. Then the IR setup | `ENOLINK`, `EPIPE`, `EINVAL`, `EINVAL` in that order, because the video link validates first; the fifth start, generation 5, gives 0 |
| `shared-channel` | front, IR | the IR setup, requeueing each buffer as it is dequeued; the front queue's setup, which starts the front sensor; when its `STREAMON` returns, drain IR without blocking and queue every IR buffer the worker holds, then wait 2 s on IR; dequeue four buffers from the front queue, counted and not checked; stop the front queue; drain and queue every IR buffer again, wait 2 s; stop IR | the one DMA channel: no IR buffer completes after the front queue starts and none after it stops; the report is `OK ir-after-start=0 ir-after-stop=0 front=4`; no claim is made about either port's frame records, and the stops record `buffers-returned 0 error` on port 0 and `4 error` on port 1 |
| `empty-entry` | IR | `dma-empty-entry 4`, then the IR setup; two dequeues; the third times out | the DMA halts on an entry without `VALID`; the halt poll still succeeds, and `buffers-returned 2 error` |
| `halt-late`, `halt-never` | IR | the fault, then the IR setup | a late halt is `ok`; `STREAMOFF` returns 0 while the record says `dma-halt timeout` |
| `receiver-stuck` | IR | the fault, then the IR setup | `receiver-readback stuck ... mipibe=1` |
| `sensor-start-fail` | IR | the fault, then the IR setup; `STREAMON` fails | buffers return queued, no `standby` record |
| `sensor-stop-fail` | IR | the fault, then the IR setup | `STREAMOFF` returns 0 and the driver records `sensor-stop returned`; only the model's `standby failed` and the missing `standby` show that no standby was written |
| `frame-faults` | IR | `frame-drop 2`, `frame-short 5`, `frame-stall 7`, then the IR setup; four dequeues; the fifth times out | a dropped frame shows as a word number one ahead of the kernel's, a short one as a stale last word, a stall as a timeout |
| `frame-repeat` | IR | `frame-repeat 2`, then the IR setup | a repeated frame shows as a word number one behind |
| `strobe-idle-then-stream` | IR, calibrated | write strobe 1 while idle; the IR setup; write 0 while streaming; `STREAMOFF` | cached while idle, reapplied at start, written while streaming |
| `strobe-left-armed` | IR, calibrated | strobe 1 while idle; the IR setup; `cutoff engage` while lit; `STREAMOFF`; `cutoff release`; the second stream, from `REQBUFS` 0 through the IR setup again (its link write records nothing, because the flags do not change, `mc-entity.c:1328-1329`), lit; `cutoff engage`; `STREAMOFF` | the cutoff ends emission; the cache arms the next stream |
| `cutoff-missing` | IR, calibrated | strobe 1 while idle; `cutoff-missing`; the IR setup; `cutoff engage`; `STREAMOFF` | the emitter stays lit until the stop |
| `detector-absent` | IR, calibrated | `detector-absent`; strobe 1 while idle; the IR setup; `STREAMOFF` | the emitter is lit and the detector silent, a mismatch a consumer must catch |
| `detector-uncalibrated` | IR | strobe 1 while idle; the IR setup; `STREAMOFF` | no detector record at all |
| `imgu-pipe` | ImgU | enable four links; set formats and selections; allocate on all five nodes; `STREAMON` each; queue inputs, parameters, output, viewfinder and statistics buffers; dequeue; `STREAMOFF` the output node | the streaming rule, one frame per input, sequences from 1, buffers returned with `ERROR` |
| `imgu-import` | front, ImgU | capture one CIO2 frame, export it with `EXPBUF`, queue the descriptor on the input node, dequeue output, viewfinder and statistics | a DMABUF import, the path libcamera takes |

The stream worker reports one line, `OK <key=value> ...` or `FAIL <step> <errno>`, and the report is an event the verifier compares exactly. In `stream-ir` it is `OK frames=4 seq=2,3,4,5 sync=0-5 bytes=399360 words=ok streamoff=0`: `sync=0-5` says an event was read for every sequence 0 to 5, duplicates and later events ignored. The events of a stream case are the four of the prefix, then `DETECTOR_CALIBRATED` where the case calibrates, `WORKER_READY`, `STREAM <report>`, one `MODEL-OPTICS` line, one `PORTS` line per port and `WORKER_EXITED 0`. The supervisor prints the `MODEL-OPTICS` line without its `seq`, because frame records move that number. Format rules are judged from the worker's report, because `TRY_FMT` changes no state; every stop is judged from records.

### The stream worker protocol

Descriptors as the discovery worker has them: 4 control, 5 report. The worker writes `READY`, waits for `go`, and may write two kinds of request before its report: `arm <fault>` or `arm <fault> <n>`, and `cutoff engage` or `cutoff release`. The supervisor performs each and answers `armed` or `done`; a fault the case does not list, or a cutoff request the case does not allow, fails the case as `UNEXPECTED_REQUEST`. After its report the worker waits for `release`.

`contract/expected-stream.txt` has one section per case. A line is an exact record, `<role> <text>`, in order, with `kernel` for records of no process. A line `rule dma port <p> done <cmp> <n> bytes <b> first <k> slots <list>` replaces every `dma <p> frame` record of that port: at least or exactly `<n>` `done` records as `<cmp>` says, each with `<b>` bytes, the first `<k>` with the listed slots in order, and every `done` after the `start` of its own sequence, with at most one `start` at the end of a stream that has no `done`, the frame a stop abandons. Zero or more suffixes `except <seq> bytes <b2>` name frames of another size. The `halted` record is an exact line, and so is every other record. `rule dma port <p> ignore` makes no claim about that port's frame records.

## Delivery decisions of the owner (2026-11-30)

The owner approved this plan and the design's amendment at `e1d0abaf` and decided:

- Stage A is delivered in two pull requests. The first carries Tasks 1 to 10 and Task 12 with the ImgU work left out: its gates are the 23 B03 cases and the 18 stream cases of Tasks 5 to 10, each twice, the five B01 and B02 cases, the host tests, and the two READMEs as they stand there. The second is stacked on the first branch and carries Task 11 and Task 12 in full at its own head, all 20 stream cases included. Merging either is the owner's word.
- The pad-flag rule stands as planned: both graph-record parsers name `must-connect-sink`, and the ported driver keeps its pad flags.
- Archhost is free of the other workstream's guest. The virtual machine guard stays in the scripts.

## Stage B and C handoff

- Stage B: the RGB helper; the libcamera patch extended to configure, start and stop; faults at each libcamera stage; B06's ImgU firmware and rollback fixtures; the supervisor launching the helper; the guard's environment entries; the helper's syscall set; an ImgU stop stage per node.
- Stage C: the worker binary; the supervisor's validator for stage records and the terminal bitmap, which binds boot, stack, operation, reservation and phase to the kernel's port and generation; the supervisor reading the `model-optics` and `ports` files before each clearance; exposure and readout timing, with a consumer for them; observer loss; owner loss and restore mismatch; the `ir` and `state` reservation records; hold persistence; the injected optical receipts of B09, which need records the model cannot make by itself.

---

### Task 1: Private prerequisites

**Files:**
- Modify: `README.md` (a "Private prerequisites" paragraph)

No repository file other than the README changes. The work is on the host and its record goes to the share. This task builds nothing, so it need not wait for the other session.

- [ ] **Step 1: Make the durable directory.** `P=/mnt/archhost-hdd/irlume-lab-prerequisites`, created with mode 0700, because the mount's root is world-writable without a sticky bit.

- [ ] **Step 2: Save the Linux master, and where the build reads the tree.** `git clone --no-local --depth=1 file:///tmp/opencode/irlume-r1-kernel "$P/linux-988117cc"`. Require `git -C "$P/linux-988117cc" rev-parse HEAD` to print `988117cc1bb17338c586a4e21ade88b5397eac33`, `git status --porcelain` to be empty and `git log -1 --format=%T` to equal the memory-backed tree's tree id. If a reboot has removed the memory-backed tree, recreate it from upstream instead: `git init`, `git fetch --depth=1 https://github.com/gregkh/linux.git 988117cc1bb17338c586a4e21ade88b5397eac33`, `git checkout --detach FETCH_HEAD`. The build reads the memory-backed copy, never the master: `build_discovery_guest.sh:68` hardlinks the pinned tree into scratch, which is on another filesystem than the HDD. That copy is 2.1 GiB of RAM, so remove the previous task's scratch before the next full build.

- [ ] **Step 3: Save libcamera.** In `$P/libcamera-v0.8.0`: `git init`, `git fetch --depth=1 https://git.libcamera.org/libcamera/libcamera.git tag v0.8.0`, `git checkout --detach df8e348d64b4932a0676256ed24f0da3ee9438bc`. Require `git cat-file -t v0.8.0` to print `tag`, `git describe --exact-match HEAD` to print `v0.8.0` and `git status --porcelain` to be empty. Then run once, into `$SCRATCH` and remove it after, the clone the build script makes (`build_discovery_guest.sh:202`): `git clone -q --shared --no-checkout "$P/libcamera-v0.8.0" "$SCRATCH/lc-probe"`, then `git -C "$SCRATCH/lc-probe" checkout -q --detach df8e348d64b4932a0676256ed24f0da3ee9438bc` and `git -C "$SCRATCH/lc-probe" describe --exact-match HEAD`. A failure here stops the task.

- [ ] **Step 4: Provide `bc`.** It is required unconditionally: `Kbuild:17-24` generates `timeconst.h` with it and `Kbuild:32` makes `asm-offsets` depend on that. Take the URL from `pacman -Sp bc` and the digest from the local sync database's `%SHA256SUM%`. Download the package and its `.sig` into a new directory under `$P`, check the signature with `gpgv --keyring /etc/pacman.d/gnupg/pubring.gpg`, require the package's sha256 to equal the database's, and extract only `usr/bin/bc` into `$P/bin`. Require `printf '8^2\n' | "$P/bin/bc"` to print 64.

- [ ] **Step 5: Provide Meson 1.9.1.** `python3 -m venv "$P/meson-1.9.1-venv"`. Download wheels only, with `pip download --only-binary=:all: --no-deps`, of `meson==1.9.1`, `Jinja2==3.1.6`, `MarkupSafe==3.0.3`, `ply==3.11` and `PyYAML==6.0.3`. Require each wheel's sha256 to equal `digests.sha256` in `https://pypi.org/pypi/<name>/<version>/json`. If no wheel exists for the host's Python, take the newest version of that package that has one and record it; Meson itself stays at exactly 1.9.1, because the build checks that version (`build_discovery_guest.sh:119`). Install with `--no-index --require-hashes` from a `requirements.txt` of `--hash` lines. The build puts Meson's directory first on `PATH` (`build_discovery_guest.sh:178`), so the venv's `python3` must import `jinja2`, `ply` and `yaml`, and `meson --version` must print `1.9.1`.

- [ ] **Step 6: Record.** Write `$P/RECORD.md`: the date, each command, each version, the package, wheel and binary digests, the signer of the `bc` package, the Python version, and the limits (the venv is tied to `/usr/bin/python3`; a Python upgrade breaks it). Copy it to `/mnt/archledger-gp/artifacts/irlume/2026-11-30-1379-rung2-stage-a/prerequisites/`. No secret belongs in it.

- [ ] **Step 7: Write the README paragraph and commit.** In the build section of `README.md`, after the prerequisites sentence: how to restore a private `bc` and Meson, that the Linux tree must be on the same filesystem as the scratch, and that the record of a restore belongs with the run's evidence. Commit `docs(research): record how to restore the lab guest's private build prerequisites`.

### Task 2: Graph records name `must-connect`

**Files:**
- Modify: `lab/lab_contract.cpp:232-234, 416-418`, `lab/test_lab_contract.cpp`, `contract/front.contract:6-13`, `1379-lab-capture/src/topology.rs:224-232`, `1379-lab-capture/src/reservation.rs:521`, `1379-lab-capture/fixtures/reservation/*.txt`

**Interfaces:**
- Produces: the pad token `must-connect-sink` in every graph record for a pad with `MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT`, in both writers; both parsers accept `sink`, `source` and `must-connect-sink` and refuse every other pad.

The pinned driver marks its sink pads `MUST_CONNECT` (`ipu3-cio2.c:1518-1519, 1529`), and both parsers refuse any pad that is not plain sink or source. Rung 1 left the rule to decide before the port (`1379-lab-capture/README.md:619-623`). Naming the flag keeps the driver's pads as the pinned driver has them. No guest runs between this task and Task 4, when the ported pads exist.

- [ ] **Step 1: Write the failing C++ tests.** In `test_lab_contract.cpp`: `graph_records_name_must_connect_pads` (a snapshot whose pad has both flags yields `must-connect-sink`), `other_pad_flags_still_refuse` (`MEDIA_PAD_FL_DYNAMIC`, and source with the flag, still make `graph_records` return false), `must_connect_tokens_parse` (a contract with the changed lines parses and its graph records equal the input lines) and `plain_sink_still_parses`.

- [ ] **Step 2: Run RED**, with the first two commands under [File Map and Commands](#file-map-and-commands). Expected: failures for the new token and refusals.

- [ ] **Step 3: Implement in `lab_contract.cpp`.** In `graph_records`, a pad that is `MEDIA_PAD_FL_SINK | MEDIA_PAD_FL_MUST_CONNECT` writes ` must-connect-sink`, and any other value still returns false. In `parse`, the entity line's pad tokens accept the new one.

- [ ] **Step 4: Run GREEN.**

- [ ] **Step 5: Change the contract and the fixtures.** In `contract/front.contract` the four `ipu3-cio2_<n>` entities become `entity cio2 ipu3-cio2_<n> 0x10001 must-connect-sink`; the receivers have that flag on their sink pad too, so the four `ipu3-csi2_<n>` entities become `entity cio2 ipu3-csi2_<n> 0x5002 must-connect-sink source`, `n` 0 to 3. The same lines change in every file of `1379-lab-capture/fixtures/reservation/` and in the three contract lines of `test_lab_contract.cpp:40-42`. No verdict file changes.

- [ ] **Step 6: Write the failing Rust tests.** In `topology.rs`: `graph_records_name_must_connect_pads` and `other_pad_flags_still_refuse`. In `reservation.rs`: a contract with the token parses and one with an unknown pad token does not.

- [ ] **Step 7: Run RED**, `cargo +1.88.0 test --locked --offline --manifest-path "$S/Cargo.toml" must_connect` with `CARGO_TARGET_DIR="$SCRATCH/rust-target"`. Expected: assertion failures.

- [ ] **Step 8: Implement.** `graph_records` emits the token; the parser's pad check at `reservation.rs:521` accepts it.

- [ ] **Step 9: Run GREEN**, then every crate gate of its README, including `run_host.py`, which compares the C++ parser's verdict with `validity.txt` through the oracle.

- [ ] **Step 10: Commit.** `test(research): name MUST_CONNECT pads in both graph-record parsers`.

### Task 3: The lab driver from patches

**Files:**
- Create: `lab_cio2.py`, `test_lab_cio2.py`, `kernel/book2-lab-sim/cio2-port.patch`, `kernel/book2-lab-sim/cio2-instrumentation.patch`, `kernel/book2-lab-sim/book2_lab_hw.h`, `kernel/book2-lab-sim/book2_lab_cio2_hw.c`, `kernel/book2-lab-sim/book2_lab_log.c`, `kernel/book2-lab-sim/book2_lab_log.h`
- Modify: `kernel/book2-lab-sim/book2_lab_sim.c`, `kernel/book2-lab-sim/Kconfig`, `kernel/book2-lab-sim/Makefile`

**Interfaces:**
- Produces: `python3 -B lab_cio2.py materialize PINNED OUT`: copies `drivers/media/pci/intel/ipu3/ipu3-cio2.c` and `.h` from PINNED, read only, into OUT and applies the port patch, then the instrumentation patch, with `patch --batch --forward --fuzz=0 -p1`; any failure or leftover `.orig` or `.rej` is exit 1.
- Produces: `lab_cio2.py check`: the host checks that need only the patch files. `lab_cio2.py check-pristine PINNED WORK`: copies the two pristine files into WORK and requires the instrumentation patch to apply to them.
- Produces: `book2_lab_hw.h` with `u32 book2_lab_cio2_readl(const volatile void __iomem *addr)`, `void book2_lab_cio2_writel(u32 value, const volatile void __iomem *addr)`, `void __iomem *book2_lab_cio2_base(struct device *dev)`, `int book2_lab_cio2_irq(struct device *dev)`, `void book2_lab_cio2_removed(struct device *dev)` and `int __init book2_lab_cio2_register(void)`, the last defined by the port.
- Produces: `book2_lab_log.h` with `book2_lab_record(struct device *dev, const char *fmt, ...)`, whose instance is the platform device's id or 0, `book2_lab_node_new`, `book2_lab_node_opened`, `book2_lab_node_closed`, each `(struct device *dev, const char *name)`, and `book2_lab_media_ops`, the media device operations whose `link_notify` records links.

Nothing is built in this task. Task 4 compiles it.

- [ ] **Step 1: Write the tool tests.** `materialize_copies_then_applies_in_order` (on two small stand-in files and two stand-in patches), `materialize_refuses_a_failed_hunk_and_leaves_no_rejects`, `materialize_never_writes_under_pinned`, `check_pristine_refuses_when_the_patch_does_not_fit`, `port_changes_only_the_boundary`, `instrumentation_removes_no_statement`, `instrumentation_adds_only_lab_names`, `patch_context_is_two_lines` (every hunk of both patches has at most two lines of context), `hooks_sit_in_their_functions` (in the materialized file), `port_keeps_locks_and_the_device_alive` (the port defines the `mutex_destroy` macro before any use, its probe takes the base from `book2_lab_cio2_base`, and that function in `book2_lab_cio2_hw.c` calls `get_device` and never `put_device`), `every_sim_file_is_gpl_2_0_only`.

- [ ] **Step 2: Run RED**, `python3 -B -m unittest discover -s "$lab" -p test_lab_cio2.py`. Expected: an import error for the missing module.

- [ ] **Step 3: Implement `lab_cio2.py`.** `port_changes_only_the_boundary` reads `cio2-port.patch`. A hunk whose header names one of `cio2_probe`, `cio2_pci_probe`, `cio2_remove`, `cio2_pci_remove`, `cio2_runtime_suspend`, `cio2_runtime_resume`, `cio2_suspend`, `cio2_resume` or `cio2_device` may change anything. In every other hunk a removed line must match, and an added line must match, one list of hardware access forms: the include and the `#undef`, `#define` and comment lines of the port boundary, `&cio2->pci_dev->dev`, `cio2->dev`, `cio2->pci_dev->irq`, `cio2->irq`, the `pci_dev` field and its forward declaration, and a comment holding `lab:`. `instrumentation_removes_no_statement` and `instrumentation_adds_only_lab_names` read `cio2-instrumentation.patch`: it removes no statement of the pinned driver, so a removed line is an operations-table initializer, a table or struct header, a brace, a blank line or an include; an added line that is none of those holds `book2_lab_` or `lab_`, continues a call whose first line does, or belongs to one of the wrapper functions the patch defines, which call the pinned open or release and the log and nothing else. `materialize` also reads the materialized `ipu3-cio2.c` and requires each hook to sit in the function [Stage records](#stage-records) names, because a hunk that applies proves where it lands only by its offset.

- [ ] **Step 4: Write the port patch.** By [the port boundary](#the-port-boundary), from a scratch copy of the two pinned files with `git diff --no-index -U2`, so that hunk headers name functions and context never reaches a line the port changes elsewhere.

- [ ] **Step 5: Write the instrumentation patch, first part.** Hooks for B03's records on the ported nodes: wrappers named `cio2_subdev_open`, `cio2_subdev_close`, `cio2_v4l2_open` and `cio2_v4l2_release` around the existing open and release calls; the two `fmt` records; `cio2->media_dev.ops = &book2_lab_media_ops` after `hw_revision = 0`; `book2_lab_node_new` for the subdevice and the video node at the end of `cio2_queue_init`. Every added line may name only what the pristine and the ported source both have: the local `dev` of a function, `sd->dev`, `q->subdev.dev`, the parent of the video device (`vdev->dev.parent`), and its own `lab_` names. Each hunk's context lines must be lines the port leaves identical.

- [ ] **Step 6: Run GREEN**, then `python3 -B "$lab/lab_cio2.py" check-pristine "$linux" "$SCRATCH/pristine"` against the pinned tree.

- [ ] **Step 7: Move the log into `book2_lab_log.c`.** `sim_record`, the node list, `sim_label`, `sim_node_record`, `sim_link_notify`, `sim_effects_show` and `sim_open_counts_show` leave `book2_lab_sim.c` under `book2_lab_` names. `book2_lab_record` writes `-1` as the tgid for no process, by the rule of [the effect log](#the-effect-log). `book2_lab_sim.c` calls the moved functions and prints nothing else.

- [ ] **Step 8: Write `book2_lab_cio2_hw.c`.** The register block and the accessors of [the CIO2 model](#the-cio2-model), without frames: storage, write one to clear, `CDMAC0` and `CDMARI`, the halt with its three modes, and the latching of the table. The interrupt line comes from `devm_irq_domain_create_sim(dev, NULL, 1)` and `irq_create_mapping`, as `drivers/gpio/gpio-mockup.c:471` does. `book2_lab_cio2_base` takes the device reference that is never released and prepares the device once; `book2_lab_cio2_irq` completes that preparation; `book2_lab_cio2_removed` cancels the sensors' timers through a function the sensor file registers.

- [ ] **Step 9: Change `Kconfig` and `Makefile`.** `select IRQ_SIM`, `VIDEOBUF2_DMA_SG`, `V4L2_FWNODE` and `V4L2_ASYNC`. Objects: `book2_lab_sim.o`, `book2_lab_log.o`, `book2_lab_cio2_hw.o`, `ipu3-cio2.o`, and `KASAN_SANITIZE_book2_lab_cio2_hw.o := n`. Every file's SPDX line becomes `GPL-2.0-only`.

- [ ] **Step 10: Run every host test of the directory and commit.** `test(research): produce the lab CIO2 driver from the pinned source and two patches`.

### Task 4: The port boots (checkpoint)

**Files:**
- Modify: `kernel/book2-lab-sim/book2_lab_sim.c`, `kernel-discovery.config`, `build_discovery_guest.sh`, `test_run_discovery.py`

**Interfaces:**
- Consumes: `lab_cio2.py materialize` and `check-pristine`, `book2_lab_cio2_register`.
- Produces: `build_discovery_guest.sh [--kernel-only] CLEAN_LINUX CLEAN_LIBCAMERA NEW_BUILD_DIR`, which runs `check-pristine` before it compiles, builds `sim.cpio` always and `lab.cpio` and `stock.cpio` unless `--kernel-only`; `BOOK2_LAB_INCREMENTAL=1` reuses `linux-b03` and `kbuild-b03` beside the build directory. `sim.cpio` holds `/init`, `/lab/stream-worker` and nothing else from the lab.

This is the rung's first build and boot. Stop here and report to the owner with the build's duration and size before Task 5.

- [ ] **Step 1: Write the failing build tests.** In `test_run_discovery.py`: `build_checks_the_pristine_driver_before_materializing`, `build_materializes_the_lab_driver_before_compiling`, `build_lists_every_simulator_file_in_its_tree_status`, `kernel_only_build_lists_sim_cpio_alone`, `incremental_mode_is_not_evidence` (a build directory made in incremental mode carries a file `DEVELOPMENT-ONLY`, and `verify_build` refuses a build directory that has it), `build_refuses_beside_another_virtual_machine` and `runner_refuses_beside_another_virtual_machine` (each refuses when `pgrep -f '(^|/)qemu-system-x86_64( |$)'` prints a process id).

- [ ] **Step 2: Run RED**, `python3 -B -m unittest discover -s "$lab" -p test_run_discovery.py`. Expected: failures for the missing behavior.

- [ ] **Step 3: Restructure the simulator's CIO2 side.** `sim_instance` loses `cio2_mdev`, `cio2_v4l2`, `csi2` and `cio2_video`. `sim_instance_create` registers one software-node group for the CIO2 device, the macros of `include/media/ipu-bridge.h:27-44`: a root, a `port@<p>` child for each sensor port, and under it an `endpoint@0` with `data-lanes` (`1 2`) and a `remote-endpoint` reference, then registers the device with `platform_device_register_full` and `pdevinfo.swnode` set to the root. Each sensor gets a root with `port@0` and `endpoint@0` holding `bus-type`, `data-lanes` and the reference back, and is registered the same way. `data-lanes` must be on the CIO2-side endpoint: without it the driver programs zero lanes. Every root node's name ends in the instance id, because the nodes are kobjects in one kset, a duplicate name prints a stack trace (`fs/sysfs/dir.c:21-30`) and the verifier refuses the run; nodes of replaced instances are never unregistered. The sensors register with `v4l2_async_register_subdev_sensor`, with `sd->dev` set and `sd->fwnode` left null. `sim_init` calls `book2_lab_cio2_register` before it creates instance 1. `replace` unregisters the sensors, unregisters the CIO2 device, which runs the driver's own removal, and creates the next instance. `book2-lab-cio2` leaves the simulator's own id table, and the pause after the front link enable stays through a callback the core registers with the log. The ImgU side and the extra media device do not change.

- [ ] **Step 4: Add `# CONFIG_IPU_BRIDGE is not set` to `kernel-discovery.config`.**

- [ ] **Step 5: Change the build script.** Snapshot `lab_cio2.py` and `verify_stream.py` too. Copy every file of `kernel/book2-lab-sim/` into the tree. Run `lab_cio2.py check-pristine` against `$src`, then `lab_cio2.py materialize "$src" "$tdir/book2-lab-sim"`, and require the two materialized files plus every snapshot file to be exactly the untracked entries of the tree status, computed from the snapshot and no longer written out. Record the materialized files' sha256 in `lab-cio2.sha256`. Make `sim.cpio` and add it to `build.sha256`. Add the two modes. Both scripts make the virtual machine guard of [Global Constraints](#global-constraints) before they start.

- [ ] **Step 6: Build.** After the preflight of [Global Constraints](#global-constraints): the full build into `$SCRATCH/build`. A compile error in the lab driver is fixed in the port patch or the HAL, never in a materialized file. Record the durations of the kernel build and of the libcamera builds and the size of the scratch after the build, in `$SCRATCH/build/durations.txt`.

- [ ] **Step 7: Run the two replace cases first.** `replace-during-discovery` and `replace-after-discovery` hold a ported node open across the driver's own removal and close it afterwards. Either failing stops here.

- [ ] **Step 8: Run the rest of the B03 subset that touches the CIO2 nodes.** `topology`, `sim-controls`, `stock-baseline`, `lab-front`, `graph-ir-link-enabled`, `replace-before-discovery`, `worker-cgroup-sibling`. Each must pass with `contract/expected-effects.txt` unchanged.

- [ ] **Step 9: Report and commit.** The commit is `test(research): bind the pinned CIO2 driver into the lab simulator`. Copy `build.sha256`, `inputs.sha256`, `lab-cio2.sha256`, `guest.config`, `durations.txt`, `kernel-tree.status` and each case's `serial.log` and `verified.txt` to `/mnt/archledger-gp/artifacts/irlume/2026-11-30-1379-rung2-stage-a/task-4/`.

### Task 5: Frames on the IR route

**Files:**
- Create: `guest/stream_worker.cpp`, `lab/stream_requests.h`, `contract/expected-stream.txt`, `verify_stream.py`, `test_verify_stream.py`, `kernel/book2-lab-sim/book2_lab_sensor.c`
- Modify: `kernel/book2-lab-sim/book2_lab_cio2_hw.c`, `kernel/book2-lab-sim/book2_lab_sim.c`, `kernel/book2-lab-sim/Makefile`, `guest/discovery_supervisor.cpp`, `run_discovery.py`, `test_run_discovery.py`, `build_discovery_guest.sh`

**Interfaces:**
- Produces: `verify_stream.py` with `STREAM_CASES` (image `sim.cpio`, routes, allowed faults, calibration and the event tuple of each case), `expected_stream(case)`, `rule` parsing and `check_stream(text, nonce, case, returncode) -> Receipt`, raising `ValueError` as `check_discovery` does.
- Produces: the supervisor's `launch_worker(rules, extra_env, program, argv, requests, worker)`, extended from `(rules, extra_env, worker)`; `requests` is a `span` of `DiscoveryRequest` and selects the filter's ioctl list.
- Produces: `book2_lab_frame(struct lab_sensor *, unsigned int frame, bool end)` in `book2_lab_hw.h`, the one call the sensor makes into the DMA model.

- [ ] **Step 1: Write `stream_requests.h` and the verifier tests.** `kStreamRequests` is `kDiscoveryRequests` plus `VIDIOC_S_FMT`, `VIDIOC_TRY_FMT`, `VIDIOC_REQBUFS`, `VIDIOC_QUERYBUF`, `VIDIOC_QBUF`, `VIDIOC_DQBUF`, `VIDIOC_STREAMON`, `VIDIOC_STREAMOFF`, `VIDIOC_EXPBUF`, `VIDIOC_SUBSCRIBE_EVENT`, `VIDIOC_UNSUBSCRIBE_EVENT`, `VIDIOC_DQEVENT`, `VIDIOC_S_CTRL`, `VIDIOC_G_CTRL`, `VIDIOC_S_EXT_CTRLS` and `VIDIOC_SUBDEV_S_SELECTION`. Tests: `extra_frames_pass`, `a_missing_first_frame_fails`, `a_frame_with_other_bytes_fails`, `a_slot_out_of_order_fails`, `kernel_role_is_accepted_in_a_stream_case`, `non_task_records_carry_the_kernel_role` (the log source writes `-1` for a kernel thread and the supervisor prints `kernel`; no record of a stream case may claim another process), `b03_cases_refuse_the_kernel_role` (a B03 case with a `kernel` record is refused), `unexpected_request_fails_the_case`, `a_wrong_report_fails`, `empty_entry_is_judged_by_records`.

- [ ] **Step 2: Run RED**, `python3 -B -m unittest discover -s "$lab" -p 'test_*.py'`. Expected: the import error, then failures.

- [ ] **Step 3: Add the case and its expectation.** `stream-ir` in `STREAM_CASES` and in `expected-stream.txt`, with the rule line `rule dma port 1 done >=6 bytes 399360 first 6 slots 0,1,2,3,4,5`. Its exact records include `worker ctrl ov7251_4-0060 0x9e0901=3000`, the `VBLANK` write, and `worker sensor ov7251_4-0060 strobe cached=0 write=off` before `worker sensor ov7251_4-0060 stream-on`. Build with `--kernel-only` and run it. Expected: `FAIL dqbuf 110`, the poll timeout, because nothing delivers a frame.

- [ ] **Step 4: Implement the stream path of the supervisor.** The stream flow of [Stream cases](#stream-cases): the case table; `launch_worker` with the program, its argument and the request list; the request loop with its 120 s bound; the `MODEL-OPTICS` and `PORTS` events read from the two files; `WORKER_EXITED`. `dump_effects` prints `kernel` for `-1`.

- [ ] **Step 5: Implement the sensor and the DMA.** `book2_lab_sensor.c`: `s_stream` with both records of [the sensor model](#the-sensor-model), the timer and its period from the controls. In `book2_lab_cio2_hw.c`: frame delivery of [the CIO2 model](#the-cio2-model), the FBPT walk, the frame words, the `start` and `done` records, the `ports` file.

- [ ] **Step 6: Write `stream_worker.cpp`.** Static C++20 with the supervisor's strict flags. One function per case name in [Stream cases](#stream-cases); this task implements `stream-ir` and `empty-entry`. `dqbuf` polls with a 10 s timeout. Each frame is checked: sequence, `bytesused`, `ERROR` clear, and the word at offset 0 naming the frame number. Events are dequeued one at a time from the receiver's node as they arrive, polled with the video node, and paired by sequence number. The report is the line of the case table.

- [ ] **Step 7: Build and run `stream-ir` to GREEN**, then `empty-entry` with `dma-empty-entry 4`: the worker dequeues sequences 2 and 3, the third dequeue times out, the records gain `fault dma-empty-entry fired` and `dma 1 halted empty-entry` after the `done` of sequence 3 and no frame record after them, and no `done` of sequence 4. Then the B03 subset of Task 4 with a full build.

- [ ] **Step 8: Commit.** `test(research): stream IR frames through the ported CIO2 driver`.

### Task 6: Routes and rules

**Files:**
- Modify: `guest/stream_worker.cpp`, `contract/expected-stream.txt`, `verify_stream.py`, `test_verify_stream.py`, `kernel/book2-lab-sim/book2_lab_cio2_hw.c`

- [ ] **Step 1: Write the verifier tests** `disabled_link_refuses_streamon` (the report `ENOLINK` is required and any other errno fails), `a_mixed_queue_report_fails` (the `shared-channel` report names counts only).

- [ ] **Step 2: Run RED.**

- [ ] **Step 3: Add `stream-front`, `try-fmt`, `link-validate` and `shared-channel`** with their expectations and worker functions. `try-fmt`'s six rows, with the values the pinned `cio2_v4l2_try_fmt` gives (`ipu3-cio2.c:1095-1124`): an unknown FourCC gives `IPU3_SGRBG10`, 640x480, 832 bytes per line, 399360 bytes; `IPU3_Y10` at 5000x4000 gives 4224x3136 and 5440; 641x481 is kept with 832 bytes per line and 400192 bytes; 0x0 is accepted with 0 and 0; a request with two planes gives one; a request with another field gives `V4L2_FIELD_NONE` and `V4L2_COLORSPACE_RAW`. The errnos of `link-validate`'s refused starts are `ENOLINK` (`mc-entity.c:878-887`), `EPIPE` (`v4l2-subdev.c:1320`), and `EINVAL` twice (`ipu3-cio2.c:1315-1324`); each refused start records `buffers-returned 1 queued` and `terminal 0x0400`. `shared-channel` uses `rule dma port 0 ignore` and `rule dma port 1 ignore`.

- [ ] **Step 4: Run each case to GREEN** with a kernel-only build, then Task 4's B03 subset.

- [ ] **Step 5: Commit.** `test(research): exercise the front route, format rules and link validation in the lab`.

### Task 7: The stage records

**Files:**
- Modify: `kernel/book2-lab-sim/cio2-instrumentation.patch`, `contract/expected-stream.txt`, `test_lab_cio2.py`

- [ ] **Step 1: Extend the host test.** `stage_hooks_sit_at_the_seams` requires the instrumentation patch's added record calls to be those of [Stage records](#stage-records), one for each of stages 0, 1, 4 and 5, two each for stages 2, 3 and 6 and for `terminal`, each of which has two sites or outcomes, and those of `sensor-start` and the two `fmt` sites, and no other, read from the hunk headers' function names.

- [ ] **Step 2: Write the stage expectation.** `stream-ir` gains these exact lines: the first after the worker's `STREAMON` call and before any frame record, the rest after `STREAMOFF`, in this order:

  ```text
  worker stage cio2 1 1 sensor-start ok
  worker sensor ov7251_4-0060 standby
  worker stage cio2 1 1 sensor-stop returned
  worker stage cio2 1 1 receiver-disable enter
  worker stage cio2 1 1 receiver-readback ok
  worker stage cio2 1 1 dma-halt ok
  worker stage cio2 1 1 all-port-abort frf=0x4,0x784,0x4,0x4 fopn=0x1010101
  worker stage cio2 1 1 buffers-returned 0 error
  worker stage cio2 1 1 pipeline-stop
  worker stage cio2 1 1 terminal 0x1555
  ```

  The abort values follow the pinned code: `cio2_hw_init` programs the streaming port's `PXM_FRF_CFG` (`ipu3-cio2.c:504-508`) and the stop adds the abort bit to every port. A different value stops the task.

- [ ] **Step 3: Run RED**: the stream case without its stage lines.

- [ ] **Step 4: Add the stage hooks to the instrumentation patch** by [Stage records](#stage-records), with `q->lab_gen` and `q->lab_bitmap` in `struct cio2_queue`. Each hook names a device that both sources have: the local `dev` of `cio2_hw_exit`, `cio2_vb2_start_streaming` and `cio2_vb2_stop_streaming`, and `q->subdev.dev` in `cio2_vb2_return_all_buffers`. In the stop path the `pipeline-stop` hook follows `pm_runtime_put(dev)`, because the line before that call is one the port changes. The `lab_gen` hook follows the blank line after the declarations.

- [ ] **Step 5: Run GREEN**, `check-pristine` and Task 4's B03 subset.

The instrumentation is not compiled on the pristine driver in this stage: `check-pristine` proves that it fits, the same hooks compile in the ported file, and the lab configuration enables no IPU3 symbol, so a compile of the real driver would need a second configuration and would prove little.

- [ ] **Step 6: Commit.** `test(research): record CIO2 stop stages at the pinned driver's seams`.

### Task 8: Stop faults

**Files:**
- Modify: `kernel/book2-lab-sim/cio2-instrumentation.patch`, `kernel/book2-lab-sim/book2_lab_cio2_hw.c`, `kernel/book2-lab-sim/book2_lab_sensor.c`, `guest/stream_worker.cpp`, `contract/expected-stream.txt`, `test_verify_stream.py`

- [ ] **Step 1: Write the verifier tests**: `a_timeout_record_with_streamoff_zero_passes`, `a_stuck_readback_passes_only_with_its_stuck_line`, `sensor_start_fail_requires_no_standby`, `sensor_stop_fail_requires_the_failed_record` (the driver's `sensor-stop returned` is accepted only beside the model's `standby failed`).

- [ ] **Step 2: Run RED.**

- [ ] **Step 3: Add `halt-late`, `halt-never`, `receiver-stuck`, `sensor-start-fail` and `sensor-stop-fail`.** The three CIO2 faults live in the accessors of [Control commands](#control-commands-and-observer-files); the two sensor faults in `s_stream`. Their exact records are those of `stream-ir` with these differences. `halt-never`: `dma-halt timeout`, `terminal 0x1595`, `STREAMOFF` returns 0, and the serial log holds the driver's own `can not be halted`. `receiver-stuck`: `receiver-readback stuck irqmask=0 irqen=0 csirx=0 mipibe=1`, `terminal 0x1565`. `sensor-start-fail`: `sensor ov7251_4-0060 strobe cached=0 write=off`, `sensor ov7251_4-0060 stream-on failed`, `sensor-start error -5`, `buffers-returned 4 queued`, `terminal 0x1554`, no `sensor-start ok`, no `standby`, no frame record, and `STREAMON` returns `EIO`. `sensor-stop-fail`: `sensor ov7251_4-0060 standby failed` before `sensor-stop returned`, no `standby`, `terminal 0x1555`.

- [ ] **Step 4: Run each to GREEN**, `check-pristine`, and Task 4's B03 subset.

- [ ] **Step 5: Commit.** `test(research): inject stop faults into the lab CIO2 model`.

### Task 9: Frame faults

**Files:**
- Modify: `kernel/book2-lab-sim/book2_lab_cio2_hw.c`, `guest/stream_worker.cpp`, `contract/expected-stream.txt`, `test_verify_stream.py`, `README.md`

- [ ] **Step 1: Write the verifier tests**: `short_frame_keeps_bytesused` (the report says `bytes=399360` and `short=4`, the kernel sequence of the short frame), `a_dropped_frame_shows_in_the_words`, `a_repeated_frame_shows_in_the_words`, `a_stalled_frame_times_out`.

- [ ] **Step 2: Run RED.**

- [ ] **Step 3: Add the four frame faults and `frame-faults` and `frame-repeat`.** The worker reports each frame's kernel sequence and the frame number in its first word. `frame-faults` reports `OK frames=4 pairs=2:3,3:4,4:5,5:6 short=4 dq=110 stalled=1`: frame 2 was dropped and frame 5 was short. The stall is proven by the records, exactly six `done` and nothing after the `done` of sequence 5; the fifth dequeue's timeout proves nothing, because no buffer is queued. `frame-repeat` reports `OK frames=4 pairs=2:1,3:3,4:4,5:5 repeat=2`. The README states the finding for the adapter: `bytesused` cannot show a short frame on this driver.

- [ ] **Step 4: Run to GREEN**, then Task 4's B03 subset.

- [ ] **Step 5: Commit.** `test(research): model the frame faults in the lab`.

### Task 10: The OV7251 strobe and the optics

**Files:**
- Modify: `kernel/book2-lab-sim/book2_lab_sensor.c`, `kernel/book2-lab-sim/book2_lab_log.c` (the `model-optics` file), `guest/stream_worker.cpp`, `guest/discovery_supervisor.cpp`, `contract/expected-stream.txt`, `test_verify_stream.py`, `README.md`

- [ ] **Step 1: Write the verifier tests**: `an_idle_write_writes_nothing`, `a_left_cache_lights_the_next_stream`, `the_cutoff_ends_emission_and_release_lets_it_return`, `a_missing_cutoff_keeps_the_emitter_lit`, `an_absent_detector_leaves_a_mismatch`, `an_uncalibrated_detector_records_nothing`.

- [ ] **Step 2: Run RED.**

- [ ] **Step 3: Implement** [The OV7251 strobe and the optics model](#the-ov7251-strobe-and-the-optics-model) and the five cases. `strobe-left-armed`'s `MODEL-OPTICS` line ends `emitter dark detector off calibrated 1 cutoff engaged strobe 1`; `detector-absent`'s ends `emitter dark detector off calibrated 1 cutoff released strobe 1` with no detector record after the calibration.

- [ ] **Step 4: Run each to GREEN**, then Task 4's B03 subset with a full build: `stock-baseline` writes flips on the IR sensor and its expected effects must not change by the new control.

- [ ] **Step 5: Write the README limits**: what the model leaves out, and that `model-optics` records are a model's and not optical evidence.

- [ ] **Step 6: Commit.** `test(research): model the OV7251 strobe, the emitter, cutoff and detector`.

### Task 11: The ImgU model

**Files:**
- Create: `kernel/book2-lab-sim/book2_lab_imgu.c`
- Modify: `kernel/book2-lab-sim/book2_lab_sim.c`, `kernel/book2-lab-sim/Makefile`, `guest/stream_worker.cpp`, `contract/expected-stream.txt`, `test_verify_stream.py`

- [ ] **Step 1: Write the verifier tests**: `imgu_records_are_exact`, `imgu_frame_sequences_start_at_one`, `a_second_streamon_while_streaming_is_ebusy`.

- [ ] **Step 2: Run RED.**

- [ ] **Step 3: Implement** [The ImgU model](#the-imgu-model), moving the ImgU nodes out of `book2_lab_sim.c`. The Makefile adds the pinned `drivers/staging/media/ipu3/include/uapi` to the include path and the object to the list. The worker's report names the statistics `buffersize` the driver gave, and the evidence records it; nothing in the task depends on the number. Buffers are reached through `vb2_dma_sg_plane_desc` and `kmap_local_page`, in a work item.

- [ ] **Step 4: Add `imgu-pipe` and `imgu-import`** and run each to GREEN, then Task 4's B03 subset.

- [ ] **Step 5: Commit.** `test(research): add a behavioral ImgU model to the lab simulator`.

### Task 12: Final gates

**Files:**
- Modify: `README.md`, `run_discovery.py`, `test_run_discovery.py`, `docs/superpowers/specs/2026-11-28-embedded-book2-native-backend-design.md`, `1379-lab-capture/README.md`

- [ ] **Step 1: Extend the design's amendment.** Section 9 already says that rung 2 is delivered in three stages. Add there, as stage A's decisions, the pad-flag rule, the port boundary's lifecycle lines, the interrupt and DMA model of this plan, and the split of section 7's fault list by producer: the kernel-side faults of stage A, the libcamera stage faults and ImgU fixtures of stage B, and observer loss, owner loss, restore mismatch and the injected optical receipts of stage C.

- [ ] **Step 2: Update the two READMEs.** The lab README: the stream case table, the limits, the development modes, and that results of this guest say nothing about the real Book 2. The crate's README: the graph record names `must-connect` pads; its rung 2 handoff item on the pad flags is decided.

- [ ] **Step 3: Run every case twice from one full build.** At the first pull request's head the 23 B03 cases and the 18 stream cases of Tasks 5 to 10; at the second's all 20 stream cases; each in a fresh emulator and a fresh receipt directory. Then the five B01 and B02 cases of `scripts/research/1379-lab-boot` from a build of the same revision. The README's case loop and its tables must stay unbroken (`test_readme_runs_every_case_in_both_rounds`).

- [ ] **Step 4: Run every host test**, `check-pristine` against the pinned tree, and the crate gates of Task 2.

- [ ] **Step 5: Archive the evidence** to `/mnt/archledger-gp/artifacts/irlume/2026-11-30-1379-rung2-stage-a/final/` and commit. `test(research): run the streaming simulator's full proof`.

## Amendments from execution

What executing Tasks 1 to 11 and the first pull request's Task 12 established. Each item corrects or completes the task it names; the tasks above keep their text.

- **Every task's file list.** In each task from 2 to 11 the file list left out at least one file the task's own text required. Each was ruled in during execution and is listed below.
- **The prerequisite directory.** Task 1, Step 1's mode 0700 protects the contents of `P`: no other account but root can list, read or write them. It does not protect the entry `P` itself. `/mnt/archhost-hdd` is `drwxrwxrwx root:root`, world-writable without the sticky bit, so any account can rename `P` and create its own `P/bin/bc` in its place, and its own Meson venv beside it. Step 4 checked the signature and the digest of `bc` once, at extraction, and Step 5 the wheels at installation, so a later build can run a `bc` or a Meson that was never checked. The remedy is the contributor's or the administrator's to choose, and either one protects the entry `P`: have the administrator set the sticky bit on the mount's root; or create `P` under a parent only an administrator or the contributor can write. Comparing `bc` and the venv with the digests that Step 6 records before each build does not close the gap while `P` sits under a writable parent: the check and the later execution resolve the path at different times, so a successful check does not establish that the build runs the checked copy. Such a check helps only if the build then executes a copy that was verified and that lies under a parent only an administrator or the contributor can write.
- **Task 2.** The file list also covers `src/dev/fake.rs` (the pad mapping), `route_ok` in `src/topology.rs`, `guards.py` (guard 1 admits `scripts/research/1379-lab-discovery/`, with tests), `test_guards.py` and the crate README's sentence on guard 1.
- **Task 2, Step 1.** `MEDIA_PAD_FL_DYNAMIC` does not exist in the pinned kernel. The refused pad values are `MEDIA_PAD_FL_SINK | (1U << 3)`, `MEDIA_PAD_FL_SOURCE | MEDIA_PAD_FL_MUST_CONNECT` and a bare `MEDIA_PAD_FL_MUST_CONNECT`, each its own assertion.
- **Task 3.** `materialize` proves the port boundary on the files it produces, by comparing their lines with the pinned files. The patch parser keeps only well-formedness rules: one section per file, paired headers naming one of the two files, the hunk counts, and newline as the only line break. `patch` runs in a private directory that holds only the two files.
- **Task 4.** `run_discovery.py` joins the file list, because two of Step 1's tests test the runner. The build's tree status includes ignored files, because the kernel's `.gitignore` hides `*.patch`. Task 4 snapshots `lab_cio2.py` only; Task 5 adds `verify_stream.py` and the stream worker.
- **Task 5.** `book2_lab_log.c`, `book2_lab_hw.h` and `test_lab_cio2.py` join the file list. The `model-optics` observer file exists from Task 5 on, in its default state. No `stage` line is written before Task 7. The `empty-entry` report line is the implementer's, as the stream cases table gives none: it follows the worker's line form and states the timed-out dequeue as `dqbuf=110`.
- **Task 6.** `guest/discovery_supervisor.cpp` joins the file list, because a stream case exists in both tables. The report lines of `stream-front`, `try-fmt` and `link-validate` are the implementer's, in the shape the `empty-entry` line set, as the table gives none. `REQBUFS 1` yields two buffers in the pinned vb2, so the worker queues only the first.
- **Task 7.** `lab_cio2.py` and `test_verify_stream.py` join the file list. The stage lines of every streaming case are this task's. The `sensor-start error` record is the first statement after the `fail_csi2_subdev:` label, which only a failed `s_stream(1)` reaches. A stage record's port is `q->csi2.port`.
- **Task 8.** `book2_lab_hw.h` joins the file list. A halt fault fires on a write that takes `DMA_EN` from set to clear; `cio2_hw_init`'s zero write at every start is not one. `sensor-stop-fail`'s serial log holds the kernel core's own `disabling streaming failed (-5)`, a `dev_warn` on the failed-stop path.
- **Task 9.** The report's `stalled=1` is a flag: no frame-start event arrived by the end of the final dequeue's wait; the timeout alone proves nothing. Step 1's test description names a `bytes` field that the task's own fixed report line does not have, and the fixed line is binding. The short frame's `done` record carries the bytes written, hence the expectation's `except 4 bytes 399296`.
- **Task 10.** `book2_lab_sim.c`, `book2_lab_hw.h`, `book2_lab_log.h` and `verify_stream.py` join the file list. After a step during a stream the worker waits for the next frame-start event before `STREAMOFF`; no ioctl, record or event is added for it. Three cases therefore depend on the step outrunning the frame timer, which their own rows make inherent.
- **Task 11.** The test `a_second_streamon_while_streaming_is_ebusy` had no case that could reach the pinned rule: `imgu_vb2_start_streaming` returns `EBUSY` on the device-wide flag before it checks whether the node is enabled (`ipu3-v4l2.c:481-486`), vb2 returns 0 for a stream-on repeated on a streaming queue (`videobuf2-core.c:2311-2314`), and the first stream-off stops the device. Ruled: `imgu-pipe` also grants pipe 0's input node, allocates one buffer on it and calls stream-on after pipe 1 has started; the model records the refusal as `imgu 0 streamon input busy`, the report carries `busy=16`, and the verifier requires both. `guest/discovery_supervisor.cpp` joins the file list for that one route, and `verify_stream.py`, `README.md`, `book2_lab_hw.h` and `test_lab_cio2.py` join it too: the cases' table rows, the README's table, loop and two statements the model made wrong, and the lab file count. The records and fields the formats do not give are the implementer's: the video `fmt` record and `fmt <node> refused`, `returned <node> <n> error`, `streamon <node> busy`, `disabled` and `pipe-disabled`, `statsize=` (125664), the route token `ImgU pipe 0 input`, and, in a frame record, `dummy` or `none` in place of a capture node's sequence and `frame <n> error`. Four checks are timing-sensitive and fail closed, each refusal a recorded rerun: `sensor-stop-fail`'s frame record before the receiver's disable, the step of the three cases with a step during a stream, `strobe-left-armed`'s second wait, and `imgu-import`'s fourth front frame. Item 16 of the deferred list, the per-port flight pinned by a two-receiver case, stays open. The task also took the deferred guest items 14, 15, 35 and 36 to 39; 39 narrowed to `VIDIOC_UNSUBSCRIBE_EVENT`, as the new cases send `VIDIOC_EXPBUF` and `VIDIOC_SUBDEV_S_SELECTION`. The task's review found that a late close after `replace` on a started ImgU node would dereference the media device pointer that the unregister had cleared, that the model stamped output-type buffers the pinned driver leaves unstamped, that `S_FMT` succeeded where the pinned driver refuses, and that sizes were rounded down. The fix wave unregisters the ImgU before its media device through `vb2_video_unregister_device`, completes output-type buffers unstamped (the reports `in=0,0` and `in=0`), refuses `S_FMT` as pinned, rounds up and clamps every queue, completes `ERROR` a nonzero parameters payload short of the size, refuses a buffer whose first entry's offset is not zero, and requires non-decreasing capture timestamps. No case reaches the new refusal paths or the unregister path. The final review found the pinned driver's own refusals in `ipu3-dmamap.c`, which the fix wave had not read: `imgu_dmamap_map_sg` refuses a nonzero offset of any entry and a non-last entry whose length is not page-aligned (`ipu3-dmamap.c:193-198`), on every queue but the parameters queue (`ipu3-v4l2.c:313-327`), so the model's first-entry refusal is stricter on the parameters queue and looser on the other four; and the model completes `ERROR` a buffer whose plane is smaller than the current format's size, a check the pinned `imgu_vb2_buf_queue` does not make (`ipu3-v4l2.c:363-380`).
- **The sensor backport.** The backport the formats cite (`ov7251.c` at `0126416f`) is not in the pinned tree. The sensor faults and the strobe follow the formats' text, and the backport's line citations are unchecked.
- **The CIO2 model's locks.** State the hard frame timer shares is taken with `raw_spin_lock_irqsave`, not `spin_lock_irqsave`: the guest's `PROVE_RAW_LOCK_NESTING` refuses a plain `spinlock_t` in a hard interrupt context that is not threaded.
- **Task 12.** B03 has 22 cases, not 23: the runner's case table, `contract/expected-effects.txt` and the README's loop have each listed 22 since B03 was merged. Every count of 23 in this plan means those 22, so the first pull request's gates run 40 cases twice. The gates of the first pull request also carry two tests from Task 2's review: a plain `sink` record does not match a must-connect pad, in the C++ graph comparison and in the crate's operation against the fake. Host tests whose code under test accepts any directory fall back to the default temporary directory when `/tmp/opencode` is absent. The fallback cannot cover four test sites in `test_run_discovery.py`, because the build script and the runner refuse any other scratch by this plan's rule. By the second pull request's ruling on its deferred item 8, those four sites skip where `/tmp/opencode` is absent, with a message naming the rule, through `lab_scratch`.
- **Guest rebuilds.** A change that touches only the tool's checker needs no guest rebuild, provided the materialized driver's digests equal the evidence's and the tool's three commands pass against the pinned tree. One that touches only the verifier needs none, provided the digests match and the receipts still verify on the host.
- **The first pull request's proof.** At `11048d68`, from one full build in a fresh scratch (417 s: kernel 330 s, libcamera 30 s and 32 s; 2.3 GB of the memory-backed file system), the 22 B03 cases and the 18 stream cases passed in both rounds, each in a fresh emulator and a fresh unstamped receipt directory, with no rerun. The five B01 and B02 cases passed from a build of the boot guest at the same revision, the two negative ones by refusing. The host tests (152 Python, 42 C++, none skipped), `check-pristine` and every crate gate of Task 2, the runner's 236 sandboxed tests included, passed. The kernel build logged no warning. The evidence is under `artifacts/irlume/2026-11-30-1379-rung2-stage-a/final/` on the shared ledger.
- **The first pull request's review.** Its twenty review threads were answered and resolved. Five were fixed: the stream verifier refuses a worker record after a worker release; both verifiers refuse an event once the effect dump has begun; the `empty-entry` rule line ends with `ends start 4`; and two document corrections, that a kernel-only build still takes and checks the libcamera checkout, and the prerequisite directory's bullet above. One was narrowed: the runner looks again for another virtual machine after each run, where a lock was proposed. Seven were checked and not changed: a lock around the build or the run, which binds only those who take it; `pgrep` pinned in a build script that resolves its whole toolchain through `PATH`; a refusal of an output directory inside the tree a caller names, which is how the build itself calls the tool; and four notes on the instrumentation checker and its tests (a `return 0` in a wrapper, a commented-out hook, the hook-order unit test and the incremental-build test's marker), because the checker is a floor under the line-by-line review, the receipts compare the stage records in order, and the fake stands in for a clean tree. Seven were tracked for the second pull request, each in the guest's module or worker: the strobe step's margin, the skipped wait after an optics step, the sixteenth `replace`, the `VALID` bit cleared before the frame, a late start shortening the readout, the optics on a failed start, and three requests on the capture allowlist that the worker never sent.
- **Task 12 of the second pull request.** `verify_stream.py`, `test_verify_stream.py` and this plan join Task 12's file list. From the second proof on, every receipt's `verified.txt` carries, after its nonce line, a `judged-by` line naming the six files that judge it, by their paths from the lab directory (`verify_stream.py`, `run_discovery.py`, `contract/expected-stream.txt`, `contract/expected-effects.txt`, `contract/front.contract` and `../1379-lab-boot/run_guest.py`), with their SHA-256 read from the files on disk before the guest boots and again after the verdict; the runner refuses the run if the two readings differ, and writes the first; the line parses with any list of files, so a receipt judged under another list says which. A host test re-verifies every receipt of a proof directory through the runner's two calls: `BOOK2_LAB_PROOF` names the directory (the first proof by default, where only that default skips when absent), `BOOK2_LAB_PROOF_CASES` the receipts per round, and `BOOK2_LAB_PROOF_CURRENT` asks that named judging files be the checkout's; each round holds every B03 case, and the rounds agree on their cases and their judging files. The stream verifier requires the driver's `can not be halted` in `halt-never`, and `disabling streaming failed (-5)` in `sensor-stop-fail` and in no other stream case. When the runner's second look finds another virtual machine, its refusal states the guest's exit status. The second proof was made at `f6e863cbf8854c23bdca6f5c7ea99ebfb6585c47`, from one full build in a fresh scratch (435 s: kernel 342 s, libcamera 33 s and 34 s; 2.3 GB of the memory-backed file system): the 22 B03 cases and the 20 stream cases passed in both rounds, each in a fresh emulator and a fresh unstamped receipt directory, with no rerun, and each of the 84 receipts carries the `judged-by` line. The five B01 and B02 cases passed from a build of the boot guest at the same revision, the two negative ones by refusing. The host tests (183 Python in the lab, 13 in the boot lab and 42 C++, none skipped), the proof tests against the archive with the checkout's judging files and 42 receipts per round (neither skipped, 84 receipts verified), `check-pristine`, `lab_cio2.py check` and `materialize` (the driver's digests equal the first proof's), and every crate gate of Task 2 from clean target directories, the runner's 236 sandboxed tests included, passed. The kernel builds logged no warning. The evidence is under `artifacts/irlume/2026-11-30-1379-rung2-stage-a/final-pr2/` on the shared ledger. The proof was made again after the pull request's review wave, whose fixes changed the built inputs and the judging files: at `754493477640fd479c27d30e4a78f5188f1ba0bf`, from one full build in a fresh scratch (451 s: kernel 355 s, libcamera 34 s and 35 s), the 22 B03 cases and the 20 stream cases passed in both rounds under the guest's lockdep, each in a fresh emulator and a fresh unstamped receipt directory, with no rerun; no serial log holds a kernel warning, lockdep report or `driver bug` line, and each of the 84 receipts names this head's six judging files. The five B01 and B02 cases passed from a build of the boot guest at the same revision. The host tests (192 Python in the lab, 13 in the boot lab and 42 C++, none skipped), the proof tests against the new archive and its `SHA256SUMS` with the checkout's judging files and 42 receipts per round (neither skipped, 84 receipts verified), `check-pristine`, `lab_cio2.py check` and `materialize` (the driver's digests unchanged), and every crate gate of Task 2 from clean target directories, the runner's 236 sandboxed tests included, passed. The kernel builds logged no warning. That evidence is under `artifacts/irlume/2026-11-30-1379-rung2-stage-a/final-pr2-r2/`. A later review wave changed a judging file: the proof test now refuses a proof of fewer than two rounds before it re-verifies any receipt, and the stream verifier refuses the driver's `can not be halted` in every stream case but `halt-never`, as it refuses `disabling streaming failed` outside `sensor-stop-fail`. The proof was made a third time, at `c8a51bb78fd4fed26f64ff94c0c12a62c14295b8`, from one full build in a fresh scratch (471 s: kernel 372 s, libcamera 33 s and 37 s; 2.3 GB of the memory-backed file system): the 22 B03 cases and the 20 stream cases passed in both rounds under the guest's lockdep, each in a fresh emulator and a fresh unstamped receipt directory, with no rerun; no build log or serial log holds a kernel warning, lockdep report or `driver bug` line, and each of the 84 receipts names this head's six judging files. The five B01 and B02 cases passed from a build of the boot guest at the same revision, the two negative ones by refusing. The host tests (195 Python in the lab, 13 in the boot lab and 42 C++, none skipped), the proof tests against the new archive and its `SHA256SUMS` with the checkout's judging files and 42 receipts per round (neither skipped, 84 distinct receipts verified), `check-pristine`, `lab_cio2.py check` and `materialize` (the driver's digests unchanged), and every crate gate of Task 2 from clean target directories, the runner's 236 sandboxed tests included, passed. That evidence is under `artifacts/irlume/2026-11-30-1379-rung2-stage-a/final-pr2-r3/`.

# Book 2 Native Backend, Rung 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Rust lab worker for the Book 2 native backend and prove it on the host with no device: the UAPI mirrors, the `ip3y` decoder, the durable journal, the IR adapter's state machine on a fake driver, the RGB helper launcher against a fake helper, the supervisor protocol, and the operation schedule with its holds.

**Architecture:** One standalone crate with its own workspace, depending only on `libc`. Every device call sits behind one trait, `NodeIo`, whose every method takes `&self` so it can be used as a trait object. Tests drive a fake that reproduces the pinned driver behaviours the rules rest on; the real `libc` implementation exists but is exercised only on `/dev/null`. The supervisor is a line protocol over the two pipes PID 1 already gives the worker, driven in tests over real pipes by a scripted supervisor thread. The RGB helper is never real in this rung: the launcher spawns the test binary re-executed as a fake helper.

**Tech Stack:** Rust 1.88.0, `libc` 0.2.191, a C11 witness against the pinned Linux `988117cc` UAPI headers, a C++20 oracle built from the existing `lab_contract.cpp`, Python 3 with `unittest` and bubblewrap.

**Spec:** [Book 2 native backend design](../specs/2026-11-28-embedded-book2-native-backend-design.md), approved 2026-11-29 at `fa566959`: sections 1 to 6 and 8. Stop-evidence and hold rules: [lab boundary design](../specs/2026-11-28-embedded-book2-lab-boundary-design.md), cases B05, B08, B09, B10 and B11.

## Global Constraints

- Rung 1 is host-only code and tests. No guest boot, no device node opened by any test except `/dev/null`, no libcamera built or loaded, no C++ helper written, no simulator change, no worker binary (its `main.rs` is rung 2).
- New files live under `scripts/research/1379-lab-capture/`, plus this plan. Nothing else in the tree changes. No push, pull request or reporter contact.
- The crate is its own workspace: a `[workspace]` table with no members, `libc = "=0.2.191"` as its only dependency (the root lock's version, `Cargo.lock:1393-1396`), edition 2021, `rust-version = "1.88"`, `publish = false`, and the root's three workspace lints (`Cargo.toml:48-51`) declared in the crate's own `[workspace.lints.clippy]` with `[lints] workspace = true`.
- Every `.rs` file opens with the two SPDX lines the product uses. Every `unsafe` block carries `// SAFETY:`. Public fallible and panicking functions document `# Errors` and `# Panics`. Nothing panics inside a `pre_exec` closure or across an FFI boundary.
- Rust 1.88.0 only, as `cargo +1.88.0`. Build output never lands in the tree: `CARGO_TARGET_DIR="$SCRATCH/rust-target"`.
- Pin: Linux [`988117cc1bb17338c586a4e21ade88b5397eac33`](https://github.com/gregkh/linux/tree/988117cc1bb17338c586a4e21ade88b5397eac33) (v7.3.5) for every UAPI value and driver behaviour. The numbers in Task 2 were measured on Archhost's 7.3.6 headers on 2026-11-29. The witness confirms each against the pinned headers before any Rust mirror is written, and a difference stops the task.
- Non-test code reads no environment variable: the worker's inputs are the operation line and the reservation file. The helper's environment is exactly the three entries under [Helper spawn](#helper-spawn).
- Journal records, receipts and logs carry metadata and SHA-256 digests, never pixel bytes. Every frame in this rung is synthetic.
- All tests are unit tests inside the library, so Cargo builds exactly one test executable. Test selectors must run a nonzero number of tests, with no skip or ignore fallback.
- Sign each commit with `git commit -S -s` (one owner DCO) and stage only named files.
- At each task, check the pinned source this task cites. If a pinned fact disagrees with this plan, stop and report it rather than coding around it.

## Review Focus

- A fake that is more forgiving than the driver would pass the state machine where the real device refuses. The fake must reproduce each driver behaviour a rule rests on (Task 7 `fake_reproduces_the_pinned_driver_behaviours`), and the driver's silent format substitution must be caught before `STREAMON` (Task 8 `substituted_format_refuses_before_streamon`).
- A fault anywhere in the capture loop must not escape with the strobe armed. The capture-fault test is a table over every condition, including error returns from `poll`, `DQBUF`, `QBUF` and `with_mapping` (Task 9 `capture_fault_while_armed_disarms_before_stopping`), and a failed disarm stops all further writes (Task 9 `failed_disarm_makes_no_further_writes`).
- The worker's thread can die between `fork` and `PR_SET_PDEATHSIG`, and then no signal ever comes. The child must exit before `execve` when its parent is already gone (Task 10 `wrong_expected_parent_exits_127_before_exec`), and the launcher must refuse to spawn while `SIGCHLD` is ignored (Task 10 `ignored_sigchld_refuses_to_spawn`).
- An earlier phase's confirmation or clearance must not clear a later one (Task 11 `prior_phase_confirmation_cannot_clear_a_later_phase`, Task 11 `clearance_token_reuse_holds_without_arming`).
- A process killed mid-phase leaves state the next start must not touch: an undo or per-arm record refuses the next start as firmly as an unresolved attempt does (Task 4 `leftover_undo_or_arm_record_refuses_the_next_start`).

## File Map and Commands

Paths below are relative to `scripts/research/1379-lab-capture/`.

| Path | Responsibility |
| --- | --- |
| `Cargo.toml`, `Cargo.lock`, `src/lib.rs` | `irlume-book2-lab-capture`, own workspace, one dependency, module list |
| `src/uapi/{mod,media,videodev2,subdev}.rs` | `#[repr(C)]` mirrors of the media, V4L2 and subdevice UAPI, request numbers derived from `size_of`, compile-time size and offset assertions |
| `src/sha256.rs` | SHA-256 for receipts, records and the operation digest |
| `src/reservation.rs`, `src/operation.rs` | The reservation parser and the operation line parser |
| `src/journal.rs` | Attempt, undo and per-arm records; resolve; refusal of a follow-up start |
| `src/ip3y.rs` | Geometry, validation, row and frame unpacking of `ip3y` |
| `src/channel.rs` | Line framing and the worker side of the supervisor protocol |
| `src/dev/{mod,fake,sys}.rs`, `src/topology.rs` | `NodeIo`, `NodeFactory`, `Clock`, the fake driver, the `libc` node, the topology reader and the graph comparison |
| `src/ir/{mod,bind,burst,finish}.rs` | The IR phase: bind and configure, stream and arm, restore and close |
| `src/helper/{mod,protocol,memfd,spawn}.rs` | Control messages, the sealed memfd, the spawn contract and the pidfd wait |
| `src/operation.rs`, `src/receipts.rs` | `run_operation`, its holds and the helper outcome mapping; typed receipts |
| `src/testing.rs` | Test support only (`#![cfg(test)]`): `CaseDir`, `SplitMix64`, `Timeline`, `FakeClock`, `ScriptedSupervisor` |
| `guards.py`, `test_guards.py` | The B11 guards, run on the host |
| `native/uapi_witness.c`, `native/check_uapi.sh` | Sizes, offsets, constants and request numbers from the pinned headers |
| `native/reservation_oracle.cpp` | `valid` or `invalid` from the C++ reservation parser |
| `fixtures/uapi-host.txt`, `fixtures/reservation/*` | Committed values the host runner re-derives |
| `run_host.py`, `test_run_host.py`, `README.md` | Guards, witness, goldens, build, sandboxed test run |

Commands assume the worktree root and a fresh `SCRATCH=$(mktemp -d /tmp/opencode/book2-r1.XXXXXXXX)`.

```sh
cargo +1.88.0 fmt --manifest-path "$S/Cargo.toml" --all --check
cargo +1.88.0 clippy --manifest-path "$S/Cargo.toml" --all-targets --locked --offline -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo +1.88.0 doc --manifest-path "$S/Cargo.toml" --locked --offline --no-deps --document-private-items
cargo +1.88.0 build --release --locked --offline --manifest-path "$S/Cargo.toml"
bash "$S/native/check_uapi.sh" "$UAPI" "$SCRATCH/uapi"
python3 -B "$S/run_host.py" "$SCRATCH" "$UAPI"
python3 -B -m unittest discover -s "$S" -p 'test_*.py'
```

`UAPI` is the `INSTALL_HDR_PATH` of a clean checkout of the pinned tree after `make ARCH=x86 O="$SCRATCH/kbuild" INSTALL_HDR_PATH="$UAPI" headers_install`, the recipe `1379-lab-discovery/build_discovery_guest.sh:87-106` uses. Record `git rev-parse HEAD` and an empty `git status --porcelain` of that checkout in `$UAPI/source.txt`, as the two lines `source: <commit>` and `dirty_lines: 0`, which `run_host.py` reads. The trees lost with the 2026-11-28 reboot are re-fetched for this; never substitute the host's `/usr/include`.

## Formats

These are the decisions the design left to the builder. Every task that sends, parses or stores one of them uses exactly this section.

### Operation line

The supervisor's first line on fd 4 after `ready`, within the bound the caller of `accept_operation` supplies, because `control-ms` is one of the line's own fields. One line: the two tokens `operation v1`, then one `key=value` token per row, in the order of the table, separated by one ASCII space, at most 512 bytes, printable ASCII only. Every field is required. An unknown field, a missing field, a wrong order or an out-of-range value refuses the operation before anything is written. The 512-byte cap is checked on the whole line and binds before the per-field maxima do.

| Field | Value |
| --- | --- |
| `route` | `rgb-ir-rgb` or `ir-rgb-ir` |
| `nonce` | 32 lowercase hex digits, equal to the reservation header |
| `reservation`, `journal`, `helper` | absolute paths matching `[A-Za-z0-9._/-]+`, at most 100 bytes |
| `armed` | the IR phase ordinals whose burst arms, comma separated and ascending, or `none`; an RGB ordinal, a repeat or an ordinal above 3 refuses |
| `rgb-mode` | `sim-1280x960`, `unit-1280x960` or `unit-640x480` |
| `rgb-frames` | 1 to 64 |
| `rgb-deadline-ms` | 1 to 600000 |
| `ir-frames` | 1 to 64 |
| `ir-exposure`, `ir-gain` | 1 to 100000, written to the sensor after its ACTIVE format |
| `ir-first-frame-ms`, `ir-frame-ms`, `clearance-ms`, `phase-confirm-ms`, `ports-ms`, `control-ms` | 1 to 600000 |
| `helper-uid` | decimal uid that must own `helper` and its directory |

Every number is spelled strictly, with no sign and no leading zero; `helper-uid` 4294967295 is refused as the invalid uid Linux defines.

| `rgb-mode` | Frames | Y stride | UV stride | Bytes per frame |
| --- | --- | --- | --- | --- |
| `sim-1280x960`, `unit-1280x960` | 1280x960 NV12 | 1280 | 1280 | 1843200 |
| `unit-640x480` | 640x480 NV12 | 640 | 640 | 460800 |

The lab schedule every test and the README example use: `rgb-frames=16 rgb-deadline-ms=10000 ir-frames=8 ir-exposure=32 ir-gain=16 ir-first-frame-ms=500 ir-frame-ms=200 clearance-ms=1000 phase-confirm-ms=5000 ports-ms=2000 control-ms=5000`. The exposure and gain are the lab simulator's OV7251 defaults.

### Worker and supervisor lines

Lowercase tokens, one ASCII space, at most 512 bytes, printable ASCII, one trailing newline. `reason` and `step` match `[a-z0-9-]{1,64}`; the worker writes an `IrStep` name in kebab case in `step`, or `refused-at-helper-<code>` for a helper refusal. An ordinal is 1, 2 or 3 and is that phase's generation within one operation line. A line that is too long, malformed, out of order or unknown is a protocol hold.

| From | Line | Meaning |
| --- | --- | --- |
| worker | `ready` | descriptors 4 and 5 answer `fcntl(F_GETFD)`; nothing written |
| supervisor | the operation line | the schedule |
| worker | `operation-accepted <64 hex>` or `operation-refused <reason>` | SHA-256 of the operation line |
| supervisor | `go` | reservation and journal are in place |
| worker | `attempt-recorded` | attempt record written and fsynced |
| worker | `phase-begin <ordinal> <rgb or ir>` | |
| worker | `arm-request <ordinal>` | clearance for an armed burst |
| supervisor | `clear <ordinal> <16 hex>` or `deny <ordinal> <reason>` | one answer per request; the token must differ from every token in an existing `arm.*` record |
| worker | `arm-recorded <ordinal> <64 hex>` | per-arm record written and fsynced |
| worker | `ports-query` | before `STREAMOFF` |
| supervisor | `ports-idle` or `ports-busy <port>` | `<port>` is any printable token without a space |
| worker | `phase-end <ordinal> <rgb or ir> <done or refused-at-step>` | the worker's own steps are over; a helper refusal is `refused-at-helper-<code>` |
| supervisor | `phase-confirmed <ordinal>` or `hold <reason>` | observer stop records complete, or not |
| worker | `graph-restored` | both graphs equal the reservation's `link` records, read back |
| worker | `release-request` | |
| supervisor | `released` or `hold <reason>` | |
| worker | `complete` or `refused <reason>` | attempt record resolved |
| worker | `hold <reason>` | the worker's own hold decision; it then follows [Holds](#holds) |

Timeouts: `clear` within `clearance-ms`, `ports-idle` within `ports-ms`, `phase-confirmed` within `phase-confirm-ms`, `go` and `released` within `control-ms`, and the operation line within the bound its caller supplies. A timeout, an I/O error or an end of file where a line is required is a protocol hold, except that before `attempt-recorded` it is `Refused`, because nothing is open or written yet.

#### Holds

A hold is: no arm, no restore, no release, no resolve, and `attempt.unresolved` stays. Rows of the [IR fault policy](#ir-fault-policy) marked *drain* still stop a stream whose strobe is known to be 0, and only when the supervisor answers `ports-idle`; every other hold writes nothing further to any device. A hold returns at once: no later phase begins. Every node still open is parked, never dropped: closing a video descriptor makes the kernel stop the stream, which is the `STREAMOFF` a hold refuses to issue.

The library returns `Exit::{Complete, Refused(String), Hold { reason: String, parked: Parked }}`, where `Parked` owns the open nodes; the rung 2 binary keeps `parked` alive and maps the variants to 0, 2 and 3.

### Helper spawn

- `program` is `helper`. The rung 2 binary refuses any operation line whose `helper` and `helper-uid` differ from constants compiled into it; the library takes both as parameters so it can be tested.
- Before the spawn the worker requires, with `fstatat(AT_SYMLINK_NOFOLLOW)`: the file and its directory are owned by `helper-uid`, the file is regular with mode exactly `0755`, and the directory's mode is `0755`; then every directory above the helper's own, from `/` down, is a directory, owned by root or `helper-uid`, and either not writable by group or others or sticky. The gap between this check and `execve` is acceptable only because no other user can write that directory or replace any directory above it (see "Corrections after the pull request's review").
- argv, in order: `--contract <decimal u64>`, `--mode <rgb-mode>`, `--frames <rgb-frames>`, `--deadline-ms <rgb-deadline-ms>`. The contract id is `0x42324C4142524731`.
- Environment, exactly three entries: `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3`, `HOME=<journal>/helper-home.<ordinal>`, `XDG_CONFIG_HOME=<journal>/helper-home.<ordinal>`. The worker creates that directory empty, `0700`, before each spawn; one per phase ordinal, because `rgb-ir-rgb` spawns twice.
- Descriptors in the child: 0 and 1 are `/dev/null`, 2 the stderr pipe, 3 the control `SOCK_SEQPACKET` socket, 4 the output memfd. Nothing else survives.
- Child before `execve`, in this order: `prctl(PR_SET_PDEATHSIG, SIGKILL)`; `F_DUPFD` above 4 then `dup2` descriptors 2, 3 and 4 into place; `close_range(5, ~0, CLOSE_RANGE_UNSHARE)`; `RLIMIT_CORE` 0; exit 127 when `getppid()` differs from the pid recorded before the spawn.
- The worker opens the pidfd with `libc::syscall(libc::SYS_pidfd_open, pid, 0)`: `libc` 0.2.191 has no `pidfd_open` or `pidfd_send_signal` wrapper. It reaps with `Child::wait` only, and refuses to spawn while `SIGCHLD` is ignored.
- Exit codes: 0 burst complete and torn down in the documented order, 2 refused before any effect, 3 stopped after an effect. All three are claims. Every other value or a signal is unknown.
- Control messages are 32 bytes, little-endian: magic `0x424C4D53` (`u32`), version `1` (`u16`), kind (`u8`), code (`u8`), arg (`u64`), 16 zero bytes. Kinds: 1 `stage` (arg is the stage number), 2 `frames` (arg is the count), 3 `refused` (code is the reason), 4 `stop-report` (code 0 torn down, 1 partial). This rung has no cancellation, so nothing is sent worker to helper.

### Output memfd

`memfd_create("book2-lab-rgb", MFD_CLOEXEC | MFD_ALLOW_SEALING)`, sized `64 + rgb-frames * (64 + bytes-per-frame)`, sealed `F_SEAL_GROW | F_SEAL_SHRINK` before the spawn, and `F_GET_SEALS` must read back exactly that mask, or that mask and `F_SEAL_EXEC`. The worker reads it only after the pidfd reports exit, and before the first byte it adds `F_SEAL_WRITE | F_SEAL_SEAL`; a seal that fails holds `helper-malformed-output` (see "Corrections after the pull request's review").

| Offset | Size | Content |
| --- | --- | --- |
| 0 | 8 | the bytes `B2LABRG1` |
| 8 | 4 | version, 1 |
| 12 | 4 | header length, 64 |
| 16 | 8 | contract id |
| 24 | 4 | frames written, 1 to `rgb-frames` |
| 28 | 16 | width, height, Y stride, UV stride |
| 44 | 4 | bytes per frame |
| 48 | 16 | zero |
| `64 + i * (64 + bytes)` | 64 | frame record: sequence `u32`, status `u32` (0 is success), timestamp `u64` (`CLOCK_MONOTONIC` ns when the pinned driver services the completion's interrupt, `ipu3-cio2.c:558`, `:586`, not when the frame completed), 16 zero bytes, SHA-256 of the frame bytes |
| then | bytes | the NV12 frame |

### Helper outcomes in the operation

| Outcome | `phase-end` line | With `phase-confirmed` and a matching graph | Without the confirmation, or with a mismatch |
| --- | --- | --- | --- |
| `Exited { code: 0 }` and the frames parse | `phase-end <n> rgb done` | next phase | `Hold` |
| `Exited { code: 2 }` or `code: 3` | `phase-end <n> rgb refused-at-helper-<code>` | `Refused` | `Hold` |
| any other exit code, `Signalled`, `Killed`, `Unreaped`, a spawn or read error, or output malformed or unreadable | none: `hold helper-<kind>`, return at once. A malformed record is a contradictory record | `Hold` | |

The graph is compared after the confirmation for every phase, complete or refused, as Step 6 of Task 11 says.

### Journal records

All in `journal/`, mode `0600`, `create_new`, the file fsynced then the directory fsynced. Text, one record per line, the version first. A journal directory serves one operation: `begin` fails when any `attempt.*` or `arm.*` file is already there.

| File | Lines after the version | Written | Removed |
| --- | --- | --- | --- |
| `attempt.unresolved` | `nonce <hex>`, `route <r>`, `operation <64 hex>` | before the first device handle is opened | renamed to `attempt.complete` or `attempt.refused` with `renameat2(RENAME_NOREPLACE)`; never touched on a hold |
| `undo.<ordinal>` | `nonce`, `ordinal`, `link <src-id>:<pad> <sink-id>:<pad> <flags>`, `sensor <code> <w>x<h>`, `receiver <code> <w>x<h>`, `video <fourcc> <w>x<h> <bytesperline> <sizeimage>`, `strobe 0` | before `MEDIA_IOC_SETUP_LINK` of an IR phase | after every readback of the finished phase matches |
| `arm.<ordinal>` | `nonce`, `ordinal`, `clearance <16 hex>`, `operation <64 hex>` | after clearance, before the strobe write of 1 | never |

A start that finds `attempt.unresolved`, a `undo.*` or an `arm.*` file returns `Hold` with `unresolved-attempt`, `unresolved-undo` or `unresolved-arm` and writes nothing.

### Receipts

One file per phase, `receipt.<ordinal>`, mode `0600`, text with one record per line: `receipt v1`; `phase <ordinal> <rgb or ir>`; `outcome <done or refused-at-step>`; `frames <n>`; for an IR phase also `pre-arm <n>`, `partial <n>`, `gaps <n>`, `padding-chunks <n>`, `armed <0 or 1>` and `formats <checked or unchecked>`; then one `frame <sequence> <timestamp-ns> <64 hex>` line per frame. Every line matches `^[a-z0-9 .:_=-]+$`.

### Reservation records this rung adds

The Rust parser accepts the grammar of `lab_contract.cpp:200-311` and its helpers at `:29-110` and `:164-186`, ported line for line, plus two record kinds the C++ parser does not know yet:

| Record | Form | Rule |
| --- | --- | --- |
| `ir` | `ir <sensor> <csi2> <video> <0xcode>` | exactly once; each name is an `entity` record of role `cio2` with a `grant` and a `bind-node` |
| `state` (link) | `state <ordinal> <role> <src>:<pad> <sink>:<pad> <0xflags>` | the link flags expected after that phase ordinal; a link with no `state` record must equal its `link` record |
| `state` (format) | `state <ordinal> fmt <entity> <pad> <0xcode> <W>x<H>` | an ACTIVE subdevice format expected after that ordinal; with no `fmt` state for an ordinal, formats are not checked |

### IR fault policy

A *drain* is `ports-query`, then `STREAMOFF`, `munmap` of every buffer and `REQBUFS(0)` when the answer is `ports-idle`, and nothing when it is not. "With evidence" means the outcome is `Refused`, but the operation still waits for `phase-confirmed` of that phase. A failed cleanup write makes every row `Held` with no further writes. The hold names the step of the cleanup call that failed; a completed cleanup leaves the fault's refusal and its step.

| Fault at | State | Writes after the fault | Outcome |
| --- | --- | --- | --- |
| `Topology`, `Bind`, `ControlPreflight` | nothing changed | none | `Refused`; `Held` when the strobe reads anything other than 0 |
| `UndoRecord` | nothing changed | none | `Held` |
| `EnableLink` fails | link changed or not | re-read the link | `Refused` with `undo` removed when the flags are the prior ones; otherwise `Held` |
| `SensorFormat`, `ReceiverFormat`, `VideoFormat` | link enabled | restore the link, read it back, remove `undo`, and note that the link is restored | `Refused` |
| `Buffers` | link enabled, buffers maybe allocated | `REQBUFS(0)` when a count was granted, then restore the link, read it back and remove `undo`, and note that the link is restored so `finish` has nothing left to do | `Refused` |
| `Queue` | some buffers queued, not streaming; *drain* | nothing before `ports-idle` | `Refused` with evidence when the drain completes; otherwise `Held` |
| `Start` | start attempted; the worker cannot tell whether the queue streams; *drain* | nothing before `ports-idle` | `Refused` with evidence when the drain completes; otherwise `Held` |
| `Clearance` denied or late | streaming, unarmed; *drain* | no strobe write | `Refused` with evidence when the drain completes; otherwise `Held` |
| `Clearance`: `send` of `arm-request` fails; or the answer is for another ordinal, reuses a token, is a second answer or any other unexpected line, or was already waiting when the request was sent; or the channel errors or ends while waiting | streaming, unarmed; *drain* | no strobe write | `Held` |
| `ArmRecord` write fails, or `send` of `arm-recorded` fails | streaming, unarmed; *drain* | no strobe write | `Held` |
| `Arm` write fails, or its readback is other than 1 | streaming; *drain* | write 0 and read it back | `Refused` with evidence when that readback is 0 and the drain completes; otherwise `Held` |
| `Capture`: `ERROR` set on a dequeued buffer, `plane_count` not 1, a sequence not greater than the last, `bytes_used - data_offset` not `sizeimage`, a poll timeout, or an error from any call in the loop | streaming; *drain* | when this burst already issued the strobe write of 1: write 0 and read it back | as `Arm` |
| `Disarm` write fails, or its readback is other than 0 | streaming, armed | none | `Held` |
| `Readback`: `G_FMT` fails or the format differs; the strobe is disarmed by then | streaming; *drain* | none | `Refused` with evidence when the drain completes; otherwise `Held` |
| `PortsIdle` busy, late or errored | streaming, disarmed | none | `Held` |
| `Stop`, `Unmap` or `Release` fails, or the strobe reads back other than 0 after them | partly stopped | none | `Held` |
| `finish` without confirmation, a link not in the state this phase set, or a differing readback | stopped | none; `undo` stays | `Held` |

A link may be restored as soon as it is known that no stream was started (the first five rows). From `Queue` on, the worker cannot know whether the queue streams, so every stop is a drain and the link waits for `phase-confirmed`, because the stop state is unknown until the observer reports it. The strobe write of 0 in the `Capture` row is made only when this burst already issued the strobe write of 1: a fault before that, a fault during the clearance wait of an armed burst included, makes no strobe write at all. `STREAMOFF` precedes `REQBUFS(0)` in every row: vb2 refuses `REQBUFS` with `EBUSY` while a queue streams, a failed `STREAMON` returns before the streaming flag is set, and `STREAMOFF` cancels even a queue that never streamed ([videobuf2-core.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/common/videobuf2/videobuf2-core.c), `vb2_core_reqbufs`, `vb2_core_streamon`, `vb2_core_streamoff`).

### Test timeline

Tests assert one shared `Timeline` (an `Arc<Mutex<Vec<String>>>`) with these line kinds. Only the first three are asserted; they are all appended on the worker thread, so their order is deterministic.

| Line | Appended by |
| --- | --- |
| `dev <name>` | the fake device, on each call and when the node closes. The names, with ids in `0x` hex: `topology`, `device-info`, `querycap`, `queryctrl <id>`, `g-ctrl <id>`, `s-ctrl <id> <value>`, `subdev-g-fmt <entity> <pad>`, `subdev-s-fmt <entity> <pad>`, `g-fmt`, `s-fmt`, `reqbufs <n>`, `querybuf <i>`, `mmap <i>`, `munmap <i>`, `qbuf <i>`, `poll <ready or timeout>`, `dqbuf <sequence>`, `streamon`, `streamoff`, `setup-link <flags>`, `close <node>`. With a watched journal, the strobe write of 1 appends ` arm-record-present=<true or false>` |
| `wrk> <line>`, `wrk< <line>` | `Channel::send` and `Channel::recv`, through a test-only tape |
| `jrn <event>` | the journal, through a test-only tape: `write`, `sync`, `dirsync`, `remove` |
| `sup <line>`, `sup! <line>` | the scripted supervisor thread, for its own checks; never asserted |

---

### Task 1: Crate skeleton and the B11 guards

**Files:**
- Create: `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `guards.py`, `test_guards.py`

**Interfaces:**
- Produces: crate `irlume-book2-lab-capture`. In `guards.py`, each function returns its findings as a list of strings, and an empty list passes: `changes_outside_allowlist(repo: Path, base: str) -> list[str]`, `no_workspace_dependency(repo: Path) -> list[str]`, `no_lab_types_in_product(repo: Path) -> list[str]`, `no_environment_reads(crate: Path) -> list[str]`.

- [ ] **Step 1: Write the guard tests.** Each builds a throwaway git repository under `/tmp/opencode` with a root workspace `Cargo.toml`, `crates/x/Cargo.toml`, `kcm/CMakeLists.txt`, and `scripts/research/1379-lab-capture/Cargo.toml` as its own workspace.
  - `change_outside_the_allowlist_is_a_finding`: one committed change under `crates/`, one under `kcm/`, one under `scripts/research/1379-stage-a/` and one adding a root `flake.lock` yield four findings naming those paths.
  - `untouched_tree_passes`: changes only under `scripts/research/1379-lab-capture/` and `docs/superpowers/` yield `[]`.
  - `missing_base_ref_is_an_error`, never a pass.
  - `path_dependency_is_a_finding`: `crates/x/Cargo.toml` depending on the lab crate by path yields one finding, read from `cargo +1.88.0 metadata --format-version 1 --no-deps --offline --manifest-path Cargo.toml`.
  - `lab_type_in_product_is_a_finding`: `crates/x/src/lib.rs` containing `irlume_book2_lab_capture` or `book2_lab_` yields one finding.
  - `env_read_in_library_code_is_a_finding`: `src/a.rs` with `std::env::var` outside a `#[cfg(test)]` module yields one finding.
  - `env_read_in_test_code_is_allowed`: the same read inside `#[cfg(test)] mod tests`, and in a file opening with `#![cfg(test)]`, yields `[]`.

- [ ] **Step 2: Run RED.** `python3 -B -m unittest discover -s "$S" -p 'test_guards.py'`. Expected: one import error, `No module named guards`.

- [ ] **Step 3: Implement `guards.py`.** `changes_outside_allowlist` runs `git diff --name-only <base>` and reports every path outside `scripts/research/1379-lab-capture/` and `docs/superpowers/`. `no_environment_reads` scans `src/**/*.rs`, skips a file opening with `#![cfg(test)]`, and skips text between `#[cfg(test)]` and the end of the module it decorates.

- [ ] **Step 4: Write the manifest and crate root.** `Cargo.toml` exactly as [Global Constraints](#global-constraints) requires, with the lib target named `irlume_book2_lab_capture` and no bin or test targets. `src/lib.rs` holds the SPDX lines, `pub mod` items for `channel`, `dev`, `helper`, `ip3y`, `ir`, `journal`, `operation`, `receipts`, `reservation`, `sha256`, `topology`, `uapi`, and `#[cfg(test)] mod testing`; `src/testing.rs` opens with the SPDX lines and `#![cfg(test)]`; every module starts as a file with only the SPDX lines. Run `cargo +1.88.0 generate-lockfile --offline --manifest-path "$S/Cargo.toml"` with `CARGO_TARGET_DIR` set; the lock must list exactly the crate and `libc 0.2.191`.

- [ ] **Step 5: Run GREEN and commit.** The guard tests pass; `cargo +1.88.0 clippy --all-targets --locked --offline -- -D warnings` passes. Commit `test(research): add the Book 2 lab capture crate and its guards`.

### Task 2: UAPI mirrors and the pinned-header witness

**Files:**
- Create: `src/uapi/mod.rs`, `src/uapi/media.rs`, `src/uapi/videodev2.rs`, `src/uapi/subdev.rs`, `native/uapi_witness.c`, `native/check_uapi.sh`, `fixtures/uapi-host.txt`

**Interfaces:**
- Produces: the `#[repr(C)]` types, each `Copy` and zeroable by `zeroed()`; `uapi::iocwr(nr: u8, size: usize) -> u32`, `uapi::iocw(nr: u8, size: usize) -> u32` and `uapi::iocr(nr: u8, size: usize) -> u32`, the `_IOWR`, `_IOW` and `_IOR` encodings for ioctl types `'|'` and `'V'`; the request constants `MEDIA_IOC_DEVICE_INFO`, `MEDIA_IOC_G_TOPOLOGY`, `MEDIA_IOC_SETUP_LINK`, `VIDIOC_QUERYCAP`, `VIDIOC_G_FMT`, `VIDIOC_S_FMT`, `VIDIOC_REQBUFS`, `VIDIOC_QUERYBUF`, `VIDIOC_QBUF`, `VIDIOC_DQBUF`, `VIDIOC_STREAMON`, `VIDIOC_STREAMOFF`, `VIDIOC_QUERYCTRL`, `VIDIOC_G_CTRL`, `VIDIOC_S_CTRL`, `VIDIOC_SUBDEV_G_FMT` and `VIDIOC_SUBDEV_S_FMT`, each computed from `size_of`; `V4l2Format::pix_mp(&self) -> &V4l2PixFormatMplane` and `pix_mp_mut`, which read the union bytes.

- [ ] **Step 1: Write the witness.** `native/uapi_witness.c` prints one `kind name value` line per fact, `kind` being `size`, `off`, `const` or `ioctl`, for every fact of the list under Step 3, taking each value from the headers by `sizeof`, `offsetof` or the macro itself.

- [ ] **Step 2: Write `check_uapi.sh`.** `check_uapi.sh UAPI OUT` refuses a root caller; requires `$UAPI/include/linux/{media,videodev2,v4l2-subdev,v4l2-mediabus,v4l2-controls}.h` itself, because `check_headers.py:9` makes only two of them mandatory; compiles the witness with `gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -O2 -isystem "$UAPI/include" -H`; checks the include trace with `1379-stage-a/native/check_headers.py` so every header resolves under `$UAPI/include`; runs it to `$OUT/uapi.txt`; and adds a negative case that must fail with `static assertion failed`.

- [ ] **Step 3: Run the witness on the pinned headers and stop on any difference.** Save `$OUT/uapi.txt` as `fixtures/uapi-host.txt`. Compare it fact by fact with this list, which is set in columns only to save space; a missing fact or a different value ends the task until the plan is corrected:

  ```text
  size v4l2_capability 104            size v4l2_format 208              size v4l2_pix_format_mplane 192
  size v4l2_plane_pix_format 20       size v4l2_requestbuffers 20       size v4l2_buffer 88
  size v4l2_plane 64                  size v4l2_timecode 16             size v4l2_queryctrl 68
  size v4l2_control 8                 size v4l2_event_subscription 32   size v4l2_subdev_format 88
  size v4l2_mbus_framefmt 48          size media_device_info 256        size media_v2_topology 72
  size media_v2_entity 96             size media_v2_interface 112       size media_v2_pad 32
  size media_v2_link 40               size media_link_desc 52           size media_pad_desc 20
  off v4l2_buffer.timestamp 24        off v4l2_buffer.sequence 56       off v4l2_buffer.m 64
  off v4l2_buffer.length 72           off v4l2_plane.m 8                off v4l2_plane.data_offset 16
  off v4l2_format.fmt 8               off v4l2_pix_format_mplane.plane_fmt 20
  off v4l2_pix_format_mplane.num_planes 180                             off v4l2_subdev_format.format 8
  off v4l2_subdev_format.stream 56    off media_v2_interface.raw 48     off media_v2_entity.function 68
  off media_link_desc.flags 40
  const V4L2_BUF_FLAG_DONE 0x4        const V4L2_BUF_FLAG_ERROR 0x40     const V4L2_FIELD_NONE 0x1
  const V4L2_MEMORY_MMAP 0x1          const V4L2_SUBDEV_FORMAT_ACTIVE 0x1
  const V4L2_CID_FLASH_STROBE_OE 0x9c090e                              const V4L2_CID_EXPOSURE 0x980911
  const V4L2_CID_VBLANK 0x9e0901      const V4L2_CID_GAIN 0x980913       const V4L2_CID_ANALOGUE_GAIN 0x9e0903
  const V4L2_CTRL_TYPE_BOOLEAN 0x2    const MEDIA_ENT_F_CAM_SENSOR 0x20001
  const MEDIA_ENT_F_VID_IF_BRIDGE 0x5002                               const MEDIA_ENT_F_IO_V4L 0x10001
  const MEDIA_LNK_FL_ENABLED 0x1      const MEDIA_LNK_FL_IMMUTABLE 0x2   const MEDIA_LNK_FL_DYNAMIC 0x4
  const MEDIA_LNK_FL_INTERFACE_LINK 0x10000000
  const MEDIA_PAD_FL_SINK 0x1         const MEDIA_PAD_FL_SOURCE 0x2      const MEDIA_PAD_FL_MUST_CONNECT 0x4
  const MEDIA_INTF_T_V4L_VIDEO 0x200  const MEDIA_INTF_T_V4L_SUBDEV 0x203
  const MEDIA_BUS_FMT_Y10_1X10 0x200a const V4L2_PIX_FMT_IPU3_Y10 0x79337069
  ioctl VIDIOC_QUERYCAP 0x80685600    ioctl VIDIOC_G_FMT 0xc0d05604      ioctl VIDIOC_S_FMT 0xc0d05605
  ioctl VIDIOC_TRY_FMT 0xc0d05640     ioctl VIDIOC_REQBUFS 0xc0145608    ioctl VIDIOC_QUERYBUF 0xc0585609
  ioctl VIDIOC_QBUF 0xc058560f        ioctl VIDIOC_DQBUF 0xc0585611      ioctl VIDIOC_STREAMON 0x40045612
  ioctl VIDIOC_STREAMOFF 0x40045613   ioctl VIDIOC_QUERYCTRL 0xc0445624  ioctl VIDIOC_G_CTRL 0xc008561b
  ioctl VIDIOC_S_CTRL 0xc008561c      ioctl VIDIOC_SUBDEV_QUERYCAP 0x80405600
  ioctl VIDIOC_SUBDEV_G_FMT 0xc0585604                                   ioctl VIDIOC_SUBDEV_S_FMT 0xc0585605
  ioctl VIDIOC_SUBSCRIBE_EVENT 0x4020565a
  ioctl MEDIA_IOC_DEVICE_INFO 0xc1007c00                              ioctl MEDIA_IOC_G_TOPOLOGY 0xc0487c04
  ioctl MEDIA_IOC_SETUP_LINK 0xc0347c03
  ```

- [ ] **Step 4: Write the failing mirror test.** In `src/uapi/mod.rs`, `rust_mirrors_match_the_committed_witness` parses `fixtures/uapi-host.txt` and asserts, for every `size` and `off` line, `size_of::<T>()` and `offset_of!(T, field)` through a table that maps each name to its Rust accessor, and for every `ioctl` line the derived request constant.

  ```rust
  assert_eq!(core::mem::size_of::<V4l2Buffer>(), 88);
  assert_eq!(core::mem::offset_of!(V4l2Buffer, sequence), 56);
  assert_eq!(VIDIOC_DQBUF, 0xC058_5611);
  assert_eq!(core::mem::offset_of!(V4l2Format, fmt), 8);
  ```

- [ ] **Step 5: Run RED.** `cargo +1.88.0 test --locked --offline --manifest-path "$S/Cargo.toml" rust_mirrors_match`. Expected: compile errors for the missing types.

- [ ] **Step 6: Write the mirrors.** Mirror each struct's fields in header order. A union becomes `[u8; N]` when all its members are plain data, with accessor methods. `V4l2Format` is `type_: u32`, a `u32` of padding, then `fmt: [u64; 25]`: the union holds pointers, so it is 8-byte aligned and a `[u8; 200]` would land at offset 4. `V4l2PixFormatMplane` and `V4l2PlanePixFormat` are packed in the header; plain `repr(C)` gives the same layout because no field needs more than 4-byte alignment, and the assertions prove it. Every mirror ends with a `const _: () = assert!(...)` for its size and its listed offsets. The media v2 mirrors and the request encoding are copied from `crates/irlume-camera/src/media_graph.rs:33-123` with a comment naming that origin; `media_device_info`, `media_link_desc` and `media_pad_desc` and every V4L2 and subdevice mirror are new, because that file has none of them.

- [ ] **Step 7: Run GREEN and commit.** The test passes against the committed pinned output. Commit `test(research): mirror the pinned V4L2 and media UAPI in the lab crate`.

### Task 3: SHA-256 and the reservation and operation parsers

**Files:**
- Create: `src/sha256.rs`, `src/reservation.rs`, `src/operation.rs`, `native/reservation_oracle.cpp`, `fixtures/reservation/`, `fixtures/reservation/validity.txt`

**Interfaces:**
- Produces: `sha256::digest(bytes: &[u8]) -> [u8; 32]`. In `reservation.rs`, `BindMedia { role: String, major: u32, minor: u32, inode: u64, version: u64, path: String }`, `BindNode { entity: String, entity_id: u32, major: u32, minor: u32, inode: u64, path: String }`, `Front { sensor: String, csi2: String, video: String, imgu: String }`, `IrRoute { sensor: String, csi2: String, video: String, code: u32 }`, `StateLink { ordinal: u8, role: String, source: String, source_pad: u32, sink: String, sink_pad: u32, flags: u32 }`, `StateFormat { ordinal: u8, entity: String, pad: u32, code: u32, width: u32, height: u32 }`, `State::{Link(StateLink), Format(StateFormat)}`, `Reservation { nonce: String, media: Vec<BindMedia>, nodes: Vec<BindNode>, graph: Vec<String>, front: Front, ir: IrRoute, grants: Vec<String>, states: Vec<State> }`, `parse_reservation(text: &str) -> Result<Reservation, ReservationError>` and `parse_contract(text: &str) -> Result<Reservation, ReservationError>`. In `operation.rs`, `Route::{RgbIrRgb, IrRgbIr}`, `RgbMode::{Sim1280x960, Unit1280x960, Unit640x480}`, `Operation` with one field per field of the [operation line](#operation-line), `Operation::digest(&self) -> [u8; 32]` and `Operation::phases(&self) -> [Phase; 3]` with `Phase { ordinal: u8, kind: PhaseKind::{Rgb, Ir}, armed: bool }`, and `parse_operation(line: &str) -> Result<Operation, OperationError>`.

- [ ] **Step 1: Write the SHA-256 tests.** `sha256_matches_recorded_vectors`: for `b""` the digest `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`; for `b"abc"` `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`; for a million `a` bytes `cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0`; for 399360 zero bytes `304eaac807de72b6b7e3944a68c6269f88072cc9e69ed43c84d70e4fff27dac7`; for `bytes((i * 7 + 3) & 0xff)` over 399360 bytes `8d096a2d02bfd620e43790af58a64925138a6d6bd795db8c7bc217f1ecc6957c`; for `bytes(1..=n)` with n of 55, 56, 63, 64 and 119 the digests `e87b25305254cd03a1ab3d2ce92986a903c4fbc0c76db2e52a26f88b0a97ce10`, `f0ece3bff9d99a790383a7141cff604926d83a7d1d8336f29afa4523079378a5`, `7018ebfc63acba9d5c72a3d468176cf6944d46c60d15bfbc925a5cecb2e36cf8`, `20a7ec84684f7fe124cb3727d049734ab0b7da2f52fcafbcef989ecfd91e870b` and `484fd15650e5fc1818f0d7e642e9f26eb6bf684fa36d75ec978b689ba0905d6a`.

- [ ] **Step 2: Write the fixtures.** `valid-b03.txt` is `1379-lab-discovery/contract/front.contract` with the reservation header, two `bind-media`, the nine `bind-node` records its nine non-role grants need (`front.contract:70-80`) and one `bind-ipa` record, and no new record. `valid-lab.txt` adds grants and `bind-node` records for `ov7251_4-0060`, `ipu3-csi2_1` and `ipu3-cio2_1` (twelve in all), `ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a`, and for ordinal 1 `state 1 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1` with `state 1 fmt ov7251_4-0060 0 0x200a 640x480`. `no-front.txt`, `bad-nonce.txt` (an uppercase hex nonce), `duplicate-record.txt` (a repeated graph record), `whitespace-line.txt`, `ir-route.txt` (`ir` naming an entity of role `imgu`) and `ir-unbound.txt` (`ir` without a `bind-node` for its sensor) are each invalid for the reason in their name. `validity.txt` maps each file to `valid`, `invalid` or `cpp-unknown`; the files with new records are `cpp-unknown`.

- [ ] **Step 3: Write the parser tests.**
  - `valid_lab_reservation_parses`: `valid-lab.txt` yields two media records, twelve node records, the `ir` names with code `0x200a`, one link state and one format state, and `phases()` for both routes with the right ordinals.
  - `each_invalid_fixture_names_its_line`: the six invalid fixtures each return an error naming the offending line.
  - `duplicate_new_records_and_unknown_kinds_refuse`: a repeated `ir`, an unknown record kind, and an `ir` record in a contract, which `parse_contract` refuses.
  - `operation_line_round_trips`: this exact 387-byte line parses to the lab schedule and has the SHA-256 `d813cb9ce4fde94d99d2f2699da5fefa80b22f4d3bfb860a0d64d6c27f09e593`:

    ```text
    operation v1 route=ir-rgb-ir nonce=0123456789abcdef0123456789abcdef reservation=/run/book2-lab/reservation journal=/run/book2-lab/attempt helper=/lab/rgb-helper armed=1,3 rgb-mode=sim-1280x960 rgb-frames=16 rgb-deadline-ms=10000 ir-frames=8 ir-exposure=32 ir-gain=16 ir-first-frame-ms=500 ir-frame-ms=200 clearance-ms=1000 phase-confirm-ms=5000 ports-ms=2000 control-ms=5000 helper-uid=0
    ```

  - `operation_refuses_missing_unknown_misordered_and_out_of_range_fields`: one case each, plus `armed=2`, `armed=1,1`, `armed=4` and `armed=3,1`.

- [ ] **Step 4: Write the oracle.** `native/reservation_oracle.cpp` includes `lab_contract.h`, reads stdin and prints `valid` or `invalid`. Task 12 builds it from `../1379-lab-discovery/lab/lab_contract.cpp` and checks, for every fixture not `cpp-unknown`, that its verdict equals `validity.txt`.

- [ ] **Step 5: Run RED.** `cargo +1.88.0 test --locked --offline --manifest-path "$S/Cargo.toml" sha256` and `reservation`. Expected: failures for the missing functions.

- [ ] **Step 6: Implement.** `split`, `join`, `parse_number`, `parse_u32`, `parse_endpoint`, `parse_devt`, `is_role`, `is_name`, `parse_effect`, `consistent_targets` and `entity_roles` are ported one to one from the line ranges under [Reservation records](#reservation-records-this-rung-adds), with a comment naming each. `ipa`, `bind-ipa` and `effect` records are parsed fully so the refusals match, and kept in `Reservation` only as their normalized text.

- [ ] **Step 7: Run GREEN and commit.** Commit `test(research): parse the lab reservation and operation line in Rust`.

### Task 4: The journal

**Files:**
- Create: `src/journal.rs`; modify `src/testing.rs`

**Interfaces:**
- Produces: in `testing.rs`, `CaseDir`, a `0700` directory under `std::env::temp_dir()` that removes itself on drop, copied from `1379-stage-a/fixture/src/journal_tests.rs:17-51` (not under `/tmp/opencode`, which does not exist in the sandbox), and `Timeline = Arc<Mutex<Vec<String>>>`.
- In `journal.rs`, `Unresolved::{Attempt, Undo(u8), Arm(u8)}`, `Disposition::{Complete, Refused}`, `UndoRecord { link: LinkState, sensor: FormatState, receiver: FormatState, video: VideoState, strobe: i32 }` with those types mirroring the lines of [Journal records](#journal-records).
- `Journal::open(dir: &Path) -> io::Result<Journal>`, which requires a non-symlink directory with mode exactly `0700` owned by the caller; `Journal::unresolved(&self) -> io::Result<Option<Unresolved>>`; `Journal::used(&self) -> io::Result<bool>`, true when any `attempt.*` or `arm.*` file is there.
- `Journal::begin(&self, nonce: &str, route: Route, digest: &[u8; 32]) -> io::Result<()>`; `Journal::write_undo(&self, ordinal: u8, record: &UndoRecord) -> io::Result<()>`; `Journal::clearance_used(&self, token: u64) -> io::Result<bool>`; `Journal::write_arm(&self, ordinal: u8, nonce: &str, clearance: u64, digest: &[u8; 32]) -> io::Result<()>`; `Journal::clear_undo(&self, ordinal: u8) -> io::Result<()>`; `Journal::resolve(&self, disposition: Disposition) -> io::Result<()>`; and the test-only `Journal::set_tape(&self, tape: Timeline)`.
- Consumes: `Route` from Task 3.

- [ ] **Step 1: Write the tests.**
  - `attempt_record_is_synced_before_begin_returns`: when `begin` returns, `attempt.unresolved` exists with mode `0600` and the four lines, and the tape holds `jrn write attempt`, `jrn sync attempt`, `jrn dirsync` in that order.
  - `occupied_or_unwritable_journal_never_begins`: a pre-existing `attempt.unresolved` makes `begin` fail and leaves the file byte-identical.
  - `leftover_undo_or_arm_record_refuses_the_next_start`: `undo.2` or `arm.2` makes `unresolved` report it and `begin` fail, with both files unchanged.
  - `a_used_journal_directory_never_begins_again`: an `attempt.complete` from an earlier operation makes `used` true and `begin` fail.
  - `second_arm_record_for_a_phase_is_refused`: two `write_arm` calls for ordinal 3 fail the second with `AlreadyExists`.
  - `clearance_token_cannot_be_reused`: `clearance_used` is false before `write_arm(2, .., 7, ..)` and true after.
  - `arm_record_tape_shows_sync_before_return`.
  - `resolve_renames_without_replacing_and_leaves_no_unresolved_record`: `resolve` twice fails the second with `AlreadyExists`.
  - `child_exit_after_begin_keeps_the_attempt_closed`: re-executes `current_exe()` with `--exact journal::tests::child_exit_after_begin_keeps_the_attempt_closed` and the environment variables `BOOK2_LAB_CHILD` and `BOOK2_LAB_CASE`; the child calls `begin`, prints `attempt synced` and exits 73; the parent then reopens the directory in a second child, which must see `Unresolved::Attempt`.
- [ ] **Step 2: Run RED.** Expected: failures for the missing type.
- [ ] **Step 3: Implement.** Extend `1379-stage-a/fixture/src/journal.rs:9-26` with a comment naming that origin. Every record is written with `create_new`, mode `0600`, `write_all`, `sync_all`, then the held directory descriptor's `sync_all`, and each step appends its `jrn` line to the tape. `clear_undo` unlinks and syncs the directory. `resolve` renames with `libc::renameat2(.., libc::RENAME_NOREPLACE)` and syncs the directory. No function clears a hold.
- [ ] **Step 4: Run GREEN and commit.** Commit `test(research): add durable attempt, undo and per-arm records`.

### Task 5: The ip3y decoder

**Files:**
- Create: `src/ip3y.rs`

**Interfaces:**
- Produces: `Geometry::new(width: u32, height: u32) -> Result<Geometry, Ip3yError>` (1 to 4224 by 1 to 3136); `Geometry::{width, height, bytes_per_line, size_image}(&self) -> usize` for the last two; `Plane { flags: u32, length: usize, data_offset: usize, bytes_used: usize }`; `Frame::from_plane(geom: Geometry, plane: Plane, mapped: &[u8]) -> Result<Frame<'_>, Ip3yError>`; `Frame::{sample(row, column) -> Option<u16>, unpack_row(row, out: &mut [u16]) -> Result<(), Ip3yError>, padding_chunks() -> u32}`; `Ip3yError::{Geometry, Completion, Extent}`. In `testing.rs`, `SplitMix64::next_u64(&mut self) -> u64`.

- [ ] **Step 1: Write the tests.** A test-only `pack_row(width, samples: &[u16], out: &mut [u8])` writes sample i at bit `(i / 25) * 256 + (i % 25) * 10` of the row's little-endian bytes, because every 32-byte chunk is its own 256-bit word, and zeroes the six padding bits of each chunk.
  - `stage_a_anchored_bytes_decode`: built from raw bytes, not from `pack_row`: a 400000-byte buffer, bytes 0 to 7 `0xff`, bytes 8 to 12 `01 08 00 e0 ff`, byte `8 + 832` equal to 7 and bytes `8 + 817` to `8 + 819` equal to `f0 c0` (`1379-stage-a/fixture/src/ip3y_tests.rs:25-39`); samples 0 to 3 of row 0 decode to `[1, 2, 512, 1023]`, row 1 column 0 to 7 and row 0 column 639 to 15.
  - `sample_25_starts_the_second_chunk`: with `pack_row` and every sample 0 except 24 equal to 1023, 25 equal to 1, 49 equal to 511 and 50 equal to 512, row bytes 28 to 37 are `00 00 ff 03 01 00 00 00 00 00` and bytes 64 to 66 are `00 02 00`. A packer that uses the bit offset `10 * i` over the whole row writes `ff 07` at bytes 30 and 31 and decodes sample 25 as 0, so this test fails for it.
  - `geometry_matches_the_driver_rule`: bytes per line and size for widths 1, 25, 26, 50, 51, 640, 650, 651 and 4224 as `(width + 49) / 50 * 64`, and 832 and 399360 for 640x480.
  - `edge_widths_round_trip`: for each of those widths at height 3, every sample of a random frame decodes to its input through `sample` and through `unpack_row`.
  - `padding_is_counted_per_frame_not_stored`: with every padding byte's top six bits set, `padding_chunks()` equals the chunks per row times the height, and the samples are unchanged.
  - `extent_and_completion_refuse`: the extent variants and the `ERROR` flag of `1379-stage-a/fixture/src/ip3y_tests.rs:48-132`, plus a payload one byte short and one byte long.
  - `property_random_frames_round_trip`: 64 frames from `SplitMix64(0x42324C4142524731)`, each with a random width and height in 1 to 300 and random 10-bit samples.

  ```rust
  assert_eq!((0..4).map(|i| frame.sample(0, i)).collect::<Vec<_>>(),
             vec![Some(1), Some(2), Some(512), Some(1023)]);
  assert_eq!((frame.sample(0, 24), frame.sample(0, 25)), (Some(1023), Some(1)));
  ```

- [ ] **Step 2: Run RED.** Expected: failures for the missing type.

- [ ] **Step 3: Implement.** Start from `1379-stage-a/fixture/src/ip3y.rs:45-71` with a comment naming that origin, and replace its fixed reference layout with `Geometry`. Refuse unless `data_offset <= bytes_used <= length <= mapped.len()` and `bytes_used - data_offset == size_image`.

- [ ] **Step 4: Run GREEN and commit.** Commit `test(research): decode ip3y at any width`.

### Task 6: The supervisor channel

**Files:**
- Create: `src/channel.rs`; modify `src/testing.rs`

**Interfaces:**
- Produces: `ProtocolError::{Io(io::Error), Malformed(String)}`; `SupervisorLine` and `WorkerLine`, one variant per line of [Worker and supervisor lines](#worker-and-supervisor-lines), `SupervisorLine::Operation(String)` keeping the raw text; `parse_supervisor_line(line: &str) -> Result<SupervisorLine, ProtocolError>`; `format_worker_line(line: &WorkerLine) -> Result<String, ProtocolError>`.
- `Channel::from_fds(read: OwnedFd, write: OwnedFd) -> io::Result<Channel>` for fd 4 and fd 5, setting the read end non-blocking; `Channel::send(&mut self, line: &WorkerLine) -> Result<(), ProtocolError>`; `Channel::recv(&mut self, timeout: Duration) -> Result<Option<SupervisorLine>, ProtocolError>`, which returns a line already in its buffer before it polls the read end, then polls in real time for the remaining time and returns `None` at the deadline.
- The test-only `Channel::set_tape(&mut self, tape: Timeline)` makes `send` append `wrk> <line>` and `recv` append `wrk< <line>` for each line it returns.
- In `testing.rs`, `FakeClock`, a clone handle around `Arc<FakeClockInner>` that implements `Clock`: `now()` is its accumulated time; `arm_gate(&self, due: Duration) -> GateId`; `advance_to(&self, target: Duration) -> io::Result<()>`, which for every unreleased gate due at or before `target` marks it reached, notifies, and waits on a condvar until the thread releases it or the watchdog (`WATCHDOG = 30 s`, settable per clock) runs out and it returns `Err(TimedOut)`; it then moves the clock to `target`; and `release(&self, id: GateId)`.
- `ScriptedSupervisor::start(script: Vec<ScriptStep>, clock: FakeClock) -> io::Result<(ScriptedSupervisor, Channel)>` with `ScriptStep::{Expect(prefix), Reply(line), GatedReply { prefix, reply, after }, GatedClose { prefix, after }, Stall { prefix }}`. A `GatedReply` may carry a `clear` or a `deny` line; a `GatedClose` closes the supervisor's end instead of writing; `Stall` reads the worker's line with that prefix, writes nothing and goes on to the next step, and is the step to use when the worker may stop before a gate would be reached.
- The returned `Channel` carries a second test hook. When `send` is called with a line that matches the prefix of a gated step, it arms on the worker thread a gate at `now + after` and records the gate's id with that step. That step is the first in script order that is still unarmed and whose prefix matches, tracked by the hook under the clock's mutex; the supervisor thread's own cursor plays no part.
- For a gated step the thread waits for the worker's line, then waits until that step's gate id is recorded and the gate is reached, then writes its reply with one `write` or closes its end, then releases the gate. The worker therefore cannot pass the gate before the reply is in the pipe or the end of file is visible, and the thread never acts before the worker has reached the gate.
- `ScriptedSupervisor::finish(self, channel: Channel)` drops the channel so the thread sees end of file, sets a stop flag that its line read and its gate wait observe, and joins. Its `Drop` does the same when the test did not call `finish`.

- [ ] **Step 1: Write the tests**, each over a real `pipe2(O_CLOEXEC)` pair. `every_line_round_trips`: each variant of both enums. `oversize_or_non_printable_line_is_a_protocol_error`: 513 bytes, a tab, a non-ASCII byte. `recv_times_out`: no writer, 20 ms, yields `None`. `end_of_file_is_an_error_not_a_timeout`. `worker_tape_is_written_on_the_worker_thread`: after `send` and one `recv` of the reply, the tape reads `["wrk> arm-request 2", "wrk< clear 2 0000000000000007"]` whatever the script thread has recorded. `gated_reply_is_written_only_after_the_worker_reaches_the_gate`: `GatedReply { after: 100 ms }`; a loop of `advance_to` calls in steps of 10 ms reads `wrk< clear 2 ..` only once the clock has passed 100 ms. `unreleased_gate_fails_the_clock_within_the_watchdog`: a gate nobody releases makes `advance_to` return `Err(TimedOut)` within a 50 ms watchdog. `second_answer_in_one_write_is_received_in_order`: a `Reply` of two lines written with one `write` comes back as two lines in order. `finish_stops_a_blocked_script_thread`: `finish` returns within a second when the worker never sent the expected line.

- [ ] **Step 2: Run RED.** Expected: failures for the missing type.

- [ ] **Step 3: Implement.** Read with `poll(2)` on the read end, then `read` into a line buffer; a line longer than 512 bytes or a non-printable byte is `Malformed`; `WouldBlock` at the deadline yields `None`; `read` returning 0 is `Io(UnexpectedEof)`.

- [ ] **Step 4: Run GREEN and commit.** Commit `test(research): speak the supervisor line protocol`.

### Task 7: The device trait, the fake driver and the topology reader

**Files:**
- Create: `src/dev/mod.rs`, `src/dev/fake.rs`, `src/dev/sys.rs`, `src/topology.rs`

**Interfaces:**
- Produces, in `dev/mod.rs`:
  - `pub trait NodeIo`, every method `&self` so the trait is usable as `dyn NodeIo`. A method a node kind does not serve returns `Err(ENOTTY)` by default. `Mapping` is an opaque owned handle with `length() -> usize`; its `Drop` does nothing, and the route calls `munmap` explicitly.
    - Media node: `topology(&self, top: &mut MediaV2Topology, bufs: Option<TopologyBufs<'_>>) -> io::Result<()>` for exactly one `MEDIA_IOC_G_TOPOLOGY` call (`None` leaves the four pointers zero); `device_info(&self, info: &mut MediaDeviceInfo) -> io::Result<()>`; `setup_link(&self, link: &mut MediaLinkDesc) -> io::Result<()>`.
    - Subdevice node: `subdev_g_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()>`; `subdev_s_fmt(&self, which: u32, pad: u32, fmt: &mut V4l2MbusFramefmt) -> io::Result<()>`; `queryctrl(&self, q: &mut V4l2Queryctrl) -> io::Result<()>`; `g_ctrl(&self, id: u32) -> io::Result<i32>`; `s_ctrl(&self, id: u32, value: i32) -> io::Result<()>`.
    - Video node: `querycap(&self, cap: &mut V4l2Capability) -> io::Result<()>`; `g_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()>`; `s_fmt(&self, f: &mut V4l2PixFormatMplane) -> io::Result<()>`; `reqbufs(&self, count: u32) -> io::Result<u32>`; `querybuf(&self, index: u32) -> io::Result<PlaneQuery { length: usize, mem_offset: u64 }>`.
    - Video node, continued: `mmap(&self, offset: u64, length: usize) -> io::Result<Mapping>`; `with_mapping(&self, m: &Mapping, f: &mut dyn FnMut(&[u8])) -> io::Result<()>`; `munmap(&self, m: Mapping) -> io::Result<()>`; `qbuf(&self, index: u32) -> io::Result<()>`; `poll(&self, timeout: Duration) -> io::Result<bool>`; `dqbuf(&self) -> io::Result<Dequeued { index, sequence, timestamp, flags, plane_count, bytes_used, data_offset }>`; `streamon(&self) -> io::Result<()>`; `streamoff(&self) -> io::Result<()>`.
  - `pub trait NodeFactory { open_media(&self, bind: &BindMedia) -> io::Result<Box<dyn NodeIo>>; open_node(&self, bind: &BindNode) -> io::Result<Box<dyn NodeIo>>; }` and `pub trait Clock { now(&self) -> Duration }` on `CLOCK_MONOTONIC`, with `SysClock`. `pub struct Parked { nodes: Vec<Box<dyn NodeIo>> }`, which owns open nodes so that their descriptors stay open; its `Drop` closes them and issues no ioctl.
- In `dev/sys.rs`, `SysNode::open(path: &CStr, expected: Devnum { major: u32, minor: u32 }, inode: u64) -> io::Result<SysNode>` with `O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`, comparing `st_rdev` and `st_ino` before returning, and `SysFactory`.
- In `dev/fake.rs`, `Call::{Topology, DeviceInfo, SetupLink, Querycap, SubdevGFmt, SubdevSFmt, Queryctrl, GCtrl, SCtrl, GFmt, SFmt, Reqbufs, Querybuf, Mmap, WithMapping, Munmap, Qbuf, Poll, Dqbuf, Streamon, Streamoff}` and `Sim::lab(timeline: Timeline, clock: FakeClock) -> Sim`, which builds the graph of `front.contract` and implements `NodeFactory`. `Sim` is a clone handle around `Arc<SimInner>`.
  - Knobs: `Sim::fail_nth(&self, call: Call, n: u32, mode: FailMode::{Before, After}, errno: i32)` for the nth call of that kind, counting from 1; `Sim::substitute_format(&self, fourcc: u32)`; `Sim::drift_format_before_streamon(&self)`; `Sim::frames(&self, Vec<FrameScript { sequence: Option<u32>, timestamp: Option<u64>, flags: u32, plane_count: u32, bytes_used: Option<usize>, data_offset: usize }>)`.
  - Knobs, continued: `Sim::mutate_link(&self, source: &str, source_pad: u32, flags: u32)`; `Sim::preset_strobe(&self, value: i32)`; `Sim::strobe_readback(&self, values: Vec<i32>)`, which the next strobe `g_ctrl` calls return in order before the cached value; `Sim::watch_journal(&self, dir: PathBuf)`.
  - Observers: `Sim::strobe() -> (cached: i32, hardware: i32)`, `Sim::streaming() -> bool`, `Sim::armed_outside_stream() -> bool`, set whenever the hardware strobe is 1 while the sensor does not stream.
  - Time: the fake completes one scripted or normal frame each 33 ms of fake time while streaming and a buffer is queued. `poll` moves fake time only through `advance_to`, to the next frame when it falls inside the timeout and otherwise forward by the timeout, and it propagates the error of `advance_to`.
- In `topology.rs`, `Topology { version, info, entities, interfaces, pads, links }`; `read_topology(node: &dyn NodeIo) -> io::Result<Topology>`, which calls `device_info` once, then up to four pairs of `topology` calls; `ENOSPC`, a changed version or changed counts start the next pair, any other error returns at once, four failed pairs return `Other(EAGAIN)` (the union of `lab_contract.cpp:357-383` and `crates/irlume-camera/src/media_graph.rs:235-300`); `devnode(&Topology, entity: u32) -> Option<(major, minor, intf_type)>`; `graph_records(&Topology) -> Result<Vec<String>, GraphError>`, a port of `graph_records` and `label` (`lab_contract.cpp:342-354`, `385-449`); `check_binding(&Reservation, &Front, &IrRoute) -> Result<(), BindingError>`, the rules of `check_front` (`lab_contract.cpp:591-625`) applied to `front` and to `ir`.

- [ ] **Step 1: Write the tests.** Every test in this task, in Task 8, in Task 9 and in Task 11 ends with `assert!(!sim.armed_outside_stream())`, and every test that does not end in `Hold` also with `assert_eq!(sim.strobe(), (0, 0))`.
  - `fake_reproduces_the_pinned_driver_behaviours`, one assertion per fact, each citing its source in a comment:
    - an unknown FourCC becomes the first table format, and `S_FMT` succeeds while streaming ([ipu3-cio2.c L1095-L1124](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L1095-L1124));
    - `REQBUFS(4)` grants 4, `REQBUFS(0)` clears ownership, and `REQBUFS` fails with `EBUSY` while streaming ([videobuf2-core.c](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/common/videobuf2/videobuf2-core.c), `vb2_core_reqbufs`);
    - a control write while idle changes only the cache ([ov7251 backport L1070-L1073](https://github.com/antoine79/surface-ir-camera/blob/0126416f472674c47f652f4062ca4e69db4e70a8/kernel/backport/ov7251.c#L1070-L1073));
    - `STREAMON` applies the cached strobe to hardware before streaming, and `STREAMOFF` leaves it there ([L1371-L1428](https://github.com/antoine79/surface-ir-camera/blob/0126416f472674c47f652f4062ca4e69db4e70a8/kernel/backport/ov7251.c#L1371-L1428));
    - `VIDIOC_QUERYCTRL` reports `V4L2_CID_FLASH_STROBE_OE` boolean with range 0 to 1, step 1 and default 0, because `v4l2_ctrl_fill` assigns that type and range to this id ([v4l2-ctrls-defs.c L1289-L1322](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/v4l2-core/v4l2-ctrls-defs.c#L1289-L1322));
    - `bytesused` always equals `sizeimage`, and two buffers of one interrupt share a timestamp ([ipu3-cio2.c L553-L600](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/pci/intel/ipu3/ipu3-cio2.c#L553-L600));
    - `SETUP_LINK` refuses `IMMUTABLE`, refuses a busy pad, and ignores an unchanged request ([mc-entity.c L1311-L1354](https://github.com/gregkh/linux/blob/988117cc1bb17338c586a4e21ade88b5397eac33/drivers/media/mc/mc-entity.c#L1311-L1354)).
  - `misuse_leaves_the_strobe_armed_after_streamoff`: arm before `STREAMON`, stop without disarming; the hardware strobe reads 1 while the sensor idles and `armed_outside_stream()` is true. This is the fact the design's arming rule exists for, and the one test exempt from the closing assertion.
  - `topology_retries_on_enospc_or_a_changed_version_and_gives_up_after_four`.
  - `graph_records_match_the_contract_records`: the rendering of the lab graph and the `media`, `entity`, `node` and `link` lines of `valid-lab.txt` are equal as sets.
  - `binding_check_refuses_a_wrong_ir_route`: a sensor without the `CAM_SENSOR` function, a csi2 without a source pad, a second link into `csi2:0`.
  - `sys_node_binds_devnum_and_inode_on_a_non_camera_device`: `SysNode::open("/dev/null", Devnum { major: 1, minor: 3 }, inode)` with the inode `stat` reports succeeds; a wrong devnum or inode returns `Err(InvalidInput)`; `querycap` on it returns `Err(ENOTTY)`.

- [ ] **Step 2: Run RED.** Expected: compile errors for the missing trait.

- [ ] **Step 3: Implement.** `SysNode` wraps an `OwnedFd`; every method builds the `#[repr(C)]` argument zeroed, calls `libc::ioctl` once and maps `-1` to `io::Error::last_os_error()`. The fake's sensor, receiver and video nodes share one `Sim`, so `STREAMON` on the video node turns the sensor's streaming flag on, and every fake node appends `dev close <node>` when dropped.

- [ ] **Step 4: Run GREEN and commit.** Commit `test(research): put device access behind one trait and a pinned-behaviour fake`.

### Task 8: IR phase, part 1: bind and configure

**Files:**
- Create: `src/ir/mod.rs`, `src/ir/bind.rs`

**Interfaces:**
- Consumes: `NodeIo`, `NodeFactory`, `Topology`, `Journal`, `BindNode`, `Reservation`.
- Produces: `IrSpec { sensor: BindNode, csi2: BindNode, video: BindNode, code: u32, geometry: Geometry, ordinal: u8, exposure: i32, gain: i32 }`; `PhaseIo<'a> { media: &'a dyn NodeIo, journal: &'a Journal, nonce: &'a str, digest: [u8; 32], clock: &'a dyn Clock }`; `IrStep::{Topology, Bind, ControlPreflight, UndoRecord, EnableLink, SensorFormat, ReceiverFormat, VideoFormat, Buffers, Queue, Start, Clearance, ArmRecord, Arm, Capture, Readback, Disarm, PortsIdle, Stop, Unmap, Release, RestoreLink, Close, ClearUndo}`; `FaultOutcome::{Refused, Held}`; `IrFault { step: IrStep, errno: Option<i32>, outcome: FaultOutcome, parked: Option<Parked> }`, filled with the nodes `bind` had opened on every `Held`; `IrPhase::bind(spec: &IrSpec, io: &mut PhaseIo, factory: &dyn NodeFactory) -> Result<IrPhase, IrFault>`. `IrPhase` owns the sensor, receiver and video nodes and the ids of its link, and notes in `link_restored: bool` when a refusal before any stream already restored it, so that `finish` then has nothing left to do. Its `Drop` issues no ioctl, but closing a video descriptor makes the kernel stop the stream, which is the `STREAMOFF` the busy-port hold refuses to issue. So a hold never drops nodes. Inside `bind`, and in `finish`, which consume or never return the phase, they go into `IrFault::parked`. After a `Held` from `burst`, which returns `parked: None` because the phase still owns them, the caller calls `IrPhase::park(self) -> Parked`, which moves them out.

- [ ] **Step 1: Write the tests**, each against `Sim::lab(timeline.clone(), clock.clone())` with one injected fault. The expected timeline of the first test, with the fake logging `topology` once per ioctl:

  ```text
  dev device-info, dev topology, dev topology, dev querycap,
  dev queryctrl 0x9c090e, dev g-ctrl 0x9c090e, dev queryctrl 0x980911,
  dev queryctrl 0x9e0903 (refused by the lab sensor), dev queryctrl 0x980913,
  dev subdev-g-fmt ov7251_4-0060 0, dev subdev-g-fmt ipu3-csi2_1 0, dev g-fmt,
  jrn write undo.2, jrn sync undo.2, jrn dirsync,
  dev setup-link 0x1, dev topology, dev topology,
  dev subdev-s-fmt ov7251_4-0060 0, dev subdev-s-fmt ipu3-csi2_1 0, dev subdev-g-fmt ipu3-csi2_1 1,
  dev s-ctrl 0x980911 32, dev s-ctrl 0x980913 16,
  dev g-fmt, dev s-fmt, dev g-fmt
  ```

  - `bind_follows_the_design_order`: that timeline, and `undo.2` names the prior link flags `0x0`.
  - `gain_control_is_found_at_runtime`: a sensor offering only `V4L2_CID_ANALOGUE_GAIN` and one offering only `V4L2_CID_GAIN` both bind; one offering neither is `Refused` at `ControlPreflight` with no device write.
  - `strobe_control_shape_is_checked`: type not boolean, maximum above 1, default 1, each `Refused` at `ControlPreflight`.
  - `strobe_current_value_one_holds`: `Held` at `ControlPreflight`, because the optical state is unresolved; nothing was written and the pair is still (1, 1).
  - Faults with no effect, all `Refused` with no `setup-link`, `s-ctrl` or `s-fmt` in the timeline: `topology_mismatch_refuses`, `wrong_devnum_or_inode_refuses`, `strobe_control_missing_refuses`, `sensor_link_immutable_refuses`, `receiver_link_not_enabled_and_immutable_refuses`.
  - `undo_record_write_failure_holds_before_any_effect`: `Held`, no device write.
  - `enable_link_failure_restores_nothing_when_the_link_is_unchanged`: `EINVAL` from `SETUP_LINK` in `FailMode::Before`; the re-read shows `0x0`; `undo.2` is removed; `Refused`.
  - `enable_link_failure_with_a_changed_link_holds`: `FailMode::After`; `Held`; no line after the re-read.
  - `substituted_format_refuses_before_streamon`: `S_FMT` answers with a different FourCC; `Refused` at `VideoFormat`.
  - `format_failure_restores_the_link`: a fault at each of `SensorFormat`, `ReceiverFormat` and `VideoFormat` ends with `setup-link 0x0`, a readback of `0x0`, `jrn remove undo.2` and `Refused`.
  - `failed_cleanup_write_holds`: the restoring `SETUP_LINK` failing in each format row; `Held` with no line after it.
  Every `Held` in this task returns its nodes in `IrFault::parked`, and each such test asserts no `dev close` line while it is held.

- [ ] **Step 2: Run RED.** Expected: failures for the missing type.

- [ ] **Step 3: Implement.** The order is the nine steps of design section 4. `ControlPreflight` covers design step 2 and queries the strobe, exposure and gain controls before any write. The gain control is the first of `V4L2_CID_ANALOGUE_GAIN` and `V4L2_CID_GAIN` that exists. The sensor format is set first, then the receiver's sink format, then the receiver's source pad is read back; exposure and gain are written only after the sensor's ACTIVE format. The IR geometry is 640x480. The topology read must report the version the CIO2 `bind-media` record reserved, which `IrSpec` carries as `topology_version`, else `Refused` at `Topology` before any node opens; every later read of the link (the enable's readback, the restore's read before its write, `finish`'s read) must report it too, else `Held` (see "Corrections after the pull request's review"). Each outcome is the matching row of the [IR fault policy](#ir-fault-policy).

- [ ] **Step 4: Run GREEN and commit.** Commit `test(research): bind and configure the IR route`.

### Task 9: IR phase, part 2: stream, arm, capture, stop and finish

**Files:**
- Create: `src/ir/burst.rs`, `src/ir/finish.rs`

**Interfaces:**
- Produces: `IrFrame { sequence: u32, timestamp: u64, digest: [u8; 32] }`; `Burst { frames: Vec<IrFrame>, pre_arm: u32, partial: u32, gaps: u32, padding_chunks: u32 }`; `IrPhase::burst(&mut self, io: &mut PhaseIo, channel: &mut Channel, armed: bool, plan: &BurstPlan) -> Result<Burst, IrFault>` with `BurstPlan { frames: u32, first_frame: Duration, per_frame: Duration, clearance: Duration, ports: Duration }`; `IrPhase::finish(self, io: &mut PhaseIo, confirmed: bool) -> Result<(), IrFault>`; `IrPhase::park(self) -> Parked`, which moves the nodes out so that nothing closes.

- [ ] **Step 1: Write the tests.** Assertions are on the timeline with `dev poll` and `dev qbuf` lines removed. Every answer to `arm-request`, a `clear`, a `deny` or a close, comes from a gated step, and the expected number of pre-arm frames is stated with the test. Each hold test also asserts the strobe pair and the streaming state it leaves. A test that exercises the timeout of a real-time wait sets `ports-ms`, `phase-confirm-ms` or `control-ms` to 100. Every script for a test that expects a completed drain ends with `Expect("ports-query")` and `Reply("ports-idle")`; a test that expects the drain not to complete omits them with `ports-ms` at 100. A gated step is used only where the worker is certain to reach its gate; elsewhere the script uses `Stall`.
  - `stream_order_for_an_unarmed_burst`: four `mmap`, four `qbuf`, then `dev streamon`; `ir-frames` validated `dqbuf` lines; `dev g-fmt`; `wrk> ports-query`; `wrk< ports-idle`; `dev streamoff`; four `dev munmap`; `dev reqbufs 0`; `dev g-ctrl 0x9c090e`; and no `s-ctrl 0x9c090e` anywhere in the timeline.
  - `armed_burst_arms_only_after_clearance_and_a_synced_record`: `GatedReply { after: 0 }`, so no pre-arm frame; `dev streamon`, `wrk> arm-request 2`, `wrk< clear 2 0000000000000007`, `jrn write arm.2`, `jrn sync arm.2`, `jrn dirsync`, `wrk> arm-recorded 2 <digest>`, `dev s-ctrl 0x9c090e 1 arm-record-present=true`, `dev g-ctrl 0x9c090e`, one partial and eight counted `dqbuf`, `dev s-ctrl 0x9c090e 0`, `dev g-ctrl 0x9c090e`, `dev g-fmt`, the ports pair, `dev streamoff`, `dev munmap`, `dev reqbufs 0`, `dev g-ctrl 0x9c090e`.
  - `pre_arm_frames_are_validated_requeued_and_not_counted`: `GatedReply { after: 100 ms }`; the frames due at 33, 66 and 99 ms give three `dqbuf` and three `qbuf` lines before `wrk< clear 2 ..`, and the result holds `pre_arm` 3 and eight counted frames.
  - `clearance_denied_or_late_refuses_without_arming`: one script with a gated `deny 2`, one with `Stall { prefix: "arm-request 2" }` and a `clearance-ms` of 100; both then answer `ports-query` with `ports-idle`; no strobe write; `Refused`; the pair is (0, 0) and the sensor no longer streams.
  - `supervisor_loss_before_arm_never_arms`: a `send` of `arm-request` that fails, and a `GatedClose { after: 100 ms }` while the worker waits; `Held` with no `s-ctrl 0x9c090e 1`, the pair (0, 0) and the sensor still streaming, because no `ports-idle` can arrive; three pre-arm frames in the close case.
  - `foreign_or_second_clear_holds_without_arming`: a gated `clear 1` answer to `arm-request 3`; two answers in one `write` from a gated step; a `send` of `arm-recorded` that fails; each `Held` with no `s-ctrl 0x9c090e 1` and the pair (0, 0), each script answering `ports-query` with `ports-idle` so that the drain completes. The first is a unit test only: through `run_operation` an unread `clear 1` cannot exist.
  - `reused_clearance_token_holds_without_arming`: the token of `arm.1` in `clear 3`; `Held` at `Clearance`, with the drain completed.
  - `format_drift_before_streamon_refuses`: the `G_FMT` just before `STREAMON` differs; `Refused` with no `streamon`.
  - One test per remaining policy row: `buffers_failure_releases_and_restores` (and `finish` is then a no-op), `queue_failure_drains_and_awaits_evidence`, `start_failure_drains_and_awaits_evidence_before_restoring` (both fail modes; a `ports-busy` answer leaves the queue untouched and gives `Held`), `arm_record_write_failure_holds_after_the_drain`, `arm_write_failure_disarms` (both modes, a failing write and a readback of 0 through `strobe_readback`), `ports_busy_holds`, `ports_timeout_holds`, `format_readback_failure_refuses`, `stop_or_release_failure_holds` (each case states the pair it leaves), `strobe_nonzero_after_stop_holds`, `failed_disarm_makes_no_further_writes` (the pair (1, 1), still streaming), `unconfirmed_phase_keeps_the_link_and_the_undo_record`, `confirmed_phase_restores_the_link_and_clears_the_undo_record`, `finish_with_a_foreign_link_state_holds`.
  - `capture_rejects_each_invalid_buffer`: one case per condition of the `Capture` row, including an error return from `poll`, from `DQBUF`, from `QBUF` and from `with_mapping`; a shared timestamp on consecutive buffers is accepted; a sequence gap is counted in `gaps` and not refused.
  - `capture_fault_while_armed_disarms_before_stopping`: the same table run with `armed` true; every case shows `s-ctrl 0x9c090e 1`, `g-ctrl 0x9c090e`, then `s-ctrl 0x9c090e 0`, `g-ctrl 0x9c090e`, before `streamoff`, or no further write at all when the disarm itself is the fault.
  - `capture_fault_before_any_arm_write_makes_no_strobe_write`: an invalid buffer at 66 ms during the clearance wait of an armed burst, with `Stall { prefix: "arm-request 2" }`, because the worker stops polling at 66 ms and would never reach a gate; the script then answers `ports-query` with `ports-idle`; no `s-ctrl 0x9c090e` anywhere in the timeline; `Refused` with the pair (0, 0) and the sensor no longer streaming.
  - `a_hold_never_closes_a_node`: every `Held` leaves its nodes open: `bind` and `finish` return them in `parked`, and after `burst` the caller parks the phase; every hold test shows no `dev close` line while they are held.

- [ ] **Step 2: Run RED.** Expected: failures for the missing methods.

- [ ] **Step 3: Implement.** Queue all four buffers before `STREAMON`.
  - Clocks: only the clearance, first-frame and per-frame deadlines run on `io.clock`, with the channel read non-blocking inside the capture loops. Every other line wait is `Channel::recv` in real time.
  - Deadlines: `ir-first-frame-ms` runs from `STREAMON`, also while an armed burst waits for clearance, so a stream that delivers nothing is never armed. The per-frame deadline restarts at the strobe write of 1, or at `STREAMON` for an unarmed burst.
  - The clearance wait: an armed burst sends `arm-request` right after `STREAMON`, then loops: `recv` with a zero timeout, then `poll` for at most `CLEAR_POLL_SLICE = 10 ms`, the rest of the clearance time or the rest of the first-frame time; a frame that arrives is validated, counted as `pre_arm` and requeued, so the queue never runs dry; after `clear`, one more zero-timeout `recv` must find nothing. The loop ends there, so no frame is dequeued between reading `clear` and the strobe write.
  - The burst: after the strobe write of 1 and its readback, the first dequeued frame may have been exposed before the write: it is validated, counted as `partial` and left out of `ir-frames`; the next `ir-frames` frames are the burst, each requeued unless it is the last. Frames are ordered by sequence, never by timestamp.
  - The stop, in this order: when this burst issued the strobe write of 1, disarm while still streaming and read back 0; `G_FMT`; `ports-query`; `STREAMOFF`; `munmap`; `REQBUFS(0)`; strobe readback 0.
  - Each outcome is the matching row of the policy table.

- [ ] **Step 4: Run GREEN and commit.** Commit `test(research): stream, arm and stop the IR route on a fake driver`.

### Task 10: The RGB helper launcher

**Files:**
- Create: `src/helper/mod.rs`, `src/helper/protocol.rs`, `src/helper/memfd.rs`, `src/helper/spawn.rs`

**Interfaces:**
- Produces: in `protocol.rs`, `Message { kind: u8, code: u8, arg: u64 }`, `encode(&Message) -> [u8; 32]` and `decode(&[u8; 32]) -> Result<Message, ProtocolError>`. In `memfd.rs`, `Frame { sequence: u32, timestamp: u64, digest: [u8; 32] }`, `HelperContract { id: u64, mode: RgbMode, frames: u32, deadline: Duration }` with `bytes_per_frame(&self) -> usize` and `total_bytes(&self) -> usize`, and `OutputMemfd::create(contract: &HelperContract) -> io::Result<OutputMemfd>` with `OutputMemfd::{seals(&self) -> i32, size(&self) -> usize, parse(self, contract) -> io::Result<Vec<Frame>>}`. In `spawn.rs`, `HelperSpec { program: PathBuf, prefix_args: Vec<OsString>, uid: u32, helper_home: PathBuf, expected_parent: pid_t }`, `check_helper(spec: &HelperSpec) -> io::Result<()>`, `parent_is(expected: pid_t) -> bool`, `HelperOutcome::{Exited { code: u8, output: OutputMemfd, stderr: Vec<u8>, messages: Vec<Message> }, Signalled { stderr, messages }, Killed { output, stderr, messages }, Unreaped}`, and `run_helper(spec: &HelperSpec, contract: &HelperContract, stderr_cap: usize) -> io::Result<HelperOutcome>`.

- [ ] **Step 1: Write the fake helper.** `helper::tests::fake_helper` is a `#[test]` that is never vacuous: run without `--fake` among its arguments, as the full test run does, it asserts `parent_is(getppid())` and returns; launched through `--exact helper::tests::fake_helper --nocapture -- --fake <scenario> --expect-ppid <pid>` followed by the four contract arguments, it acts as the helper. It checks that its environment is exactly the three entries, that `fcntl(F_GETFD)` fails with `EBADF` for every descriptor from 5 up to 64, that fd 3 is a `SOCK_SEQPACKET` socket, that fd 4 is a regular file with the two size seals, that `RLIMIT_CORE` is 0, and that `getppid()` equals `--expect-ppid`; it runs the scenario, touches `<HOME>/ran` as the marker that it ran, and exits. Tests pass the scenario and the pid in `HelperSpec::prefix_args`; the contract id is always the value under [Helper spawn](#helper-spawn).

- [ ] **Step 2: Write the tests.**
  - `happy_helper_yields_frames_and_its_claims`: scenario `complete`: eight frames of zeros with correct digests, a `frames` message, exit 0; the outcome is `Exited { code: 0, .. }` with eight frames and one message.
  - `deadline_kill_is_reported`: scenario `hang` with a 200 ms deadline; `Killed`, and the child is gone.
  - `abnormal_exit_is_not_success`: scenarios exiting 7 and dying by `SIGSEGV`; `Exited { code: 7, .. }` and `Signalled`.
  - `memfd_is_sealed_before_the_spawn`: in the helper, `F_GET_SEALS` equals `F_SEAL_GROW | F_SEAL_SHRINK` and `ftruncate` to a larger size fails.
  - `malformed_output_refuses`: wrong magic, version 2, a header length other than 64, another contract id, other dimensions, a frame count above the budget, a nonzero reserved byte, a wrong digest, a frame count of 0.
  - `helper_path_owner_and_mode_are_checked`: a wrong owner, a symlink, a directory with mode `0775`.
  - `wrong_expected_parent_exits_127_before_exec`: `expected_parent` naming a pid that is not the worker; the child exits 127, `<HOME>/ran` is absent and the outcome is `Exited { code: 127, .. }`.
  - `parent_check_function_reports_a_gone_parent`: `parent_is(getppid())` is true and `parent_is(getppid() + 1)` is false.
  - `ignored_sigchld_refuses_to_spawn`: with `SIGCHLD` set to `SIG_IGN`, `run_helper` returns `Err(InvalidInput)` and `<HOME>/ran` is absent.
  - `control_messages_round_trip_and_refuse_garbage`.

- [ ] **Step 3: Run RED.** Expected: failures for the missing type.

- [ ] **Step 4: Implement** exactly as [Helper spawn](#helper-spawn) and [Output memfd](#output-memfd) define. The `pre_exec` closure calls only `libc` functions that are async-signal-safe and returns an error instead of panicking. `run_helper` polls the pidfd, the control socket and the stderr pipe together, keeping at most `stderr_cap` bytes of stderr. At the deadline it sends `SIGKILL` with `libc::syscall(libc::SYS_pidfd_send_signal, pidfd, SIGKILL, null, 0)`, waits `KILL_WAIT_MS = 5000` for the exit and otherwise returns `Unreaped`.

- [ ] **Step 5: Run GREEN and commit.** Commit `test(research): launch the RGB helper behind a sealed memfd and a pidfd`.

### Task 11: The operation

**Files:**
- Create: `src/receipts.rs`; modify: `src/operation.rs`

**Interfaces:**
- Consumes: everything before.
- Produces: `pub trait HelperRunner { run(&mut self, spec: &HelperSpec, contract: &HelperContract) -> io::Result<HelperOutcome>; }`, implemented by `SysHelperRunner`, which calls `check_helper` and then `run_helper`, and by a scripted fake in tests. `OperationEnv { operation: Operation, factory: Box<dyn NodeFactory> }`; `OperationIo { journal: Journal, clock: Box<dyn Clock>, helper: Box<dyn HelperRunner> }`; `Exit::{Complete, Refused(String), Hold { reason: String, parked: Parked }}`; `run_operation(env: &OperationEnv, io: &mut OperationIo, channel: &mut Channel) -> Exit`. In `receipts.rs`, `Receipt` with the fields of [Receipts](#receipts) and `write_receipt(dir: &Path, ordinal: u8, receipt: &Receipt) -> io::Result<()>`.

- [ ] **Step 1: Write the tests**, each asserting the timeline of `wrk>`, `wrk<`, `jrn` and `dev` lines. Tests build their reservation text with `testing::reservation(&[state lines])`: `valid-b03.txt` plus `ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a`, the three extra grants and `bind-node` records, and the given `state` lines. The scripted helper changes no link, so most tests pass none. `both_orders_one_reservation`: for each route `wrk> ready`, `wrk< <operation>`, `wrk> operation-accepted`, `wrk< go`, `jrn write attempt` through `dirsync`, `wrk> attempt-recorded`, then per phase `wrk> phase-begin`, `wrk> phase-end`, `wrk< phase-confirmed`, then `wrk> graph-restored`, `wrk> release-request`, `wrk< released`, `wrk> complete`; and one `dev setup-link 0x1` and one `dev setup-link 0x0` per IR phase.
  - `no_owner_means_no_intent_or_phase`: a malformed operation line, no `go` within `control-ms`, a reservation whose nonce differs from the operation line, or a `bind-node` whose path `stat` reports another devnum or inode (the fake's bind records name a temporary regular file and the inode `stat` reports for it): `Refused` with no `jrn` line and no `dev` line, because no handle was opened.
  - `unconfirmed_intent_refuses_before_effect`: a failing journal gives `Hold` and no `dev` line.
  - `handle_reads_follow_the_attempt_record`: the first `dev` line comes after `jrn dirsync`.
  - `graph_mismatch_after_the_attempt_record_holds`: a live graph that differs from the reservation's records gives `Hold` with `wrk> hold graph-mismatch` and no write line.
  - `prior_phase_confirmation_cannot_clear_a_later_phase`: `phase-confirmed 1` in answer to `phase-end 3` gives `Hold`.
  - `entry_owner_loss_blocks_the_next_phase`: the supervisor's `hold` after phase 1 leaves phases 2 and 3 unstarted and `undo.1` in place.
  - `graph_mismatch_after_a_phase_holds`: on `rgb-ir-rgb`, with `Sim::mutate_link` enabling the front link during the RGB phase of ordinal 3 and no `state` record for it, `Hold`, and no `dev setup-link` follows the `wrk< phase-confirmed` of that phase, because the comparison runs before `finish`.
  - `helper_exit_3_refuses_only_with_evidence_and_ends_the_schedule`: a helper exiting 3 with `phase-confirmed` ends `Refused` with `wrk> graph-restored` and `wrk< released`, and no later `phase-begin`; without the confirmation, `Hold`.
  - `helper_death_or_kill_holds`: each of `Signalled`, `Killed`, `Unreaped` and `Exited { code: 7 }` gives `Hold` with `wrk> hold helper-<kind>` and no `phase-end`.
  - `malformed_helper_output_holds`: `Exited { code: 0 }` with a wrong digest gives `Hold` with `wrk> hold helper-malformed-output` and no `phase-end`.
  - `lost_final_observation_is_not_complete`: no `released` after `release-request` gives `Hold`, and `attempt.unresolved` is still there.
  - `resolve_failure_after_release_holds`: `resolve` failing after `released` gives `Hold` with `wrk> hold resolve-failed`, and `attempt.unresolved` is still there.
  - `clearance_token_reuse_holds_without_arming`, `follow_up_start_refuses_on_an_unresolved_attempt`.
  - `a_hold_parks_every_open_node`: in every hold test with a live stream, `parked` is not empty, whether it comes from an `IrFault` or from parking the phase after `burst`, and the timeline has no `dev close` line while it is held.
  - `final_restore_returns_every_link_to_its_record`: on `rgb-ir-rgb`, with `state 3 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1` and `Sim::mutate_link` enabling that link during ordinal 3, the last phase, so that no later ordinal compares it with its `link` record; one `dev setup-link` precedes `wrk> graph-restored`, and a failing one gives `Hold`.
  - `receipts_carry_digests_not_pixels`: a frame holding a unique 16-byte marker; no receipt file contains it, and every receipt line matches `^[a-z0-9 .:_=-]+$`.

- [ ] **Step 2: Run RED.** Expected: failures for the missing function.

- [ ] **Step 3: Implement.** The order is design section 2, read with lab boundary section 1:
  1. `ready`. The operation line within `control-ms`; parse it; `operation-accepted` or `operation-refused`. `go` within `control-ms`. Any failure here is `Refused`: nothing is open or written.
  2. Read the reservation file; its nonce must equal the operation's; `check_binding`; `stat` of every bound path without opening it; `Journal::open`. An unresolved record gives `Hold`; anything else that fails gives `Refused`. Nothing is written and no handle is opened.
  3. The attempt record and `attempt-recorded`.
  4. Open the media nodes and read both graphs: a graph that differs from the reservation's records is `Hold`.
  5. Each phase. RGB follows [Helper outcomes](#helper-outcomes-in-the-operation). IR runs `bind`, `burst`, and sends `phase-end`; after a `Held` from `burst` the operation parks the phase.
  6. After every phase, complete or refused: `phase-confirmed` within `phase-confirm-ms`; re-read both graphs and compare with the `state` records of that ordinal (a link without one against its `link` record, formats only where `fmt` states exist), except that the IR link of the phase just run is expected enabled here; for IR, `IrPhase::finish`, whose read of the link must report the reserved topology version before it writes the link by id; re-read both graphs and compare them again with the records of that ordinal, the IR link now at its `link` record (see "Corrections after the pull request's review"). A refused phase ends the schedule: no later `phase-begin`.
  7. At the end, for every link in either graph whose flags differ from its `link` record, `SETUP_LINK` with the recorded flags, each write following a fresh read of its media node at the reserved topology version, the link, its pads and their ids taken from that read, another version holding `graph-mismatch` with nothing written (see "Corrections after the pull request's review"); an immutable link or an error is `Hold`; re-read both graphs and require equality with the `link` records; `graph-restored`.
  8. `release-request`; `released` within `control-ms`; `resolve`, a failure being `Hold` with `resolve-failed`; `complete`, or `refused <reason>`.

  A `Hold` sends `hold <reason>`, moves every open node into `parked`, those of an `IrFault` included and parking the phase after a `Held` from `burst`, and returns at once: no restore, no release, no resolve.

- [ ] **Step 4: Run GREEN and commit.** Commit `test(research): run the Book 2 lab operation with holds`.

### Task 12: Host runner, README and final gates

**Files:**
- Create: `run_host.py`, `test_run_host.py`, `README.md`

**Interfaces:**
- Produces: `python3 -B run_host.py SCRATCH UAPI` runs, in order and stopping at the first failure: the four guards with `base` resolved as `git merge-base HEAD origin/main`, else `main`; `check_uapi.sh` and a comparison of its output with `fixtures/uapi-host.txt`; the oracle build and the `validity.txt` comparison; `cargo +1.88.0 test --locked --offline --no-run --message-format=json` into `SCRATCH`, taking the single test artifact as `fixture_build.py:25-33` does, with its receipt from `artifact_receipt.py`; the sandboxed run.

- [ ] **Step 1: Write the runner tests.** `isolation_unavailable_fails_closed`; `host_devices_and_paths_are_absent_in_the_sandbox`; `guard_failure_stops_before_any_build`; `uapi_drift_fails`; `oracle_disagreement_fails`; `zero_ignored_or_filtered_tests_fail`; `nonzero_test_count_is_recorded`.

- [ ] **Step 2: Run RED**, `python3 -B -m unittest discover -s "$S" -p 'test_run_host.py'`. Expected: one import error for the missing module.

- [ ] **Step 3: Implement the runner.** Import `sandbox_run`, `PREFLIGHT` and `_scratch_path` from `1379-stage-a/run_isolated.py` and `executable_receipt` from `1379-stage-a/artifact_receipt.py` through `sys.path`, as `run_discovery.py:14-16` imports `run_guest`. Do not reuse `fixture_count`, which also demands Stage A's exact test set: write the count check here, requiring one `running N tests` line and one line matching `^test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in [\d.]+s$` (`run_isolated.py:86-100`) with N greater than 0 and equal to the first count. Run `sandbox_run(("/lab-test",), mounts=((test_bin, "/lab-test"),), timeout=600)`; it sets `HOME=/tmp/fixture-home` itself. Never run the test executable on the host outside the sandbox.

- [ ] **Step 4: Write the README.** What the crate is and how to run it; the formats; that the fake driver is a model and the real node is exercised only on `/dev/null`; that no guest, device, libcamera or hardware is involved; and the [rung 2 handoff](#rung-2-handoff).

- [ ] **Step 5: Run every gate in [File Map and Commands](#file-map-and-commands)**, twice from fresh scratch directories with the same outcome, and record the outputs in `$SCRATCH/gates.txt`. Commit `test(research): run the Book 2 lab worker from a clean no-device environment`.

## Rung 2 handoff

Each item is a fact about the existing lab code this rung does not change. Rung 2's plan must resolve it.

- The libcamera guard refuses any `LIBCAMERA_*`, `HOME=` or `XDG_CONFIG_HOME=` entry (`lab_contract.cpp:879-893`), and `env_override_variants_refuse` pins `LIBCAMERA_PIPELINES_MATCH_LIST=ipu3` as a refusal (`test_lab_contract.cpp:366-376`). The helper's environment under this plan is exactly those three entries, so the guard must admit exactly them and its test must change with it.
- The worker's seccomp filter kills `fork`, allows `clone` only with `CLONE_THREAD`, and admits ioctls only from `kDiscoveryRequests` (`discovery_supervisor.cpp:385-435`); the worker's second stage kills every `execve` (`discovery_worker.cpp:46-60`). A worker that spawns a helper needs process creation, `execve` of the fixed helper path, `memfd_create`, `ftruncate`, `fcntl`, `pidfd_open`, `pidfd_send_signal`, `wait4`, `socketpair` and socket I/O, `setrlimit`, `close_range`, `fsync`, `renameat2`, `unlinkat`, `mkdir` and `rename`, and its ioctl list needs the capture requests. The helper's own syscall and ioctl set is still to be enumerated, as the design's open items say.
- The guard is called only from `match()` and `registerCameras()`: `configure()`, `start()` and `stop()` are uncovered, as the design's section 3 requires them to be.
- The C++ reservation parser refuses unknown records in `parse()` (`lab_contract.cpp:200-311`), so it must learn the `ir` and `state` records before the supervisor writes them.
- The supervisor gives the worker four pipes and a log file, and persists no hold (`discovery_supervisor.cpp:502-592`); its `read_line` reads at most 256 bytes (`:451-475`), and the lab operation line is 387 bytes; it writes the reservation without fsync (`:723-734`). It must send the operation line, raise that limit to 512, answer the clearance, ports and phase lines, keep the journal directory across a follow-up start, and persist holds.
- Closing a video descriptor makes the kernel stop the stream. This rung therefore parks every open node in `Exit::Hold { parked }` instead of dropping it. The rung 2 binary must keep `parked` alive and block until the supervisor ends it, never exiting on a hold, so that a hold leaves the device state exactly as the worker last wrote it. After a `hold` at `disarm` the stream is still on and the strobe may still be armed: the supervisor must engage the modeled cutoff at once, keep it engaged, and end the worker only through the guest's shutdown.
- There is no cancellation in this rung and no worker-to-helper `stop` message. The design's cancel path is a rung 2 or product decision.
- The observer's stage record format, its binding fields, the terminal stage bitmap and the supervisor's validator for them are all new: this rung's worker only waits for `phase-confirmed` and never reads an observer record.
- The helper path and uid are parameters here so the library can be tested; the rung 2 binary must compile in both and refuse any other.
- The simulator has no streaming and no strobe, and its OV7251 gain control is `V4L2_CID_GAIN` (`book2_lab_sim.c:245-301`). Its module is `GPL-2.0-or-later` today and becomes `GPL-2.0 only` when CIO2 code is ported.
- The worker binary, its `main.rs`, its fd contract in the image, and a `/dev/null` rule for the helper's device group are new.
- The Linux `988117cc` and libcamera `df8e348d` trees, their builds and `kbuild` were lost with the 2026-11-28 reboot and are rebuilt for rung 2.

## Amendments from execution

The twelve tasks ran on `feat/1379-native-backend` and ended with a whole-branch review. Where this plan and the crate's README (`scripts/research/1379-lab-capture/README.md`) differ, the README states what the code does, and its Formats section is the current reference. These lines of this plan were corrected in place:

- Line 71: the source record is `$UAPI/source.txt`, with the two lines `source: <commit>` and `dirty_lines: 0`, because `run_host.py` reads it there.
- Line 79: the operation line is awaited within the bound the caller of `accept_operation` supplies, because `control-ms` is one of the line's own fields.
- Line 95: numbers are spelled strictly and `helper-uid` 4294967295 is refused, the ruling on operation-line numbers below.
- Line 106: `step` is validated by shape only and carries `refused-at-helper-<code>` for a helper refusal, as the worker writes it.
- Line 120: `<port>` of `ports-busy` is any printable token without a space, as the channel parses it.
- Line 121: `phase-end` names a helper refusal `refused-at-helper-<code>`.
- Line 129: the operation line's timeout is its caller's bound, as for line 79.
- Line 183: the undo record's video line carries the prior FourCC, not the literal `ip3y`.
- Line 204: a failed cleanup holds at the step of the cleanup call that failed, and a completed cleanup leaves the fault's refusal and its step (the final review's ruling on `abort`, extended by the follow-up to every cleanup in the IR phase).
- Line 208: the strobe preflight holds on any value other than 0 (the final review's ruling on `preflight`).
- Line 216: an answer already waiting when the request was sent is unexpected (the final review's ruling on out-of-order lines).
- Line 219: the `Capture` row refuses `ERROR` set on a dequeued buffer and no longer requires `DONE` (see "Changed after the pull request's review").

### Changed by the final review

- Before each request the supervisor answers (`arm-request`, `ports-query`, `phase-end`, `release-request`), the worker proves the channel quiet; any line already waiting is consumed and held: at `Clearance`, at `PortsIdle`, or as `protocol`.
- Every cleanup in the IR phase names its own step: a failed disarm holds at `Disarm`, an incomplete drain at the drain's own step, a failed cleanup of a `Buffers` fault at `Unmap`, `Release` or the restore's step, and a failed link restore (after a format fault, after a failed link enable, in `finish`) at `RestoreLink`, or at `ClearUndo` when removing the undo record failed; a completed cleanup keeps the fault's refusal and its step. A held burst keeps its buffer mappings.
- A receipt is written only once its phase passed its after-phase checks (`phase-confirmed`, both graphs, the `fmt` states, `finish` and its link readback), for RGB and IR phases alike; a hold before then leaves no receipt, and `formats checked` means the states were compared and matched.
- Control preflight reads the strobe once its control answers `QUERYCTRL`, before judging the control's shape; any value other than 0 holds, a misshaped control reading 0 refuses.
- After a `clear`, a second waiting answer or a reused token holds before the clearance and frame deadlines are judged, so a late `clear` that also breaks either rule holds.
- An unreadable journal (a name that is not UTF-8, an `undo.` or `arm.` name without a canonical ordinal, a failed listing) holds `journal-unreadable` instead of refusing; a line naming another journal is still refused first.
- A journal record is read nonblocking, must be a regular file and is read within 4096 bytes; the reservation file is read nonblocking, must be a regular file of at most 64 KiB, and a symlink to it is followed.
- `check_formats` opens and reads every `fmt` node of the ordinal before comparing, holds `graph-unreadable` or `graph-mismatch`, and parks every node it opened.
- The UAPI witness prints the offset of every field the crate's non-test code reads or writes (79 offsets) and `MEDIA_ENT_F_PROC_VIDEO_STATISTICS`; `check_uapi.sh` refuses an output outside `/tmp/opencode`.
- Guard 3 also matches `irlume-book2-lab-capture` and `1379-lab-capture`; guard 1 also reports untracked files that are not ignored and committed changes the working tree reverts; guard 4 matches any `env::` path and lexes `cr""` strings.
- The host runner refuses an uncommitted tree before the guards and records `HEAD`, writes no bytecode without `-B`, accepts a `should panic` test line, and says "every runner gate".
- The crate has a `.gitignore` for `/target/` and `doctest = false`; a Python test keeps its `libc` lock entry equal to the root lockfile's, and a Rust test ties the Rust reservation parser to `validity.txt`.
- The output memfd's seal read-back accepts the seals alone or with `F_SEAL_EXEC`, which the kernel adds when `vm.memfd_noexec` is 1 or more.
- `run_helper` refuses a deadline under 1 ms; a failed `execve` ends `Signalled`. `Frame`'s `Debug` prints the geometry and the length only.
- The dequeued timestamp saturates. Tests now pin the ruled refusals of the operation line, the reservation, the binding check and the IR phase.

### Changed after the pull request's review

- A dequeued buffer is complete when `VIDIOC_DQBUF` succeeds with `ERROR` clear; `DONE` is never required, because `vb2_ioctl_dqbuf` clears it before returning (`videobuf2-v4l2.c:845-850` at `988117cc`, and `buffer.rst:486-496`). The design's step 8 and the `Capture` row of the IR fault policy said "`DONE` with `ERROR` clear" and are corrected; the fake's dequeued buffers carry the pinned driver's flags: `TIMESTAMP_MONOTONIC`, `MAPPED` while mapped, `ERROR` for an errored frame, never `DONE` or `QUEUED`.
- `NodeIo::with_mapping`, which lent the caller a slice of the mapped plane, is replaced by `NodeIo::copy_mapping`, which returns an owned copy made while the `Mapping` is borrowed, and the fake's `Call::WithMapping` is `Call::CopyMapping`; lines 30, 452, 455 and 543 name the old method. Each `Mapping` is bound to the node that made it.

### Decisions by the owner after the final review

Recorded with their evidence in the design's section "Decisions after the final review".

- The RGB helper's frame sequences strictly increase in file order; gaps are lost frames and timestamps are not compared.
- A clearance expires: the window of `clearance-ms` from `arm-request` must be open when the arm record is written and again when the strobe is written, else the burst refuses without arming.
- `arm-recorded` carries the SHA-256 of the bytes of the `arm.<ordinal>` record, not the operation line's.
- A hold owes no receipt; its evidence is the attempt record, the arm records and the hold reason.
- The reservation parser stays the line-for-line port of the C++ one, its leniency accepted, until the supervisor writes reservations.

### Corrections after the pull request's review

- A correction after the pull request's review, recorded beside them in the design: the driver stamps a buffer when it services the interrupt and only then makes it pollable (`ipu3-cio2.c:558`, `:586` and `:593`, `videobuf2-core.c:1207` at `988117cc`), so no timestamp is compared. A frame counts as armed only if its buffer was queued after the strobe write; a frame from a buffer queued before it is pre-arm and requeued, at most four after the write, one per buffer. Task 9's burst bullet and test expectations change with it: the partial frame is the first from a buffer queued after the strobe write, not the first dequeued after it, and an armed burst now also counts the frames of the four buffers queued before the strobe write as pre-arm, so `armed_burst_arms_only_after_clearance_and_a_synced_record` has four pre-arm frames before its partial frame and `pre_arm_frames_are_validated_requeued_and_not_counted` seven. The one residual is a frame from a buffer queued after the write, which completed after it but may have been exposed partly before it: the first is the `partial` frame, and excluding every such frame needs the sensor's exposure and readout times, left for the next rung.

- A correction after the pull request's review, recorded beside them in the design: every topology read of the IR phase must report the version the CIO2 `bind-media` record reserved before an id from it is used, as the operation's graph reads already must. `IrSpec` gains `topology_version`; `bind` refuses at `Topology` before opening any node when its read reports another version; the link enable's readback, the read the restore after a refusal now makes before its write, and `finish`'s read hold on another version, so no `MEDIA_IOC_SETUP_LINK` by id follows a changed version. Task 8's and Task 9's timelines of a restore before any stream gain that read: two `dev topology` lines before `dev setup-link 0x0`.
- A correction after the pull request's review: after `finish` restores the IR link, step 6 compares both complete graphs again with the graph expected for the ordinal, the IR link at its `link` record, instead of checking only that the IR link's record is present, so a link another client changed between the first comparison and this point holds `graph-mismatch` before the receipt is written.
- A correction after the pull request's review: after `arm-recorded` is sent, the burst checks the channel first and judges the clearance window and the frame deadline only then, immediately before the strobe write; the judgement before the arm record is written stays. A second answer that arrives while the window closes during the arm record therefore holds at `Clearance` as the `Clearance` row says (streaming, unarmed; *drain*; `Held`), and the drain sends its own `ports-query`, instead of the window refusing first and the drain's own channel check consuming the answer and holding at `PortsIdle` with the queue still streaming. This follows the rule that a second waiting answer holds before the deadlines are judged.

- A correction after the pull request's review, recorded beside them in the design: the output memfd is sealed `F_SEAL_GROW | F_SEAL_SHRINK` before the spawn, no longer with `F_SEAL_SEAL`, which made a later write seal impossible; `OutputMemfd::parse` adds `F_SEAL_WRITE | F_SEAL_SEAL` before it reads a byte and refuses unless the seals then read back hold all four, with at most `F_SEAL_EXEC` and `F_SEAL_FUTURE_WRITE` besides. A seal that fails (`EBUSY` for a writable shared mapping or a pinned page, `EPERM` for a seal on sealing the helper added) holds the RGB phase with `helper-malformed-output`, the reason the [Helper outcomes](#helper-outcomes-in-the-operation) table gives output that is malformed or unreadable. The Formats line on the memfd and Task 10's `memfd_is_sealed_before_the_spawn` and fake-helper bullets change with it.

- A correction after the pull request's review: `check_helper` checked the file and its immediate parent only, so a user able to replace a directory above them after the check could redirect the later absolute `execve`. After checking the file and its directory as before, it now walks every ancestor of the helper's directory from `/` down with `fstatat(AT_SYMLINK_NOFOLLOW)` and refuses the first that is not a directory (a symlink included), is owned by neither root nor `helper-uid`, or is writable by group or others without the sticky bit, naming it. A sticky directory is accepted because the kernel lets only an entry's owner, the directory's owner or a holder of `CAP_FOWNER` remove or rename onto an entry there (`__check_sticky` and `may_delete_dentry`, `fs/namei.c:3645-3655` and `:3703-3706` at `988117cc`), and the walk requires both owners to be root or `helper-uid`. The rules for the file and its directory are unchanged and run first, so that a test which is not root still reaches the file's own owner refusal; the walk's judgement of one `lstat` result is a function of its own (`ancestor_refusal`), tested on synthetic results for an owner that is neither root nor `helper-uid`. Helper spawn's second line changes with it.

- A correction after the pull request's review, recorded beside them in the design: step 7 read each media node's topology once, checked its version, and then wrote every link it had to restore with the entity and pad ids of that one read, so a graph re-registered between the read and a later write could make those ids name another link. Each `SETUP_LINK` of step 7 now follows a fresh read of that node whose version must be the reserved one, and takes the link, its pads and their ids from that read; another version holds `graph-mismatch` and writes nothing. This is the rule the IR phase already follows. The first read still finds the links to restore, and the final re-read with its equality check stays.

### Known and left for rung 2

The README's "Rung 2 handoff" section lists what rung 2's plan must resolve.

### The controller's rulings, in order

Each is a decision taken where this plan was silent, ambiguous or contradicted itself, or where a review finding needed a ruling. The code follows them. Decisions about how the work was staffed and tracked are not listed. A line number inside a quoted ruling is the plan's line number as the plan was first committed (`3376d946`), while the list above gives today's: the sentence inserted at line 95, with its blank line, moves every line after it down by two, so the rulings' 181 is today's 183.

- **baseline**: the product workspace gate is not run as a baseline or per task, because this slice changes no product path and the B11 guard enforces that; the baseline is the Stage A fixture suite plus the docs gates.
- **plan-mandated duplication**: Tasks 2, 4 and 5 copy code from the Stage A fixture and from media_graph.rs with the origin noted, as the design requires (the lab crate depends on no product crate and never edits the product file); a reviewer that flags the duplication as plan-mandated is right about the rubric, and the copy stands.
- **Clock trait order**: Task 6's `FakeClock` is written in Task 6 without `impl Clock`; Task 7 adds `impl Clock for FakeClock` together with the trait it defines.
- **files beyond a task's Files list**: Task 11 adds `testing::reservation` to src/testing.rs, and Tasks 9 and 11 may add test helpers to src/testing.rs.
- **pinned headers**: the controller, not the Task 2 implementer, fetches the pinned kernel tree and runs headers_install, so the plan's header table is checked before any task depends on it; Task 2's Step 3 still runs the witness and the comparison.
- **Task 1, path-dependency guard**: the plan mandates `cargo +1.88.0 metadata`; in the one configuration the guard exists to detect, cargo emits no JSON ("multiple workspace roots found"), so reporting that refusal as the finding is the faithful reading, and any other cargo failure raises and stops the runner.
- **Task 1, "product" for the lab-type scan**: the five directories that build or ship product binaries (`crates/`, `fuzz/`, `kcm/`, `nix/`, `packaging/`), as the implementer chose; the B11 text is about consumers that could admit or match, which is Rust code under `crates/` and `fuzz/`; the lab tokens appear today only in docs/superpowers and scripts/research/1379-lab-discovery.
- **Task 1, module layout**: the File Map binds: `src/uapi/mod.rs`, `src/dev/mod.rs`, `src/ir/mod.rs`, `src/helper/mod.rs`; the brief's "every module starts as a file" was ambiguous and does not override the map.
- **Task 3, port ranges**: the functions Step 6 names bind, at the verified ranges of `scripts/research/1379-lab-discovery/lab/lab_contract.cpp`: `:29-107` (split, join, parse_number, parse_u32, parse_endpoint, parse_devt, is_role, is_name), `:116-162` (normalize, parse_effect), `:164-198` (consistent_targets, entity_roles), `:200-311` (parse); the Formats section's `:29-110` and `:164-186` miss `parse_effect` (121-162) and `entity_roles` (189-198). Why: the plan's own Step 6 names both functions.
- **Task 3, where `ipa`, `bind-ipa` and `effect` records live**: one new `Vec<String>` field of `Reservation`, in file order, separate from `graph`, which holds exactly what the C++ `Reservation.graph` holds (the normalized `media`, `entity`, `node` and `link` records); normalized text is `join(tokens)`, the normalization `parse` applies to graph records, and `format_effect` is not ported. Why: Step 6 keeps them in `Reservation` and the Interfaces struct has no field for them, while Tasks 7 and 11 compare `graph` with a live topology.
- **Task 3, `ir`**: a reservation carries `ir` exactly once, so `parse_reservation` refuses a reservation without one, `valid-b03.txt` included (`validity.txt` records the C++ parser's verdicts, and that parser accepts the file); `parse_contract` refuses `ir` and `state` as the C++ parser refuses the `bind-*` records, and returns a `Reservation` with empty `nonce`, `media`, `nodes` and `states` and the empty route in `ir`. Why: `Reservation.ir` is `IrRoute`, not an option.
- **Task 3, error lines**: `ReservationError` names a 1-based line and a trailing newline adds none; a refusal raised while reading a line names that line; a refusal raised after the last line because a required record is missing names the line one past the last (`no-front.txt`); a refusal raised after the last line about a record the text does contain names that record's line (`ir-unbound.txt` names the `ir` line). Why: the brief requires each invalid fixture's error to name the offending line, and two of those refusals complete after the last line.
- **Task 3, `state` records**: Formats gives their form only; the Rust parser refuses a state whose ordinal is not 1 to 3, a link state naming no `link` record, a format state naming no `entity` record, and a repeated ordinal and target, as the implementer wrote. Why: every other record kind in this grammar refuses what it does not understand, and a state that names nothing could never be checked against a live graph.
- **Task 3, operation-line numbers**: the parser's strict spellings are binding: a number carries no sign and no leading zero, and helper-uid 4294967295 is refused as the invalid uid Linux defines; the Formats table does not say so, Task 12's README states it, and a supervisor that spells a number another way gets a visible refusal. Why: one spelling per value keeps the digest of a line unambiguous.
- **Task 2, ioctl encoders**: `iocwr`, `iocw` and `iocr` encode the V4L2 type byte `'V'`; the media type byte `'|'` gets `pub const fn media_iowr(nr: u8, size: usize) -> u32` in `uapi::media`, copied from media_graph.rs with its origin noted; all are `const fn`. Why: the plan's sentence named two type bytes but gave signatures with only a number and a size, and the product already keeps a separate media encoder.
- **Task 2, three more request constants and one more fact**: `VIDIOC_TRY_FMT`, `VIDIOC_SUBDEV_QUERYCAP` and `VIDIOC_SUBSCRIBE_EVENT` are added, computed from `size_of` like the others, because the test must check every `ioctl` line of the witness output; the `V4l2SubdevCapability` mirror (64 bytes) is added for the second of them, and the witness and the committed fixture gain the line `size v4l2_subdev_capability 64` so that assertion has the headers as its source. Why: the plan's list omitted three facts its own witness table contains.
- **Task 2, unions**: plain-data unions become `[u8; N]` with accessors (`V4l2Plane` gets `#[repr(C, align(8))]`), `v4l2_buffer.m` becomes `u64` with accessors because it holds a pointer, and same-size unions become one named field. Why: this is the brief's own rule applied; the size and offset assertions prove each case.
- **Task 4, tape lines**: a record write appends `jrn write <name>`, `jrn sync <name>`, `jrn dirsync`; `clear_undo` appends `jrn remove undo.<n>` and nothing after it; `resolve` appends `jrn dirsync`; `<name>` is `attempt`, `undo.<n>` or `arm.<n>`. Why: the Task 4, 8, 9 and 11 tests assert exactly these spellings, and Task 8's timeline ends at the remove.
- **Task 4, the version line**: the implementer chooses one text in the style of `receipt v1`, the same in all three record kinds, and names it in its report. Why: Formats requires a version line and gives no text.
- **Task 4, numbers in records**: ids, flags and codes as `0x` lowercase hex; pads, ordinals, widths, heights, bytes per line and image sizes in decimal; the clearance as 16 lowercase hex digits without `0x`; the digest as 64 lowercase hex digits. Why: Formats gives the line shapes and no base, the reservation grammar spells its numbers this way, and Task 8's test expects `0x0`.
- **Task 4, hex**: Task 4 adds `pub fn hex(bytes: &[u8]) -> String` to src/sha256.rs, outside its Files list by this decision, with a small test; every later task uses it. Why: the records need hex, the crate has no encoder outside test code, and one function beats a copy in each module.
- **Task 4, `write_undo` takes the nonce**: `Journal::write_undo(&self, nonce: &str, ordinal: u8, record: &UndoRecord) -> io::Result<()>`, as `begin` and `write_arm` do, and the `Journal` stores no nonce. Why: the brief's signature cannot write the record Formats specifies without hidden state, and the plan's two sibling writers pass the nonce explicitly.
- **Task 4, a leftover per-arm record**: `unresolved` reports `Arm(N)` for any `arm.*` file, even beside a resolved attempt, so a follow-up start on a completed armed directory gives `Hold` with `unresolved-arm` instead of a refusal as used; this is the Formats text and it stands. Why: per-arm records are never removed, and a directory that ever armed is reused only after the attended recovery the design reserves for unresolved state.
- **Task 5, `sample` outside the frame**: `None` for any row or column outside the frame, including `usize::MAX`, reached without arithmetic that can overflow; the anchored test asserts it. Why: a release build would otherwise wrap the index and read a wrong sample, and Stage A's test asserts it just past the range the brief cites.
- **Task 5, `unpack_row` failures**: `Err(Ip3yError::Extent)` and nothing written when the row is not below the height or `out.len()` differs from the width. Why: the signature returns a Result and the brief does not say when.
- **Task 6, the `<step>` of `phase-end`**: validated by shape, `[a-z0-9-]{1,64}`, not against a list of step names. Why: Formats calls it an `IrStep` name in kebab case, but `IrStep` is Task 8's and the Formats table of helper outcomes uses `refused-at-helper-<code>` for an RGB phase, which is no `IrStep` name.
- **Task 6, the 512-byte cap**: on the line's bytes without the trailing newline, as `operation::MAX_LINE` is; 512 is accepted and 513 is `Malformed`. Why: the Formats text gives the cap and not what it counts, and the longest real line is 387 bytes.
- **Task 6, the `clear` token**: exactly 16 lowercase hex digits, held as a `u64` in the variant. Why: Task 9 passes it to `Journal::clearance_used(token: u64)`.
- **Task 6, the `<port>` of `ports-busy`**: the line's general token rule and nothing narrower: a non-empty run of printable ASCII without a space, within the 512-byte cap. Why: Formats gives `reason` and `step` rules of their own and gives `<port>` none, the token is informational because a busy port holds the worker whatever it says, and the lab's own port names contain underscores (for example `ipu3-cio2_1`), which the `reason` rule refuses.
- **Task 7, the video queue is multi-planar with one plane**: in `SysNode`, `querybuf`, `qbuf` and `dqbuf` set `type` to `V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE`, `length` to 1 and `m.planes` to one `V4l2Plane`; everything else in each argument is zeroed; the fake reports one plane unless a frame script says otherwise. Why: the pinned driver sets its queue to that type with one plane (ipu3-cio2.c:1561 and :1506) and a zeroed type names the single-planar queue the driver does not have.
- **Task 7, UAPI constants it needs and the mirrors lack (the buffer type, the two device capabilities, the queued and mapped flags) are added the pinned way: a `CONST` line in native/uapi_witness.c, `fixtures/uapi-host.txt` regenerated by native/check_uapi.sh against /tmp/opencode/irlume-r1-uapi into an empty directory, and the per-kind counts in the mirror test updated; no UAPI value is written as a bare literal**: why: the witness is how this crate pins every UAPI value.
- **Task 6, the send hook walks the whole script in order, not only the gated steps**: a sent line goes to the first step not yet satisfied whose prefix matches it: a gated step arms on it, an `Expect` or `Stall` step is only marked satisfied and arms nothing, a gated step counts as satisfied once armed, `Reply` steps have no prefix, and the thread's own cursor still plays no part. Why: the brief's rule arms a later gated step from a line an earlier step consumes, which deadlocks the natural two-IR-phase scripts of Task 11 until the watchdog; the spec is silent on this test support, and the other fix the reviewer offered (documenting the trap) would leave it in place for every later script author.
- **Task 7, the `Sim` resolves `open_node` by `BindNode::entity` and `open_media` by `BindMedia::role`**: why: Task 11's tests build bind records whose `path` is a temporary regular file, so that the operation's `stat` of every bound path succeeds, and open the same nodes through the `Sim`, so the fixture's static paths cannot be the key.
- **Task 7, amendment to the multi-planar ruling**: `SysNode::qbuf` and `reqbufs` also set `memory` to `V4L2_MEMORY_MMAP`. Why: the controller read the pinned `vb2_queue_or_prepare_buf` (`videobuf2-v4l2.c:375-383`), which refuses a buffer whose type or memory differs from the queue's, and `enum v4l2_memory` starts at 1, so the zeroed value is no memory type.
- **Task 8 may add to src/dev/fake.rs the knobs its tests need and the fake lacks: which gain controls the sensor answers, and the shape of the strobe control's `QUERYCTRL` answer (type, maximum, default); minimal, in the style of the existing knobs, and nothing else**: why: two tests the brief names need sensor variants no existing knob produces, and the fake is test-only code.
- **Task 8 gives `IrStep` a method that returns its kebab-case name, for example `pub const fn token(self) -> &'static str` (`ControlPreflight` is `control-preflight`, `UndoRecord` is `undo-record`, `PortsIdle` is `ports-idle`), with all 24 names covered by one test**: why: Task 9 sends `phase-end <ordinal> ir refused-at-<step>` and Task 6 validates that token by shape only; Task 8 owns `IrStep`, and no later task lists src/ir/mod.rs among its files.
- **Task 7, `check_binding` keeps its four pad-direction rules**: why: the brief's own test needs the refusal of a csi2 without a source pad, and for any kernel-consistent graph the rules are implied by the two link rules.
- **Task 8, the count-and-fill retry loop exists once**: its body moves into one function in src/topology.rs, called by `read_topology` after `device_info` and by the link re-read directly; no copy stays in bind.rs; the re-read still makes no `device-info` call. Why: two copies of a retry loop with a bound and an errno contract drift apart, and the timeline forbids only the `device_info` call.
- **Task 8, the fake's default sensor is the lab's OV7251**: it answers `V4L2_CID_GAIN` and refuses `V4L2_CID_ANALOGUE_GAIN`, as `book2_lab_sim.c:273-279` gives the ov7251 entry (the ov5693 and ov8865 entries carry the analogue gain), and the knob produces the other variants. Why: the brief's timeline says the lab sensor refuses the analogue query, and a fake whose default is not the lab's makes every later test on an untouched `Sim::lab` bind through the wrong control.
- **Task 9 adds the declarations `mod burst;` and `mod finish;` to src/ir/mod.rs and changes nothing else in that file**: why: its two files are submodules of `ir`, and the brief's Files list does not name their parent.
- **Task 8, the undo record carries the prior FourCC**: `VideoState` gains `fourcc: u32`; the video line is `video <fourcc> <w>x<h> <bytesperline> <sizeimage>`, with the FourCC as `0x` lowercase hex like the codes on the sensor and receiver lines; `bind` records the FourCC that the prior `G_FMT` returned; src/journal.rs is outside Task 8's Files list by this ruling. Why: design step 3 says the record holds the prior formats, and the Formats table's fixed word made the one durable record of the prior state false for the lab's default state.
- **Task 8, the strobe is read in the preflight only**: a fault that prevents the read refuses, because nothing was written and no stream exists; the first policy row's "`Held` when the strobe reads 1" applies when the read succeeds and gives 1. Why: the design's step order puts the read after bind, and before it no verified node can answer.
- **Task 8, `strobe_current_value_one_holds` is exempt from the `armed_outside_stream` assertion, as the misuse test is, because its setup is that very misuse, and it says so in a comment; no knob presets the pair (1, 1)**: why: the brief's "still (1, 1)" has no knob behind it, and the test already proves that `bind` wrote nothing.
- **Task 9, declarations and visibility**: Task 9 adds `mod burst;` and `mod finish;` to src/ir/mod.rs, and the items of src/ir/mod.rs and src/ir/bind.rs that its two files need (`Stop`, `errno`, `refuse` and any other) become `pub(super)`; nothing else changes there. Why: its files are siblings of `bind`, whose helpers are private to it.
- **Task 9, a send that fails**: Task 9 may add one test-only knob to `Channel` in src/channel.rs, in the style of `Sim::fail_nth` with `FailMode::Before`: the n-th `send` fails with a given errno before the hook runs and before anything is written. Why: two tests the brief names need a failing `send` (`arm-request` in `supervisor_loss_before_arm_never_arms`, `arm-recorded` in `foreign_or_second_clear_holds_without_arming`), the channel cannot produce one, and closing the supervisor's end first is a race for the second.
- **Task 9, `IrPhase` remembers its geometry**: a private field `geometry: Geometry`, set by `bind` from `spec.geometry`; `burst` takes the expected format from it. Why: design step 5 reads the video format back before `STREAMON` and after the burst against the format the worker set, and without a stored expected format a drift to another valid size cannot be detected; the proposal keeps `BurstPlan` and the signature of `burst` as the brief gives them.
- **Task 9, the re-export**: `pub use burst::{Burst, BurstPlan, IrFrame};` stays in src/ir/mod.rs. Why: the brief lists these three types as what the task produces, and Task 11 names them from `operation.rs`, outside the `ir` module.
- **Task 10 declares its three submodules public from src/helper/mod.rs (`pub mod protocol; pub mod memfd; pub mod spawn;`), and `decode` returns the existing `channel::ProtocolError`**: why: Task 11 names the helper's types and functions from outside the module, and the crate keeps one protocol error.
- **Task 10, `helper_home` is the caller's**: the caller (Task 11's operation) creates it empty and `0700` before the spawn, and `check_helper` and `run_helper` never create or remove it. Why: the Formats section says the worker creates the directory before each spawn, and the code that owns a phase's journal directory is Task 11's.
- **Task 10, a shared test lock for child processes**: Task 10 adds to src/testing.rs one shared test lock; every test that calls `run_helper` holds it while its child is alive or the `SIGCHLD` disposition is changed, and the journal's child-exit test takes the same lock (one line in that test). Why: `ignored_sigchld_refuses_to_spawn` sets `SIGCHLD` to `SIG_IGN` for the whole test process, and any other thread waiting on a child then gets `ECHILD`.
- **Task 11, bind records in tests**: `testing::reservation(&[state lines])` rewrites every bind record (`bind-media` and `bind-node`) to name one temporary regular file it creates in a `CaseDir`, with that file's inode and the devnum `0:0`, which is what `stat` reports as `st_rdev` for a regular file. Why: the operation's `stat` step must match the record against the file, and no unprivileged test can create a device node.
- **Task 11, the fake follows the reservation**: the `Sim` gains a constructor that builds its graph from a `&Reservation` the test passes, so its topology reports the bind records' own devnums, with `Sim::lab` unchanged as the fixture-built default; Task 11 may add it to src/dev/fake.rs. Why: Task 8's `bound()` compares each record with the topology's device node, and `lab_devices` is already parameterised by a reservation.
- **Task 11, the `stat` step compares devnum and inode only (`st_rdev` and `st_ino`, through `fstatat(AT_SYMLINK_NOFOLLOW)`) and does not require a character device**: why: the real node requires one at open (Task 7), and the fake's bound paths are regular files.
- **Task 11, the journal**: the interface stays as the brief gives it (`OperationIo { journal: Journal, clock, helper }`); the caller opens the journal; step 2 verifies that the operation line's `journal` names the directory `io.journal` holds, through one new `Journal` method that compares device and inode (`fstat` on the held descriptor against `fstatat(AT_SYMLINK_NOFOLLOW)` on the path), and a mismatch or an unstatable path is `Refused`; the helper homes and the receipts go under that one directory; the privacy requirement is enforced once by `Journal::open` in the caller, and step 2 opens nothing a second time. Why: (A) left the attempt record and the receipts in directories never checked to be the same one, and (B) changed the brief's interface and lost the journal's test tape.
- **Task 11, a failing `begin` in a test**: Task 11 may add one test-only knob to `Journal` in src/journal.rs, compiled only for tests, that makes the next `begin` return an error before anything is written. Why: removing the directory would now fail step 2's stat instead, and changing its mode does not stop root.
- **Task 11, the operation line**: a new `pub fn accept_operation(channel: &mut Channel, wait: Duration) -> Result<Operation, String>` does the first half of step 1 (sends `ready`; waits for the line within the caller's `wait`, in real time; parses it; answers `operation-accepted` with the digest or `operation-refused <reason>`; nothing open or written); `run_operation(env, io, channel)` begins with `go` within `env.operation.control_ms`, and `OperationEnv { operation: Operation, factory }` stays as the brief gives it; the tests call the two in sequence. Why: the bound for the operation line cannot come from the line itself, and a malformed line can never be an `Operation`.
- **Task 11, one container**: `Parked` gains `pub fn absorb(&mut self, other: Parked)` in src/dev/mod.rs, which moves `other`'s nodes into `self` and leaves `other` empty so that dropping it closes nothing; Task 11 may add it, and nothing else changes in that file. Why: a hold must return every open node in one `Exit::Hold { parked }`.
- **Task 11, an unresolved record wins**: in step 2 the journal's `unresolved()` and `used()` run before the reservation is read, so that any start which finds an unresolved record holds. Why: design section 2 says a follow-up start "must find the unresolved attempt and refuse" and that an unresolved attempt means unresolved state whatever else is wrong; the order in which the brief's step 2 lists its checks does not bind against that sentence.
- **Task 11, the receipt's `armed` line**: it is 1 exactly when this burst issued the strobe write of 1, never because the schedule asked for it; `IrFault` and `Burst` each gain `pub armed: bool`, set from a latch in `burst` that is set when the strobe write of 1 is issued and never cleared; Task 11 may add the field to `IrFault` in src/ir/mod.rs and the latch and the field to `Burst` in src/ir/burst.rs, and nothing else changes in those files. Why: every other IR line of the receipt reports what happened in the burst, and an auditor must be able to see from the receipt that an armed window existed even when the burst then refused; the flag `burst` already keeps is cleared on a clean disarm, so it cannot serve.
- **Task 11, a format state needs a bound node**: step 2 refuses (`reservation-invalid`) a reservation whose `fmt` state names an entity without a `bind-node` record, before anything is written or opened. Why: the operation must open that entity's node to read the format, so the lack is a static defect of the reservation, and the brief's step 2 makes anything else that fails there a `Refused`.
- **Task 12, one test executable, enforced**: the runner takes every `compiler-artifact` whose `profile.test` is true and that has an `executable`, requires exactly one, and then requires its `target.name` to be `irlume_book2_lab_capture` and its `target.kind` to be `lib`. Why: the plan's Global Constraint says Cargo builds exactly one test executable, and the brief's instruction to take the artifact as Stage A's `fixture_build.py` does, name clause included, left that constraint assumed rather than enforced.
- **final review, the channel must be quiet before each request**: The Formats section's rule that an out-of-order line is a protocol hold binds over Task 9 Step 3's loop, which sends before it looks. One `Channel` method reads with a zero timeout and requires `None`; it runs before `arm-request`, `ports-query`, `phase-end` and `release-request`, and anything buffered holds: in the IR phase at `Clearance` or `PortsIdle`, in the operation as `protocol`. The buffered line is consumed, so the drain that follows can still ask and stop.  Why: a `clear` written before the worker asked arms the burst before the stream has shown a frame, which the design's fresh clearance after the stream runs forbids; two reviewers found it independently and the controller read the code.
- **final review, the hold line names the step that made it a hold**: In `abort` a failed disarm is held at `Disarm` and a failed drain at the drain's own step, instead of the fault's step.  Why: `IrFault.step` is documented as the step that failed, and `ir-held-at-capture` now means both "strobe still 1" and "disarmed, port busy", which is the first fact an attended recovery needs.
- **final review, an unreadable journal holds**: An `unresolved()` or `used()` error at step 2 is `hold("journal-unreadable")`, not a refusal, and a name that is not UTF-8 is `InvalidData` from the listing instead of being skipped.  Why: `Exit::Refused` promises that nothing was open or written, and a record that cannot be read is unresolved state by the design's sections 2 and 4; the skip let a record named with an invalid tail vanish from `unresolved`.
- **final review, the journal mismatch stays first**: `check_journal` keeps refusing `journal-mismatch` before `unresolved()` runs; slice C's minor 1 is declined. Why (corrected by the controller after the fix wave): the step 2 checks run before `begin`, so neither a refusal nor a hold there writes anything. A start whose line names another journal is not a start through the held journal, and reporting the held journal's unresolved record would hide the harness fault that stopped it, which `journal-mismatch` names.
- **final review, bounded reads of the two file inputs**: The reservation file is opened nonblocking and close-on-exec, must be a regular file by `fstat`, and is read through a 64 KiB cap, over which the start refuses `reservation-unreadable`; a symlink is followed, because the path is an explicit argument and no `O_NOFOLLOW` is added. Every journal record read opens with `O_NONBLOCK`, requires a regular file and reads through 4096 bytes, over which it is `InvalidData`.  Why: the operation line's charset admits a FIFO or a device, which blocked or allocated without bound in a worker that exists to refuse; slice A rates the first Important and the controller agrees.
- **final review, the witness pins field order in this wave**: `native/uapi_witness.c` prints an offset line for every struct field the crate reads or writes at run time, the list derived from the field accesses of the non-test code; `MEDIA_ENT_F_PROC_VIDEO_STATISTICS` gets its mirror; the fixture is regenerated by the witness against the pinned headers and never edited by hand; the mirror test gains one offset check per new line; a Rust test ties the three function-code literals of `topology.rs` to the mirrors.  Why: the fake shares the mirrors, so no test catches a swapped field, and the witness is the only independent check; it pinned 14 offsets; the pinned headers are on this host now and vanish with its next reboot.
- **final review, the guards**: `LAB_NAMES` gains `irlume-book2-lab-capture` and `1379-lab-capture`; guard 1 unions its diff with the files git lists as untracked and not ignored, and with the diff from the base to `HEAD`; the runner writes `HEAD` into its summary and refuses a tree with any change, naming the paths.  Why: both guards passed a change they exist to stop, and a passing run was bound to no commit.
- **final review, the plan's closing assertions apply to tests that drive a `Sim`**: The three tests that build a `Sim` they never touch (`sys_node_binds_devnum_and_inode_on_a_non_camera_device`, `binding_check_refuses_a_wrong_ir_route` and the second `sys.rs` test of L229) lose it and their two closing assertions; slice A's Important 4 and slice B's Important 3, plan-mandated.  Why: an assertion that cannot fail is not evidence.
- **final review, the strobe is read before its shape is judged**: At `ControlPreflight` the value is read on every path on which the control can be queried; any value other than 0 holds; 0 leaves the shape check to refuse as before; a failed read or query refuses, as L254 rules.  Why: the plan holds when the strobe reads 1, and a misshaped control or a value of 2 can leave the strobe on just as 1 does, where a refusal lets the operation restore and release.
- **final review, the protocol checks precede the deadline checks after a `clear`**: The second-line check and `clearance_used` run before the two deadline checks, so a late `clear` that also carries a reused token or a second answer holds instead of refusing.  Why: a reused token is evidence of a supervisor fault, which the Formats section holds on, and a refusal would record a clean end; nothing is armed either way.
- **final review, the plan is amended where it would mislead**: Plan lines 181, 127, 71 and 212 to 214 are corrected in place, and the plan gains an "Amendments from execution" section at its end that lists the ruled amendments and the changes of this fix wave; the README's Formats is the current reference. The other stale lines slice D named (192, 270, 276 to 312, 339, 370, 427, 529, 616 and 617) are listed there, not rewritten.  Why: the README calls the plan the reference and rung 2 will read it; the ledger that held the rulings is deleted when the run ends.
- **final review, the runner's copies stand**: `count_tests` and `check_isolation` repeat two pieces of Stage A's `run_isolated.py`; slice D's Important 4, plan-mandated by Task 12 Step 3, and L21 covers Tasks 2, 4 and 5 only.  Why: Stage A is merged tooling the crate imports read-only, and the plan ordered the copy.
- **final review, the launcher accepts the one seal a kernel adds**: `F_GET_SEALS` must read back `F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL`, with or without `F_SEAL_EXEC`, and with nothing else; the Formats line's "exactly that mask" gains that one bit, and the README says why.  Why: verification (7) above; the exact mask refused every spawn under `vm.memfd_noexec` of 1 or more, and a memfd that is also non-executable is safer than the mask asked for.
- **final review, `doctest = false` and a lock parity test**: The crate's `[lib]` sets `doctest = false`, and one unittest compares the lab lockfile's `libc` version and checksum with the root lockfile's.  Why: the plan's constraint that all tests are unit tests inside the library, and its tie of `libc` to the root lock's version, were both unenforced, and no CI lane sees this crate.
- **final review, the house commit type**: `test(research)` stands for this branch's commits.  Why: it is the type of the only research-tooling commit on main, the Stage A squash.
- **fix wave follow-up, a receipt exists only for a phase that passed its after-phase checks**: The receipt is written after step 6 succeeds (`phase-confirmed`, both graphs, the `fmt` states, `finish` and its link readback), for an RGB phase and an IR phase alike, so `formats checked` is on no receipt whose check did not run and match.  Why: the Formats section gives the receipt `formats <checked or unchecked>`, a token in the past tense, and a hold in step 6 today leaves a receipt that claims a check that never happened; a held burst already writes no receipt, so this extends one rule rather than adding one.
- **fix wave follow-up, every cleanup names its own step**: The rule the wave applied to `abort` holds for every cleanup in the IR phase: a hold that a failed cleanup call causes names that call's step, in `release` (a failed `munmap` at `Unmap`, a failed `REQBUFS(0)` at `Release`, a failed link restore at `RestoreLink` or, when the journal call failed, at `ClearUndo`) and in the restore that follows a format fault or a failed link enable.  Why: the plan's sentence and the README now say so, and an operator reads a hold at a step before the cleanup as a quiet device.

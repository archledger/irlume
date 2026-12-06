# Book 2 Native Backend, Rung 2, Stage C Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **APPROVED by owner on 2026-12-05 (adaptive plan; adjustments allowed on empirical evidence).** Prepared 2026-12-05 from `origin/main` `3c45eae7eb807fa47304f428a7a4fa8b890c5091` (after Stage B PR `#1491` and follow-up PR `#1492`, 7/7 post-merge workflows green, 63 existing proof cases green).
>
> **Execution Approved (Design Spec Section 9):** Owner approved proceeding on 2026-12-05 (`<= 4` dev builds before `-DBOOK2_LAB_EVIDENCE` proof; empirical adjustments allowed and documented in amendments).
>
> **Scope Boundary:** Exclusively touches `scripts/research/1379-lab-capture/`, `scripts/research/1379-lab-discovery/`, and `docs/superpowers/plans/`. Never modifies `crates/`, `packaging/`, `nix/`, `.github/`, PAM, daemon, hardware, or contacts reporter `sughero`.

**Goal:** Prove the full supervised Book 2 capture operation (`rgb-ir-rgb` and `ir-rgb-ir`, armed and unarmed IR bursts, RGB sub-phase execution through `/lab/rgb-helper`, journaled undo/arm/attempt durability, clearance and immediate disarm-hold optical cutoff, observer completeness, and cgroup/Landlock/seccomp boundaries) in the disposable QEMU guest across boundary classes `B04` through `B11`, while keeping all 63 existing regression cases (`22 B03 + 28 Stage A + 13 Stage B`) green across two independent verified rounds (`85` total cases).

**Architecture:** The supervisor (`discovery_supervisor.cpp`) writes a dual-route reservation (`front`, `ir`, `state`, `bind-media`, `bind-node`, `bind-ipa`, and RGB-phase `helper-home.<ord>`/`guard-verdict.<ord>`), grants the worker's device cgroup front + IR + `/dev/null` (still denying rear `ov8865_3-0010` and ungranted nodes), and runs `/lab/capture-worker` (`[[example]] name = "capture_worker" test = false` in `1379-lab-capture`) under seccomp filter `F_W`. The worker uses kernfs inode verification, owns its private attempt journal (`/run/book2-lab/attempt`), drives the 3-phase `operation v1` protocol over fd 4/fd 5, isolates each RGB sub-phase inside `/lab/rgb-helper` (`F_H` + front-only Landlock), parks open handles indefinitely on `Exit::Hold`, and yields observer/driver/model/optics/journal records for end-to-end classification.

**Tech Stack & References:**
- Specs:
  - `docs/superpowers/specs/2026-11-28-embedded-book2-native-backend-design.md` (Sections 2--9)
  - `docs/superpowers/specs/2026-11-28-embedded-book2-lab-boundary-design.md` (`B01`--`B12`)
  - `docs/superpowers/plans/2026-12-04-embedded-book2-native-backend-rung-2-stage-b-readiness.md`
  - `/mnt/archledger-gp/artifacts/irlume/2026-12-03-1379-stage-b-plan/PLAN-DRAFT-R4.md` + `AMENDMENT-1.md` + `AMENDMENT-2.md`
- Existing crates & lab components verified on `3c45eae7`:
  - `scripts/research/1379-lab-capture/` (Rung 1 library + Stage B `rgb_phase` example + 4 confinement guards)
  - `scripts/research/1379-lab-discovery/` (pinned `988117cc` CIO2 port, `book2-lab-sim`, `lab_contract`, `rgb-helper`, `libcamera/book2-lab.patch`, `libcamera/lab_guard.cpp`, `discovery_supervisor.cpp`, `run_discovery.py`, `verify_stream.py`)

---

## Integration Seams & Architectural Decisions

Inspecting Rung 1 (`1379-lab-capture`) alongside Rung 2 Stage A/B (`1379-lab-discovery`) identified ten concrete integration seams that Stage C resolves explicitly below.

### Seam 1: `kernfs` vs `devtmpfs` inode identity (`SysNode::open` & `same_node`)
- **Gap:** `discovery_supervisor.cpp:295-303` (`kernfs_inode`) and `libcamera/lab_guard.cpp:78-86,208-224` (`kernfsInode`) bind `bind-media` and `bind-node` using `/sys/dev/char/<major>:<minor>` `st_ino` (unique within a boot even if re-registration reuses `(major, minor)`), whereas `1379-lab-capture/src/dev/sys.rs:153` (`SysNode::open`) and `src/operation.rs:1288-1293` (`same_node`) currently compare `/dev/...` `devtmpfs` `st_ino`.
- **Decision:** Unify `1379-lab-capture` on bracketed `kernfs` inode verification matching the supervisor and C++ guard:
  1. Read `/sys/dev/char/<major>:<minor>` inode before opening (`/dev/...` open uses `O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`).
  2. `fstat` the open descriptor: require `S_ISCHR` and `st_rdev == makedev(major, minor)`.
  3. Read `/sys/dev/char/<major>:<minor>` inode again after opening (and in `same_node`); both before and after must equal `bind.inode`.
  4. Inject `sysfs_char_dir` (`&Path`, default `/sys/dev/char` in production `SysNode` / `operation.rs`, `TempDir` fixture in host unit tests since `run_isolated.py` does not bind `/sys`). Zero `std::env` usage (Guard 4 compliant).

### Seam 2: Worker private attempt journal vs supervisor-bound RGB helper directories
- **Gap:** `discovery_supervisor.cpp` + `lab_contract.cpp:369-383,1224-1260` pre-create `/run/book2-lab/journal/helper-home.<n>` (`0700` uid `65532`) and `guard-verdict.<n>` (`0600` uid `65532`) BEFORE worker launch and record their inodes in `/run/book2-lab/reservation`. Meanwhile, `operation.rs:713-730` requires `op.journal` (`0700` uid `65532`) to be empty (`!self.journal.used()`) at start, and `operation.rs:755-759` calls `self.journal.create_dir(&format!("helper-home.{ordinal}"), 0o700)` inside `op.journal` at RGB phase time, while not yet checking `KIND_STOP_REPORT` on helper exit 0 (`1379-lab-capture/README.md:634-641`).
- **Decision:** Cleanly separate the two directories:
  1. Supervisor creates the **worker's private attempt journal** at `/run/book2-lab/attempt` (`0700` uid `65532`, empty at operation start; in `op-restart-hold-after-fault` / `op-journal-used-refused`, reused across a second launch).
  2. Supervisor continues to own `/run/book2-lab/journal` (`0711` root) holding pre-bound `helper-home.<ord>` (`0700` uid `65532`) and `guard-verdict.<ord>` (`0600` uid `65532`) for the route's RGB phase ordinals (`{1, 3}` for `rgb-ir-rgb`, `{2}` for `ir-rgb-ir`), built by a new `make_phase_bindings(journal, ordinals, uid, &bindings)` helper in `lab_contract.{h,cpp}` and recorded in `/run/book2-lab/reservation`.
  3. Update `operation.rs:rgb_phase`: when `reservation.helper_bindings` is non-empty, look up `phase.ordinal`, verify `helper-home.<ordinal>` via `lstat` (`S_ISDIR`, mode `0700`, uid `65532`, `major:minor:inode` matching the binding, empty directory), and pass that path as `HelperSpec.helper_home` (preserving `self.journal.create_dir` fallback ONLY when `helper_bindings` is empty so existing Rung 1 unit tests remain valid).
  4. Require `KIND_STOP_REPORT` (`stage == 0`, `status == 0`) in `HelperOutcome::Exited { code: 0, messages, .. }`, holding `helper-malformed-output` if absent (closing `1379-lab-capture/README.md:634-641`).

### Seam 3: Dual-route reservation parser + C++ oracle sync + RGB helper IR isolation
- **Gap:** C++ `lab_contract.cpp:parse()` refuses `ir` and `state` records, so `fixtures/reservation/validity.txt` marks `ir-route.txt`, `ir-unbound.txt`, and `valid-lab.txt` as `cpp-unknown`. In addition, the Stage C worker device cgroup must admit both front and IR nodes, so `/lab/rgb-helper` Landlock (`rgb_helper_sandbox.cpp:126-127`) and `Guard::admitOpen` (`libcamera/lab_guard.cpp:201-206`) would admit IR nodes if they continued iterating all `r.nodes` unfiltered.
- **Decision:**
  1. Extend `lab_contract.{h,cpp}` (`parse()`, `serialize()`, `Reservation`) to parse, validate, and serialize `ir <sensor> <csi2> <video> <0xcode>` and `state <ordinal> ...` matching `1379-lab-capture/src/reservation.rs` line-for-line (preserving `book2-lab-contract` bare contracts without `ir`/`state`).
  2. Update `scripts/research/1379-lab-capture/fixtures/reservation/validity.txt` so `ir-route.txt` -> `valid`, `ir-unbound.txt` -> `invalid`, and `valid-lab.txt` -> `valid`, making `run_host.py`'s C++ `reservation_oracle` judge every fixture with zero `cpp-unknown` exclusions.
  3. Add `is_front_node(const Reservation &r, const Node &n)` in `lab_contract.{h,cpp}` matching only front-role nodes (`front.{sensor,csi2,video}` and `front.imgu*` entities, excluding `ir.{sensor,csi2,video}`). Use it in BOTH `rgb_helper_sandbox.cpp:landlock_rules()` AND `libcamera/lab_guard.cpp:admitOpen()` whenever `!r.ir.sensor.empty()`, guaranteeing `/lab/rgb-helper` cannot open or issue ioctls on IR nodes (`B10`).

### Seam 4: `rgb-ir-rgb` Phase 3 pre-RGB front-link reset + Stage B carryover
- **Gap:** In `rgb-ir-rgb`, Phase 1 (RGB) enables 5 front links (`0x1`); Phase 2 (IR) runs legally alongside them (`state 1` and `state 2` check both graphs). Before Phase 3 (RGB), `libcamera` (`book2-lab.patch`) refuses `link-state` at discovery if those front links are still `0x1` (`B03` / Stage B Amendment 1 `D3`), and Stage B left a carryover for `rgb-cfg-imgu-fmt-refused` to restore partial configure links before release (`PLAN-DRAFT-R4.md:55`).
- **Decision:**
  1. When `operation.rs:rgb_phase` runs a subsequent RGB phase (`phase.ordinal > 1`, i.e., Phase 3 of `rgb-ir-rgb`) under a supervisor reservation (`!reservation.helper_bindings.is_empty()`), first call `self.restore(reservation)` (`operation.rs:1043-1071`). Because `restore()` uses version-checked topology reads and only issues `MEDIA_IOC_SETUP_LINK` for links differing from `reservation.graph`, it resets only the 5 mutable front links (`0x1 -> 0x0`) without touching IR or issuing redundant unchanged writes (Amendment 1 `D5`).
  2. Keep `state 1`, `state 2`, `state 3` records accurately reflecting each phase's post-phase expected links (`front` links `0x1` after RGB phases and preserved across Phase 2 IR in `rgb-ir-rgb`; cleared to `0x0` after `self.restore` at Phase 3 start if Phase 3 finishes, or restored by Step 7 `self.restore`).
  3. On `rgb-cfg-imgu-fmt-refused` (`op-rgb-cfg-refused-restore`), `operation.rs:638-641` breaks cleanly out of the phase loop and Step 7 `self.restore(reservation)` restores partial configure links before `graph-restored` + `release-request` (closing Stage B's carryover).

### Seam 5: Full-operation guest worker binary (`/lab/capture-worker`) & `Exit::Hold` lifetime
- **Gap:** `1379-lab-capture/run_host.py:278-294` enforces that Cargo builds **exactly one** `profile.test` executable (`irlume_book2_lab_capture` lib), and `guards.py` forbids `std::env` in non-test `src/` and `examples/`. Stage C still needs the guest worker binary (`/lab/capture-worker`) and proper `Exit::Hold` parking so vb2 does not close streaming video handles (`1379-lab-capture/README.md:570-577`), plus `HelperOutcome::Unreaped` keeping the child pidfd parked (`README.md:669-673`).
- **Decision:**
  1. Place testable entry logic in `scripts/research/1379-lab-capture/src/worker.rs` (unit-tested in `irlume_book2_lab_capture` lib tests) and add a thin `[[example]] name = "capture_worker" test = false` in `Cargo.toml` (`examples/capture_worker.rs`), compiling `/lab/rgb-helper` and `helper_uid = 0` directly (zero `std::env`, zero extra test binaries).
  2. Wire fd 4 (read from supervisor) and fd 5 (write to supervisor) directly via `Channel::from_fds`, real `SysNodeFactory` / `MonotonicClock`, and `run_operation`.
  3. On `Exit::Hold { parked, .. }`: flush `hold <reason>`, keep `parked` alive in scope (holding open media, IR, and any unreaped pidfd descriptors), close channel write fd if appropriate or block in a signal/poll wait loop until `SIGKILL`/`SIGTERM` from the supervisor at case teardown.
  4. Extend `HelperOutcome::Unreaped` + `operation.rs` (`README.md:669-673`) to wrap the unreaped helper pidfd into `Parked` via `NodeIo` / kept-descriptor wrapper rather than dropping it.
  5. Stage `/lab/capture-worker` into `lab.cpio` inside `build_discovery_guest.sh` alongside `/lab/rgb-phase` and `/lab/rgb-helper`, running `needed_gate` and dev-symbol/rpath checks on it just like `rgb-helper`.

### Seam 6: Supervisor bidirectional protocol, 512-byte line cap, and disarm cutoff
- **Gap:** `discovery_supervisor.cpp:566` caps `read_line` at `256` bytes while `operation v1` is ~390--450 bytes (`channel.rs:MAX_LINE = 512`); `write_reservation` (`:856-867`) does not `fsync` the file or `/run/book2-lab` directory; and no Stage C supervisor loop exists yet.
- **Decision:**
  1. Raise `read_line` limit to `512` bytes (`book2lab::kMaxProtocolLine = 512`) matching `channel.rs::MAX_LINE`.
  2. Add `fsync(fd)` before `close`/`rename` and `fsync` on `/run/book2-lab` directory in `write_reservation`.
  3. Implement `run_op_case(const OpCase &, ...)` in `discovery_supervisor.cpp`:
     - Strict quiet-channel ordering: supervisor NEVER sends any line except in response to the matching worker request (`ready` -> `operation v1 ...`, `operation-accepted <sha256>` -> `go`, `attempt-recorded` -> silence until `phase-begin` / `arm-request` / `ports-query` / `phase-end` / `graph-restored` / `release-request`).
     - Verify `operation-accepted <sha256>` matches `sha256(op_line)` before sending `go`.
     - On `arm-request <ord>`: verify `model-optics` shows `calibrated 1 emitter dark cutoff released strobe 0` and case policy allows clearance; generate a fresh per-phase 16-hex clearance token (distinct across Phase 1 and Phase 3 when `armed=1,3`) and send `clear <ord> <16hex>` or `deny <ord> <reason>`.
     - On `arm-recorded <ord> <64hex>`: read `/run/book2-lab/attempt/arm.<ord>`, compute SHA-256 of its raw bytes, verify exact match with `<64hex>`, failing/holding if mismatched.
     - On `ports-query`: read `/sys/kernel/debug/book2_lab_sim/ports`, verify streaming/receiver state (or inject simulated busy port for `op-ir-ports-busy`), reply `ports-idle` or `ports-busy <port>`.
     - On `phase-end <ord> <rgb|ir> <outcome>`: inspect `/sys/kernel/debug/book2_lab_sim/{effects,open_counts,ports,model-optics}`, verify `dropped == 0` (unless `op-observer-dropped`), replay RGB or IR effects & optical detector transitions, verify `open_counts` (`0` for all nodes after RGB; `1` for IR sensor/csi2/video and `0` for front after IR since `IrPhase::finish` runs after `phase-confirmed`), verify `helper-home.<ord>` still empty and `guard-verdict.<ord>` inode unchanged on RGB phases, and send `phase-confirmed <ord>` (or inject `control add-entity` before `phase-confirmed` for `op-mid-op-replace`, or send `hold <reason>`).
     - On `hold ir-held-at-disarm` (or any worker `hold` while `model-optics` shows `emitter lit` or `strobe 1`): IMMEDIATELY write `cutoff engage\n` to `/sys/kernel/debug/book2_lab_sim/control`, re-read `model-optics`, emit `CUTOFF_ENGAGED` if `cutoff engaged` and `emitter dark` else `HOLD cutoff-missing`, verify worker is STILL alive holding parked handles (via `waitpid(..., WNOHANG) == 0` and non-zero `open_counts`), then dump observer state and `SIGKILL` + `waitpid` at teardown.
     - On `release-request`: verify all `open_counts == 0`, `ports` idle, `model-optics` dark/off/strobe=0, live graphs == `reservation.graph`, `dropped == 0`, send `released`, wait for `complete` or `refused <reason>`, and verify journal final state (`attempt.complete`, `attempt.refused`, or `attempt.unresolved`).

### Seam 7: Worker seccomp filter `F_W`
- **Decision:** Add `worker_op_filter()` in `rgb-helper/rgb_helper_sandbox.cpp` (with unit tests in `test_rgb_helper.cpp` verifying it is a strict superset of `launcher_filter()` + `helper_filter()`, kills `fork`/`vfork`/`ptrace`/`mount`/`socket` non-`AF_UNIX`, and admits `guard_requests()` ioctls plus worker journal/IR/channel syscalls: `fsync`, `fdatasync`, `renameat2`, `unlinkat`, `mkdirat`, `fchmodat`, `chmod`, `fstatfs`, `pause`/`rt_sigsuspend`, `setrlimit`/`prlimit64`). Default action is `SECCOMP_RET_KILL_PROCESS` under `-DBOOK2_LAB_EVIDENCE` and `SECCOMP_RET_LOG` only under `-DBOOK2_LAB_DEV_SECCOMP_LOG`.
- Task 9's single `--dev-audit` run enumerates any additional glibc/Rust stdlib syscall observed across all 22 `OP_CASES` before Task 10 locks kill mode.

### Seam 8: QEMU TCG timing & OV7251 control ranges
- **Grounded values (`book2_lab_sim.c:208-222`, Stage B Amendment 1 `D2`):**
  - OV7251 (`ov7251 4-0060`): `640x480`, `MEDIA_BUS_FMT_Y10_1X10` (`0x200a`), `exposure` `1..32` (default `32`), `V4L2_CID_GAIN` `16..1023` (default `16`), synthetic blanking giving ~`27.6 ms` frame period under idle QEMU (`p` = `48 MHz`, `768 * 1724`).
  - Stage C `operation v1` defaults:
    - `rgb-mode=sim-1280x960 rgb-frames=16 rgb-deadline-ms=30000`
    - `ir-frames=8 ir-exposure=24 ir-gain=32` (deliberately non-default so `VIDIOC_S_CTRL` emits observable `ctrl ov7251_4-0060 0x980911=24` and `0x980913=32`)
    - `ir-first-frame-ms=3000 ir-frame-ms=2000 clearance-ms=5000 phase-confirm-ms=10000 ports-ms=5000 control-ms=10000 helper-uid=0`
  - Host QEMU timeout in `run_discovery.py`: `OP_TIMEOUT = 420` seconds (covers 2 RGB bursts + 1 IR burst + boot + teardown with margin).

### Seam 9: Three minimal kernel simulator faults + 8192-record capacity headroom
- **Existing optics support already in `book2_lab_sensor.c`:** `V4L2_CID_FLASH_STROBE_OE` cache/register, `model-optics emitter <lit|dark>`, `model-optics detector <on|off|calibrated>`, `model-optics cutoff <engaged|released|missing>`, `cutoff engage`, `cutoff release`, `detector calibrate`, `cutoff-missing`, `detector-absent`.
- **Three minimal faults to add for Stage C (`kernel/book2-lab-sim/`):**
  1. `strobe-disarm-fail` in `book2_lab_sensor.c`: armed via `control` (`fault strobe-disarm-fail`); fails the next streaming `V4L2_CID_FLASH_STROBE_OE = 0` write with `-EIO`, keeps strobe register/emitter lit, and logs `fault strobe-disarm-fail fired` (triggers `ir-held-at-disarm` -> supervisor `cutoff engage` in `B06`/`B08`).
  2. `observer-drop` in `book2_lab_log.c` & `book2_lab_sim.c`: armed via `control` (`fault observer-drop`); records `fault observer-drop fired` and increments `book2_lab_log.dropped` once to test supervisor/verifier refusal on `dropped != 0` (`B09`).
  3. `link-restore-fail` in `book2_lab_log.c` & `book2_lab_sim.c`: armed via `control` (`fault link-restore-fail`); inside `book2_lab_link_notify` on `MEDIA_DEV_NOTIFY_PRE_LINK_CH`, once armed, logs `fault link-restore-fail fired` and returns `-EIO` (failing `MEDIA_IOC_SETUP_LINK` in Step 7 `restore()` for `B06`).
- **Log capacity check (`book2_lab_log.c:25`):** `BOOK2_LAB_LOG_SIZE = 8192`. A full 3-phase `rgb-ir-rgb` operation emits roughly `450` to `650` records (< 8% of capacity), guaranteeing `dropped 0` on every non-`observer-drop` case. Evidence rule retains `dropped 0` (except `op-observer-dropped`) and records per-case ceiling.

### Seam 10: Stage A deferred item 58 (Round independence) & Stage A items 17--19, 40
- **Stage A deferred item 58 (`1379-lab-discovery/README.md:825-827`):** Add `verify_rounds(round1_dir, round2_dir, expected_cases)` in `run_discovery.py` + unit tests in `test_run_discovery.py`. Enforces that Round 1 and Round 2 across all 85 cases have:
  - distinct 32-hex nonces (`nonce_1 != nonce_2` and zero collisions across all receipts),
  - distinct receipt directories and complete `verified.txt` + `serial.log`,
  - `judged-by` digests matching current `JUDGES` (expanded to include `verify_op.py`),
  - zero `DEVELOPMENT-RUN` stamps.
- **Stage A items 17, 18, 19, 40 (optics and strobe timing):** Covered by exercising `model-optics` emitter/detector/cutoff transitions, calibrated/uncalibrated clearance gating, strobe preflight left-armed detection, and immediate `cutoff engage` on `ir-held-at-disarm` inside full-operation `OP_CASES`, while retaining the explicit documented model boundary that real OV7251 `0xaa` strobe pattern and hardware optics remain out of lab scope until hardware `B12`.

---

## Stage C Proof Matrix (`OP_CASES`: 22 Bounded Cases, `B04`--`B11`)

All 22 cases boot `lab.cpio` (except where noted, all run under `-DBOOK2_LAB_EVIDENCE` with `panic_on_warn=1 lockdep kasan.fault=panic`).

| # | Case (`book2_case=`) | Boundary | Route / `armed` | Fault / Supervisor Action | Expected Worker End | Expected Supervisor, Optics & Journal Proof |
|---|---|---|---|---|---|---|
| 1 | `op-ir-rgb-ir-unarmed` | B04, B05 | `ir-rgb-ir` / `none` | Clean | `complete` | `attempt.complete`, 3 receipts, graphs == reservation, `open_counts=0`, `dropped=0` |
| 2 | `op-rgb-ir-rgb-unarmed` | B04, B05 | `rgb-ir-rgb` / `none` | Clean (exercises Phase 3 pre-RGB front reset) | `complete` | `attempt.complete`, 2 RGB + 1 IR receipts, `open_counts=0`, `dropped=0` |
| 3 | `op-ir-rgb-ir-armed` | B04, B08, B09 | `ir-rgb-ir` / `1,3` | Detector calibrated; 2 distinct clearance tokens | `complete` | Both `arm.1` & `arm.3` SHA-256 verified; emitter lit/dark + detector on/off x2 |
| 4 | `op-rgb-ir-rgb-armed` | B04, B05, B08, B09 | `rgb-ir-rgb` / `2` | Detector calibrated | `complete` | `attempt.complete`, 3 receipts, emitter lit/dark + detector on/off x1 |
| 5 | `op-rgb-cfg-refused-restore` | B05 (Stage B carryover) | `rgb-ir-rgb` / `2` | `fault imgu-fw-no-binary` | `refused refused-at-helper-3` | Phase 1 refused, Phases 2--3 skipped, Step 7 `restore()` resets partial configure links, `released`, `attempt.refused` |
| 6 | `op-ir-ports-busy` | B05, B06 | `ir-rgb-ir` / `none` | Supervisor answers `ports-busy cio2-0` | `hold ir-held-at-ports-idle` | Worker parks IR + media nodes alive; `undo.1` + `attempt.unresolved` kept; no `phase-end`/`release` |
| 7 | `op-ir-halt-never` | B06 | `ir-rgb-ir` / `none` | `fault dma-halt-never` | `hold supervisor-hold` | Supervisor sees `DMA 0 can not be halted`, sends `hold stop-unconfirmed`; worker parks nodes, `attempt.unresolved` |
| 8 | `op-ir-sensor-stop-fail` | B06 | `ir-rgb-ir` / `none` | `fault sensor-stop-fail` | `hold supervisor-hold` | `ports` shows sensor still `streaming`, supervisor sends `hold stop-unconfirmed`; `attempt.unresolved` |
| 9 | `op-ir-disarm-fail` | B06, B08 | `ir-rgb-ir` / `1` | `fault strobe-disarm-fail` | `hold ir-held-at-disarm` | Supervisor immediately writes `cutoff engage`, verifies `cutoff engaged` + `emitter dark`, `CUTOFF_ENGAGED`, `arm.1`+`undo.1`+`attempt.unresolved` kept |
| 10 | `op-ir-cutoff-missing` | B08 | `ir-rgb-ir` / `1` | `fault strobe-disarm-fail` + `fault cutoff-missing` | `hold ir-held-at-disarm` | `cutoff engage` fails (`model-optics cutoff missing`), supervisor emits `HOLD cutoff-missing` (refuses safe cutoff claim) |
| 11 | `op-restore-link-fail` | B06 | `rgb-ir-rgb` / `none` | `fault link-restore-fail` armed before Step 7 | `hold restore-failed` | Step 7 fails before `graph-restored`/`release-request`; `attempt.unresolved` kept |
| 12 | `op-mid-op-replace` | B06 | `ir-rgb-ir` / `none` | `control add-entity` before `phase-confirmed 1` | `hold graph-mismatch` | Topology version bumps mid-op; `after_phase` detects mismatch and parks nodes |
| 13 | `op-restart-hold-after-fault` | B07 | `ir-rgb-ir` / `none` | 1st worker hits `op-ir-ports-busy`; 2nd worker launched on same `/run/book2-lab/attempt` | 2nd: `hold unresolved-attempt` | 2nd worker holds before opening any device (`0` 2nd-worker driver/media records) |
| 14 | `op-journal-used-refused` | B07 | `ir-rgb-ir` / `none` | 1st worker completes (`attempt.complete`); 2nd worker launched on same `/run/book2-lab/attempt` | 2nd: `refused journal-used` | 2nd worker refuses cleanly before opening any device (`0` 2nd-worker driver/media records) |
| 15 | `op-ir-clearance-denied` | B08 | `ir-rgb-ir` / `1` | Supervisor answers `deny 1 clearance-denied` | `refused refused-at-clearance` | No `arm.1`, strobe never set to `1`, emitter stays dark, Step 7 restores, `attempt.refused` |
| 16 | `op-ir-clearance-timeout` | B08 | `ir-rgb-ir` / `1` | Supervisor withholds `clear` past `clearance-ms` | `refused refused-at-clearance` | Same as above via timeout path (`attempt.refused`, emitter dark) |
| 17 | `op-ir-strobe-left-armed` | B08 | `ir-rgb-ir` / `1` | Supervisor sets OV7251 strobe=1 while idle before launch | `hold ir-held-at-control-preflight` | Preflight detects strobe != 0 before enabling link or writing `undo.1`; holds cleanly, `attempt.unresolved` |
| 18 | `op-ir-detector-absent` | B09 | `ir-rgb-ir` / `1` | Detector calibrated + `fault detector-absent` | `hold supervisor-hold` | Emitter lights without detector transition; supervisor sends `hold optics-mismatch` at `phase-end 1` |
| 19 | `op-ir-detector-uncalibrated` | B09 | `ir-rgb-ir` / `1` | Detector NOT calibrated (`calibrated=0`) | `refused refused-at-clearance` | Supervisor refuses `arm-request 1` (`deny 1 detector-uncalibrated`), emitter stays dark, `attempt.refused` |
| 20 | `op-observer-dropped` | B09 | `ir-rgb-ir` / `none` | `fault observer-drop` armed | `hold supervisor-hold` | Supervisor reads `dropped != 0` at `phase-end 1`, sends `hold observer-dropped` |
| 21 | `op-ir-frame-stall` | B04, B09 | `ir-rgb-ir` / `none` | `fault frame-stall 3` (`ir-frame-ms=500`) | `refused refused-at-capture` | Frame stall detected at dequeue timeout, clean drain (`ports-idle`, `STREAMOFF`, `REQBUFS 0`), `released`, `attempt.refused` |
| 22 | `op-worker-cgroup-rear-denied` | B10 | `rgb-ir-rgb` / `none` | Probe inside worker + helper sandboxes | `PROBE_PASS` | Worker admits front + IR + `/dev/null` and gets `EPERM` on `ov8865_3-0010` + ungranted CIO2/ImgU0; helper gets `EPERM`/`EACCES` on IR nodes (`ov7251_4-0060`, `ipu3-csi2_1`, `ipu3-cio2_1`) |

**Pre-Execution Amendments (2026-12-05):**
- Row 17 (`op-ir-strobe-left-armed`): aligned hold token with `IrStep::ControlPreflight.token()` (`ir-held-at-control-preflight` in `src/ir/mod.rs`).
- Row 21 (`op-ir-frame-stall` replacing `op-ir-frame-short`): pinned `ipu3-cio2.c:589-593` and Stage A `README.md:649-656` establish that `cio2_buffer_done` completes short DMA payloads `DONE` with `bytesused` unchanged (`399360`) and `V4L2_BUF_FLAG_ERROR` clear; `fault frame-stall 3` tests worker `IrStep::Capture` refusal and clean `drain()`/`release`, while the supervisor also explicitly rejects any short `dma 1 frame <k> done ... bytes != 399360` record with `hold short-frame`.

**Development Build Budget:** Maximum **4 development builds** (`1` `--dev-audit`, `1` kill-mode verification, plus `2` contingency builds only if an enumerated audit or trace discrepancy requires amending this plan). Any breach or disagreement stops and amends this plan before continuing.

---

## Tasks (TDD Breakdown)

### Task 1: Unify `kernfs` inode identity in `1379-lab-capture`
- [x] Write failing unit test in `1379-lab-capture/src/dev/sys.rs` and `src/operation.rs`: `/dev/...` inode mismatch alone or `/sys/dev/char/<maj>:<min>` change before/after `open` or during `check_reservation` refuses `binding-changed` / `InvalidInput`.
- [x] Update `SysNode::open` (`src/dev/sys.rs`) and `same_node` (`src/operation.rs`) to verify `/sys/dev/char/<major>:<minor>` kernfs inode via injectable `sysfs_char_dir` root (default `/sys/dev/char`), plus `S_ISCHR` + `st_rdev` check.
- [x] Verify via `python3 -B run_host.py ...` (clean commit first) and confirm all unit tests + 4 guards pass.

### Task 2: Align `operation.rs` RGB phase with supervisor bindings, `KIND_STOP_REPORT`, Phase-3 reset, and `Unreaped` pidfd parking
- [x] Write failing unit tests in `1379-lab-capture/src/operation.rs` covering:
  1. Using pre-bound `helper_bindings[&phase.ordinal]` when non-empty (verifying `lstat` mode `0700`, uid `65532`, empty dir, matching `major:minor:inode`),
  2. Holding `helper-malformed-output` when helper exits `0` without `KIND_STOP_REPORT (stage=0, status=0)`,
  3. Calling `self.restore(reservation)` before Phase 3 RGB in `rgb-ir-rgb` when `helper_bindings` is non-empty (resetting only differing front links),
  4. Parking unreaped child pidfd on `HelperOutcome::Unreaped` (`README.md:669-673`).
- [x] Implement the minimal changes in `src/operation.rs` and `src/helper/spawn.rs`.
- [x] Run `python3 -B run_host.py ...` and confirm all unit tests + guards pass.

### Task 3: Extend C++ `lab_contract` (`ir`, `state`, `make_phase_bindings`, `is_front_node`) and remove `cpp-unknown` oracle exceptions
- [x] Write failing C++ tests in `1379-lab-discovery/lab/test_lab_contract.cpp` for `ir`, `state` (link & fmt), `serialize()` round-trip, `make_phase_bindings({1, 3})` / `({2})`, `is_front_node`, and IR/op observer helpers.
- [x] Update `1379-lab-discovery/lab/lab_contract.h` and `lab_contract.cpp`; update `1379-lab-capture/fixtures/reservation/validity.txt` (`ir-route.txt` -> `invalid` per `reservation.rs:1488`, `ir-unbound.txt` -> `invalid`, `valid-lab.txt` -> `valid`, synced `0 cpp-unknown`).
- [x] Run `test_lab_contract` (ASan/UBSan) and `1379-lab-capture/run_host.py` oracle gate; confirm 0 `cpp-unknown` fixtures remain.

### Task 4: Restrict `/lab/rgb-helper` Landlock & Guard from IR nodes (`is_front_node`), and add `worker_op_filter()` (`F_W`)
- [x] Write failing unit tests in `1379-lab-discovery/rgb-helper/test_rgb_helper.cpp`:
  - `landlock_rules(dual_route_res, 1)` excludes `ov7251_4-0060`, `ipu3-csi2_1`, `ipu3-cio2_1` paths;
  - `worker_op_filter()` is a strict superset of `launcher_filter()` + `helper_filter()`, kills `fork`/`vfork`/`ptrace`/non-`AF_UNIX` `socket`, and permits `guard_requests()` ioctls + worker journal/IR syscalls.
- [x] Update `rgb_helper_sandbox.{h,cpp}` (`is_front_node` filter + `worker_op_filter()`) and `libcamera/lab_guard.cpp:admitOpen()` (`is_front_node` check when `!ir.sensor.empty()`).
- [x] Run `test_rgb_helper` and `test_lab_contract` (both evidence and dev-audit compile modes).

### Task 5: Implement `/lab/capture-worker` (`src/worker.rs` + `examples/capture_worker.rs`) and stage it in `build_discovery_guest.sh`
- [x] Add `[[example]] name = "capture_worker" test = false` in `1379-lab-capture/Cargo.toml`, `src/worker.rs` + unit tests inside `irlume_book2_lab_capture`, and thin `examples/capture_worker.rs` (zero `std::env`, fds 4/5 channel, `/lab/rgb-helper`, uid 0, holding/parking `Exit::Hold` in `pause()` wait loop).
- [x] Update `build_discovery_guest.sh` to build `cargo build --locked --offline --release --example capture_worker`, run `needed_gate` + RPATH/dev-symbol checks, and stage `/lab/capture-worker` into `lab.cpio`.
- [x] Run `1379-lab-capture/run_host.py` (verifies Guard 4 on `examples/capture_worker.rs` and Gate 6 single `profile.test` executable).

### Task 6: Add the 3 minimal kernel simulator faults (`strobe-disarm-fail`, `observer-drop`, `link-restore-fail`)
- [x] Write host tests in `1379-lab-discovery/test_lab_cio2.py` verifying fault name routing and contract expectations.
- [x] Implement:
  - `strobe-disarm-fail` in `book2_lab_sensor.c` (with `-EIO` propagated back through `sim_try_ctrl` / `s_ctrl` in `book2_lab_sim.c`),
  - `observer-drop` in `book2_lab_log.{h,c}` + `book2_lab_sim.c`,
  - `link-restore-fail` (`MEDIA_DEV_NOTIFY_PRE_LINK_CH`) in `book2_lab_log.{h,c}` + `book2_lab_sim.c`.
- [x] Run host Python tests (`test_lab_cio2.py`, `test_verify_stream.py`).

### Task 7: Implement Stage C supervisor loop and 22-case `kOpCases` table in `guest/discovery_supervisor.cpp`
- [x] Raise `read_line` cap from 256 to `512` bytes and add `fsync` + directory `fsync` in `write_reservation`.
- [x] Implement `run_op_case(...)` with strict quiet-channel protocol handling, SHA-256 verification of `operation-accepted` and `/run/book2-lab/attempt/arm.<ord>`, `cutoff engage` immediate response on disarm holds while keeping parked worker handles inspected via `open_counts` before teardown `SIGKILL`, `op-restart-hold-after-fault` / `op-journal-used-refused` sequential worker launches on preserved `/run/book2-lab/attempt`, and `op-worker-cgroup-rear-denied` boundary probe.

### Task 8: Implement host verifier `verify_op.py`, wire into `run_discovery.py` (`OP_CASES` & `verify_rounds` for item 58)
- [x] Write failing tests in `1379-lab-discovery/test_verify_op.py` and `test_run_discovery.py` (negative tests for every missing receipt field, missing disarm cutoff, dropped observer record, wrong effect order, second-worker device touch, and duplicate/identical round nonces for Stage A item 58).
- [x] Implement `verify_op.py`, register `OP_CASES` + `OP_TIMEOUT = 420` + `"verify_op.py"` in `JUDGES` + `verify_rounds()` in `run_discovery.py`.
- [x] Run all host Python tests with `IRLUME_LAB_LINUX=<CLEAN_LINUX_CHECKOUT>` (zero skips!).

### Task 9: Bounded Development Build 1 (`--dev-audit`) -- full 22-case `OP_CASES` trace & seccomp/Landlock audit
- [x] Build `--dev-audit` images in a fresh `<SCRATCH>/book2-r2c-dev1/` directory under `/tmp` and boot each of the 22 `OP_CASES` once with `run_discovery.py --development`.
- [x] Verify zero unexpected audit records for `/lab/capture-worker`, `/lab/rgb-helper`, and `libcamera`, peak effects count well below `8192`, `dropped=0` on all 21 non-drop cases, and exact agreement with this plan. If any disagreement appears, stop and amend this plan before continuing.

### Task 10: Bounded Development Build 2 (kill-mode pre-evidence check of `OP_CASES`)
- [x] Build clean kill-mode images (with zero dev macros) and verify kill-mode `F_W`/`F_H` across all 22 `OP_CASES`. Confirm 0 `signalled`, 0 `AUDIT`, 0 kernel faults.

### Task 11: Evidence Build (`-DBOOK2_LAB_EVIDENCE`) & Two Independent Verified Rounds of All 85 Proof Cases
- [x] Clean build under `-DBOOK2_LAB_EVIDENCE` (0 warnings; produces all 4 images `bzImage`, `sim.cpio`, `lab.cpio`, `stock.cpio`).
- [x] Boot Round 1 (all `85` cases: `22 B03 + 28 Stage A + 13 Stage B + 22 Stage C`) and Round 2 (all `85` cases) sequentially (zero concurrent VMs), archiving under `/mnt/archledger-gp/artifacts/irlume/2026-12-06-1379-rung2-stage-c/final/`.
- [x] Run `verify_rounds` across Round 1 and Round 2 (`nonce_1 != nonce_2`, all `judged-by` current, zero `DEVELOPMENT-RUN`, zero `KERNEL_FAULT` excluding cmdline, zero unexpected `dropped`).

### Task 12: Docs, host verification suites, and Stage C PR
- [x] Update `scripts/research/1379-lab-discovery/README.md`, `scripts/research/1379-lab-capture/README.md`, copy approved plan updates, run `sync-docs.py --check` and `check-agents-md.py`.
- [x] Re-run ALL host suites after final edits: `1379-lab-capture/run_host.py`, `test_lab_contract`, `test_rgb_helper`, `unittest` suites + `ProofTests` against archived Round 1 + Round 2.
- [x] Verify zero AI attribution, zero `U+2014` em-dashes, single owner DCO `Signed-off-by: Wisbendji Fimerlus <archledger236@gmail.com>`, GPG-signed commits, and open PR without `Closes`/`Fixes`/`Resolves` `#1379`.

---

## Execution Amendments and Final Proof

- **Dev Build 1 (`--dev-audit`, `1/4` budget used) at `1f0da79c`:** Zero warnings (`kernel 381 s`, `libcamera-stock 34 s`, `libcamera-lab 38 s`), `22/22` `OP_CASES` passed under `--development`, `AUDIT_END 0 of 0` on every case (`0` seccomp/Landlock audit hits across all workers, helpers, and sandbox probes), peak effects `354 / 8192` (`op-rgb-ir-rgb-armed`), `dropped=0` on 21 non-drop cases and `dropped=1` strictly on `op-observer-dropped`.
- **Console-drain amendment (`6409f70b`):** On the first `-DBOOK2_LAB_EVIDENCE` attempt at `1f0da79c`, Round 1 passed `85/85` and Round 2 passed `70/85` before `[71/85] op-ir-sensor-stop-fail` exposed a `ttyS0` interleaving race where `tell(w_wr, "ports-idle")` woke `/lab/capture-worker` before `OP_PORTS_IDLE\r\n` finished transmitting, allowing `dev_warn("disabling streaming failed (-5)")` to splice into the line. Fixed in `guest/discovery_supervisor.cpp` with `drain_console()` (`tcdrain(STDOUT_FILENO)`) inside `reply_worker()`, ordering every `event(...)` and UART drain before `tell(w_wr, ...)` with TDD regression test `test_op_supervisor_drains_console_before_waking_worker`.
- **Initial Evidence Proof (`6409f70b8307b29b0f1353ca5eb8a08dc3e17ca1`, archived at `final/`):**
  - Clean `-DBOOK2_LAB_EVIDENCE` build on QEMU `11.1.4` (`0` warnings, `kernel 377 s`, `libcamera-stock 37 s`, `libcamera-lab 42 s`, all 4 images verified, zero dev flags).
  - Sequential execution of `round1/` (`85/85`), `round2/` (`85/85`), and standalone `ro-media-link` (`171` total guest boots, all attempt 1, `0` reruns).
  - `kernel-log-scan.txt`: `0` kernel faults across `171/171` serial logs, `0` merged console lines, `171/171` lockdep + `panic_on_warn=1`, `0` `AUDIT`, `0` `signalled` and `0` unexpected `EACCES` across all RGB & OP receipts, peak OP effects `354 / 8192`, `dropped=1` only on `op-observer-dropped` x2.
  - `run_discovery.py --verify-rounds`: `Verified 2 independent rounds across 85 cases (170 distinct nonces)` (`Stage A` item 58 resolved).
  - Archived `719` files (`SHA256SUMS` `sha256sum -c` OK, archived `--verify-rounds` OK) at `/mnt/archledger-gp/artifacts/irlume/2026-12-06-1379-rung2-stage-c/final/`.
- **PR #1493 Review-Fix Wave (`f8548799`, `21750853`, `ff2a967a`):** Addressed 18 valid findings (`discovery_supervisor.cpp` `dropped` scan type, `snapshot_phase_baseline` before `go`/`phase-confirmed`, IR `phase-end` open-handle check; `verify_op.py` ordered/unique per-case grammars, Window 1/2 front-link reset checks across both unarmed and armed `rgb-ir-rgb`, and `OP_ATTEMPT_RECORDED`/`OP_WORKER_EXITED`/`OP_WORKER2_*`/forbidden-hold checks; `run_discovery.py` `verify_rounds` body check; `1379-lab-capture` & `1379-lab-discovery` README corrections) and declined 1 inapplicable plan-metadata suggestion under `AGENTS.md` commit/PR attribution policy. Replayed `verify_op.check_op` across all `44/44` archived `final/` OP logs cleanly.
- **Second Evidence Proof (`ff2a967ac25d75fcefea8fef1478b1cbfe0fecee`, archived at `final-r2/`):**
  - Clean `-DBOOK2_LAB_EVIDENCE` build on QEMU `11.1.4` (`0` warnings, `kernel 380 s`, `libcamera-stock 34 s`, `libcamera-lab 38 s`, all 4 images verified, `/lab/capture-worker` staged, zero dev flags).
  - Sequential execution of `round1/` (`85/85`), `round2/` (`85/85`), and standalone `ro-media-link` (`171` total guest boots, all attempt 1, `0` reruns).
  - `kernel-log-scan.txt`: `0` kernel faults across `171/171` serial logs, `0` merged console lines, `171/171` lockdep + `panic_on_warn=1`, `0` `AUDIT`, `0` `signalled` and `0` unexpected `EACCES` across all RGB & OP receipts, peak OP effects `354 / 8192` (`round1/op-rgb-ir-rgb-armed`), `dropped=1` only on `op-observer-dropped` x2.
  - `run_discovery.py --verify-rounds`: `Verified 2 independent rounds across 85 cases (170 distinct nonces)`.
  - Archived `718` files (`SHA256SUMS` `sha256sum -c --quiet` OK, `ProofTests` `BOOK2_LAB_PROOF_CURRENT=1` `20/20` OK, archived `--verify-rounds` OK; `final/SHA256SUMS` re-verified untouched) at `/mnt/archledger-gp/artifacts/irlume/2026-12-06-1379-rung2-stage-c/final-r2/`.
- **PR #1493 Review-Fix Wave 2 (`c03cb613`, `e0cd9831`):** Addressed all 7 wave-2 findings: `operation.rs` rejects duplicate or non-clean `KIND_STOP_REPORT` messages; `discovery_supervisor.cpp` accepts `refused-at-arm` as a retained-handle IR outcome; `verify_op.py` removes the broad `Command line:` fault exemption, strictly allowlists `op-worker-cgroup-rear-denied` probe effects, compares armed `worker model-optics` sequences for exact equality, checks last successful front-link write flags `0x0` in Window 1 and Window 2 / Step 7, and requires `frames == 0` on refused receipts (`44/44` `final-r2/` OP logs replayed cleanly).
- **Final Evidence Proof (`PROOF_HEAD_R3` `e0cd983105d692afbe3022aacedb24fac626ec69`, archived at `final-r3/`):**
  - Clean `-DBOOK2_LAB_EVIDENCE` build on QEMU `11.1.4` (`0` warnings, `kernel 325 s`, `libcamera-stock 31 s`, `libcamera-lab 35 s`, all 4 images verified, `/lab/capture-worker` staged, zero dev flags).
  - Sequential execution of `round1/` (`85/85`), `round2/` (`85/85`), and standalone `ro-media-link` (`171` total guest boots, all attempt 1, `0` reruns).
  - `kernel-log-scan.txt`: `0` kernel faults across `171/171` serial logs, `0` merged console lines, `171/171` lockdep + `panic_on_warn=1`, `0` `AUDIT`, `0` `signalled` and `0` unexpected `EACCES` across all RGB & OP receipts, peak OP effects `354 / 8192` (`round1/op-rgb-ir-rgb-armed`), `dropped=1` only on `op-observer-dropped` x2.
  - `run_discovery.py --verify-rounds`: `Verified 2 independent rounds across 85 cases (170 distinct nonces)`.
  - Archived `718` files (`SHA256SUMS` `sha256sum -c --quiet` OK, `ProofTests` `BOOK2_LAB_PROOF_CURRENT=1` `20/20` OK, archived `--verify-rounds` OK; `final/` and `final-r2/` `SHA256SUMS` re-verified untouched) at `/mnt/archledger-gp/artifacts/irlume/2026-12-06-1379-rung2-stage-c/final-r3/`.

---

## Review Focus (Uncovered Edge Cases & Mandatory Negative Tests)

1. **`Exit::Hold` handle retention in QEMU guest:** Verify via `open_counts` BEFORE supervisor `SIGKILL` that `/lab/capture-worker` keeps parked FDs alive (non-zero `open_counts`) on `op-ir-ports-busy`, `op-ir-disarm-fail`, and `op-mid-op-replace`, never dropping them on exit.
2. **Simultaneous `strobe-disarm-fail` + `cutoff-missing`:** Verify supervisor emits `HOLD cutoff-missing` and NEVER claims `CUTOFF_ENGAGED`.
3. **Sequential `rgb-ir-rgb` Phase 3 pre-reset vs Phase 1/2 states:** Verify Phase 2 IR runs legally while Phase 1's 5 front links remain `0x1`, and `self.restore` before Phase 3 RGB cleanly resets only those 5 front links without failing on immutable links.
4. **C++ vs Rust reservation parser parity:** With `cpp-unknown` removed from `validity.txt`, verify every valid and invalid reservation/contract fixture receives the identical verdict from C++ `reservation_oracle` and Rust `parse_reservation` / `parse_contract`.
5. **Round-independence enforcement (item 58):** Verify negative unit tests fail `verify_rounds` if Round 2 reuses Round 1's nonce, copies a receipt directory, mixes `judged-by` digests, or includes a `DEVELOPMENT-RUN` stamp.

---

## Host Readiness Snapshot (Verified 2026-12-05)

- Protected inputs intact:
  - `$PREREQ`: `/home/wisbfime/.local-tasks/irlume-1379-stage-b-prerequisites.DGUMoc` (`2.2 GiB`)
  - `$LINUX`: pinned clean `988117cc1bb17338c586a4e21ade88b5397eac33` checkout staged in private `/tmp` scratch (`2.1 GiB`)
- Disk & RAM capacity (Archhost, 2026-12-05):
  - `/tmp` (`tmpfs`): `14 GiB` free (`>= 8 GiB` required for guest builds)
  - `/mnt/archhost-hdd`: `47 GiB` free (recommended location for the Stage C git worktree because `/` is at `99%` / ~`8.9 GiB` free)
  - `MemAvailable`: `18.5+ GiB` (`>= 12 GiB` required)

---

## Owner Decisions & Approval Required Before Execution

Per Design Spec Section 9, Stage C does **not** begin until the owner reviews this draft and confirms:

1. **Plan & Scope Approval:** Approve this Stage C plan (`22` `OP_CASES` covering `B04`--`B11` + `63` regression cases = `85` cases across `2` rounds) and the `<= 4` development-build cap.
2. **`kernfs` Identity Unification (Seam 1):** Confirm unifying `1379-lab-capture` (`SysNode::open` and `same_node`) on `/sys/dev/char/<maj>:<min>` `kernfs` inodes with an injectable sysfs root for host unit tests.
3. **`rgb-ir-rgb` Phase 3 Pre-Reset (Seam 4):** Confirm resetting the 5 mutable front links via `self.restore(reservation)` inside `operation.rs:rgb_phase` before spawning Phase 3 `/lab/rgb-helper`.
4. **Item 58 Inclusion (Seam 10):** Confirm resolving Stage A deferred item 58 (`verify_rounds` distinct-nonce enforcement) in Stage C.
5. **Workspace & Execution Mode:** Confirm placing the Stage C worktree under `/mnt/archhost-hdd/` (keeping `/` free) and select execution mode:
   - **Subagent-driven** (fresh subagent per task + two-stage review, recommended), or
   - **Native inline execution** (`executing-plans`).

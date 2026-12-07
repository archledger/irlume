# Pre-G3q Preparation: Owner G1 Sign-off, Read-Only Passive Inventory, Real-Kernel Observer Design, and Offline Lab Hardening

**Status:** Active offline Pre-G3q preparation (`Part of #1379.`, baseline `origin/main` `055eb69962463e135a4d326a16fb5e639b422063`, following owner approval of Rung 4 G1 on `2026-12-07`). Owner approval of Rung 4 (G1) closes **Precondition #1 only**. This plan does **not** authorize Rung 5 (B12 / G3q), executing passive hardware inventory on a physical unit without separate operator consent and approval, device access, opening any camera for streaming or writing, product code changes, enrollment, authentication, PAM, credential release, or contacting the reporter. **No independent physical end-of-emission cutoff exists or is verified today, and no calibrated independent optical detector exists or is qualified today.**

This plan advances Pre-G3q preparation under [ADR-0041](../../architecture/adr/0041-admission-first-embedded-ir.md), [ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md), [Native Backend Design](../specs/2026-11-28-embedded-book2-native-backend-design.md), and the owner-approved [Rung 4 (G1) Review Specification](../specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md).

## Role and Boundaries

- **Purpose:** Record owner G1 approval (Precondition #1 only), deliver primary-source engineering specifications for Precondition #2 (read-only passive inventory), Precondition #3 (real-kernel `ipu3-cio2`, `ipu3-imgu`, and `ov7251` tracefs observer seams), and Preconditions #4-#6 / `R-11` (IEC 62471 NIR safety, sealed-chassis cutoff/barrier feasibility, calibrated detector protocol, and rollback-resistant hold witness), implement and unit-test the standalone read-only passive inventory collector (`passive_inventory.py`), and land surgical offline lab hardening for `R-09`, `R-10`, and `R-14` without regressing any existing guest case, UAPI witness, C++/Rust oracle fixture, or Rust test.
- **Strict B11 scope:** Changes are restricted exclusively to `docs/superpowers/`, `scripts/research/1379-lab-discovery/`, and `scripts/research/1379-lab-capture/`. Zero edits under `crates/`, `fuzz/`, `kcm/`, `nix/`, `packaging/`, `scripts/ci/`, `scripts/research/1379-stage-a/`, or `.github/`. Ordinary USB, fingerprint, and password routes remain untouched.
- **Anti-goals:**
  - Never equate simulated offline proofs (`B01` to `B11`, `85` guest cases, `170` receipts, `15` CI TCG cases, `257+` Rust tests, `book2_lab_sim`, `book2_lab_imgu`, `model-optics`) with real Book 2 hardware behavior, silicon readback, optical OFF, G2 readiness, or product safety.
  - Never treat public ACPI dumps, vendor notes, or reporter observations as a substitute for an approved passive inventory of the exact target unit.
  - Never run `passive_inventory.py` against a physical unit without separate approval and informed operator consent, and never open `dw9719` (`MEDIA_ENT_F_LENS`) or any device node `O_RDWR`/`O_WRONLY`.
  - Never treat software `strobe=0`, `STREAMOFF=0`, `Camera::stop()`, cached V4L2 readback, dark frames, or hold flags as a non-arming barrier or optical OFF.
  - Never contact the reporter during Pre-G3q preparation.

## Workstreams and Deliverables

1. **Owner G1 Sign-off (Precondition #1 Closed Only):**
   - Update [2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md](../specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md) and [2026-11-28-embedded-book2-native-backend-design.md](../specs/2026-11-28-embedded-book2-native-backend-design.md) to record owner approval of Rung 4 (G1) on `2026-12-07`, keeping Preconditions #2-#8 and Rung 5 (B12 / G3q) hard-blocked.
2. **Research-Backed Pre-G3q Specification:**
   - [docs/superpowers/specs/2026-12-07-embedded-book2-passive-inventory-and-observer-design.md](../specs/2026-12-07-embedded-book2-passive-inventory-and-observer-design.md) covering:
     - Verified Surface Book 2 (`Surface_Book_1832`) discrete `INT3472` (`SKC0`/`SKC1`/`SKC2`) ACPI/I2C/GPIO/`CAMP` architecture, `dw9719` VCM instantiation (and non-existence of `INT3477`), OV7251 STROBE upstream/backport status, and explicit Known vs Unknown boundaries.
     - Exact read-only passive inventory protocol, `dw9719_open()` PM-resume hazard exclusion, pure-file `libcamera` IPA signature/isolation verification, and share-safe PII redaction rules.
     - Sim-free, fault-free real-kernel `ipu3-cio2` (`R-03`, `R-04`, `R-05`), `ipu3-imgu` (`R-06`), and `ov7251` (`R-08`) instrumentation seams backed by a dedicated Linux tracefs instance (`/sys/kernel/tracing/instances/book2_lab`, `R-07`).
     - Primary-source IEC 62471 NIR photobiological limits, sealed-chassis cutoff/barrier go/no-go fork (`R-01`, `R-02`), calibrated dual-instrument NIR bench detector protocol, and TPM 2.0 `TPM_NT_COUNTER` vs external bench-observer rollback witness design (`R-11`).
3. **Read-Only Passive Inventory Collector and Synthetic Test Suite:**
   - [scripts/research/1379-lab-discovery/passive_inventory.py](../../../scripts/research/1379-lab-discovery/passive_inventory.py): pure Python standard library, strictly `O_RDONLY | O_NONBLOCK | O_CLOEXEC`, strict read-only ioctl allowlist, zero `dw9719` opens, zero `libcamera` loading, built-in share-safety validator, deterministic JSON output.
   - [scripts/research/1379-lab-discovery/test_passive_inventory.py](../../../scripts/research/1379-lab-discovery/test_passive_inventory.py): comprehensive synthetic sysfs/procfs/media/ELF/signature fixture tests plus static and runtime read-only/redaction safety audits.
4. **Surgical Offline Pre-G3q Lab Hardening (`R-09`, `R-10`, `R-14`):**
   - `R-09` (`MEDIA_LNK_FL_ANCILLARY_LINK = 0x20000000`, `MEDIA_ENT_F_LENS = 0x00020003`): 5-token `ancillary <role> <primary-entity> <ancillary-entity> <0xflags>` graph record parsing and comparison in C++ (`lab/lab_contract.{h,cpp}`, `lab/test_lab_contract.cpp`) and Rust (`src/uapi/{media.rs,mod.rs}`, `native/uapi_witness.c`, `fixtures/uapi-host.txt`, `src/topology.rs`, `src/reservation.rs`, `src/dev/fake.rs`), plus new positive/negative reservation fixtures in `fixtures/reservation/` and `validity.txt` maintaining `0 cpp-unknown`. Default `contract/front.contract` stays unchanged.
   - `R-10`: `VIDIOC_QUERYCTRL` `[minimum, maximum]` bounds validation for `IrSpec.exposure` and `IrSpec.gain` during `IrPhase::preflight()` (`scripts/research/1379-lab-capture/src/ir/bind.rs`) with explicit out-of-range refusal tests; optional `--camera-id <id>` exact contract camera-ID check in `scripts/research/1379-lab-discovery/rgb-helper/{rgb_helper.cpp,rgb_helper_output.h,rgb_helper_output.cpp,test_rgb_helper.cpp}` (default omitted keeps existing guest invocations unchanged).
   - `R-14`: `O_PATH | O_CLOEXEC | O_NOFOLLOW` plus `fstat` `!S_ISLNK` symlink rejection (`-ELOOP`) in `install_landlock()`, conditional capability drop (`drop_capabilities()`) that never calls `SYS_capset` when sets are already empty (preserving `F_L`/`F_W` seccomp compatibility) while clearing ambient/held capabilities when present, and verified `PR_SET_DUMPABLE=0` / `PR_GET_DUMPABLE == 0` enforcement in `scripts/research/1379-lab-discovery/rgb-helper/{rgb_helper_sandbox.h,rgb_helper_sandbox.cpp,test_rgb_helper.cpp}`.
5. **Full-Tree G1 Digest Re-Lock and Verification:**
   - Update `verify_g1_stack.py`, `test_verify_g1_stack.py`, and the `g1-stack-digests` table in `2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md` so the updated stack, `passive_inventory.py`, `test_passive_inventory.py`, new reservation fixtures, and new `2026-12-07` documents are fully machine-verified.

## Automated Verification Gates

All commands below must pass cleanly on the final signed commit without touching host devices or product paths:

```sh
cargo +1.88.0 fmt --manifest-path scripts/research/1379-lab-capture/Cargo.toml --check
cargo +1.88.0 clippy --manifest-path scripts/research/1379-lab-capture/Cargo.toml --all-targets --locked --offline -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo +1.88.0 doc --manifest-path scripts/research/1379-lab-capture/Cargo.toml --locked --offline --no-deps
IRLUME_LAB_LINUX=<pinned-linux-988117cc> python3 -B scripts/research/1379-lab-discovery/verify_g1_stack.py
IRLUME_LAB_LINUX=<pinned-linux-988117cc> python3 -B -m unittest scripts/research/1379-lab-discovery/test_verify_g1_stack.py scripts/research/1379-lab-discovery/test_passive_inventory.py scripts/research/1379-lab-discovery/test_ci_workflow.py scripts/research/1379-lab-discovery/test_lab_cio2.py scripts/research/1379-lab-discovery/test_verify_op.py -v
BOOK2_LAB_UAPI=<exported-988117cc-uapi> IRLUME_LAB_LINUX=<pinned-linux-988117cc> python3 -B -m unittest discover -s scripts/research/1379-lab-discovery -p test_run_discovery.py -v
python3 -B -m unittest discover -s scripts/research/1379-lab-capture -v
python3 -B -m unittest discover -s scripts/research/1379-lab-boot -v
python3 -B scripts/check-agents-md.py
python3 -B scripts/ci/sync-docs.py --check
bash scripts/check-action-pins.sh
python3 -B scripts/research/1379-lab-capture/run_host.py <scratch-dir> <exported-988117cc-uapi>
```

## Remaining Rung 5 (B12 / G3q) Hard Blockers

Closing Precondition #1 (owner G1 approval) does **not** authorize Rung 5. Preconditions #2 through #8 from [G1 Review Specification Section 5.3](../specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md#53-rung-5-b12-and-g3q-hard-gate-preconditions) all remain closed:

- **Precondition #2 (Proposal):** Separately approved execution and review of a passive inventory on the exact `Surface_Book_1832` i5-7300U unit.
- **Precondition #3 (Proposal):** Built and audited real-unit Book 2 boot image, real-kernel `ipu3-cio2`/`ipu3-imgu`/`ov7251` tracefs observer patches, persistent rollback-witness storage selection, and attended G3q recovery protocol.
- **Precondition #4 (Execution, non-arming):** Authorized hardware documentation + calibrated measurement of STROBE standby/power-up pad levels and the emitter driver IC + separately reviewed independent non-arming barrier (or explicit Precondition #7 owner decision on the sealed-chassis fork).
- **Precondition #5 (Execution, armed):** Designed, reviewed, and verified **independent physical end-of-emission cutoff** (does not exist today).
- **Precondition #6 (Execution, armed):** Designed, reviewed, and verified **calibrated independent optical detector** and continuous monitoring protocol (does not exist today).
- **Precondition #7 (Approval):** Separate owner approval of the exact runnable B12 / G3q protocol.
- **Precondition #8 (Execution):** Explicit, informed consent from the exact-unit operator to that exact reviewed runnable protocol (zero contact with the reporter during Pre-G3q preparation).

# Rung 4 (G1): Book 2 Instrumented Stack and Independent Bounded Safety Review Plan

**Status:** Prepared 2026-12-06 for owner G1 review (`Part of #1379.`, baseline `origin/main` `fae6ef48c5ec0239e3ad86f0e22d40755d00d7cc`, after Rung 3 `#1500`). This plan covers **Rung 4 (G1) offline review only**. It does **not** authorize Rung 5 (B12 / G3q), passive hardware inventory, device access, opening any camera, product code changes, enrollment, authentication, PAM, credential release, or contacting the reporter. **No independent physical end-of-emission cutoff and no calibrated independent optical detector exist or are verified today.**

This plan defines **Rung 4 (G1 review)** of the Book 2 simulated native backend delivery ladder in [docs/superpowers/specs/2026-11-28-embedded-book2-native-backend-design.md](../specs/2026-11-28-embedded-book2-native-backend-design.md#9-delivery-ladder), governed by [ADR-0041](../../architecture/adr/0041-admission-first-embedded-ir.md) and [ADR-0042](../../architecture/adr/0042-embedded-book2-rgb-ir-class.md).

## Role and Boundaries

- **Purpose:** Deliver an evidence-backed, line-cited pretrial G1 review package for the exact candidate board (`Surface_Book_1832`, 13.5-inch Core i5-7300U), the exact reviewed instrumented lab stack at `fae6ef48`, Design Spec Section 10's two G1 open items, and the independent bounded lab safety prerequisites required before Rung 5 (B12 / G3q) can ever be proposed or approved.
- **Pretrial scope only (ADR-0041 Section 11, ADR-0042 Section 1, Lab Boundary Design Section 3):** G1 sets the conditions under which an exact reviewed instrumented stack may later be considered for a separately approved G3q trial. It produces no hardware observations, no optical measurements, no G2 local slot qualification, and no permission to run on a physical unit.
- **Strict B11 scope:** Changes are restricted exclusively to `docs/superpowers/` and `scripts/research/1379-lab-discovery/`. Zero edits under `crates/`, `fuzz/`, `kcm/`, `nix/`, `packaging/`, `scripts/ci/`, `scripts/research/1379-stage-a/`, or `.github/`. Ordinary USB, fingerprint, and password routes remain untouched.
- **Anti-goals:**
  - Never equate simulated offline proofs (`B01` to `B11`, `85` guest cases, `170` receipts, `15` CI TCG cases, `257` Rust tests, `book2_lab_sim`, `book2_lab_imgu`, `model-optics`) with real Book 2 hardware behavior, silicon readback, optical OFF, G2 readiness, or product safety.
  - Never treat reporter observations (`Surface_Book_1832`, Core i5-7300U, UEFI `394.779.768`, `7.3.5-arch1-1-surface`, rebuilt OV7251 DKMS backport, local libcamera `0.8.0`) as an allowlist, passive inventory, or pinned loaded stack.
  - Never treat software `strobe=0`, `STREAMOFF=0`, `Camera::stop()`, cached control readback, dark frames, or hold flags as a non-arming barrier or optical OFF evidence.
  - Never contact the reporter during Rung 4.

## Offline Review Methodology

Rung 4 executes four read-only technical audits against `origin/main` (`fae6ef48c5ec0239e3ad86f0e22d40755d00d7cc`), pinned Linux `v7.3.5` (`988117cc1bb17338c586a4e21ade88b5397eac33`), pinned libcamera `v0.8.0` (`df8e348d64b4932a0676256ed24f0da3ee9438bc`), and the published OV7251 backport snapshot `antoine79/surface-ir-camera` (`0126416f472674c47f652f4062ca4e69db4e70a8`), then binds every audited artifact to machine-enforced digest and patch-hygiene checks:

1. **Kernel, CIO2 Instrumentation, Receiver Readback, and OV7251 Audit:**
   - Line-by-line review of all 19 hunks of `cio2-instrumentation.patch` and the HAL boundary of `cio2-port.patch`, verifying `lab_cio2.py check`, `lab_cio2.py check-pristine`, `lab_cio2.py materialize`, and clean `git apply --check` onto pristine Linux `988117cc`.
   - Primary-source resolution of Design Spec Section 10 G1 item #2 (CIO2 receiver-disable MMIO readback semantics vs unpolled candidate hardware status registers in `ipu3-cio2.h`).
   - Exact line-level diff of `antoine79/surface-ir-camera@0126416f` `ov7251.c` vs mainline `988117cc` `ov7251.c`, exact G1 kernel/module fingerprint contract (`srcversion`, ELF build-ID notes, `taint`, parameters, `sig_enforce`, `lockdown`), and real-kernel ftrace observer seam requirements.
2. **Userspace Stack and IPA Route Audit:**
   - Primary-source resolution of Design Spec Section 10 G1 item #1 (libcamera `v0.8.0` threaded-vs-isolated IPA mechanics, why the reporter's local `cam` output is indeterminate, and how the audited G1/lab stack settles threaded-only execution by construction).
   - Line-by-line audit of all 9 files in `libcamera/book2-lab.patch`, `lab_guard.{h,cpp}`, `lab_contract.{h,cpp}`, `rgb_helper.cpp`, `rgb_helper_sandbox.{h,cpp}` (`F_H`/`F_L`/`F_W` seccomp + Landlock ABI >= 5 + capability/cgroup confinement), `discovery_supervisor.cpp`, and Rust `1379-lab-capture` (`capture-worker`, two-stage memfd sealing, `*at` synced journal, IR arm/disarm invariants, `Exit::Hold` descriptor parking, B11 `guards.py`).
3. **Candidate Board Contract and Independent Bounded Safety Mapping:**
   - Strict four-tier provenance separation (source-verified facts vs non-authoritative reporter observations vs passive-inventory unknowns vs G3q hardware measurements).
   - Explicit independent bounded safety prerequisites: non-arming barrier criteria, independent physical end-of-emission cutoff, calibrated independent optical detector protocol, rollback-resistant durable hold store, attended G3q recovery, and class-wide `authorization_instance` retirement.
   - Authoritative `B01` to `B11` offline proof closure matrix aligned strictly to [Lab Boundary Design Section 4](../specs/2026-11-28-embedded-book2-lab-boundary-design.md#4-offline-acceptance-and-separate-device-gate) and complete `B12` (Rung 5 / G3q) hard-blocker checklist.
4. **Automated Stack-Integrity Verification and Adversarial Verification:**
   - Implement `verify_g1_stack.py` and `test_verify_g1_stack.py` so any unreviewed drift in pinned upstream SHAs, audited patch/source SHA-256 digests, CIO2 patch applicability, doc links, or non-authorization / safety-blocker markers immediately fails unit tests and Rung 3 CI discovery (`unittest discover -s scripts/research/1379-lab-discovery`).

## Deliverables

1. This Rung 4 (G1) plan: [docs/superpowers/plans/2026-12-06-embedded-book2-native-backend-rung-4-g1.md](2026-12-06-embedded-book2-native-backend-rung-4-g1.md).
2. Complete G1 review specification: [docs/superpowers/specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md](../specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md).
3. Design specification update (Section 9 delivery ladder status and Section 10 G1 open-item resolutions): [docs/superpowers/specs/2026-11-28-embedded-book2-native-backend-design.md](../specs/2026-11-28-embedded-book2-native-backend-design.md).
4. Automated G1 stack-integrity verifier and tamper-rejection test suite:
   - [scripts/research/1379-lab-discovery/verify_g1_stack.py](../../../scripts/research/1379-lab-discovery/verify_g1_stack.py)
   - [scripts/research/1379-lab-discovery/test_verify_g1_stack.py](../../../scripts/research/1379-lab-discovery/test_verify_g1_stack.py)

## Automated Verification Gates

Every command below must pass cleanly on the final committed head before Rung 4 is submitted for owner review (with no host modifications and no hardware access):

```sh
python3 -B scripts/research/1379-lab-discovery/verify_g1_stack.py
python3 -B -m unittest scripts/research/1379-lab-discovery/test_verify_g1_stack.py -v
IRLUME_LAB_LINUX=<pinned-linux-988117cc> python3 -B -m unittest scripts/research/1379-lab-discovery/test_verify_g1_stack.py -v
python3 -B -m unittest discover -s scripts/research/1379-lab-discovery -p test_ci_workflow.py -v
IRLUME_LAB_LINUX=<pinned-linux-988117cc> python3 -B -m unittest discover -s scripts/research/1379-lab-discovery -p test_lab_cio2.py -v
python3 -B -m unittest discover -s scripts/research/1379-lab-discovery -p test_verify_op.py -v
python3 -B -m unittest discover -s scripts/research/1379-lab-capture -v
python3 -B -m unittest discover -s scripts/research/1379-lab-boot -v
python3 -B scripts/check-agents-md.py
python3 -B scripts/ci/sync-docs.py --check
bash scripts/check-action-pins.sh
python3 -B scripts/research/1379-lab-capture/run_host.py <scratch-dir> <exported-988117cc-uapi>
```

Because `.github/workflows/book2-lab.yml` runs `unittest discover -s scripts/research/1379-lab-discovery -v` with `IRLUME_LAB_LINUX` set to pinned Linux `988117cc`, `test_verify_g1_stack.py` runs automatically in the Rung 3 CI lane without editing `.github/workflows/book2-lab.yml`.

## Explicit Non-Goals and Rung 5 (B12 / G3q) Hard Blockers

Completing and merging Rung 4 (G1) does **not** advance to Rung 5. All eight hard-gate preconditions enumerated in [Section 5.3 of the G1 review specification](../specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md#53-rung-5-b12-and-g3q-hard-gate-preconditions) remain closed today, separated into proposal prerequisites (1 to 3), hardware-test execution safety gates (4 to 6), and final approval/execution gates (7 to 8):

1. **Proposal:** Explicit owner approval of this Rung 4 (G1) review package.
2. **Proposal:** Separate approval and completion of a passive inventory of the exact `Surface_Book_1832` i5-7300U unit.
3. **Proposal:** A real-unit dedicated Book 2 boot, fault-free real-kernel tracefs/ftrace observer (`ipu3-cio2`, `ipu3-imgu`, `ov7251` with per-CPU drop/overrun counters and zero `book2_lab_sim` coupling), real-hardware ancillary lens link handling (`dw9719`), persistent rollback-resistant hold store design, and attended G3q recovery protocol.
4. **Execution (non-arming):** Authorized hardware documentation + calibrated measurement of STROBE standby/power-up pad levels and the emitter driver IC, plus a separately reviewed independent hardware/electrical non-arming barrier.
5. **Execution (armed):** A designed, reviewed, and verified **independent physical end-of-emission cutoff** (does not exist today).
6. **Execution (armed):** A designed, reviewed, and verified **calibrated independent optical detector** and continuous monitoring protocol (does not exist today).
7. **Approval and execution:** Separate owner approval of that exact B12 / G3q boot, scope, optical limits, evidence handling, and recovery protocol.
8. **Approval and execution:** Explicit, informed consent from the exact-unit operator to that exact reviewed runnable protocol (never inferred from prior willingness to test; zero contact with the reporter during Rung 4).

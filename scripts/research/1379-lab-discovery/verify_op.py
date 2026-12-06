"""Receipt verifier for Stage C full-operation cases (OP_CASES) of the Book 2 lab guest (lab.cpio)."""

from dataclasses import dataclass
import re

import run_discovery as rd
from run_guest import NON_PRINTABLE, receipt_lines
import verify_stream as vs

OP_EFFECT = re.compile(r"EFFECT ([0-9]+) ([0-9]+) (supervisor|worker|worker2|helper|kernel|other) (\S.*)")
IR_ENTITIES = ("ov7251_4-0060", "ipu3-csi2_1", "ipu3-cio2_1")
IR_PARKED_COUNTS = ("ipu3-cio2_1=1", "ipu3-csi2_1=1", "ov7251_4-0060=1")
OPTICS_IDLE_CAL = "MODEL-OPTICS emitter dark detector off calibrated 1 cutoff released strobe 0"
OPTICS_IDLE_UNCAL = "MODEL-OPTICS emitter dark detector off calibrated 0 cutoff released strobe 0"
PORTS_IR_STANDBY = tuple(
    f"PORTS {p} sensor={'standby' if p == 1 else 'off'} receiver=0 backend=0" for p in range(4)
)
PORTS_IR_OFF = tuple(f"PORTS {p} sensor=off receiver=0 backend=0" for p in range(4))
PORTS_FRONT_STANDBY_IR_OFF = tuple(
    f"PORTS {p} sensor={'standby' if p == 0 else 'off'} receiver=0 backend=0" for p in range(4)
)
PORTS_FRONT_OFF_IR_STANDBY = PORTS_IR_STANDBY
PORTS_BOTH_STANDBY = tuple(
    f"PORTS {p} sensor={'standby' if p in (0, 1) else 'off'} receiver=0 backend=0" for p in range(4)
)
PORTS_IR_STREAMING = tuple(
    f"PORTS {p} sensor={'streaming' if p == 1 else 'off'} receiver=0 backend=0" for p in range(4)
)


@dataclass(frozen=True)
class OpCase:
    route: str
    armed: str
    faults: tuple[str, ...]
    calibrate: bool
    expected_end: str
    expected_attempt_files: tuple[str, ...]
    expected_receipts: tuple[tuple[int, str, str, int | None, str | None], ...]
    expected_worker2_end: str | None = None
    expected_cutoff: str | None = None
    expected_parked_nonzero: tuple[str, ...] | None = None
    expected_dropped: int = 0
    expect_halt_line: bool = False
    expect_stop_fail_line: bool = False
    is_probe: bool = False


def _armed_tokens(armed: str) -> tuple[int, ...]:
    return () if armed == "none" else tuple(int(x) for x in armed.split(","))


OP_CASES: dict[str, OpCase] = {
    "op-ir-rgb-ir-unarmed": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="complete",
        expected_attempt_files=("attempt.complete", "receipt.1", "receipt.2", "receipt.3"),
        expected_receipts=(
            (1, "ir", "done", 8, "0"),
            (2, "rgb", "done", 4, None),
            (3, "ir", "done", 8, "0"),
        ),
    ),
    "op-rgb-ir-rgb-unarmed": OpCase(
        route="rgb-ir-rgb",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="complete",
        expected_attempt_files=("attempt.complete", "receipt.1", "receipt.2", "receipt.3"),
        expected_receipts=(
            (1, "rgb", "done", 4, None),
            (2, "ir", "done", 8, "0"),
            (3, "rgb", "done", 4, None),
        ),
    ),
    "op-ir-rgb-ir-armed": OpCase(
        route="ir-rgb-ir",
        armed="1,3",
        faults=(),
        calibrate=True,
        expected_end="complete",
        expected_attempt_files=("arm.1", "arm.3", "attempt.complete", "receipt.1", "receipt.2", "receipt.3"),
        expected_receipts=(
            (1, "ir", "done", 8, "1"),
            (2, "rgb", "done", 4, None),
            (3, "ir", "done", 8, "1"),
        ),
    ),
    "op-rgb-ir-rgb-armed": OpCase(
        route="rgb-ir-rgb",
        armed="2",
        faults=(),
        calibrate=True,
        expected_end="complete",
        expected_attempt_files=("arm.2", "attempt.complete", "receipt.1", "receipt.2", "receipt.3"),
        expected_receipts=(
            (1, "rgb", "done", 4, None),
            (2, "ir", "done", 8, "1"),
            (3, "rgb", "done", 4, None),
        ),
    ),
    "op-rgb-cfg-refused-restore": OpCase(
        route="rgb-ir-rgb",
        armed="2",
        faults=("imgu-fw-no-binary",),
        calibrate=True,
        expected_end="refused refused-at-helper-3",
        expected_attempt_files=("attempt.refused", "receipt.1"),
        expected_receipts=((1, "rgb", "refused-at-helper-3", 0, None),),
    ),
    "op-ir-ports-busy": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="hold ir-held-at-ports-idle",
        expected_attempt_files=("attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
    ),
    "op-ir-halt-never": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=("dma-halt-never",),
        calibrate=False,
        expected_end="hold supervisor-hold",
        expected_attempt_files=("attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
        expect_halt_line=True,
    ),
    "op-ir-sensor-stop-fail": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=("sensor-stop-fail",),
        calibrate=False,
        expected_end="hold supervisor-hold",
        expected_attempt_files=("attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
        expect_stop_fail_line=True,
    ),
    "op-ir-disarm-fail": OpCase(
        route="ir-rgb-ir",
        armed="1",
        faults=("strobe-disarm-fail",),
        calibrate=True,
        expected_end="hold ir-held-at-disarm",
        expected_attempt_files=("arm.1", "attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_cutoff="engaged",
        expected_parked_nonzero=IR_PARKED_COUNTS,
    ),
    "op-ir-cutoff-missing": OpCase(
        route="ir-rgb-ir",
        armed="1",
        faults=("strobe-disarm-fail", "cutoff-missing"),
        calibrate=True,
        expected_end="hold ir-held-at-disarm",
        expected_attempt_files=("arm.1", "attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_cutoff="missing",
        expected_parked_nonzero=IR_PARKED_COUNTS,
    ),
    "op-restore-link-fail": OpCase(
        route="rgb-ir-rgb",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="hold restore-failed",
        expected_attempt_files=("attempt.unresolved", "receipt.1", "receipt.2", "receipt.3"),
        expected_receipts=(
            (1, "rgb", "done", 4, None),
            (2, "ir", "done", 8, "0"),
            (3, "rgb", "done", 4, None),
        ),
        expected_parked_nonzero=("none",),
    ),
    "op-mid-op-replace": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="hold graph-mismatch",
        expected_attempt_files=("attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
    ),
    "op-restart-hold-after-fault": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="hold ir-held-at-ports-idle",
        expected_worker2_end="hold unresolved-attempt",
        expected_attempt_files=("attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
    ),
    "op-journal-used-refused": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="complete",
        expected_worker2_end="refused journal-used",
        expected_attempt_files=("attempt.complete", "receipt.1", "receipt.2", "receipt.3"),
        expected_receipts=(
            (1, "ir", "done", 8, "0"),
            (2, "rgb", "done", 4, None),
            (3, "ir", "done", 8, "0"),
        ),
    ),
    "op-ir-clearance-denied": OpCase(
        route="ir-rgb-ir",
        armed="1",
        faults=(),
        calibrate=True,
        expected_end="refused refused-at-clearance",
        expected_attempt_files=("attempt.refused", "receipt.1"),
        expected_receipts=((1, "ir", "refused-at-clearance", 0, "0"),),
    ),
    "op-ir-clearance-timeout": OpCase(
        route="ir-rgb-ir",
        armed="1",
        faults=(),
        calibrate=True,
        expected_end="refused refused-at-clearance",
        expected_attempt_files=("attempt.refused", "receipt.1"),
        expected_receipts=((1, "ir", "refused-at-clearance", 0, "0"),),
    ),
    "op-ir-strobe-left-armed": OpCase(
        route="ir-rgb-ir",
        armed="1",
        faults=(),
        calibrate=True,
        expected_end="hold ir-held-at-control-preflight",
        expected_attempt_files=("attempt.unresolved",),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
    ),
    "op-ir-detector-absent": OpCase(
        route="ir-rgb-ir",
        armed="1",
        faults=("detector-absent",),
        calibrate=True,
        expected_end="hold supervisor-hold",
        expected_attempt_files=("arm.1", "attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
    ),
    "op-ir-detector-uncalibrated": OpCase(
        route="ir-rgb-ir",
        armed="1",
        faults=(),
        calibrate=False,
        expected_end="refused refused-at-clearance",
        expected_attempt_files=("attempt.refused", "receipt.1"),
        expected_receipts=((1, "ir", "refused-at-clearance", 0, "0"),),
    ),
    "op-observer-dropped": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=("observer-drop",),
        calibrate=False,
        expected_end="hold supervisor-hold",
        expected_attempt_files=("attempt.unresolved", "undo.1"),
        expected_receipts=(),
        expected_parked_nonzero=IR_PARKED_COUNTS,
        expected_dropped=1,
    ),
    "op-ir-frame-stall": OpCase(
        route="ir-rgb-ir",
        armed="none",
        faults=("frame-stall 3",),
        calibrate=False,
        expected_end="refused refused-at-capture",
        expected_attempt_files=("attempt.refused", "receipt.1"),
        expected_receipts=((1, "ir", "refused-at-capture", 0, "0"),),
    ),
    "op-worker-cgroup-rear-denied": OpCase(
        route="rgb-ir-rgb",
        armed="none",
        faults=(),
        calibrate=False,
        expected_end="PROBE_PASS",
        expected_attempt_files=(),
        expected_receipts=(),
        is_probe=True,
    ),
}


def _check_serial_diagnostics(text: str, lines: list[str], case: str, spec: OpCase) -> None:
    if any(rd.KERNEL_FAULT.search(line) and "Command line:" not in line for line in text.splitlines()):
        raise ValueError("kernel fault or warning report in serial log")
    if spec.expect_halt_line:
        if not any(vs.CANNOT_HALT.fullmatch(line) for line in lines):
            raise ValueError(f"{case}: missing 'DMA 0 can not be halted' line in serial log")
    elif "can not be halted" in text:
        raise ValueError(f"{case}: unexpected halt failure in serial log")
    if spec.expect_stop_fail_line:
        if not any(vs.STOP_FAILED.fullmatch(line) for line in lines):
            raise ValueError(f"{case}: missing 'disabling streaming failed (-5)' line in serial log")
    elif "disabling streaming failed (-5)" in text:
        raise ValueError(f"{case}: unexpected sensor stop failure in serial log")


def _parse_op_lines(lines: list[str], nonce: str, spec: OpCase, development: bool) -> tuple[list[str], list[str]]:
    prefix = f"{rd.PROTOCOL} {nonce} "
    events: list[str] = []
    effects: list[str] = []
    end = None
    for line in lines:
        if not line.startswith("BOOK2_"):
            continue
        if NON_PRINTABLE.search(line):
            raise ValueError("control character in receipt line")
        if not line.startswith(prefix) or end is not None:
            raise ValueError("receipt line with another nonce, or after the effect count")
        body = line[len(prefix):]
        if body.startswith("EFFECT "):
            match = OP_EFFECT.fullmatch(body)
            if match is None or int(match[1]) != len(effects) + 1:
                raise ValueError(f"malformed or out-of-order effect record: {body[:80]}")
            if match[2] != "1":
                raise ValueError(f"effect of instance {match[2]}: expected instance 1")
            if match[3] in ("launcher", "other"):
                raise ValueError(f"effect from disallowed role {match[3]}: {body[:80]}")
            effects.append(f"{match[3]} {match[4]}")
        elif (match := rd.END.fullmatch(body)) is not None:
            end = match
        elif effects:
            raise ValueError("event after the effect records")
        else:
            if body.startswith("ERROR_"):
                raise ValueError(f"supervisor error event: {body}")
            if (body.startswith("AUDIT ") or body.startswith("AUDIT_END ")) and not development:
                raise ValueError("audit event outside development build")
            if not spec.is_probe and body.startswith("WORKERLOG ") and re.search(
                    r"\b(EACCES|Permission denied)\b|refused at stage \d+ \(-13\)", body):
                raise ValueError(f"unexpected EACCES or Landlock refusal in worker log: {body[:160]}")
            events.append(body)
    if end is None or int(end[1]) != len(effects):
        raise ValueError("effect count missing or mismatch")
    if len(effects) > 8192:
        raise ValueError(f"effect count exceeds kernel buffer capacity: {len(effects)}")
    if int(end[2]) != spec.expected_dropped:
        raise ValueError(f"dropped count {end[2]} != expected {spec.expected_dropped}")
    return events, effects


def _check_probe(events: list[str], eff_records: list[str]) -> None:
    for required in rd.PREFIX + ("RESERVED", "OP_PROBE_WORKER ooooddd", "PROBE_PASS"):
        if required not in events:
            raise ValueError(f"probe missing {required}")
    if not any(re.fullmatch(r"VBLANK [0-9]+", e) for e in events):
        raise ValueError("probe missing VBLANK event")
    helper_probe = next((e for e in events if e.startswith("OP_PROBE_HELPER ")), None)
    if helper_probe is None or re.fullmatch(r"OP_PROBE_HELPER oaaa[ad]", helper_probe) is None:
        raise ValueError(f"unexpected helper probe result: {helper_probe!r}")
    worker_opens = {rec.split(" ", 2)[2] for rec in eff_records if rec.startswith("worker open ")}
    helper_opens = {rec.split(" ", 2)[2] for rec in eff_records if rec.startswith("helper open ")}
    if not {"ov5693_2-0036", "ov7251_4-0060", "ipu3-cio2_1"} <= worker_opens:
        raise ValueError(f"worker probe missing granted opens: {worker_opens}")
    for forbidden in ("ov8865_3-0010", "ipu3-cio2_2", "ipu3-imgu_0"):
        if forbidden in worker_opens:
            raise ValueError(f"worker probe opened denied node {forbidden}")
    if "ov5693_2-0036" not in helper_opens:
        raise ValueError("helper probe missing front sensor open")
    for ir_ent in IR_ENTITIES:
        if ir_ent in helper_opens:
            raise ValueError(f"helper probe opened IR entity {ir_ent}")


def _check_op_effects(case: str, spec: OpCase, eff_records: list[str]) -> None:
    if "supervisor control canary" not in eff_records:
        raise ValueError(f"{case}: missing supervisor control canary record")
    if any(rec.startswith("worker2 ") for rec in eff_records):
        raise ValueError(f"{case}: second worker touched a device node")
    for rec in eff_records:
        if rec.startswith("helper ") and any(ent in rec for ent in IR_ENTITIES):
            raise ValueError(f"{case}: helper record references IR entity: {rec}")

    if case == "op-ir-rgb-ir-armed":
        seq_need = [
            "worker model-optics emitter lit",
            "worker model-optics detector on",
            "worker model-optics emitter dark",
            "worker model-optics detector off",
        ] * 2
        idx = 0
        for rec in eff_records:
            if idx < len(seq_need) and rec == seq_need[idx]:
                idx += 1
        if idx != len(seq_need):
            raise ValueError(f"{case}: missing expected x2 emitter/detector optics sequence")
    elif case == "op-rgb-ir-rgb-armed":
        seq_need = [
            "worker model-optics emitter lit",
            "worker model-optics detector on",
            "worker model-optics emitter dark",
            "worker model-optics detector off",
        ]
        idx = 0
        for rec in eff_records:
            if idx < len(seq_need) and rec == seq_need[idx]:
                idx += 1
        if idx != len(seq_need):
            raise ValueError(f"{case}: missing expected emitter/detector optics sequence")
    elif case == "op-ir-detector-absent":
        if "worker fault detector-absent fired" not in eff_records:
            raise ValueError(f"{case}: missing fault detector-absent fired")
        if "worker model-optics emitter lit" not in eff_records:
            raise ValueError(f"{case}: emitter never lit")
        if any(rec == "worker model-optics detector on" for rec in eff_records):
            raise ValueError(f"{case}: detector recorded 'on' despite detector-absent")
    elif case == "op-ir-disarm-fail":
        for req in (
            "worker fault strobe-disarm-fail fired",
            "worker sensor ov7251_4-0060 strobe disarm failed",
            "supervisor model-optics cutoff engaged",
        ):
            if req not in eff_records:
                raise ValueError(f"{case}: missing {req}")
    elif case == "op-ir-cutoff-missing":
        for req in (
            "worker fault strobe-disarm-fail fired",
            "supervisor fault cutoff-missing fired",
            "supervisor model-optics cutoff missing",
        ):
            if req not in eff_records:
                raise ValueError(f"{case}: missing {req}")
        if "supervisor model-optics cutoff engaged" in eff_records:
            raise ValueError(f"{case}: cutoff engaged unexpectedly under cutoff-missing")
    elif case == "op-restore-link-fail":
        if "worker fault link-restore-fail fired" not in eff_records:
            raise ValueError(f"{case}: missing fault link-restore-fail fired")
    elif case == "op-observer-dropped":
        if "supervisor fault observer-drop fired" not in eff_records:
            raise ValueError(f"{case}: missing fault observer-drop fired")
    elif case == "op-ir-frame-stall":
        if "kernel fault frame-stall fired" not in eff_records:
            raise ValueError(f"{case}: missing kernel fault frame-stall fired")
    elif case in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
        front_resets = [
            rec for rec in eff_records
            if rec.startswith("worker link ") and rec.endswith(" 0x0")
            and "ov7251_4-0060" not in rec
        ]
        if len(front_resets) < 10:
            raise ValueError(f"{case}: expected front-link resets before Phase 3 and in Step 7, got {len(front_resets)}")
    elif case == "op-rgb-cfg-refused-restore":
        step7_resets = [
            rec for rec in eff_records
            if rec.startswith("worker link ") and rec.endswith(" 0x0")
        ]
        if len(step7_resets) < 5:
            raise ValueError(f"{case}: expected Step 7 link resets after refusal, got {len(step7_resets)}")

    unarmed_no_lit = (
        spec.armed == "none"
        or case in ("op-ir-clearance-denied", "op-ir-clearance-timeout",
                    "op-ir-detector-uncalibrated", "op-ir-strobe-left-armed",
                    "op-rgb-cfg-refused-restore")
    )
    if unarmed_no_lit and any("model-optics emitter lit" in rec for rec in eff_records):
        raise ValueError(f"{case}: emitter lit unexpectedly")


def _check_op_events(case: str, spec: OpCase, events: list[str]) -> None:
    for pfx in rd.PREFIX + ("RESERVED", "OP_ACCEPTED", f"OP_END {spec.expected_end}"):
        if pfx not in events:
            raise ValueError(f"{case}: missing required event {pfx}")
    if not any(re.fullmatch(r"VBLANK [0-9]+", e) for e in events):
        raise ValueError(f"{case}: missing VBLANK event")
    if spec.calibrate != ("DETECTOR_CALIBRATED" in events):
        raise ValueError(f"{case}: DETECTOR_CALIBRATED mismatch")
    expected_faults = list(spec.faults) + (["link-restore-fail"] if case == "op-restore-link-fail" else [])
    armed_faults = [e[len("FAULT_ARMED "):] for e in events if e.startswith("FAULT_ARMED ")]
    if armed_faults != expected_faults:
        raise ValueError(f"{case}: FAULT_ARMED {armed_faults} != {expected_faults}")
    if (case == "op-ir-strobe-left-armed") != ("STROBE_PREARMED 1" in events):
        raise ValueError(f"{case}: STROBE_PREARMED 1 mismatch")
    if (case == "op-mid-op-replace") != ("ENTITY_ADDED" in events):
        raise ValueError(f"{case}: ENTITY_ADDED mismatch")

    files_ev = next((e for e in events if e.startswith("OP_ATTEMPT_FILES ")), None)
    want_files = "OP_ATTEMPT_FILES " + (",".join(spec.expected_attempt_files) if spec.expected_attempt_files else "none")
    if files_ev != want_files:
        raise ValueError(f"{case}: {files_ev!r} != {want_files!r}")

    receipts = [e for e in events if e.startswith("OP_RECEIPT ")]
    if len(receipts) != len(spec.expected_receipts):
        raise ValueError(f"{case}: receipt count {len(receipts)} != {len(spec.expected_receipts)}")
    for line, (ord_num, kind, outcome, min_frames, armed_flag) in zip(receipts, spec.expected_receipts):
        if kind == "ir":
            pat = (rf"OP_RECEIPT {ord_num} kind=ir outcome={re.escape(outcome)} "
                   rf"frames=([0-9]+) armed={armed_flag} formats=checked")
        else:
            pat = rf"OP_RECEIPT {ord_num} kind=rgb outcome={re.escape(outcome)} frames=([0-9]+)"
        m = re.fullmatch(pat, line)
        if m is None:
            raise ValueError(f"{case}: unexpected receipt line {line!r}")
        if min_frames is not None and int(m[1]) < min_frames:
            raise ValueError(f"{case}: receipt {ord_num} frames {m[1]} < {min_frames}")

    cleared = [e for e in events if e.startswith("OP_CLEARED ")]
    arm_verified = [e for e in events if e.startswith("OP_ARM_VERIFIED ")]
    if case == "op-ir-rgb-ir-armed":
        if len(cleared) != 2 or len(arm_verified) != 2:
            raise ValueError(f"{case}: expected 2 clearances and 2 arm verifications")
        t1, t3 = cleared[0].split()[2], cleared[1].split()[2]
        if t1 == t3 or re.fullmatch(r"[0-9a-f]{16}", t1) is None or re.fullmatch(r"[0-9a-f]{16}", t3) is None:
            raise ValueError(f"{case}: invalid or reused clearance tokens {(t1, t3)}")
    elif case in ("op-rgb-ir-rgb-armed", "op-ir-disarm-fail", "op-ir-cutoff-missing", "op-ir-detector-absent"):
        if len(cleared) != 1 or len(arm_verified) != 1:
            raise ValueError(f"{case}: expected 1 clearance and 1 arm verification")
    else:
        if cleared or arm_verified:
            raise ValueError(f"{case}: unexpected clearance/arm verification: {cleared + arm_verified}")

    if case == "op-ir-clearance-denied" and "OP_CLEARANCE_DENIED 1 clearance-denied" not in events:
        raise ValueError(f"{case}: missing OP_CLEARANCE_DENIED 1 clearance-denied")
    if case == "op-ir-detector-uncalibrated" and "OP_CLEARANCE_DENIED 1 detector-uncalibrated" not in events:
        raise ValueError(f"{case}: missing OP_CLEARANCE_DENIED 1 detector-uncalibrated")
    if case == "op-ir-clearance-timeout" and "OP_CLEARANCE_WITHHELD 1" not in events:
        raise ValueError(f"{case}: missing OP_CLEARANCE_WITHHELD 1")

    if spec.expected_cutoff == "engaged":
        if "CUTOFF_ENGAGED" not in events or "HOLD cutoff-missing" in events:
            raise ValueError(f"{case}: missing CUTOFF_ENGAGED or unexpected HOLD cutoff-missing")
        if "OPTICS_AFTER_CUTOFF emitter dark detector off calibrated 1 cutoff engaged strobe 1" not in events:
            raise ValueError(f"{case}: wrong OPTICS_AFTER_CUTOFF for cutoff engaged")
    elif spec.expected_cutoff == "missing":
        if "HOLD cutoff-missing" not in events or "CUTOFF_ENGAGED" in events:
            raise ValueError(f"{case}: missing HOLD cutoff-missing or false CUTOFF_ENGAGED")
        if "OPTICS_AFTER_CUTOFF emitter lit detector on calibrated 1 cutoff released strobe 1" not in events:
            raise ValueError(f"{case}: wrong OPTICS_AFTER_CUTOFF for cutoff missing")
    else:
        if "CUTOFF_ENGAGED" in events or "HOLD cutoff-missing" in events:
            raise ValueError(f"{case}: unexpected cutoff event")

    if spec.expected_parked_nonzero is not None:
        if "OP_PARKED_ALIVE 1" not in events:
            raise ValueError(f"{case}: missing OP_PARKED_ALIVE 1")
        parked = next((e for e in events if e.startswith("OPEN_COUNTS_PARKED ")), None)
        if parked is None:
            raise ValueError(f"{case}: missing OPEN_COUNTS_PARKED")
        if spec.expected_parked_nonzero != ("none",) and parked == "OPEN_COUNTS_PARKED none":
            raise ValueError(f"{case}: expected non-zero parked handles")
        items = set(parked[len("OPEN_COUNTS_PARKED "):].split(","))
        if not set(spec.expected_parked_nonzero) <= items:
            raise ValueError(f"{case}: OPEN_COUNTS_PARKED {items} lacks {spec.expected_parked_nonzero}")

    if spec.expected_worker2_end is not None:
        if "OP_WORKER2_ACCEPTED" not in events:
            raise ValueError(f"{case}: missing OP_WORKER2_ACCEPTED")
        if f"OP_WORKER2_END {spec.expected_worker2_end}" not in events:
            raise ValueError(f"{case}: missing OP_WORKER2_END {spec.expected_worker2_end}")
    elif any(e.startswith("OP_WORKER2_") for e in events):
        raise ValueError(f"{case}: unexpected second worker event")

    if case == "op-restore-link-fail":
        if "OP_GRAPH_RESTORED" in events or "OP_RELEASED" in events:
            raise ValueError(f"{case}: released/restored despite link-restore-fail")
    elif spec.expected_end == "complete" or spec.expected_end.startswith("refused "):
        if "OP_GRAPH_RESTORED" not in events or "OP_RELEASED" not in events:
            raise ValueError(f"{case}: missing OP_GRAPH_RESTORED or OP_RELEASED")


def check_op(text: str, nonce: str, case: str, returncode: int, development: bool = False) -> rd.Receipt:
    """Verify a Stage C full-operation case receipt."""
    if case not in OP_CASES:
        raise ValueError(f"unknown op case {case!r}")
    if returncode != 0:
        raise ValueError(f"guest failed ({returncode=})")
    lines = receipt_lines(text)
    spec = OP_CASES[case]
    _check_serial_diagnostics(text, lines, case, spec)
    events, eff_records = _parse_op_lines(lines, nonce, spec, development)
    if spec.is_probe:
        _check_probe(events, eff_records)
        if "supervisor control canary" not in eff_records:
            raise ValueError(f"{case}: missing supervisor control canary record")
    else:
        _check_op_events(case, spec, events)
        _check_op_effects(case, spec, eff_records)
    return rd.Receipt(tuple(events), tuple(eff_records), ())

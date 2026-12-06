"""Receipt verifier for Stage C full-operation cases (OP_CASES) of the Book 2 lab guest (lab.cpio)."""

from collections import Counter
from dataclasses import dataclass
import re

import run_discovery as rd
from run_guest import NON_PRINTABLE, receipt_lines
import verify_stream as vs

OP_EFFECT = re.compile(r"EFFECT ([0-9]+) ([0-9]+) (supervisor|worker|worker2|helper|kernel|other) (\S.*)")
FRF_IR_ONLY = "0x4,0x784,0x4,0x4"
FRF_FRONT_ONLY = "0x784,0x4,0x4,0x4"
FRF_BOTH = "0x784,0x784,0x4,0x4"
SUPERVISOR_RGB_PREFIX = (
    "supervisor open ov5693_2-0036",
    "supervisor ctrl ov5693_2-0036 0x9e0901=63591",
    "supervisor release ov5693_2-0036",
    "supervisor control canary",
)
WORKER_FRONT_RESET_EFFECTS = (
    "worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x0",
    "worker imgu 1 enable input 0",
    "worker link ipu3-imgu_1_input:0 ipu3-imgu_1:0 0x0",
    "worker imgu 1 enable parameters 0",
    "worker link ipu3-imgu_1_parameters:0 ipu3-imgu_1:1 0x0",
    "worker imgu 1 enable viewfinder 0",
    "worker link ipu3-imgu_1:3 ipu3-imgu_1_viewfinder:0 0x0",
    "worker imgu 1 enable 3a_stat 0",
    "worker link ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0",
)
IR_ENTITIES = ("ov7251_4-0060", "ipu3-csi2_1", "ipu3-cio2_1")
IR_PARKED_COUNTS = ("ipu3-cio2_1=1", "ipu3-csi2_1=1", "ov7251_4-0060=1")
FRONT_LINK_ENDPOINTS = (
    "ov5693_2-0036:0 ipu3-csi2_0:0",
    "ipu3-imgu_1_input:0 ipu3-imgu_1:0",
    "ipu3-imgu_1_parameters:0 ipu3-imgu_1:1",
    "ipu3-imgu_1:3 ipu3-imgu_1_viewfinder:0",
    "ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0",
)
FRONT_LINK_RESETS = frozenset(f"worker link {ep} 0x0" for ep in FRONT_LINK_ENDPOINTS)
LINK_WRITE = re.compile(r"(?:supervisor|worker|helper) link (\S+ \S+) 0x[0-9a-f]+")
OPTICS_IDLE_CAL = "MODEL-OPTICS emitter dark detector off calibrated 1 cutoff released strobe 0"
OPTICS_IDLE_UNCAL = "MODEL-OPTICS emitter dark detector off calibrated 0 cutoff released strobe 0"
OPTICS_CUTOFF_ENGAGED = "MODEL-OPTICS emitter dark detector off calibrated 1 cutoff engaged strobe 1"
OPTICS_CUTOFF_MISSING = "MODEL-OPTICS emitter dark detector off calibrated 1 cutoff released strobe 1"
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
    if rd.KERNEL_FAULT.search(text):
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


def _strip_optional_audit_tail(case: str, events: list[str], development: bool) -> list[str]:
    if not development:
        return events
    clean: list[str] = []
    for ev in events:
        if ev.startswith("AUDIT ") or ev.startswith("AUDIT_END "):
            continue
        clean.append(ev)
    return clean


def _check_probe(events: list[str], eff_records: list[str], development: bool = False) -> None:
    events = _strip_optional_audit_tail("op-worker-cgroup-rear-denied", events, development)
    expected = [
        *rd.PREFIX,
        re.compile(r"VBLANK [0-9]+"),
        "RESERVED",
        "OP_PROBE_WORKER ooooddd",
        re.compile(r"OP_PROBE_HELPER oaaa[ad]"),
        "PROBE_PASS",
    ]
    if len(events) != len(expected):
        raise ValueError(f"op-worker-cgroup-rear-denied: unexpected probe event count {len(events)} != {len(expected)}: {events!r}")
    for got, want in zip(events, expected):
        if isinstance(want, str):
            if got != want:
                raise ValueError(f"op-worker-cgroup-rear-denied: expected probe event {want!r}, got {got!r}")
        elif want.fullmatch(got) is None:
            raise ValueError(f"op-worker-cgroup-rear-denied: unexpected probe event {got!r} (expected {want.pattern})")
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
    allowed_worker = {"ov5693_2-0036", "ov7251_4-0060", "ipu3-cio2_1"}
    for rec in eff_records:
        if rec in ("supervisor open ov5693_2-0036", "supervisor release ov5693_2-0036", "supervisor control canary"):
            continue
        if re.fullmatch(r"supervisor ctrl ov5693_2-0036 0x9e0901=[0-9]+", rec):
            continue
        if rec in ("helper open ov5693_2-0036", "helper release ov5693_2-0036"):
            continue
        parts = rec.split(" ")
        if len(parts) == 3 and parts[0] == "worker" and parts[1] in ("open", "release") and parts[2] in allowed_worker:
            continue
        raise ValueError(f"op-worker-cgroup-rear-denied: unexpected probe effect record: {rec!r}")


def _check_front_links_reset_in_window(
    case: str, eff_records: list[str], start: int, end: int, label: str
) -> None:
    last_writes: dict[str, tuple[int, str]] = {}
    for idx, rec in enumerate(eff_records[:end]):
        m = LINK_WRITE.fullmatch(rec)
        if m is not None:
            last_writes[m[1]] = (idx, rec)
    for endpoints in FRONT_LINK_ENDPOINTS:
        hit = last_writes.get(endpoints)
        if hit is None or hit[0] < start or hit[1] != f"worker link {endpoints} 0x0":
            raise ValueError(f"{case}: missing or overwritten {label} front-link reset for {endpoints}: {hit!r}")


@dataclass(frozen=True)
class _IrStreamWindow:
    gen: int
    min_done: int
    exact_done: int | None
    non_dma: tuple[str, ...]
    stall_after_done: int | None = None


@dataclass(frozen=True)
class _Cio2BuffersReturned:
    role: str
    port: int
    gen: int
    lo: int = 0
    hi: int = 4


@dataclass(frozen=True)
class _Releases:
    expected: tuple[str, ...]


@dataclass(frozen=True)
class _RgbWindow:
    rules: tuple


def _supervisor_setup_effects(case: str, spec: OpCase, vblank: str) -> list[str]:
    items = [
        "supervisor open ov5693_2-0036",
        f"supervisor ctrl ov5693_2-0036 0x9e0901={vblank}",
        "supervisor release ov5693_2-0036",
    ]
    if spec.calibrate:
        items.append("supervisor model-optics detector calibrated")
    if case == "op-ir-strobe-left-armed":
        items.extend((
            "supervisor open ov7251_4-0060",
            "supervisor ctrl ov7251_4-0060 0x9c090e=1",
            "supervisor sensor ov7251_4-0060 strobe cached=1 write=none",
            "supervisor release ov7251_4-0060",
        ))
    if case == "op-observer-dropped":
        items.append("supervisor fault observer-drop fired")
    items.append("supervisor control canary")
    return items


def _rgb_phase_effects(gen: int, frf: str, *, refused: bool = False) -> list:
    rgb_case = "rgb-cfg-imgu-fmt-refused" if refused else "rgb-burst"
    lines = vs.expected_rgb(rgb_case)
    if lines[:len(SUPERVISOR_RGB_PREFIX)] != SUPERVISOR_RGB_PREFIX:
        raise ValueError(f"unexpected supervisor prefix in {rgb_case} expectation")
    rewritten: list[str] = []
    for line in lines[len(SUPERVISOR_RGB_PREFIX):]:
        line = line.replace("stage cio2 0 1 ", f"stage cio2 0 {gen} ")
        line = line.replace("stage imgu 1 1 ", f"stage imgu 1 {gen} ")
        line = line.replace(f"frf={FRF_FRONT_ONLY}", f"frf={frf}")
        rewritten.append(line)

    window_types = (vs.Rule, vs._ImgUFrameRule, vs._StreamingCtrlRule)
    parsed = [vs._parse_rgb_item(line) for line in rewritten]
    items: list = []
    i = 0
    while i < len(parsed):
        item = parsed[i]
        if isinstance(item, window_types):
            win = []
            while i < len(parsed) and isinstance(parsed[i], window_types):
                win.append(parsed[i])
                i += 1
            items.append(_RgbWindow(tuple(win)))
        elif isinstance(item, str) and item.startswith("helper release "):
            rels = []
            while i < len(parsed) and isinstance(parsed[i], str) and parsed[i].startswith("helper release "):
                rels.append(parsed[i])
                i += 1
            items.append(_Releases(tuple(rels)))
        elif isinstance(item, str) and re.fullmatch(rf"helper stage cio2 0 {gen} buffers-returned [0-9]+ error", item):
            items.append(_Cio2BuffersReturned("helper", 0, gen, 0, 4))
            i += 1
        else:
            items.append(item)
            i += 1
    return items


def _ir_phase_effects(
    gen: int,
    *,
    armed: bool,
    frf: str,
    min_done: int = 10,
    exact_done: int | None = None,
    fault: str | None = None,
    teardown: str = "clean",
    post_terminal: tuple[str, ...] = (),
) -> list:
    items: list = [
        "worker open ov7251_4-0060",
        "worker open ipu3-csi2_1",
        "worker open ipu3-cio2_1",
        "worker link ov7251_4-0060:0 ipu3-csi2_1:0 0x1",
        "worker fmt ov7251_4-0060 0 active 0x200a 640x480",
        "worker fmt ipu3-csi2_1 0 active 0x200a 640x480",
        "worker ctrl ov7251_4-0060 0x980911=24",
        "worker ctrl ov7251_4-0060 0x980913=32",
        "worker fmt ipu3-cio2_1 video 0x79337069 640x480 832 399360",
        "worker sensor ov7251_4-0060 strobe cached=0 write=off",
        "worker sensor ov7251_4-0060 stream-on",
        f"worker stage cio2 1 {gen} sensor-start ok",
    ]

    stall_after: int | None = None
    if fault == "frame-stall":
        non_dma: tuple[str, ...] = (
            "kernel fault frame-stall fired",
            "worker sensor ov7251_4-0060 standby",
        )
        stall_after = 3
    elif fault == "sensor-stop-fail":
        non_dma = (
            "worker fault sensor-stop-fail fired",
            "worker sensor ov7251_4-0060 standby failed",
        )
    elif fault == "disarm-fail":
        non_dma = (
            "worker ctrl ov7251_4-0060 0x9c090e=1",
            "worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "worker model-optics emitter lit",
            "worker model-optics detector on",
            "worker ctrl ov7251_4-0060 0x9c090e=0",
            "worker fault strobe-disarm-fail fired",
            "worker sensor ov7251_4-0060 strobe disarm failed",
            "supervisor model-optics cutoff engaged",
            "supervisor model-optics emitter dark",
            "supervisor model-optics detector off",
            "worker release ipu3-cio2_1",
            "worker sensor ov7251_4-0060 standby",
        )
    elif fault == "cutoff-missing":
        non_dma = (
            "worker ctrl ov7251_4-0060 0x9c090e=1",
            "worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "worker model-optics emitter lit",
            "worker model-optics detector on",
            "worker ctrl ov7251_4-0060 0x9c090e=0",
            "worker fault strobe-disarm-fail fired",
            "worker sensor ov7251_4-0060 strobe disarm failed",
            "supervisor fault cutoff-missing fired",
            "supervisor model-optics cutoff missing",
            "worker release ipu3-cio2_1",
            "worker sensor ov7251_4-0060 standby",
            "worker model-optics emitter dark",
            "worker model-optics detector off",
        )
    elif fault == "detector-absent":
        non_dma = (
            "worker ctrl ov7251_4-0060 0x9c090e=1",
            "worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "worker model-optics emitter lit",
            "worker fault detector-absent fired",
            "worker ctrl ov7251_4-0060 0x9c090e=0",
            "worker sensor ov7251_4-0060 strobe cached=0 write=off",
            "worker model-optics emitter dark",
            "worker sensor ov7251_4-0060 standby",
        )
    elif teardown == "close-stop-hold":
        non_dma = (
            "worker release ipu3-cio2_1",
            "worker sensor ov7251_4-0060 standby",
        )
    elif armed:
        non_dma = (
            "worker ctrl ov7251_4-0060 0x9c090e=1",
            "worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "worker model-optics emitter lit",
            "worker model-optics detector on",
            "worker ctrl ov7251_4-0060 0x9c090e=0",
            "worker sensor ov7251_4-0060 strobe cached=0 write=off",
            "worker model-optics emitter dark",
            "worker model-optics detector off",
            "worker sensor ov7251_4-0060 standby",
        )
    else:
        non_dma = ("worker sensor ov7251_4-0060 standby",)

    items.append(_IrStreamWindow(gen, min_done, exact_done, non_dma, stall_after))
    items.extend((
        f"worker stage cio2 1 {gen} sensor-stop returned",
        f"worker stage cio2 1 {gen} receiver-disable enter",
        f"worker stage cio2 1 {gen} receiver-readback ok",
    ))
    if fault == "dma-halt-never":
        items.extend((
            "worker fault dma-halt-never fired",
            f"worker stage cio2 1 {gen} dma-halt timeout",
        ))
    else:
        items.append(f"worker stage cio2 1 {gen} dma-halt ok")
    items.extend((
        f"worker stage cio2 1 {gen} all-port-abort frf={frf} fopn=0x1010101",
        _Cio2BuffersReturned("worker", 1, gen, 0, 4),
        f"worker stage cio2 1 {gen} pipeline-stop",
        f"worker stage cio2 1 {gen} terminal {'0x1595' if fault == 'dma-halt-never' else '0x1555'}",
    ))
    items.extend(post_terminal)
    if teardown == "clean":
        items.extend((
            "worker open ov7251_4-0060",
            "worker release ov7251_4-0060",
            "worker link ov7251_4-0060:0 ipu3-csi2_1:0 0x0",
            "worker release ov7251_4-0060",
            "worker release ipu3-csi2_1",
            "worker release ipu3-cio2_1",
        ))
    elif teardown == "hold":
        items.extend((
            "worker release ipu3-cio2_1",
            "worker release ipu3-csi2_1",
            "worker release ov7251_4-0060",
        ))
    elif teardown == "close-stop-hold":
        items.extend((
            "worker release ipu3-csi2_1",
            "worker release ov7251_4-0060",
        ))
    else:
        raise ValueError(f"unknown teardown kind {teardown!r}")
    return items


def _expected_case_effects(case: str, spec: OpCase, vblank: str) -> list:
    items: list = _supervisor_setup_effects(case, spec, vblank)
    if case == "op-ir-strobe-left-armed":
        return items + [
            "worker open ov7251_4-0060",
            "worker open ipu3-csi2_1",
            "worker open ipu3-cio2_1",
            "worker release ipu3-cio2_1",
            "worker release ipu3-csi2_1",
            "worker release ov7251_4-0060",
        ]
    if case in ("op-ir-rgb-ir-unarmed", "op-journal-used-refused"):
        return (
            items
            + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, min_done=10)
            + _rgb_phase_effects(1, FRF_BOTH)
            + _ir_phase_effects(2, armed=False, frf=FRF_BOTH, min_done=10)
            + list(WORKER_FRONT_RESET_EFFECTS)
        )
    if case == "op-ir-rgb-ir-armed":
        return (
            items
            + _ir_phase_effects(1, armed=True, frf=FRF_IR_ONLY, min_done=15)
            + _rgb_phase_effects(1, FRF_BOTH)
            + _ir_phase_effects(2, armed=True, frf=FRF_BOTH, min_done=15)
            + list(WORKER_FRONT_RESET_EFFECTS)
        )
    if case in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
        armed = case == "op-rgb-ir-rgb-armed"
        return (
            items
            + _rgb_phase_effects(1, FRF_FRONT_ONLY)
            + _ir_phase_effects(1, armed=armed, frf=FRF_BOTH, min_done=15 if armed else 10)
            + list(WORKER_FRONT_RESET_EFFECTS)
            + _rgb_phase_effects(2, FRF_BOTH)
            + list(WORKER_FRONT_RESET_EFFECTS)
        )
    if case == "op-restore-link-fail":
        return (
            items
            + _rgb_phase_effects(1, FRF_FRONT_ONLY)
            + _ir_phase_effects(1, armed=False, frf=FRF_BOTH, min_done=10)
            + list(WORKER_FRONT_RESET_EFFECTS)
            + _rgb_phase_effects(2, FRF_BOTH)
            + ["worker fault link-restore-fail fired"]
        )
    if case == "op-rgb-cfg-refused-restore":
        return items + _rgb_phase_effects(1, FRF_FRONT_ONLY, refused=True) + list(WORKER_FRONT_RESET_EFFECTS)
    if case in ("op-ir-clearance-denied", "op-ir-detector-uncalibrated"):
        return items + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, exact_done=0)
    if case == "op-ir-clearance-timeout":
        return items + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, min_done=1)
    if case == "op-ir-frame-stall":
        return items + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, exact_done=3, fault="frame-stall")
    if case in ("op-ir-ports-busy", "op-restart-hold-after-fault"):
        return items + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, min_done=1, teardown="close-stop-hold")
    if case == "op-ir-halt-never":
        return items + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, min_done=10, fault="dma-halt-never", teardown="hold")
    if case == "op-ir-sensor-stop-fail":
        return items + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, min_done=10, fault="sensor-stop-fail", teardown="hold")
    if case == "op-observer-dropped":
        return items + _ir_phase_effects(1, armed=False, frf=FRF_IR_ONLY, min_done=10, teardown="hold")
    if case == "op-mid-op-replace":
        return items + _ir_phase_effects(
            1, armed=False, frf=FRF_IR_ONLY, min_done=10,
            post_terminal=("supervisor control add-entity",), teardown="hold",
        )
    if case == "op-ir-disarm-fail":
        return items + _ir_phase_effects(
            1, armed=True, frf=FRF_IR_ONLY, min_done=15, fault="disarm-fail", teardown="close-stop-hold",
        )
    if case == "op-ir-cutoff-missing":
        return items + _ir_phase_effects(
            1, armed=True, frf=FRF_IR_ONLY, min_done=15, fault="cutoff-missing", teardown="close-stop-hold",
        )
    if case == "op-ir-detector-absent":
        return items + _ir_phase_effects(
            1, armed=True, frf=FRF_IR_ONLY, min_done=15, fault="detector-absent", teardown="hold",
        )
    raise ValueError(f"{case}: no effect grammar defined")


def _judge_ir_window(case: str, item: _IrStreamWindow, chunk: list[str]) -> None:
    dma_recs: list[str] = []
    other_recs: list[str] = []
    stopped = False
    for rec in chunk:
        if rec.startswith("kernel dma 1 frame "):
            if stopped:
                raise ValueError(f"{case}: DMA 1 frame record emitted after sensor standby: {rec!r}")
            dma_recs.append(rec)
        else:
            other_recs.append(rec)
            if rec in ("worker sensor ov7251_4-0060 standby", "worker sensor ov7251_4-0060 standby failed"):
                stopped = True
    if tuple(other_recs) != item.non_dma:
        raise ValueError(f"{case}: unexpected IR stream records {other_recs!r} != {list(item.non_dma)!r}")
    if item.stall_after_done is not None:
        stall_idx = chunk.index("kernel fault frame-stall fired")
        done_before = sum(1 for r in chunk[:stall_idx] if r.startswith("kernel dma 1 frame ") and " done " in r)
        if done_before != item.stall_after_done:
            raise ValueError(f"{case}: expected {item.stall_after_done} DMA frames before stall, got {done_before}")
        if any(r.startswith("kernel dma 1 ") for r in chunk[stall_idx + 1:]):
            raise ValueError(f"{case}: DMA 1 frame record emitted after frame-stall fault")
    count = item.exact_done if item.exact_done is not None else item.min_done
    slots = tuple(range(min(6, count)))
    vs.judge_rule(vs.Rule(1, False, item.exact_done is not None, count, 399360, slots), dma_recs)


def _match_op_effects_grammar(case: str, spec: OpCase, eff_records: list[str], vblank: str) -> None:
    grammar = _expected_case_effects(case, spec, vblank)
    pos = 0
    for item in grammar:
        if isinstance(item, _Releases):
            end = pos + len(item.expected)
            if Counter(eff_records[pos:end]) != Counter(item.expected):
                raise ValueError(f"{case}: helper release mismatch near index {pos}: {eff_records[pos:end]!r}")
            pos = end
        elif isinstance(item, _RgbWindow):
            ctrl_entities = {r.entity for r in item.rules if isinstance(r, vs._StreamingCtrlRule)}
            start = pos
            while pos < len(eff_records):
                _, _, text = eff_records[pos].partition(" ")
                m_dma = vs.FRAME.match(text)
                in_dma = m_dma is not None and any(isinstance(r, vs.Rule) and r.port == int(m_dma[1]) for r in item.rules)
                m_imgu = vs.IMGU_FRAME.match(text)
                in_imgu = m_imgu is not None and any(
                    isinstance(r, vs._ImgUFrameRule) and r.pipe == int(m_imgu[1]) for r in item.rules
                )
                parts = text.split(" ", 2)
                in_ctrl = text.startswith("ctrl ") and len(parts) == 3 and parts[1] in ctrl_entities
                if not (in_dma or in_imgu or in_ctrl):
                    break
                pos += 1
            vs._judge_window(list(item.rules), eff_records[start:pos])
        elif isinstance(item, _IrStreamWindow):
            stop_marker = f"worker stage cio2 1 {item.gen} sensor-stop returned"
            try:
                end = eff_records.index(stop_marker, pos)
            except ValueError as exc:
                raise ValueError(f"{case}: missing {stop_marker!r} from index {pos}") from exc
            _judge_ir_window(case, item, eff_records[pos:end])
            pos = end
        elif isinstance(item, _Cio2BuffersReturned):
            if pos >= len(eff_records):
                raise ValueError(f"{case}: missing {item.role} buffers-returned record at index {pos}")
            m = re.fullmatch(
                rf"{item.role} stage cio2 {item.port} {item.gen} buffers-returned ([0-9]+) error",
                eff_records[pos],
            )
            if m is None or not (item.lo <= int(m[1]) <= item.hi):
                raise ValueError(f"{case}: unexpected buffers-returned record at {pos}: {eff_records[pos]!r}")
            pos += 1
        else:
            if pos >= len(eff_records) or eff_records[pos] != item:
                got = eff_records[pos] if pos < len(eff_records) else "<eof>"
                raise ValueError(f"{case}: unexpected effect record at {pos}: got {got!r}, expected {item!r}")
            pos += 1
    if pos != len(eff_records):
        raise ValueError(f"{case}: unexpected trailing effect records starting at index {pos}: {eff_records[pos:]!r}")


def _check_op_effects(case: str, spec: OpCase, eff_records: list[str], vblank: str) -> None:
    if "supervisor control canary" not in eff_records:
        raise ValueError(f"{case}: missing supervisor control canary record")
    if any(rec.startswith("worker2 ") for rec in eff_records):
        raise ValueError(f"{case}: second worker touched a device node")
    for rec in eff_records:
        if rec.startswith("helper ") and any(ent in rec for ent in IR_ENTITIES):
            raise ValueError(f"{case}: helper record references IR entity: {rec}")

    if case in ("op-ir-rgb-ir-armed", "op-rgb-ir-rgb-armed"):
        want_optics = [
            "worker model-optics emitter lit",
            "worker model-optics detector on",
            "worker model-optics emitter dark",
            "worker model-optics detector off",
        ] * (2 if case == "op-ir-rgb-ir-armed" else 1)
        got_optics = [rec for rec in eff_records if rec.startswith("worker model-optics ")]
        if got_optics != want_optics:
            raise ValueError(f"{case}: armed optics sequence {got_optics!r} != {want_optics!r}")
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

    if case in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
        ir_link_reset = "worker link ov7251_4-0060:0 ipu3-csi2_1:0 0x0"
        if ir_link_reset not in eff_records:
            raise ValueError(f"{case}: missing Phase 2 IR link reset record")
        ir_end = eff_records.index(ir_link_reset)
        p3_helpers = [i for i, rec in enumerate(eff_records) if i > ir_end and rec.startswith("helper ")]
        if not p3_helpers:
            raise ValueError(f"{case}: missing Phase 3 helper effect records after IR phase")
        _check_front_links_reset_in_window(case, eff_records, ir_end + 1, p3_helpers[0], "Window 1")
        _check_front_links_reset_in_window(case, eff_records, p3_helpers[-1] + 1, len(eff_records), "Window 2")
    elif case == "op-rgb-cfg-refused-restore":
        p1_helpers = [i for i, rec in enumerate(eff_records) if rec.startswith("helper ")]
        if not p1_helpers:
            raise ValueError(f"{case}: missing helper effect records")
        _check_front_links_reset_in_window(
            case, eff_records, p1_helpers[-1] + 1, len(eff_records), "Step 7 link resets"
        )

    unarmed_no_lit = (
        spec.armed == "none"
        or case in ("op-ir-clearance-denied", "op-ir-clearance-timeout",
                    "op-ir-detector-uncalibrated", "op-ir-strobe-left-armed",
                    "op-rgb-cfg-refused-restore")
    )
    if unarmed_no_lit and any("model-optics emitter lit" in rec for rec in eff_records):
        raise ValueError(f"{case}: emitter lit unexpectedly")

    _match_op_effects_grammar(case, spec, eff_records, vblank)


def _ir_phase_events(ord_num: int, armed: bool, outcome: str) -> list[str | re.Pattern[str]]:
    seq: list[str | re.Pattern[str]] = [f"OP_PHASE_BEGIN {ord_num} ir"]
    if armed:
        seq.extend([
            re.compile(rf"OP_CLEARED {ord_num} ([0-9a-f]{{16}})"),
            re.compile(rf"OP_ARM_VERIFIED {ord_num} [0-9a-f]{{64}}"),
        ])
    seq.extend(["OP_PORTS_IDLE", f"OP_PHASE_END {ord_num} ir {outcome}"])
    return seq


def _rgb_phase_events(ord_num: int, outcome: str) -> list[str | re.Pattern[str]]:
    return [
        f"OP_PHASE_BEGIN {ord_num} rgb",
        f"OP_PHASE_END {ord_num} rgb {outcome}",
        f"OP_RGB_BOUND {ord_num} home=empty verdict=same",
    ]


def _expected_optics(case: str, spec: OpCase) -> str:
    if case == "op-ir-disarm-fail":
        return OPTICS_CUTOFF_ENGAGED
    if case == "op-ir-cutoff-missing":
        return OPTICS_CUTOFF_MISSING
    return OPTICS_IDLE_CAL if spec.calibrate else OPTICS_IDLE_UNCAL


def _expected_ports(case: str, spec: OpCase) -> tuple[str, ...]:
    if spec.expected_end == "complete" or case == "op-restore-link-fail":
        return PORTS_BOTH_STANDBY
    if case in ("op-rgb-cfg-refused-restore", "op-ir-strobe-left-armed"):
        return PORTS_IR_OFF
    if case == "op-ir-sensor-stop-fail":
        return PORTS_IR_STREAMING
    return PORTS_IR_STANDBY


def _expected_case_body(case: str, spec: OpCase) -> list[str | re.Pattern[str]]:
    if case in ("op-ir-rgb-ir-unarmed", "op-ir-rgb-ir-armed"):
        armed = case == "op-ir-rgb-ir-armed"
        return [
            *_ir_phase_events(1, armed, "done"),
            *_rgb_phase_events(2, "done"),
            *_ir_phase_events(3, armed, "done"),
            "OP_GRAPH_RESTORED",
            "OP_RELEASED",
            "OP_END complete",
            "OP_WORKER_EXITED 0",
        ]
    if case in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
        armed = case == "op-rgb-ir-rgb-armed"
        return [
            *_rgb_phase_events(1, "done"),
            *_ir_phase_events(2, armed, "done"),
            *_rgb_phase_events(3, "done"),
            "OP_GRAPH_RESTORED",
            "OP_RELEASED",
            "OP_END complete",
            "OP_WORKER_EXITED 0",
        ]
    if case == "op-rgb-cfg-refused-restore":
        return [
            *_rgb_phase_events(1, "refused-at-helper-3"),
            "OP_GRAPH_RESTORED",
            "OP_RELEASED",
            "OP_END refused refused-at-helper-3",
            "OP_WORKER_EXITED 1",
        ]
    if case in ("op-ir-clearance-denied", "op-ir-detector-uncalibrated"):
        reason = "clearance-denied" if case == "op-ir-clearance-denied" else "detector-uncalibrated"
        return [
            "OP_PHASE_BEGIN 1 ir",
            f"OP_CLEARANCE_DENIED 1 {reason}",
            "OP_PORTS_IDLE",
            "OP_PHASE_END 1 ir refused-at-clearance",
            "OP_GRAPH_RESTORED",
            "OP_RELEASED",
            "OP_END refused refused-at-clearance",
            "OP_WORKER_EXITED 1",
        ]
    if case == "op-ir-clearance-timeout":
        return [
            "OP_PHASE_BEGIN 1 ir",
            "OP_CLEARANCE_WITHHELD 1",
            "OP_PORTS_IDLE",
            "OP_PHASE_END 1 ir refused-at-clearance",
            "OP_GRAPH_RESTORED",
            "OP_RELEASED",
            "OP_END refused refused-at-clearance",
            "OP_WORKER_EXITED 1",
        ]
    if case == "op-ir-frame-stall":
        return [
            *_ir_phase_events(1, False, "refused-at-capture"),
            "OP_GRAPH_RESTORED",
            "OP_RELEASED",
            "OP_END refused refused-at-capture",
            "OP_WORKER_EXITED 1",
        ]
    if case == "op-ir-ports-busy":
        return [
            "OP_PHASE_BEGIN 1 ir",
            "OP_PORTS_BUSY cio2-0",
            "OP_END hold ir-held-at-ports-idle",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case in ("op-ir-halt-never", "op-ir-sensor-stop-fail", "op-observer-dropped"):
        hold_reason = "observer-dropped" if case == "op-observer-dropped" else "stop-unconfirmed"
        return [
            *_ir_phase_events(1, False, "done"),
            f"OP_SUPERVISOR_HOLD {hold_reason}",
            "OP_END hold supervisor-hold",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-disarm-fail":
        return [
            "OP_PHASE_BEGIN 1 ir",
            re.compile(r"OP_CLEARED 1 ([0-9a-f]{16})"),
            re.compile(r"OP_ARM_VERIFIED 1 [0-9a-f]{64}"),
            "OP_END hold ir-held-at-disarm",
            "OPTICS_AFTER_CUTOFF emitter dark detector off calibrated 1 cutoff engaged strobe 1",
            "CUTOFF_ENGAGED",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-cutoff-missing":
        return [
            "OP_PHASE_BEGIN 1 ir",
            re.compile(r"OP_CLEARED 1 ([0-9a-f]{16})"),
            re.compile(r"OP_ARM_VERIFIED 1 [0-9a-f]{64}"),
            "OP_END hold ir-held-at-disarm",
            "OPTICS_AFTER_CUTOFF emitter lit detector on calibrated 1 cutoff released strobe 1",
            "HOLD cutoff-missing",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-strobe-left-armed":
        return [
            "OP_PHASE_BEGIN 1 ir",
            "OP_END hold ir-held-at-control-preflight",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-detector-absent":
        return [
            *_ir_phase_events(1, True, "done"),
            "OP_SUPERVISOR_HOLD optics-mismatch",
            "OP_END hold supervisor-hold",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-mid-op-replace":
        return [
            *_ir_phase_events(1, False, "done"),
            "ENTITY_ADDED",
            "OP_END hold graph-mismatch",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-restore-link-fail":
        return [
            *_rgb_phase_events(1, "done"),
            *_ir_phase_events(2, False, "done"),
            *_rgb_phase_events(3, "done"),
            "FAULT_ARMED link-restore-fail",
            "OP_END hold restore-failed",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED none",
        ]
    if case == "op-restart-hold-after-fault":
        return [
            "OP_PHASE_BEGIN 1 ir",
            "OP_PORTS_BUSY cio2-0",
            "OP_END hold ir-held-at-ports-idle",
            "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
            "OP_WORKER2_ACCEPTED",
            "OP_WORKER2_END hold unresolved-attempt",
            "OP_WORKER2_ALIVE 1",
            "OP_WORKER2_OPEN_COUNTS none",
        ]
    if case == "op-journal-used-refused":
        return [
            *_ir_phase_events(1, False, "done"),
            *_rgb_phase_events(2, "done"),
            *_ir_phase_events(3, False, "done"),
            "OP_GRAPH_RESTORED",
            "OP_RELEASED",
            "OP_END complete",
            "OP_WORKER_EXITED 0",
            "OP_WORKER2_ACCEPTED",
            "OP_WORKER2_END refused journal-used",
            "OP_WORKER2_EXITED 1",
        ]
    raise ValueError(f"{case}: no grammar defined")


def _check_op_events(case: str, spec: OpCase, events: list[str], development: bool = False) -> str:
    events = _strip_optional_audit_tail(case, events, development)
    if spec.expected_cutoff == "engaged" and "CUTOFF_ENGAGED" not in events:
        raise ValueError(f"{case}: missing CUTOFF_ENGAGED")
    if spec.expected_cutoff == "missing":
        if "CUTOFF_ENGAGED" in events:
            raise ValueError(f"{case}: false CUTOFF_ENGAGED")
        if "HOLD cutoff-missing" not in events:
            raise ValueError(f"{case}: missing HOLD cutoff-missing")
    if spec.expected_parked_nonzero is not None:
        if "OP_PARKED_ALIVE 1" not in events:
            raise ValueError(f"{case}: missing OP_PARKED_ALIVE 1")
        if spec.expected_parked_nonzero != ("none",) and "OPEN_COUNTS_PARKED none" in events:
            raise ValueError(f"{case}: expected non-zero parked handles")

    expected: list[str | re.Pattern[str]] = [
        *rd.PREFIX,
        re.compile(r"VBLANK ([0-9]+)"),
        "RESERVED",
    ]
    if spec.calibrate:
        expected.append("DETECTOR_CALIBRATED")
    if case == "op-ir-strobe-left-armed":
        expected.append("STROBE_PREARMED 1")
    expected.extend(f"FAULT_ARMED {f}" for f in spec.faults)
    expected.extend(["OP_ACCEPTED", "OP_ATTEMPT_RECORDED"])
    expected.extend(_expected_case_body(case, spec))
    expected.append("OP_ATTEMPT_FILES " + ",".join(spec.expected_attempt_files))
    for ord_num, kind, outcome, _, armed_flag in spec.expected_receipts:
        if kind == "ir":
            expected.append(re.compile(
                rf"OP_RECEIPT {ord_num} kind=ir outcome={re.escape(outcome)} "
                rf"frames=([0-9]+) armed={armed_flag} formats=checked"
            ))
        else:
            expected.append(re.compile(
                rf"OP_RECEIPT {ord_num} kind=rgb outcome={re.escape(outcome)} frames=([0-9]+)"
            ))
    expected.append(_expected_optics(case, spec))
    expected.extend(_expected_ports(case, spec))

    if len(events) != len(expected):
        raise ValueError(f"{case}: unexpected event count {len(events)} != {len(expected)}: {events!r}")

    vblank: str | None = None
    cleared_tokens: list[str] = []
    receipt_idx = 0
    for idx, (got, want) in enumerate(zip(events, expected)):
        if isinstance(want, str):
            if got != want:
                raise ValueError(f"{case}: event[{idx}] {got!r} != expected {want!r}")
        else:
            m = want.fullmatch(got)
            if m is None:
                raise ValueError(f"{case}: event[{idx}] {got!r} did not match {want.pattern!r}")
            if got.startswith("VBLANK "):
                vblank = m[1]
            elif got.startswith("OP_CLEARED "):
                cleared_tokens.append(m[1])
            elif got.startswith("OP_RECEIPT "):
                ord_num, _, _, min_frames, _ = spec.expected_receipts[receipt_idx]
                frames = int(m[1])
                if min_frames == 0 and frames != 0:
                    raise ValueError(f"{case}: receipt {ord_num} frames {frames} != 0")
                if min_frames is not None and min_frames > 0 and frames < min_frames:
                    raise ValueError(f"{case}: receipt {ord_num} frames {frames} < {min_frames}")
                receipt_idx += 1

    if len(set(cleared_tokens)) != len(cleared_tokens):
        raise ValueError(f"{case}: invalid or reused clearance tokens {cleared_tokens!r}")
    if vblank is None:
        raise ValueError(f"{case}: missing VBLANK value")
    return vblank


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
        _check_probe(events, eff_records, development)
        if "supervisor control canary" not in eff_records:
            raise ValueError(f"{case}: missing supervisor control canary record")
    else:
        vblank = _check_op_events(case, spec, events, development)
        _check_op_effects(case, spec, eff_records, vblank)
    return rd.Receipt(tuple(events), tuple(eff_records), ())

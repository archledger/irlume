import unittest

import run_discovery as rd
import verify_op as vo
import verify_stream as vs

NONCE = "0123456789abcdef0123456789abcdef"


def _dma1_frames(n: int) -> list[str]:
    out: list[str] = []
    for seq in range(n):
        out.append(f"1 kernel dma 1 frame {seq} start")
        out.append(f"1 kernel dma 1 frame {seq} done slot {seq} bytes 399360")
    return out


def _ir_effects(
    gen: int = 1,
    *,
    armed: bool = False,
    frf: str = vo.FRF_IR_ONLY,
    frames: int = 10,
    fault: str | None = None,
    teardown: str = "clean",
    post_terminal: tuple[str, ...] = (),
) -> list[str]:
    effs = [
        "1 worker open ov7251_4-0060",
        "1 worker open ipu3-csi2_1",
        "1 worker open ipu3-cio2_1",
        "1 worker link ov7251_4-0060:0 ipu3-csi2_1:0 0x1",
        "1 worker fmt ov7251_4-0060 0 active 0x200a 640x480",
        "1 worker fmt ipu3-csi2_1 0 active 0x200a 640x480",
        "1 worker ctrl ov7251_4-0060 0x980911=24",
        "1 worker ctrl ov7251_4-0060 0x980913=32",
        "1 worker fmt ipu3-cio2_1 video 0x79337069 640x480 832 399360",
        "1 worker sensor ov7251_4-0060 strobe cached=0 write=off",
        "1 worker sensor ov7251_4-0060 stream-on",
        f"1 worker stage cio2 1 {gen} sensor-start ok",
    ]
    dma = _dma1_frames(frames)
    if fault == "frame-stall":
        effs += dma + ["1 kernel fault frame-stall fired", "1 worker sensor ov7251_4-0060 standby"]
    elif fault == "sensor-stop-fail":
        effs += dma + ["1 worker fault sensor-stop-fail fired", "1 worker sensor ov7251_4-0060 standby failed"]
    elif fault == "disarm-fail":
        effs += [
            "1 worker ctrl ov7251_4-0060 0x9c090e=1",
            "1 worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "1 worker model-optics emitter lit",
            "1 worker model-optics detector on",
        ] + dma + [
            "1 worker ctrl ov7251_4-0060 0x9c090e=0",
            "1 worker fault strobe-disarm-fail fired",
            "1 worker sensor ov7251_4-0060 strobe disarm failed",
            "1 supervisor model-optics cutoff engaged",
            "1 supervisor model-optics emitter dark",
            "1 supervisor model-optics detector off",
            "1 worker release ipu3-cio2_1",
            "1 worker sensor ov7251_4-0060 standby",
        ]
    elif fault == "cutoff-missing":
        effs += [
            "1 worker ctrl ov7251_4-0060 0x9c090e=1",
            "1 worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "1 worker model-optics emitter lit",
            "1 worker model-optics detector on",
        ] + dma + [
            "1 worker ctrl ov7251_4-0060 0x9c090e=0",
            "1 worker fault strobe-disarm-fail fired",
            "1 worker sensor ov7251_4-0060 strobe disarm failed",
            "1 supervisor fault cutoff-missing fired",
            "1 supervisor model-optics cutoff missing",
            "1 worker release ipu3-cio2_1",
            "1 worker sensor ov7251_4-0060 standby",
            "1 worker model-optics emitter dark",
            "1 worker model-optics detector off",
        ]
    elif fault == "detector-absent":
        effs += [
            "1 worker ctrl ov7251_4-0060 0x9c090e=1",
            "1 worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "1 worker model-optics emitter lit",
            "1 worker fault detector-absent fired",
        ] + dma + [
            "1 worker ctrl ov7251_4-0060 0x9c090e=0",
            "1 worker sensor ov7251_4-0060 strobe cached=0 write=off",
            "1 worker model-optics emitter dark",
            "1 worker sensor ov7251_4-0060 standby",
        ]
    elif teardown == "close-stop-hold":
        effs += dma + ["1 worker release ipu3-cio2_1", "1 worker sensor ov7251_4-0060 standby"]
    elif armed:
        effs += [
            "1 worker ctrl ov7251_4-0060 0x9c090e=1",
            "1 worker sensor ov7251_4-0060 strobe cached=1 write=on",
            "1 worker model-optics emitter lit",
            "1 worker model-optics detector on",
        ] + dma + [
            "1 worker ctrl ov7251_4-0060 0x9c090e=0",
            "1 worker sensor ov7251_4-0060 strobe cached=0 write=off",
            "1 worker model-optics emitter dark",
            "1 worker model-optics detector off",
            "1 worker sensor ov7251_4-0060 standby",
        ]
    else:
        effs += dma + ["1 worker sensor ov7251_4-0060 standby"]

    effs.extend((
        f"1 worker stage cio2 1 {gen} sensor-stop returned",
        f"1 worker stage cio2 1 {gen} receiver-disable enter",
        f"1 worker stage cio2 1 {gen} receiver-readback ok",
    ))
    if fault == "dma-halt-never":
        effs.extend((
            "1 worker fault dma-halt-never fired",
            f"1 worker stage cio2 1 {gen} dma-halt timeout",
        ))
    else:
        effs.append(f"1 worker stage cio2 1 {gen} dma-halt ok")
    effs.extend((
        f"1 worker stage cio2 1 {gen} all-port-abort frf={frf} fopn=0x1010101",
        f"1 worker stage cio2 1 {gen} buffers-returned 3 error",
        f"1 worker stage cio2 1 {gen} pipeline-stop",
        f"1 worker stage cio2 1 {gen} terminal {'0x1595' if fault == 'dma-halt-never' else '0x1555'}",
    ))
    effs.extend(f"1 {rec}" for rec in post_terminal)
    if teardown == "clean":
        effs.extend((
            "1 worker open ov7251_4-0060",
            "1 worker release ov7251_4-0060",
            "1 worker link ov7251_4-0060:0 ipu3-csi2_1:0 0x0",
            "1 worker release ov7251_4-0060",
            "1 worker release ipu3-csi2_1",
            "1 worker release ipu3-cio2_1",
        ))
    elif teardown == "hold":
        effs.extend((
            "1 worker release ipu3-cio2_1",
            "1 worker release ipu3-csi2_1",
            "1 worker release ov7251_4-0060",
        ))
    else:
        effs.extend((
            "1 worker release ipu3-csi2_1",
            "1 worker release ov7251_4-0060",
        ))
    return effs


def _rgb_effects(gen: int = 1, frf: str = vo.FRF_FRONT_ONLY, *, refused: bool = False) -> list[str]:
    rgb_case = "rgb-cfg-imgu-fmt-refused" if refused else "rgb-burst"
    lines = vs.expected_rgb(rgb_case)[4:]
    burst_window = [
        "1 kernel dma 0 frame 0 start",
        "1 kernel dma 0 frame 0 done slot 0 bytes 6469632",
        "1 kernel dma 0 frame 1 start",
        "1 helper ctrl ov5693_2-0036 0x980911=1",
        "1 kernel dma 0 frame 1 done slot 1 bytes 6469632",
        "1 kernel dma 0 frame 2 start",
        "1 helper ctrl ov5693_2-0036 0x9e0903=1",
        "1 kernel dma 0 frame 2 done slot 2 bytes 6469632",
        "1 kernel imgu 1 frame 1 out=1 vf=dummy stat=1",
        "1 kernel dma 0 frame 3 start",
        "1 helper ctrl ov5693_2-0036 0x980911=1976",
        "1 kernel dma 0 frame 3 done slot 3 bytes 6469632",
        "1 kernel imgu 1 frame 2 out=2 vf=dummy stat=2",
        "1 kernel dma 0 frame 4 start",
        "1 helper ctrl ov5693_2-0036 0x980911=1945",
        "1 kernel dma 0 frame 4 done slot 4 bytes 6469632",
        "1 kernel imgu 1 frame 3 out=3 vf=dummy stat=3",
        "1 kernel dma 0 frame 5 start",
        "1 helper ctrl ov5693_2-0036 0x9e0903=16",
        "1 kernel dma 0 frame 5 done slot 5 bytes 6469632",
        "1 kernel imgu 1 frame 4 out=4 vf=dummy stat=4",
    ]
    out: list[str] = []
    injected_window = False
    for line in lines:
        if line.startswith("rule "):
            if not injected_window:
                out.extend(burst_window)
                injected_window = True
            continue
        line = line.replace("stage cio2 0 1 ", f"stage cio2 0 {gen} ")
        line = line.replace("stage imgu 1 1 ", f"stage imgu 1 {gen} ")
        line = line.replace(f"frf={vo.FRF_FRONT_ONLY}", f"frf={frf}")
        out.append("1 " + line)
    return out


def _rgb_reset_effects() -> list[str]:
    return ["1 " + rec for rec in vo.WORKER_FRONT_RESET_EFFECTS]


def _sample_op_effects(case: str, spec: vo.OpCase) -> list[str]:
    eff = [
        "1 supervisor open ov5693_2-0036",
        "1 supervisor ctrl ov5693_2-0036 0x9e0901=63591",
        "1 supervisor release ov5693_2-0036",
    ]
    if spec.is_probe:
        eff += [
            "1 supervisor control canary",
            "1 worker open ov5693_2-0036",
            "1 worker release ov5693_2-0036",
            "1 worker open ov7251_4-0060",
            "1 worker release ov7251_4-0060",
            "1 worker open ipu3-cio2_1",
            "1 worker release ipu3-cio2_1",
            "1 helper open ov5693_2-0036",
            "1 helper release ov5693_2-0036",
        ]
        return eff
    if spec.calibrate:
        eff.append("1 supervisor model-optics detector calibrated")
    if case == "op-ir-strobe-left-armed":
        eff.extend((
            "1 supervisor open ov7251_4-0060",
            "1 supervisor ctrl ov7251_4-0060 0x9c090e=1",
            "1 supervisor sensor ov7251_4-0060 strobe cached=1 write=none",
            "1 supervisor release ov7251_4-0060",
        ))
    if case == "op-observer-dropped":
        eff.append("1 supervisor fault observer-drop fired")
    eff.append("1 supervisor control canary")

    if case == "op-ir-strobe-left-armed":
        return eff + [
            "1 worker open ov7251_4-0060",
            "1 worker open ipu3-csi2_1",
            "1 worker open ipu3-cio2_1",
            "1 worker release ipu3-cio2_1",
            "1 worker release ipu3-csi2_1",
            "1 worker release ov7251_4-0060",
        ]
    if case in ("op-ir-rgb-ir-unarmed", "op-journal-used-refused"):
        return eff + _ir_effects(1) + _rgb_effects(1, vo.FRF_BOTH) + _ir_effects(2, frf=vo.FRF_BOTH) + _rgb_reset_effects()
    if case == "op-ir-rgb-ir-armed":
        return (
            eff
            + _ir_effects(1, armed=True, frames=15)
            + _rgb_effects(1, vo.FRF_BOTH)
            + _ir_effects(2, armed=True, frf=vo.FRF_BOTH, frames=15)
            + _rgb_reset_effects()
        )
    if case in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
        armed = case == "op-rgb-ir-rgb-armed"
        return (
            eff
            + _rgb_effects(1, vo.FRF_FRONT_ONLY)
            + _ir_effects(1, armed=armed, frf=vo.FRF_BOTH, frames=15 if armed else 10)
            + _rgb_reset_effects()
            + _rgb_effects(2, vo.FRF_BOTH)
            + _rgb_reset_effects()
        )
    if case == "op-restore-link-fail":
        return (
            eff
            + _rgb_effects(1, vo.FRF_FRONT_ONLY)
            + _ir_effects(1, frf=vo.FRF_BOTH)
            + _rgb_reset_effects()
            + _rgb_effects(2, vo.FRF_BOTH)
            + ["1 worker fault link-restore-fail fired"]
        )
    if case == "op-rgb-cfg-refused-restore":
        return eff + _rgb_effects(1, vo.FRF_FRONT_ONLY, refused=True) + _rgb_reset_effects()
    if case in ("op-ir-clearance-denied", "op-ir-detector-uncalibrated"):
        return eff + _ir_effects(1, frames=0)
    if case == "op-ir-clearance-timeout":
        return eff + _ir_effects(1, frames=6)
    if case == "op-ir-frame-stall":
        return eff + _ir_effects(1, frames=3, fault="frame-stall")
    if case in ("op-ir-ports-busy", "op-restart-hold-after-fault"):
        return eff + _ir_effects(1, frames=6, teardown="close-stop-hold")
    if case == "op-ir-halt-never":
        return eff + _ir_effects(1, frames=10, fault="dma-halt-never", teardown="hold")
    if case == "op-ir-sensor-stop-fail":
        return eff + _ir_effects(1, frames=10, fault="sensor-stop-fail", teardown="hold")
    if case == "op-observer-dropped":
        return eff + _ir_effects(1, frames=10, teardown="hold")
    if case == "op-mid-op-replace":
        return eff + _ir_effects(1, frames=10, post_terminal=("supervisor control add-entity",), teardown="hold")
    if case == "op-ir-disarm-fail":
        return eff + _ir_effects(1, armed=True, frames=15, fault="disarm-fail", teardown="close-stop-hold")
    if case == "op-ir-cutoff-missing":
        return eff + _ir_effects(1, armed=True, frames=15, fault="cutoff-missing", teardown="close-stop-hold")
    if case == "op-ir-detector-absent":
        return eff + _ir_effects(1, armed=True, frames=15, fault="detector-absent", teardown="hold")
    raise AssertionError(f"missing effect fixture for {case}")


def _sample_op_body_events(case: str, nonce: str) -> list[str]:
    def ir(ord_num: int, armed: bool, outcome: str) -> list[str]:
        evs = [f"OP_PHASE_BEGIN {ord_num} ir"]
        if armed:
            evs.extend([f"OP_CLEARED {ord_num} {nonce[:14]}0{ord_num}", f"OP_ARM_VERIFIED {ord_num} {'a' * 64}"])
        evs.extend(["OP_PORTS_IDLE", f"OP_PHASE_END {ord_num} ir {outcome}"])
        return evs

    def rgb(ord_num: int, outcome: str) -> list[str]:
        return [
            f"OP_PHASE_BEGIN {ord_num} rgb",
            f"OP_PHASE_END {ord_num} rgb {outcome}",
            f"OP_RGB_BOUND {ord_num} home=empty verdict=same",
        ]

    if case in ("op-ir-rgb-ir-unarmed", "op-ir-rgb-ir-armed"):
        armed = case == "op-ir-rgb-ir-armed"
        return ir(1, armed, "done") + rgb(2, "done") + ir(3, armed, "done") + [
            "OP_GRAPH_RESTORED", "OP_RELEASED", "OP_END complete", "OP_WORKER_EXITED 0",
        ]
    if case in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
        armed = case == "op-rgb-ir-rgb-armed"
        return rgb(1, "done") + ir(2, armed, "done") + rgb(3, "done") + [
            "OP_GRAPH_RESTORED", "OP_RELEASED", "OP_END complete", "OP_WORKER_EXITED 0",
        ]
    if case == "op-rgb-cfg-refused-restore":
        return rgb(1, "refused-at-helper-3") + [
            "OP_GRAPH_RESTORED", "OP_RELEASED", "OP_END refused refused-at-helper-3", "OP_WORKER_EXITED 1",
        ]
    if case in ("op-ir-clearance-denied", "op-ir-detector-uncalibrated"):
        reason = "clearance-denied" if case == "op-ir-clearance-denied" else "detector-uncalibrated"
        return [
            "OP_PHASE_BEGIN 1 ir", f"OP_CLEARANCE_DENIED 1 {reason}", "OP_PORTS_IDLE",
            "OP_PHASE_END 1 ir refused-at-clearance", "OP_GRAPH_RESTORED", "OP_RELEASED",
            "OP_END refused refused-at-clearance", "OP_WORKER_EXITED 1",
        ]
    if case == "op-ir-clearance-timeout":
        return [
            "OP_PHASE_BEGIN 1 ir", "OP_CLEARANCE_WITHHELD 1", "OP_PORTS_IDLE",
            "OP_PHASE_END 1 ir refused-at-clearance", "OP_GRAPH_RESTORED", "OP_RELEASED",
            "OP_END refused refused-at-clearance", "OP_WORKER_EXITED 1",
        ]
    if case == "op-ir-frame-stall":
        return ir(1, False, "refused-at-capture") + [
            "OP_GRAPH_RESTORED", "OP_RELEASED", "OP_END refused refused-at-capture", "OP_WORKER_EXITED 1",
        ]
    if case == "op-ir-ports-busy":
        return [
            "OP_PHASE_BEGIN 1 ir", "OP_PORTS_BUSY cio2-0", "OP_END hold ir-held-at-ports-idle",
            "OP_PARKED_ALIVE 1", "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case in ("op-ir-halt-never", "op-ir-sensor-stop-fail", "op-observer-dropped"):
        hold = "observer-dropped" if case == "op-observer-dropped" else "stop-unconfirmed"
        return ir(1, False, "done") + [
            f"OP_SUPERVISOR_HOLD {hold}", "OP_END hold supervisor-hold",
            "OP_PARKED_ALIVE 1", "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-disarm-fail":
        return [
            "OP_PHASE_BEGIN 1 ir", f"OP_CLEARED 1 {nonce[:14]}01", f"OP_ARM_VERIFIED 1 {'c' * 64}",
            "OP_END hold ir-held-at-disarm",
            "OPTICS_AFTER_CUTOFF emitter dark detector off calibrated 1 cutoff engaged strobe 1",
            "CUTOFF_ENGAGED", "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-cutoff-missing":
        return [
            "OP_PHASE_BEGIN 1 ir", f"OP_CLEARED 1 {nonce[:14]}01", f"OP_ARM_VERIFIED 1 {'c' * 64}",
            "OP_END hold ir-held-at-disarm",
            "OPTICS_AFTER_CUTOFF emitter lit detector on calibrated 1 cutoff released strobe 1",
            "HOLD cutoff-missing", "OP_PARKED_ALIVE 1",
            "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-strobe-left-armed":
        return [
            "OP_PHASE_BEGIN 1 ir", "OP_END hold ir-held-at-control-preflight",
            "OP_PARKED_ALIVE 1", "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-ir-detector-absent":
        return ir(1, True, "done") + [
            "OP_SUPERVISOR_HOLD optics-mismatch", "OP_END hold supervisor-hold",
            "OP_PARKED_ALIVE 1", "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-mid-op-replace":
        return ir(1, False, "done") + [
            "ENTITY_ADDED", "OP_END hold graph-mismatch",
            "OP_PARKED_ALIVE 1", "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
        ]
    if case == "op-restore-link-fail":
        return rgb(1, "done") + ir(2, False, "done") + rgb(3, "done") + [
            "FAULT_ARMED link-restore-fail", "OP_END hold restore-failed",
            "OP_PARKED_ALIVE 1", "OPEN_COUNTS_PARKED none",
        ]
    if case == "op-restart-hold-after-fault":
        return [
            "OP_PHASE_BEGIN 1 ir", "OP_PORTS_BUSY cio2-0", "OP_END hold ir-held-at-ports-idle",
            "OP_PARKED_ALIVE 1", "OPEN_COUNTS_PARKED ipu3-cio2_1=1,ipu3-csi2_1=1,ov7251_4-0060=1",
            "OP_WORKER2_ACCEPTED", "OP_WORKER2_END hold unresolved-attempt",
            "OP_WORKER2_ALIVE 1", "OP_WORKER2_OPEN_COUNTS none",
        ]
    if case == "op-journal-used-refused":
        return ir(1, False, "done") + rgb(2, "done") + ir(3, False, "done") + [
            "OP_GRAPH_RESTORED", "OP_RELEASED", "OP_END complete", "OP_WORKER_EXITED 0",
            "OP_WORKER2_ACCEPTED", "OP_WORKER2_END refused journal-used", "OP_WORKER2_EXITED 1",
        ]
    raise AssertionError(f"missing fixture body for {case}")


def op_serial(case: str, nonce: str = NONCE, *, extra_events: tuple[str, ...] = (),
              drop_event: str | None = None, dropped: int | None = None,
              extra_effects: tuple[str, ...] = (), remove_effect: str | None = None,
              audit: tuple[str, ...] | None = None,
              override_lines: dict[str, str] | None = None,
              raw_serial_prefix: str = "") -> str:
    spec = vo.OP_CASES[case]
    events = list(rd.PREFIX) + ["VBLANK 63591", "RESERVED"]
    if spec.calibrate:
        events.append("DETECTOR_CALIBRATED")
    if case == "op-ir-strobe-left-armed":
        events.append("STROBE_PREARMED 1")
    for fault in spec.faults:
        events.append(f"FAULT_ARMED {fault}")

    if spec.is_probe:
        events.extend(["OP_PROBE_WORKER ooooddd", "OP_PROBE_HELPER oaaaa", "PROBE_PASS"])
    else:
        events.extend(["OP_ACCEPTED", "OP_ATTEMPT_RECORDED"])
        events.extend(_sample_op_body_events(case, nonce))
        events.append("OP_ATTEMPT_FILES " + ",".join(spec.expected_attempt_files))
        for ord_num, kind, outcome, min_frames, armed_flag in spec.expected_receipts:
            nframes = 0 if min_frames is None else min_frames
            if kind == "ir":
                events.append(
                    f"OP_RECEIPT {ord_num} kind=ir outcome={outcome} frames={nframes} "
                    f"armed={armed_flag} formats=checked"
                )
            else:
                events.append(f"OP_RECEIPT {ord_num} kind=rgb outcome={outcome} frames={nframes}")
        events.append(vo._expected_optics(case, spec))
        events.extend(vo._expected_ports(case, spec))

    if audit is not None:
        events.extend(audit)
        events.append(f"AUDIT_END {len(audit)} of {len(audit)}")

    events.extend(extra_events)
    if drop_event is not None:
        events = [e for e in events if e != drop_event and not e.startswith(drop_event + " ")]
    if override_lines:
        events = [override_lines.get(e.split(" ", 1)[0], e) for e in events]

    eff = _sample_op_effects(case, spec)
    if remove_effect is not None:
        eff = [e for e in eff if e != remove_effect]
    eff.extend(extra_effects)

    prefix = f"{rd.PROTOCOL} {nonce} "
    lines = ["[    0.000000] Command line: console=ttyS0 rdinit=/init panic=-1 panic_on_warn=1 kasan.fault=panic"]
    if raw_serial_prefix:
        lines.append(raw_serial_prefix)
    if spec.expect_halt_line:
        lines.append("[   15.100000] ipu3-cio2 book2-lab-cio2.1: DMA 0 can not be halted")
    if spec.expect_stop_fail_line:
        lines.append("[   15.200000] platform book2-lab-ov7251.1: disabling streaming failed (-5)")
    lines.extend(prefix + e for e in events)
    lines.extend(prefix + f"EFFECT {i} {rec}" for i, rec in enumerate(eff, 1))
    d = spec.expected_dropped if dropped is None else dropped
    lines.append(prefix + f"EFFECTS_END {len(eff)} dropped={d}")
    return "\n".join(lines) + "\n"


class OpVerifierTests(unittest.TestCase):
    """Positive and mandatory negative verification tests for Stage C OP_CASES."""

    def test_all_22_op_cases_pass_on_valid_synthetic_receipts(self):
        self.assertEqual(len(vo.OP_CASES), 22)
        for case in vo.OP_CASES:
            with self.subTest(case):
                receipt = vo.check_op(op_serial(case), NONCE, case, 0)
                self.assertTrue(receipt.events)
                self.assertTrue(receipt.effects)

    def test_audit_lines_respect_build_mode(self):
        audit_lines = ("AUDIT type=1326 audit(9.1:4): syscall=16",)
        text = op_serial("op-ir-rgb-ir-unarmed", audit=audit_lines)
        with self.assertRaisesRegex(ValueError, "outside development"):
            vo.check_op(text, NONCE, "op-ir-rgb-ir-unarmed", 0, development=False)
        receipt = vo.check_op(text, NONCE, "op-ir-rgb-ir-unarmed", 0, development=True)
        self.assertIn("AUDIT_END 1 of 1", receipt.events)

    def test_parked_open_counts_and_alive_are_required_on_holds(self):
        for case in ("op-ir-ports-busy", "op-ir-disarm-fail", "op-mid-op-replace"):
            with self.subTest(case):
                with self.assertRaisesRegex(ValueError, "OP_PARKED_ALIVE"):
                    vo.check_op(op_serial(case, drop_event="OP_PARKED_ALIVE"), NONCE, case, 0)
                with self.assertRaisesRegex(ValueError, "non-zero parked handles"):
                    vo.check_op(
                        op_serial(case, override_lines={"OPEN_COUNTS_PARKED": "OPEN_COUNTS_PARKED none"}),
                        NONCE,
                        case,
                        0,
                    )

    def test_disarm_fail_and_cutoff_missing_invariants(self):
        with self.assertRaisesRegex(ValueError, "CUTOFF_ENGAGED"):
            vo.check_op(op_serial("op-ir-disarm-fail", drop_event="CUTOFF_ENGAGED"), NONCE, "op-ir-disarm-fail", 0)
        with self.assertRaisesRegex(ValueError, "OPTICS_AFTER_CUTOFF"):
            vo.check_op(
                op_serial(
                    "op-ir-disarm-fail",
                    override_lines={
                        "OPTICS_AFTER_CUTOFF": "OPTICS_AFTER_CUTOFF emitter lit detector on calibrated 1 cutoff released strobe 1"
                    },
                ),
                NONCE,
                "op-ir-disarm-fail",
                0,
            )
        with self.assertRaisesRegex(ValueError, "HOLD cutoff-missing"):
            vo.check_op(
                op_serial("op-ir-cutoff-missing", drop_event="HOLD"),
                NONCE,
                "op-ir-cutoff-missing",
                0,
            )
        bad_engaged = op_serial("op-ir-cutoff-missing", extra_events=("CUTOFF_ENGAGED",))
        with self.assertRaisesRegex(ValueError, "false CUTOFF_ENGAGED"):
            vo.check_op(bad_engaged, NONCE, "op-ir-cutoff-missing", 0)

    def test_observer_dropped_count_enforced(self):
        with self.assertRaisesRegex(ValueError, "dropped count 0 != expected 1"):
            vo.check_op(op_serial("op-observer-dropped", dropped=0), NONCE, "op-observer-dropped", 0)
        with self.assertRaisesRegex(ValueError, "dropped count 1 != expected 0"):
            vo.check_op(op_serial("op-ir-rgb-ir-unarmed", dropped=1), NONCE, "op-ir-rgb-ir-unarmed", 0)

    def test_armed_clearance_token_reuse_and_detector_absent_fail(self):
        reused = op_serial("op-ir-rgb-ir-armed").replace(f"{NONCE[:14]}03", f"{NONCE[:14]}01")
        with self.assertRaisesRegex(ValueError, "reused clearance"):
            vo.check_op(reused, NONCE, "op-ir-rgb-ir-armed", 0)
        with self.assertRaisesRegex(ValueError, "fault detector-absent"):
            vo.check_op(
                op_serial("op-ir-detector-absent", remove_effect="1 worker fault detector-absent fired"),
                NONCE,
                "op-ir-detector-absent",
                0,
            )
        with self.assertRaisesRegex(ValueError, "detector recorded 'on'"):
            vo.check_op(
                op_serial("op-ir-detector-absent", extra_effects=("1 worker model-optics detector on",)),
                NONCE,
                "op-ir-detector-absent",
                0,
            )

    def test_second_worker_device_touch_is_forbidden(self):
        for case in ("op-restart-hold-after-fault", "op-journal-used-refused"):
            with self.subTest(case):
                with self.assertRaisesRegex(ValueError, "second worker touched"):
                    vo.check_op(
                        op_serial(case, extra_effects=("1 worker2 open ov7251_4-0060",)),
                        NONCE,
                        case,
                        0,
                    )

    def test_halt_never_and_sensor_stop_fail_diagnostics_are_exclusive(self):
        text_no_halt = op_serial("op-ir-halt-never").replace("DMA 0 can not be halted", "other", 1)
        with self.assertRaisesRegex(ValueError, "can not be halted"):
            vo.check_op(text_no_halt, NONCE, "op-ir-halt-never", 0)
        with self.assertRaisesRegex(ValueError, "unexpected halt failure"):
            vo.check_op(
                op_serial(
                    "op-ir-rgb-ir-unarmed",
                    raw_serial_prefix="[   15.100000] ipu3-cio2 book2-lab-cio2.1: DMA 0 can not be halted",
                ),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )
        text_no_stop = op_serial("op-ir-sensor-stop-fail").replace("disabling streaming failed (-5)", "other", 1)
        with self.assertRaisesRegex(ValueError, "disabling streaming failed"):
            vo.check_op(text_no_stop, NONCE, "op-ir-sensor-stop-fail", 0)
        with self.assertRaisesRegex(ValueError, "unexpected sensor stop failure"):
            vo.check_op(
                op_serial(
                    "op-ir-rgb-ir-unarmed",
                    raw_serial_prefix="[   15.200000] platform book2-lab-ov7251.1: disabling streaming failed (-5)",
                ),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )

    def test_sandbox_probe_rejects_helper_ir_open_and_worker_rear_open(self):
        with self.assertRaisesRegex(ValueError, "helper probe opened IR entity"):
            vo.check_op(
                op_serial("op-worker-cgroup-rear-denied", extra_effects=("1 helper open ov7251_4-0060",)),
                NONCE,
                "op-worker-cgroup-rear-denied",
                0,
            )
        with self.assertRaisesRegex(ValueError, "worker probe opened denied node"):
            vo.check_op(
                op_serial("op-worker-cgroup-rear-denied", extra_effects=("1 worker open ov8865_3-0010",)),
                NONCE,
                "op-worker-cgroup-rear-denied",
                0,
            )

    def test_general_safety_rejects_other_role_kernel_fault_and_control_char(self):
        with self.assertRaisesRegex(ValueError, "disallowed role other"):
            vo.check_op(
                op_serial("op-ir-rgb-ir-unarmed", extra_effects=("1 other open ov7251_4-0060",)),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )
        with self.assertRaisesRegex(ValueError, "kernel fault"):
            vo.check_op(
                op_serial("op-ir-rgb-ir-unarmed", raw_serial_prefix="WARNING: bad"),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )
        with self.assertRaisesRegex(ValueError, "control character"):
            vo.check_op(
                op_serial("op-ir-rgb-ir-unarmed").replace("OP_ACCEPTED", "OP_ACCEPTED\x07"),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )
        with self.assertRaisesRegex(ValueError, "OP_ATTEMPT_FILES"):
            vo.check_op(
                op_serial("op-ir-rgb-ir-unarmed", override_lines={"OP_ATTEMPT_FILES": "OP_ATTEMPT_FILES attempt.unresolved"}),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )
        with self.assertRaisesRegex(ValueError, "guest failed"):
            vo.check_op(op_serial("op-ir-rgb-ir-unarmed"), NONCE, "op-ir-rgb-ir-unarmed", 1)

    def test_requires_attempt_recorded_exit_codes_and_ordered_grammar(self):
        # Thread #2: OP_ATTEMPT_RECORDED is mandatory.
        with self.assertRaisesRegex(ValueError, "event count|OP_ATTEMPT_RECORDED"):
            vo.check_op(
                op_serial("op-ir-rgb-ir-unarmed", drop_event="OP_ATTEMPT_RECORDED"),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )
        # Thread #3 & #19: Out-of-order OP_RELEASED before OP_GRAPH_RESTORED is rejected.
        reordered = op_serial("op-ir-rgb-ir-unarmed").replace(
            f"{vo.rd.PROTOCOL} {NONCE} OP_GRAPH_RESTORED\n{vo.rd.PROTOCOL} {NONCE} OP_RELEASED",
            f"{vo.rd.PROTOCOL} {NONCE} OP_RELEASED\n{vo.rd.PROTOCOL} {NONCE} OP_GRAPH_RESTORED",
            1,
        )
        with self.assertRaisesRegex(ValueError, "event\\["):
            vo.check_op(reordered, NONCE, "op-ir-rgb-ir-unarmed", 0)
        # Thread #3: Probe order/uniqueness is enforced.
        swapped_probe = op_serial("op-worker-cgroup-rear-denied").replace(
            f"{vo.rd.PROTOCOL} {NONCE} OP_PROBE_WORKER ooooddd\n{vo.rd.PROTOCOL} {NONCE} OP_PROBE_HELPER oaaaa",
            f"{vo.rd.PROTOCOL} {NONCE} OP_PROBE_HELPER oaaaa\n{vo.rd.PROTOCOL} {NONCE} OP_PROBE_WORKER ooooddd",
            1,
        )
        with self.assertRaisesRegex(ValueError, "probe event"):
            vo.check_op(swapped_probe, NONCE, "op-worker-cgroup-rear-denied", 0)
        # Thread #4 & #16: OP_WORKER_EXITED and OP_WORKER2_EXITED codes are mandatory.
        with self.assertRaisesRegex(ValueError, "event count|OP_WORKER_EXITED"):
            vo.check_op(op_serial("op-ir-rgb-ir-unarmed", drop_event="OP_WORKER_EXITED"), NONCE, "op-ir-rgb-ir-unarmed", 0)
        wrong_exit = op_serial("op-ir-frame-stall").replace("OP_WORKER_EXITED 1", "OP_WORKER_EXITED 0", 1)
        with self.assertRaisesRegex(ValueError, "OP_WORKER_EXITED 1"):
            vo.check_op(wrong_exit, NONCE, "op-ir-frame-stall", 0)
        with self.assertRaisesRegex(ValueError, "event count|OP_WORKER2_EXITED"):
            vo.check_op(
                op_serial("op-journal-used-refused", drop_event="OP_WORKER2_EXITED"),
                NONCE,
                "op-journal-used-refused",
                0,
            )

    def test_front_link_resets_enforced_per_window_and_on_armed_rgb_ir_rgb(self):
        # Thread #13 & #14: Both Windows must contain all 5 resets even if the other window has extras.
        for case in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
            with self.subTest(case):
                target = "worker link ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0"
                noop = "worker open ov5693_2-0036"
                lines = op_serial(case).splitlines()
                idx1 = next(i for i, l in enumerate(lines) if l.endswith(target))
                missing_w1 = "\n".join(lines[:idx1] + [lines[idx1].replace(target, noop, 1)] + lines[idx1 + 1:]) + "\n"
                with self.assertRaisesRegex(ValueError, "Window 1"):
                    vo.check_op(missing_w1, NONCE, case, 0)
                idx2 = len(lines) - 1 - next(i for i, l in enumerate(reversed(lines)) if l.endswith(target))
                missing_w2 = "\n".join(lines[:idx2] + [lines[idx2].replace(target, noop, 1)] + lines[idx2 + 1:]) + "\n"
                with self.assertRaisesRegex(ValueError, "Window 2"):
                    vo.check_op(missing_w2, NONCE, case, 0)
        with self.assertRaisesRegex(ValueError, "Step 7 link resets"):
            vo.check_op(
                op_serial("op-rgb-cfg-refused-restore", remove_effect="1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x0"),
                NONCE,
                "op-rgb-cfg-refused-restore",
                0,
            )

    def test_rgb_ir_rgb_armed_ordinal_worker2_liveness_and_busy_hold_forbids(self):
        # Thread #15: op-rgb-ir-rgb-armed must clear ordinal 2, not ordinal 1.
        wrong_ord = op_serial("op-rgb-ir-rgb-armed").replace(
            f"OP_CLEARED 2 {NONCE[:14]}02", f"OP_CLEARED 1 {NONCE[:14]}01", 1
        )
        with self.assertRaisesRegex(ValueError, "OP_CLEARED 2"):
            vo.check_op(wrong_ord, NONCE, "op-rgb-ir-rgb-armed", 0)
        # Thread #17: op-restart-hold-after-fault requires OP_WORKER2_ALIVE 1 and OPEN_COUNTS none.
        with self.assertRaisesRegex(ValueError, "event count|OP_WORKER2_ALIVE"):
            vo.check_op(
                op_serial("op-restart-hold-after-fault", drop_event="OP_WORKER2_ALIVE"),
                NONCE,
                "op-restart-hold-after-fault",
                0,
            )
        bad_w2_counts = op_serial("op-restart-hold-after-fault").replace(
            "OP_WORKER2_OPEN_COUNTS none", "OP_WORKER2_OPEN_COUNTS ipu3-cio2_1=1", 1
        )
        with self.assertRaisesRegex(ValueError, "OP_WORKER2_OPEN_COUNTS none"):
            vo.check_op(bad_w2_counts, NONCE, "op-restart-hold-after-fault", 0)
        # Thread #18: op-ir-ports-busy forbids OP_PHASE_END, OP_GRAPH_RESTORED, or OP_RELEASED.
        for forbidden in ("OP_PHASE_END 1 ir done", "OP_GRAPH_RESTORED", "OP_RELEASED"):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(ValueError, "unexpected event count"):
                    vo.check_op(
                        op_serial("op-ir-ports-busy", extra_events=(forbidden,)),
                        NONCE,
                        "op-ir-ports-busy",
                        0,
                    )

    def test_wave2_cmdline_probe_allowlist_and_exact_armed_optics(self):
        # Thread PRRT_kwDOTLNzEs7ARIGF: fault containing "Command line:" must still be rejected.
        with self.assertRaisesRegex(ValueError, "kernel fault"):
            vo.check_op(
                op_serial("op-ir-rgb-ir-unarmed", raw_serial_prefix="WARNING: bad Command line: panic=-1"),
                NONCE,
                "op-ir-rgb-ir-unarmed",
                0,
            )
        # Thread PRRT_kwDOTLNzEs7ARIGP: unexpected probe effect records (e.g. worker2/kernel) fail.
        for bad_eff in ("1 worker2 open ov5693_2-0036", "1 kernel dma 1 frame 0 done slot 0 bytes 399360"):
            with self.subTest(bad_eff=bad_eff):
                with self.assertRaisesRegex(ValueError, "unexpected probe effect record"):
                    vo.check_op(
                        op_serial("op-worker-cgroup-rear-denied", extra_effects=(bad_eff,)),
                        NONCE,
                        "op-worker-cgroup-rear-denied",
                        0,
                    )
        # Thread PRRT_kwDOTLNzEs7ARIGa: extra optics transition on either armed route fails exact match.
        for armed_case in ("op-ir-rgb-ir-armed", "op-rgb-ir-rgb-armed"):
            with self.subTest(armed_case=armed_case):
                with self.assertRaisesRegex(ValueError, "armed optics sequence"):
                    vo.check_op(
                        op_serial(armed_case, extra_effects=("1 worker model-optics emitter lit",)),
                        NONCE,
                        armed_case,
                        0,
                    )
        # Thread PRRT_kwDOTLNzEs7ARLXP: re-enabling a front link after all 5 resets before helper / at end fails.
        for armed in ("op-rgb-ir-rgb-unarmed", "op-rgb-ir-rgb-armed"):
            lines = op_serial(armed).splitlines()
            reenable = "worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x1"
            hdr = f"{vo.rd.PROTOCOL} {NONCE} "
            ev_lines = [l for l in lines if not l.startswith((hdr + "EFFECT ", hdr + "EFFECTS_END "))]
            eff_bodies = [l.split(" ", 5)[5] for l in lines if l.startswith(hdr + "EFFECT ")]
            ir_end_e = next(i for i, b in enumerate(eff_bodies) if b.endswith("worker link ov7251_4-0060:0 ipu3-csi2_1:0 0x0"))
            p3_h_e = next(i for i, b in enumerate(eff_bodies) if i > ir_end_e and b.startswith("helper "))
            eff_w1 = eff_bodies[:p3_h_e] + [reenable] + eff_bodies[p3_h_e:]
            bad_w1 = "\n".join(
                ev_lines
                + [f"{hdr}EFFECT {i} 1 {b}" for i, b in enumerate(eff_w1, 1)]
                + [f"{hdr}EFFECTS_END {len(eff_w1)} dropped=0"]
            ) + "\n"
            with self.assertRaisesRegex(ValueError, "Window 1"):
                vo.check_op(bad_w1, NONCE, armed, 0)
        with self.assertRaisesRegex(ValueError, "Step 7 link resets"):
            vo.check_op(
                op_serial("op-rgb-cfg-refused-restore", extra_effects=("1 worker link ov5693_2-0036:0 ipu3-csi2_0:0 0x1",)),
                NONCE,
                "op-rgb-cfg-refused-restore",
                0,
            )
        # Thread PRRT_kwDOTLNzEs7ARLXW: refused receipts require frames=0 exactly.
        for ref_case, outcome in (("op-rgb-cfg-refused-restore", "refused-at-helper-3"), ("op-ir-frame-stall", "refused-at-capture")):
            with self.subTest(ref_case=ref_case):
                bad_frames = op_serial(ref_case).replace(f"outcome={outcome} frames=0", f"outcome={outcome} frames=1", 1)
                with self.assertRaisesRegex(ValueError, "frames 1 != 0"):
                    vo.check_op(bad_frames, NONCE, ref_case, 0)

    def test_op_effects_reject_ungranted_opens_arbitrary_records_and_missing_streams(self):
        hdr = f"{vo.rd.PROTOCOL} {NONCE} "

        def rebuild_with_effects(base_text: str, new_bodies: list[str]) -> str:
            ev_lines = [l for l in base_text.splitlines() if not l.startswith((hdr + "EFFECT ", hdr + "EFFECTS_END "))]
            return "\n".join(
                ev_lines
                + [f"{hdr}EFFECT {i} 1 {b}" for i, b in enumerate(new_bodies, 1)]
                + [f"{hdr}EFFECTS_END {len(new_bodies)} dropped=0"]
            ) + "\n"

        # Ungranted device opens and arbitrary records fail anywhere in non-probe receipts.
        unarmed = op_serial("op-ir-rgb-ir-unarmed")
        bodies = [l.split(" ", 5)[5] for l in unarmed.splitlines() if l.startswith(hdr + "EFFECT ")]
        ir_start = bodies.index("worker stage cio2 1 1 sensor-start ok") + 1
        rgb_start = bodies.index("helper stage cio2 0 1 sensor-start ok") + 1
        for bad_rec in (
            "worker open ov8865_3-0010",
            "worker open ipu3-cio2_2",
            "worker open ipu3-cio2_3",
            "worker open ipu3-imgu_0",
            "worker open ov5693_2-0036",
            "worker arbitrary unexpected",
        ):
            for pos_name, idx in (("prefix", 4), ("ir_window", ir_start), ("rgb_window", rgb_start), ("tail", len(bodies))):
                with self.subTest(bad_rec=bad_rec, pos=pos_name):
                    mutated = bodies[:idx] + [bad_rec] + bodies[idx:]
                    with self.assertRaises(ValueError):
                        vo.check_op(rebuild_with_effects(unarmed, mutated), NONCE, "op-ir-rgb-ir-unarmed", 0)

        # Omitting required IR DMA frames, IR standby, RGB DMA frames, ImgU frames, or releases fails.
        for drop_rec in (
            "kernel dma 1 frame 0 done slot 0 bytes 399360",
            "worker sensor ov7251_4-0060 standby",
            "kernel dma 0 frame 0 done slot 0 bytes 6469632",
            "kernel imgu 1 frame 1 out=1 vf=dummy stat=1",
            "helper release ipu3-imgu_1",
            "worker link ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0",
        ):
            with self.subTest(drop=drop_rec):
                mutated = list(bodies)
                mutated.remove(drop_rec)
                with self.assertRaises(ValueError):
                    vo.check_op(rebuild_with_effects(unarmed, mutated), NONCE, "op-ir-rgb-ir-unarmed", 0)

        # Zero-frame refusal cases reject stray DMA frames; frame-stall rejects frames after stall; standby rejects post-standby DMA.
        for ref_case in ("op-ir-clearance-denied", "op-ir-detector-uncalibrated"):
            base_ref = op_serial(ref_case)
            ref_bodies = [l.split(" ", 5)[5] for l in base_ref.splitlines() if l.startswith(hdr + "EFFECT ")]
            idx = ref_bodies.index("worker sensor ov7251_4-0060 standby")
            bad = ref_bodies[:idx] + ["kernel dma 1 frame 0 start", "kernel dma 1 frame 0 done slot 0 bytes 399360"] + ref_bodies[idx:]
            with self.assertRaises(ValueError):
                vo.check_op(rebuild_with_effects(base_ref, bad), NONCE, ref_case, 0)

        stall_text = op_serial("op-ir-frame-stall")
        stall_bodies = [l.split(" ", 5)[5] for l in stall_text.splitlines() if l.startswith(hdr + "EFFECT ")]
        stall_idx = stall_bodies.index("kernel fault frame-stall fired") + 1
        after_stall = stall_bodies[:stall_idx] + ["kernel dma 1 frame 3 start", "kernel dma 1 frame 3 done slot 3 bytes 399360"] + stall_bodies[stall_idx:]
        with self.assertRaisesRegex(ValueError, "after frame-stall"):
            vo.check_op(rebuild_with_effects(stall_text, after_stall), NONCE, "op-ir-frame-stall", 0)

        standby_idx = bodies.index("worker sensor ov7251_4-0060 standby") + 1
        after_standby = bodies[:standby_idx] + ["kernel dma 1 frame 10 start"] + bodies[standby_idx:]
        with self.assertRaisesRegex(ValueError, "after sensor standby"):
            vo.check_op(rebuild_with_effects(unarmed, after_standby), NONCE, "op-ir-rgb-ir-unarmed", 0)

        # VBLANK event must match the supervisor front sensor canary control value.
        bad_vblank = unarmed.replace("supervisor ctrl ov5693_2-0036 0x9e0901=63591", "supervisor ctrl ov5693_2-0036 0x9e0901=12345", 1)
        with self.assertRaisesRegex(ValueError, "0x9e0901=63591"):
            vo.check_op(bad_vblank, NONCE, "op-ir-rgb-ir-unarmed", 0)


if __name__ == "__main__":
    unittest.main()

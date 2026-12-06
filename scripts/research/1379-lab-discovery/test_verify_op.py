import unittest

import run_discovery as rd
import verify_op as vo


NONCE = "0123456789abcdef0123456789abcdef"


def _ir_effects(role: str = "worker") -> list[str]:
    return [
        f"1 {role} link cio2 ov7251_4-0060:0 ipu3-csi2_1:0 0x1",
        f"1 {role} sensor ov7251_4-0060 stream-on",
        "1 kernel dma 1 frame 0 start",
        "1 kernel dma 1 frame 0 done slot 0 bytes 399360",
        f"1 {role} sensor ov7251_4-0060 standby",
        f"1 {role} link cio2 ov7251_4-0060:0 ipu3-csi2_1:0 0x0",
    ]


def _rgb_reset_effects() -> list[str]:
    return [
        "1 worker link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x0",
        "1 worker link imgu ipu3-imgu_1_input:0 ipu3-imgu_1:0 0x0",
        "1 worker link imgu ipu3-imgu_1:3 ipu3-imgu_1_viewfinder:0 0x0",
        "1 worker link imgu ipu3-imgu_1_parameters:0 ipu3-imgu_1:1 0x0",
        "1 worker link imgu ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0",
    ]


def _sample_op_effects(case: str, spec: vo.OpCase) -> list[str]:
    eff = ["1 supervisor control canary"]
    if spec.is_probe:
        eff += [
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
    if case == "op-ir-rgb-ir-armed":
        eff += _ir_effects() + [
            "1 worker model-optics emitter lit",
            "1 worker model-optics detector on",
            "1 worker model-optics emitter dark",
            "1 worker model-optics detector off",
            "1 helper link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
        ] + _ir_effects() + [
            "1 worker model-optics emitter lit",
            "1 worker model-optics detector on",
            "1 worker model-optics emitter dark",
            "1 worker model-optics detector off",
        ] + _rgb_reset_effects()
    elif case == "op-rgb-ir-rgb-armed":
        eff += [
            "1 helper link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
        ] + _ir_effects() + [
            "1 worker model-optics emitter lit",
            "1 worker model-optics detector on",
            "1 worker model-optics emitter dark",
            "1 worker model-optics detector off",
        ] + _rgb_reset_effects() + [
            "1 helper link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
        ] + _rgb_reset_effects()
    elif case == "op-rgb-ir-rgb-unarmed":
        eff += [
            "1 helper link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
        ] + _ir_effects() + _rgb_reset_effects() + [
            "1 helper link cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0x1",
        ] + _rgb_reset_effects()
    elif case == "op-rgb-cfg-refused-restore":
        eff += ["1 helper imgu 1 fmt input refused"] + _rgb_reset_effects()
    elif case == "op-ir-disarm-fail":
        eff += [
            "1 worker fault strobe-disarm-fail fired",
            "1 worker sensor ov7251_4-0060 strobe disarm failed",
            "1 supervisor model-optics cutoff engaged",
        ]
    elif case == "op-ir-cutoff-missing":
        eff += [
            "1 worker fault strobe-disarm-fail fired",
            "1 supervisor fault cutoff-missing fired",
            "1 supervisor model-optics cutoff missing",
        ]
    elif case == "op-ir-detector-absent":
        eff += [
            "1 worker fault detector-absent fired",
            "1 worker model-optics emitter lit",
        ]
    elif case == "op-restore-link-fail":
        eff += _rgb_reset_effects() + ["1 worker fault link-restore-fail fired"]
    elif case == "op-observer-dropped":
        eff += ["1 supervisor fault observer-drop fired"]
    elif case == "op-ir-frame-stall":
        eff += ["1 kernel fault frame-stall fired"] + _ir_effects()
    elif case in ("op-ir-clearance-denied", "op-ir-clearance-timeout", "op-ir-detector-uncalibrated"):
        eff += ["1 worker open ov7251_4-0060", "1 worker link cio2 ov7251_4-0060:0 ipu3-csi2_1:0 0x0"]
    else:
        eff += ["1 worker open ov7251_4-0060", "1 worker release ov7251_4-0060"]
    return eff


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
        events.append("OP_ACCEPTED")
        events.append("OP_ATTEMPT_RECORDED")
        if case == "op-ir-rgb-ir-armed":
            events.extend([
                f"OP_CLEARED 1 {nonce[:14]}01",
                f"OP_ARM_VERIFIED 1 {'a' * 64}",
                f"OP_CLEARED 3 {nonce[:14]}03",
                f"OP_ARM_VERIFIED 3 {'b' * 64}",
            ])
        elif case in ("op-rgb-ir-rgb-armed", "op-ir-disarm-fail", "op-ir-cutoff-missing", "op-ir-detector-absent"):
            events.extend([f"OP_CLEARED 1 {nonce[:14]}01", f"OP_ARM_VERIFIED 1 {'c' * 64}"])
        elif case == "op-ir-clearance-denied":
            events.append("OP_CLEARANCE_DENIED 1 clearance-denied")
        elif case == "op-ir-detector-uncalibrated":
            events.append("OP_CLEARANCE_DENIED 1 detector-uncalibrated")
        elif case == "op-ir-clearance-timeout":
            events.append("OP_CLEARANCE_WITHHELD 1")

        if case == "op-mid-op-replace":
            events.append("ENTITY_ADDED")
        if case == "op-restore-link-fail":
            events.append("FAULT_ARMED link-restore-fail")
        if spec.expected_end == "complete" or spec.expected_end.startswith("refused "):
            events.extend(["OP_GRAPH_RESTORED", "OP_RELEASED"])

        events.append(f"OP_END {spec.expected_end}")

        if spec.expected_cutoff == "engaged":
            events.extend([
                "OPTICS_AFTER_CUTOFF emitter dark detector off calibrated 1 cutoff engaged strobe 1",
                "CUTOFF_ENGAGED",
            ])
        elif spec.expected_cutoff == "missing":
            events.extend([
                "OPTICS_AFTER_CUTOFF emitter lit detector on calibrated 1 cutoff released strobe 1",
                "HOLD cutoff-missing",
            ])

        if spec.expected_parked_nonzero is not None:
            events.append("OP_PARKED_ALIVE 1")
            events.append("OPEN_COUNTS_PARKED " + ",".join(spec.expected_parked_nonzero))

        if spec.expected_worker2_end is not None:
            events.extend(["OP_WORKER2_ACCEPTED", f"OP_WORKER2_END {spec.expected_worker2_end}"])

        events.append("OP_ATTEMPT_FILES " + (",".join(spec.expected_attempt_files) if spec.expected_attempt_files else "none"))
        for ord_num, kind, outcome, min_frames, armed_flag in spec.expected_receipts:
            nframes = 0 if min_frames is None else min_frames
            if kind == "ir":
                events.append(
                    f"OP_RECEIPT {ord_num} kind=ir outcome={outcome} frames={nframes} "
                    f"armed={armed_flag} formats=checked"
                )
            else:
                events.append(f"OP_RECEIPT {ord_num} kind=rgb outcome={outcome} frames={nframes}")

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
    lines = ["[    0.000000] Linux version 7.3.5 (guest) Command line: panic=-1 BUG:cmdline_ok"]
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


if __name__ == "__main__":
    unittest.main()

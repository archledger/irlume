#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Contract regressions that do not require a camera or running daemon."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "conformance", ROOT / "scripts/machine-api-conformance.py"
)
CONFORMANCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONFORMANCE)


def fixture(name):
    return json.loads((ROOT / "schemas/fixtures/v1" / name).read_text())


class ContractTests(unittest.TestCase):
    def test_verification_guidance_is_nonterminal_and_categorical(self):
        validate, note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate, note)
        path = ROOT / "schemas/fixtures/v1/auth-test-events.ndjson"
        line = json.loads(path.read_text().splitlines()[0])
        line["event"] = "guidance"
        for hint in ("look-toward-camera", None):
            line["data"] = {"hint": hint}
            self.assertEqual(validate(line, event=True), [])
        for coaching in (
            "look-toward-camera",
            "move-closer",
            "move-farther",
            "center-face",
            "too-bright",
            "too-dark",
            "single-face-only",
            "hold-still",
        ):
            line["data"] = {"hint": "look-toward-camera", "coaching": coaching}
            self.assertEqual(validate(line, event=True), [], coaching)
        line["data"] = {"hint": None, "coaching": None}
        self.assertEqual(validate(line, event=True), [])
        for invalid in (
            {},
            {"hint": "unknown"},
            {"hint": "look-toward-camera", "coaching": "spoof-detected"},
            {"hint": None, "score": 0.5},
        ):
            line["data"] = invalid
            self.assertTrue(validate(line, event=True), invalid)
        line["data"] = {"hint": None}
        line["terminal"] = True
        self.assertTrue(validate(line, event=True))
        self.assertIn(
            "auth-test-detailed-guidance",
            CONFORMANCE.STREAMING_CAPABILITY_REFUSALS,
        )

    def test_status_observation_fields_are_optional_booleans(self):
        validate, note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate, note)
        original = fixture("status-daemon-running.json")
        self.assertEqual(validate(original), [])
        for parent, key in [
            ("camera", "known"),
            ("recovery", "tpm_present"),
            ("recovery", "recovery_setup_available"),
            (None, "fingerprint_known"),
        ]:
            for value in [True, False, None, 0, "false", [], {}]:
                with self.subTest(field=key, value=value):
                    document = copy.deepcopy(original)
                    target = document["data"][parent] if parent else document["data"]
                    target[key] = value
                    self.assertEqual(not validate(document), isinstance(value, bool))
        original["data"]["undocumented"] = True
        self.assertTrue(validate(original))

    def test_the_retired_recognizer_object_is_gone(self):
        # ADR-0039 section 5: no tagged release carried it. A nightly
        # producer that still writes it is an unknown added field: permissive
        # validation passes, and --strict refuses it.
        status = fixture("status-daemon-running-0.15.0.json")
        status["data"]["recognizer"] = {"known": True, "device": "cpu"}
        for strict in [False, True]:
            validate, note = CONFORMANCE.load_validator(
                ROOT / "schemas/machine-api-v1.schema.json", strict=strict
            )
            self.assertIsNotNone(validate, note)
            with self.subTest(strict=strict):
                self.assertEqual(not validate(status), not strict)

    def test_census_allows_only_documented_video_node_fields(self):
        document = fixture("camera-census.json")
        original = copy.deepcopy(document)
        self.assertEqual(CONFORMANCE.forbidden_paths(document, "camera-census"), [])
        self.assertEqual(document, original)
        self.assertEqual(
            CONFORMANCE.forbidden_paths(document, "status-json"), ["/dev/video"]
        )
        for key in ["note", "unexpected"]:
            with self.subTest(key=key):
                changed = copy.deepcopy(document)
                changed["data"]["entries"][0][key] = "/dev/video0"
                self.assertEqual(
                    CONFORMANCE.forbidden_paths(changed, "camera-census"), ["/dev/video"]
                )

    def test_census_does_not_allow_pam_paths_or_malformed_nodes(self):
        for path in [
            "/etc/pam.d/login",
            "/usr/lib/pam.d/login",
            "/dev/video0/secret",
            "/dev/v4l/by-id/usb-Camera_000-video-index0",
        ]:
            with self.subTest(path=path):
                document = fixture("camera-census.json")
                document["data"]["entries"][0]["node"] = path
                self.assertTrue(CONFORMANCE.forbidden_paths(document, "camera-census"))

    def test_census_error_does_not_allow_device_paths(self):
        document = {"command": "camera.census", "ok": False,
                    "error": {"detail": "/dev/video0"}}
        self.assertEqual(
            CONFORMANCE.forbidden_paths(document, "camera-census"), ["/dev/video"]
        )

    def test_doctor_detail_may_not_name_a_video_node(self):
        # docs/reference/MACHINE-API.md, "Security and privacy": doctor's `detail`
        # names no camera device path, in either spelling, so it is not
        # exempt as the census `node` field is.
        document = fixture("doctor.json")
        self.assertEqual(CONFORMANCE.forbidden_paths(document, "doctor-json"), [])
        cases = [
            ("5986:1141 (/dev/video2): shared", ["/dev/video"]),
            ("5986:1141 (/dev/v4l/by-id/usb-IR_Camera_000-video-index0): shared", ["/dev/v4l/"]),
        ]
        for detail, expected in cases:
            with self.subTest(detail=detail):
                changed = copy.deepcopy(document)
                changed["data"]["checks"][0]["detail"] = detail
                self.assertEqual(
                    CONFORMANCE.forbidden_paths(changed, "doctor-json"), expected
                )

    def test_camera_diagnostics_is_checked_by_refusal_not_skipped(self):
        # `camera diagnostics --json` operates the camera through the daemon
        # (docs/reference/MACHINE-API.md), so an entry in neither table makes the
        # conformance run skip it, and a skip reads as a pass. Its refusals
        # must cover a contract negotiation refusal and a usage error.
        self.assertNotIn("camera-diagnostics", CONFORMANCE.CAPABILITY_COMMANDS)
        refusals = CONFORMANCE.STREAMING_CAPABILITY_REFUSALS["camera-diagnostics"]
        codes = {expected for _, expected in refusals}
        self.assertIn("unsupported-contract", codes)
        self.assertIn("usage-error", codes)
        for argv, expected in refusals:
            with self.subTest(argv=argv):
                # Without --json the CLI prints the human report, which is
                # not a machine document, so every refusal must select
                # machine mode.
                self.assertEqual(argv[:2], ["camera", "diagnostics"])
                self.assertIn("--json", argv)
                self.assertIn(expected, {"usage-error", "unsupported-contract"})

    def test_auth_test_result_tier_and_omitted_refusal(self):
        validate, note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate, note)
        path = ROOT / "schemas/fixtures/v1/auth-test-events.ndjson"
        template = json.loads(path.read_text().splitlines()[-1])
        self.assertEqual(template["event"], "result")
        self.assertTrue(template["terminal"])

        for valid_data in [
            {"granted": True, "live": True, "reason": "granted"},
            {"granted": True, "live": True, "reason": "granted", "tier": "secure"},
            {"granted": True, "live": True, "reason": "granted", "tier": "convenience"},
            {"granted": False, "live": False, "reason": "not-live", "refusal": "policy"},
            {
                "granted": False,
                "live": True,
                "reason": "no-match",
                "refusal": "no-match",
                "tier": "convenience",
            },
        ]:
            with self.subTest(valid=valid_data):
                line = copy.deepcopy(template)
                line["data"] = valid_data
                self.assertEqual(validate(line, event=True), [])

        for invalid_data in [
            {"granted": True, "live": True, "reason": "granted", "refusal": None},
            {"granted": True, "live": True, "reason": "granted", "tier": "unknown"},
            {"granted": True, "live": True, "reason": "granted", "tier": None},
            {"granted": True, "live": True, "reason": "granted", "score": 0.9},
        ]:
            with self.subTest(invalid=invalid_data):
                line = copy.deepcopy(template)
                line["data"] = invalid_data
                self.assertTrue(validate(line, event=True))

    def test_camera_diagnostics_strict_schema_shapes(self):
        validate, note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate, note)

        def envelope(data):
            return {
                "contract_version": 1,
                "engine_version": "0.17.1",
                "command": "camera.diagnostics",
                "ok": True,
                "data": data,
            }

        def evidence(role, **extra):
            base = {
                "role": role,
                "requested_num": 1,
                "requested_den": 30,
                "accepted_num": 1,
                "accepted_den": 30,
                "floor_num": 15,
                "floor_den": 1,
                "tolerance_percent": 98,
                "window_count": 30,
                "window_span_us": 1001000,
                "delivered_num": 30000,
                "delivered_den": 1001,
                "meets_floor": True,
                "sequence_gap": 0,
                "cumulative_drops": 0,
                "clock": "monotonic",
                "source": "end_of_frame",
                "latest_timestamp_us": 4200000,
                "stream_epoch": 1,
            }
            base.update(extra)
            return base

        # 1. Single-run sequential with additive fourcc/width/height and startup/warmup timings.
        single = {
            "rgb": {
                "known": True,
                "state": "measured",
                "evidence": evidence(
                    "rgb",
                    fourcc="YUYV",
                    width=640,
                    height=480,
                    startup_ms=142,
                    ae_warmup_frames=6,
                    ae_warmup_ms=201,
                ),
            },
            "ir": {
                "known": True,
                "state": "measured",
                "evidence": evidence(
                    "ir",
                    fourcc="GREY",
                    width=640,
                    height=360,
                    startup_ms=118,
                    ae_warmup_frames=5,
                    ae_warmup_ms=334,
                ),
            },
            "skew_us": 14200,
            "capture_strategy": "burst",
            "illumination": {
                "node": "present",
                "frames_classified": 10,
                "frames_lit": 5,
                "ambient_observed": True,
            },
        }
        self.assertEqual(validate(envelope(single)), [])

        # 2. Older-daemon report omitting fourcc/width/height/parked_startup_buffers/comparisons.
        older = {
            "rgb": {"known": True, "state": "measured", "evidence": evidence("rgb")},
            "ir": {"known": True, "state": "fail", "evidence": evidence("ir", meets_floor=False)},
            "skew_us": None,
            "capture_strategy": "burst",
            "illumination": {
                "node": "absent",
                "frames_classified": None,
                "frames_lit": None,
                "ambient_observed": None,
            },
        }
        self.assertEqual(validate(envelope(older)), [])

        # 3. RGB-only / unmeasured report with null skew_us and null illumination.
        rgb_only = {
            "rgb": {"known": True, "state": "unknown"},
            "ir": {"known": False, "state": "missing"},
            "skew_us": None,
            "capture_strategy": "burst",
            "illumination": None,
        }
        self.assertEqual(validate(envelope(rgb_only)), [])

        # 4. Concurrent --compare-formats report with parked_startup_buffers, startup/warmup, and two comparisons.
        pass_yuyv = {
            "rgb_format": "YUYV",
            "rgb": {
                "known": True,
                "state": "fail",
                "evidence": evidence(
                    "rgb",
                    fourcc="YUYV",
                    width=640,
                    height=480,
                    meets_floor=False,
                    parked_startup_buffers=1,
                    startup_ms=185,
                    ae_warmup_frames=6,
                    ae_warmup_ms=802,
                ),
            },
            "ir": {
                "known": True,
                "state": "measured",
                "evidence": evidence(
                    "ir",
                    fourcc="GREY",
                    width=640,
                    height=360,
                    startup_ms=118,
                    ae_warmup_frames=4,
                    ae_warmup_ms=267,
                ),
            },
            "skew_us": 14200,
            "capture_strategy": "concurrent",
            "illumination": {
                "node": "present",
                "frames_classified": 10,
                "frames_lit": 5,
                "ambient_observed": True,
            },
        }
        pass_mjpg = copy.deepcopy(pass_yuyv)
        pass_mjpg["rgb_format"] = "MJPG"
        pass_mjpg["rgb"]["state"] = "measured"
        pass_mjpg["rgb"]["evidence"]["fourcc"] = "MJPG"
        pass_mjpg["rgb"]["evidence"]["meets_floor"] = True
        compare = copy.deepcopy(pass_yuyv)
        compare.pop("rgb_format")
        compare["comparisons"] = [pass_yuyv, pass_mjpg]
        self.assertEqual(validate(envelope(compare)), [])

        # 4b. Additive capture_stats and metadata_inverted on illumination.
        with_capture_stats = copy.deepcopy(single)
        with_capture_stats["illumination"]["capture_stats"] = {
            "exposure_time_100ns": 40000,
            "iso_speed": 400,
            "sensor_framerate_num": 30,
            "sensor_framerate_den": 1,
        }
        with_capture_stats["illumination"]["metadata_inverted"] = True
        self.assertEqual(validate(envelope(with_capture_stats)), [])

        # 4b2. Additive pre-tuning rgb_controls on RGB role (populated and empty).
        sample_rgb_controls = [
            {
                "key": "blc",
                "kind": "integer",
                "current": 1,
                "default": 1,
                "minimum": 0,
                "maximum": 2,
                "step": 1,
            },
            {
                "key": "ae",
                "kind": "menu",
                "current": 3,
                "default": 3,
                "minimum": 0,
                "maximum": 3,
                "step": 1,
            },
            {
                "key": "ae_prio",
                "kind": "boolean",
                "current": 1,
                "default": 0,
                "minimum": 0,
                "maximum": 1,
                "step": 1,
            },
            {
                "key": "af",
                "kind": "boolean",
                "current": None,
                "default": 1,
                "minimum": 0,
                "maximum": 1,
                "step": 1,
                "flags": ["disabled", "grabbed"],
            },
        ]
        with_rgb_controls = copy.deepcopy(single)
        with_rgb_controls["rgb"]["rgb_controls"] = sample_rgb_controls
        self.assertEqual(validate(envelope(with_rgb_controls)), [])

        with_empty_rgb_controls = copy.deepcopy(single)
        with_empty_rgb_controls["rgb"]["rgb_controls"] = []
        self.assertEqual(validate(envelope(with_empty_rgb_controls)), [])

        compare_with_controls = copy.deepcopy(compare)
        compare_with_controls["rgb"]["rgb_controls"] = sample_rgb_controls
        compare_with_controls["comparisons"][0]["rgb"]["rgb_controls"] = sample_rgb_controls
        compare_with_controls["comparisons"][1]["rgb"]["rgb_controls"] = sample_rgb_controls
        self.assertEqual(validate(envelope(compare_with_controls)), [])

        # 4c. Published (non-strict) schema must keep cameraIlluminationState,
        # cameraCaptureStats, and rgbControlDiagnostic open to additive contract-1 fields.
        validate_open, open_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=False
        )
        self.assertIsNotNone(validate_open, open_note)
        open_additive = copy.deepcopy(with_capture_stats)
        open_additive["illumination"]["unknown_flag"] = True
        open_additive["illumination"]["capture_stats"]["future_metric"] = 1
        open_additive["rgb"]["rgb_controls"] = [
            {**sample_rgb_controls[0], "future_meta": "ok"}
        ]
        self.assertEqual(validate_open(envelope(open_additive)), [])

        # 5. Strict schema must reject extra/privacy-leaking fields and malformed types.
        invalid_cases = [
            {**rgb_only, "device": "/dev/video0"},
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [{**sample_rgb_controls[0], "device": "/dev/video0"}],
                },
            },
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [{**sample_rgb_controls[0], "name": "Backlight Compensation"}],
                },
            },
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [{**sample_rgb_controls[0], "key": "brightness"}],
                },
            },
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [{**sample_rgb_controls[0], "kind": "string"}],
                },
            },
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [{**sample_rgb_controls[0], "step": -1}],
                },
            },
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [{**sample_rgb_controls[0], "flags": ["bogus"]}],
                },
            },
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [{**sample_rgb_controls[0], "flags": ["ro", "ro"]}],
                },
            },
            {
                **single,
                "rgb": {
                    **single["rgb"],
                    "rgb_controls": [
                        {
                            "key": "blc",
                            "kind": "integer",
                            "current": 1,
                            "minimum": 0,
                            "maximum": 2,
                            "step": 1,
                        }
                    ],
                },
            },
            {
                **single,
                "rgb": {
                    "known": True,
                    "state": "measured",
                    "evidence": evidence("rgb", device="/dev/video0"),
                },
            },
            {
                **single,
                "rgb": {
                    "known": True,
                    "state": "measured",
                    "evidence": evidence("rgb", parked_startup_buffers=-1),
                },
            },
            {
                **single,
                "rgb": {
                    "known": True,
                    "state": "measured",
                    "evidence": evidence("rgb", startup_ms=-1),
                },
            },
            {
                **single,
                "rgb": {
                    "known": True,
                    "state": "measured",
                    "evidence": evidence("rgb", ae_warmup_frames=-1),
                },
            },
            {
                **single,
                "rgb": {
                    "known": True,
                    "state": "measured",
                    "evidence": evidence("rgb", ae_warmup_ms="200"),
                },
            },
            {
                **single,
                "illumination": {
                    "node": "bogus",
                    "frames_classified": None,
                    "frames_lit": None,
                    "ambient_observed": None,
                },
            },
            {
                **single,
                "illumination": {
                    **single["illumination"],
                    "capture_stats": {"exposure_time_100ns": 0},
                },
            },
            {
                **single,
                "illumination": {
                    **single["illumination"],
                    "capture_stats": {"exposure_time_100ns": -5},
                },
            },
            {
                **single,
                "illumination": {
                    **single["illumination"],
                    "capture_stats": {"exposure_time_100ns": 40000, "usb_interface": 3},
                },
            },
            {
                **single,
                "illumination": {
                    **single["illumination"],
                    "unknown_flag": True,
                },
            },
            {
                "rgb": {"known": True, "state": "unknown"},
                "ir": {"known": False, "state": "missing"},
                "skew_us": None,
            },
        ]
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                self.assertTrue(validate(envelope(bad)))

    def test_profiles_list_coverage_is_optional_and_strictly_validated(self):
        validate, note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate, note)

        base = fixture("profiles-list.json")
        self.assertEqual(validate(base), [])

        with_cov = copy.deepcopy(base)
        with_cov["data"]["profiles"] = [
            {
                "display_name": "Face Profile 1",
                "scans": [{"display_name": "Face Scan 1"}],
                "coverage": {
                    "total_scans": 5,
                    "max_scans": 30,
                    "classified_scans": 5,
                    "yaw": {"left": 1, "center": 3, "right": 1},
                    "pitch": {"up": 0, "level": 5, "down": 0},
                    "lighting": {"dim": 1, "normal": 3, "bright": 1},
                },
            }
        ]
        self.assertEqual(validate(with_cov), [])

        with_bins = copy.deepcopy(with_cov)
        with_bins["data"]["profiles"][0]["coverage"]["yaw_bins_6"] = [0, 1, 1, 2, 1, 0]
        with_bins["data"]["profiles"][0]["coverage"]["pitch_bins_6"] = [0, 0, 2, 3, 0, 0]
        self.assertEqual(validate(with_bins), [])

        invalid_coverages = [
            {
                "total_scans": -1,
                "max_scans": 30,
                "classified_scans": 0,
                "yaw": {"left": 0, "center": 0, "right": 0},
                "pitch": {"up": 0, "level": 0, "down": 0},
                "lighting": {"dim": 0, "normal": 0, "bright": 0},
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "score": 0.91,
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "yaw_bins_6": [0, 1, 2, 1, 1],
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "pitch_bins_6": [0, 0, -1, 5, 0, 0],
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "yaw_bins_6": None,
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "pitch_bins_6": None,
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "yaw_bins_6": [0, 1, 1, 2, 1, 0, 0],
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "yaw_bins_6": [True, 1, 1, 2, 0, 0],
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "pitch_bins_6": [0.5, 0, 2, 3, 0, 0],
            },
            {
                "total_scans": 5,
                "max_scans": 30,
                "classified_scans": 5,
                "yaw": {"left": 1, "center": 3, "right": 1},
                "pitch": {"up": 0, "level": 5, "down": 0},
                "lighting": {"dim": 1, "normal": 3, "bright": 1},
                "pitch_bins_6": ["1", 0, 2, 2, 0, 0],
            },
        ]
        for bad_cov in invalid_coverages:
            with self.subTest(bad_cov=bad_cov):
                doc = copy.deepcopy(with_cov)
                doc["data"]["profiles"][0]["coverage"] = bad_cov
                self.assertTrue(validate(doc))

    def test_census_mipi_isp_ipu8_and_vendor_bridge_strict_schema(self):
        validate_strict, note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate_strict, note)
        validate_open, open_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=False
        )
        self.assertIsNotNone(validate_open, open_note)

        doc = copy.deepcopy(fixture("camera-census.json"))
        doc["data"]["entries"] = [
            {
                "node": "/dev/video0",
                "class": "mipi_isp",
                "platform": "AMD ISP4",
                "verdict": "unsupported",
                "note": (
                    "AMD ISP4 platform capture is not a pinned USB UVC camera, and mainline "
                    "Linux amd_isp4_capture exposes RGB only without discrete IR sensor or IR "
                    "strobe support. Use a supported USB IR camera for face authentication"
                ),
                "privacy_engaged": False,
                "evidence": [
                    "driver amd_isp_capture, not USB",
                    "internal",
                    "formats NV12/YUYV",
                    "not the uvcvideo-on-USB case irlume is built for",
                ],
            },
            {
                "node": None,
                "class": "mipi_isp",
                "platform": "AMD ISP4.0",
                "verdict": "unsupported",
                "note": (
                    "irlume does not support capture through this AMD ISP4 MIPI pipeline: "
                    "mainline Linux amd_isp4_capture exposes RGB only without discrete IR "
                    "sensor or IR strobe support. Use a supported USB IR camera for face "
                    "authentication"
                ),
                "privacy_engaged": None,
                "evidence": [
                    "ACPI HID AMDI0201 (AMD ISP4.0)",
                    "ACPI discrete IR sensor HID present (not exposed by amd_isp4_capture): HIMX1092",
                ],
            },
            {
                "node": None,
                "class": "mipi_isp",
                "platform": "Qualcomm Spectra (X1E80100)",
                "verdict": "unsupported",
                "note": (
                    "irlume does not support capture through this Qualcomm Spectra MIPI "
                    "pipeline (qcom-camss). Use a supported USB IR camera for face authentication"
                ),
                "privacy_engaged": None,
                "evidence": ["DeviceTree compatible qcom,x1e80100-camss"],
            },
            {
                "node": None,
                "class": "mipi_ipu",
                "generation": "IPU8",
                "verdict": "unsupported",
                "note": (
                    "irlume does not support capture through this Intel MIPI pipeline. "
                    "Use a supported USB IR camera for IR authentication"
                ),
                "privacy_engaged": None,
                "evidence": ["Intel IPU8 pipeline detected (PCI driver or module present)"],
            },
            {
                "node": None,
                "class": "mipi_vendor_bridge",
                "usb_id": "8086:0b63",
                "verdict": "unsupported",
                "note": (
                    "MIPI sensor behind a verified vendor bridge: uvcvideo binds nothing, so "
                    "irlume cannot use it. An external USB IR camera is the supported path on "
                    "this machine"
                ),
                "privacy_engaged": None,
                "evidence": ["verified bridge USB 8086:0b63 (the #574 table)"],
            },
        ]
        self.assertEqual(validate_strict(doc), [])
        self.assertEqual(CONFORMANCE.forbidden_paths(doc, "camera-census"), [])

        # Unknown additive field is allowed in the published schema and rejected under --strict.
        additive = copy.deepcopy(doc)
        additive["data"]["entries"][0]["future_field"] = "ok"
        self.assertEqual(validate_open(additive), [])
        self.assertTrue(validate_strict(additive))

        # Malformed platform type or unknown class is rejected.
        for bad_patch in (
            {"platform": None},
            {"platform": 4},
            {"class": "mipi_unknown"},
        ):
            with self.subTest(bad_patch=bad_patch):
                bad = copy.deepcopy(doc)
                bad["data"]["entries"][0].update(bad_patch)
                self.assertTrue(validate_strict(bad))

    def test_config_list_and_get_strict_schema_shapes(self):
        self.assertIn("config-list-json", CONFORMANCE.CAPABILITY_COMMANDS)
        self.assertIn("config-get-json", CONFORMANCE.CAPABILITY_COMMANDS)
        validate_strict, strict_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        validate_open, open_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=False
        )
        self.assertIsNotNone(validate_strict, strict_note)
        self.assertIsNotNone(validate_open, open_note)

        sample_setting = {
            "key": "rgb_blc",
            "section": "camera",
            "category": "camera_rgb",
            "value_kind": "bool",
            "apply_mode": "live",
            "safety": "standard",
            "env_var": "IRLUME_RGB_BLC",
            "active_env_var": "IRLUME_RGB_BLC",
            "source": "env_override",
            "effective_value": "0",
            "file_invalid": True,
            "default_value": "1",
            "env_overridden": True,
            "fail_closed": False,
        }
        minimal_setting = {
            "key": "grace_ms",
            "section": "settings",
            "category": "performance_cache",
            "value_kind": "bounded_u64",
            "apply_mode": "live",
            "safety": "standard",
            "source": "default",
            "env_overridden": False,
            "fail_closed": False,
        }
        list_doc = {
            "contract_version": 1,
            "engine_version": "0.20.0",
            "command": "config.list",
            "ok": True,
            "data": {
                "origin": "daemon",
                "file_state": "readable",
                "section": "all",
                "settings": [sample_setting, minimal_setting],
            },
        }
        get_doc = {
            "contract_version": 1,
            "engine_version": "0.20.0",
            "command": "config.get",
            "ok": True,
            "data": {
                "origin": "local_older_daemon",
                "file_state": "absent",
                "setting": sample_setting,
            },
        }
        self.assertEqual(validate_strict(list_doc), [])
        self.assertEqual(validate_strict(get_doc), [])
        self.assertEqual(CONFORMANCE.forbidden_paths(list_doc, "config-list-json"), [])
        self.assertEqual(CONFORMANCE.forbidden_paths(get_doc, "config-get-json"), [])

        # Published schema allows additive Contract 1 fields; --strict rejects them.
        additive_list = copy.deepcopy(list_doc)
        additive_list["data"]["settings"][0]["future_field"] = True
        self.assertEqual(validate_open(additive_list), [])
        self.assertTrue(validate_strict(additive_list))

        additive_get = copy.deepcopy(get_doc)
        additive_get["data"]["future_meta"] = "ok"
        self.assertEqual(validate_open(additive_get), [])
        self.assertTrue(validate_strict(additive_get))

        # Invalid enums, missing required fields, and bad types fail --strict.
        for bad_list in (
            {**list_doc, "data": {**list_doc["data"], "origin": "bogus"}},
            {**list_doc, "data": {**list_doc["data"], "section": "bogus"}},
            {**list_doc, "data": {**list_doc["data"], "file_state": "corrupt"}},
            {
                **list_doc,
                "data": {
                    **list_doc["data"],
                    "settings": [{**sample_setting, "file_invalid": "yes"}],
                },
            },
            {
                **list_doc,
                "data": {
                    **list_doc["data"],
                    "settings": [{**sample_setting, "source": "mystery"}],
                },
            },
        ):
            with self.subTest(bad_list=bad_list):
                self.assertTrue(validate_strict(bad_list))

    def test_support_report_strict_schema_closes_nested_daemon_and_summaries(self):
        validate_strict, strict_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        validate_open, open_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=False
        )
        self.assertIsNotNone(validate_strict, strict_note)
        self.assertIsNotNone(validate_open, open_note)

        stream = {
            "width": 640,
            "height": 480,
            "fourcc": "YUYV",
            "interval": {"numerator": 1, "denominator": 30},
        }
        full_doc = {
            "contract_version": 1,
            "engine_version": "0.21.0",
            "command": "support-report",
            "ok": True,
            "data": {
                "report_schema": 1,
                "engine_version": "0.21.0",
                "created_utc": "2026-12-30T12:00:00Z",
                "effective_privilege": "user",
                "platform": "Fedora-family",
                "kernel_release": "6.12.1-200.fc42.x86_64",
                "install_channel": "fedora_copr",
                "checks": [
                    {"id": "platform_supported", "state": "pass"},
                    {"id": "install_channel", "state": "info"},
                    {"id": "tpm_present", "state": "pass"},
                    {"id": "secure_boot", "state": "pass"},
                    {"id": "daemon_reachable", "state": "pass"},
                ],
                "event_query": {
                    "requested_since_ms": 600000,
                    "effective_since_ms": 600000,
                    "clamped_to_retention": False,
                    "retention_ceiling_ms": 1800000,
                    "max_events": 256,
                    "clears_on_restart": True,
                    "daemon_uptime_ms": 900000,
                    "account_scope": "own_and_daemon",
                    "incomplete_reasons": [],
                },
                "readiness": {
                    "cli_version": "0.21.0",
                    "daemon_version": "0.21.0",
                    "version_match": "match",
                    "state": "ready",
                    "configured_backend": "hybrid",
                    "active_backend": "hybrid",
                    "configured_vs_active": "match",
                    "tier": "secure",
                    "mesh_loaded": True,
                    "ir_adapter_loaded": True,
                    "rgb_pad": "loaded",
                    "ir_pad": "loaded",
                    "required_pad_ready": "ready",
                    "model_cache": "active_fsverity",
                    "capture_blocked": False,
                    "split_trust": False,
                },
                "environment": {
                    "distro_family": "fedora",
                    "release_series": "42",
                    "kernel_series": "6.12",
                    "caller_session": {
                        "desktop_family": "kde",
                        "session_type": "wayland",
                        "elevated_caller": False,
                    },
                    "login_manager": {
                        "class": "sddm",
                        "recognized": True,
                    },
                    "pam": {
                        "surfaces": [
                            {
                                "role": "login",
                                "wired": True,
                                "mode": "on_demand",
                                "read_state": "readable",
                            },
                            {
                                "role": "sudo",
                                "wired": False,
                                "read_state": "readable",
                            },
                        ],
                        "override_drift": "in_sync",
                        "regenerator": "authselect",
                    },
                    "service_manager": "systemd",
                    "units": {
                        "irlumed_socket": "active",
                        "irlumed_service": "active",
                        "reconcile_path": "active",
                        "reconcile_timer": "disabled",
                        "lightdm_refresh_path": "not_applicable",
                        "lightdm_refresh_timer": "not_applicable",
                    },
                    "confinement": {
                        "apparmor": "disabled",
                        "selinux_mode": "enforcing",
                        "selinux_module": "unknown_requires_root",
                        "selinux_socket_label": "expected_type",
                    },
                },
                "daemon": {
                    "support_schema": 1,
                    "daemon_uptime_ms": 900000,
                    "retained_history_ms": 1800000,
                    "queried_since_ms": 600000,
                    "max_events": 256,
                    "events_truncated_by_cap": False,
                    "capture": {
                        "schedule": "concurrent",
                        "source": "stored_qualification",
                        "runtime_context": "0123456789abcdef",
                        "qualification_state": "qualified_concurrent",
                        "qualification_context": "fedcba9876543210",
                        "context_source": "retained",
                        "context_age": "under_1m",
                        "authoritative_rate_shortfalls": {
                            "sequential": {},
                            "concurrent": {
                                "rgb": {
                                    "role": "rgb",
                                    "failure_count": 1,
                                    "delivered_num": 14,
                                    "delivered_den": 1,
                                    "floor_num": 15,
                                    "floor_den": 1,
                                    "tolerance_percent": 98,
                                    "window_count": 30,
                                    "window_span_us": 2000000,
                                }
                            },
                        },
                        "latest_attempt_rate_shortfalls": {
                            "sequential": {},
                            "concurrent": {},
                        },
                    },
                    "cameras": [
                        {
                            "vid": 1133,
                            "pid": 2142,
                            "role": "rgb",
                            "interface_number": 0,
                            "driver": "uvcvideo",
                            "backend": "uvc-v4l2",
                            "speed_millimbps": 5000000,
                            "controller": "0000:00:14.0",
                            "usb_bus": 4,
                            "usb_port_chain": [2, 1],
                            "lifecycle_generation": 3,
                            "serial_present": True,
                            "descriptor_token": "1212121212121212",
                            "qualification_token": "fedcba9876543210",
                            "uvc_descriptor": {
                                "bcd_device": 19,
                                "bcd_uvc": 336,
                                "ms_xu": {
                                    "unit_id": 10,
                                    "face_auth": True,
                                    "metadata": True,
                                    "ir_torch": False,
                                },
                            },
                            "requested": stream,
                            "accepted": stream,
                        }
                    ],
                    "events": [
                        {
                            "sequence": 1,
                            "age_ms": 1200,
                            "operation_id": "0123456789abcdef0123456789abcdef",
                            "operation": "authentication",
                            "kind": {
                                "event": "lifecycle_changed",
                                "role": "rgb",
                                "generation": 3,
                            },
                        },
                        {
                            "sequence": 2,
                            "age_ms": 1100,
                            "operation_id": "0123456789abcdef0123456789abcdef",
                            "operation": "authentication",
                            "kind": {
                                "event": "capture_schedule_selected",
                                "schedule": "concurrent",
                                "source": "stored_qualification",
                            },
                        },
                        {
                            "sequence": 3,
                            "age_ms": 1050,
                            "operation_id": "0123456789abcdef0123456789abcdef",
                            "operation": "authentication",
                            "kind": {
                                "event": "qualification_changed",
                                "state": "qualified_concurrent",
                            },
                        },
                        {
                            "sequence": 4,
                            "age_ms": 1020,
                            "operation_id": "0123456789abcdef0123456789abcdef",
                            "operation": "authentication",
                            "kind": {
                                "event": "capture_fallback",
                                "reason": "pair_arm_failure",
                            },
                        },
                        {
                            "sequence": 5,
                            "age_ms": 1000,
                            "operation_id": "0123456789abcdef0123456789abcdef",
                            "operation": "authentication",
                            "kind": {
                                "event": "operation_finished",
                                "outcome": "granted",
                            },
                        },
                    ],
                    "unavailable": [
                        {"section": "recent_events", "reason": "not_authorized"}
                    ],
                },
                "unavailable": [],
            },
        }
        self.assertEqual(validate_strict(full_doc), [])
        self.assertEqual(validate_open(full_doc), [])
        self.assertEqual(
            CONFORMANCE.forbidden_paths(full_doc, "support-report-json"), []
        )

        # Contract 1 backwards compatibility: legacy daemon/CLI payload omitting
        # all new optional fields remains valid under --strict.
        legacy_doc = copy.deepcopy(full_doc)
        del legacy_doc["data"]["event_query"]
        del legacy_doc["data"]["readiness"]
        del legacy_doc["data"]["environment"]
        del legacy_doc["data"]["daemon"]["queried_since_ms"]
        del legacy_doc["data"]["daemon"]["max_events"]
        del legacy_doc["data"]["daemon"]["events_truncated_by_cap"]
        del legacy_doc["data"]["daemon"]["capture"]["context_source"]
        del legacy_doc["data"]["daemon"]["capture"]["context_age"]
        self.assertEqual(validate_strict(legacy_doc), [])

        # DIAG-BUG-016: malformed nested types and undocumented/forbidden fields
        # must fail --strict at every nested level while open schema stays additive.
        nested_extra_mutations = [
            ("data.undocumented", lambda d: d["data"].__setitem__("undocumented", True)),
            ("daemon.undocumented", lambda d: d["data"]["daemon"].__setitem__("undocumented", 1)),
            ("daemon.username", lambda d: d["data"]["daemon"].__setitem__("username", "alice")),
            (
                "capture.score",
                lambda d: d["data"]["daemon"]["capture"].__setitem__("score", 0.91),
            ),
            (
                "shortfall.extra",
                lambda d: d["data"]["daemon"]["capture"]["authoritative_rate_shortfalls"][
                    "concurrent"
                ]["rgb"].__setitem__("extra", 1),
            ),
            (
                "camera.raw_serial",
                lambda d: d["data"]["daemon"]["cameras"][0].__setitem__(
                    "raw_serial", "SN-123"
                ),
            ),
            (
                "camera.ms_xu.extra",
                lambda d: d["data"]["daemon"]["cameras"][0]["uvc_descriptor"][
                    "ms_xu"
                ].__setitem__("extra", True),
            ),
            (
                "camera.interval.extra",
                lambda d: d["data"]["daemon"]["cameras"][0]["requested"][
                    "interval"
                ].__setitem__("extra", 1),
            ),
            (
                "event.extra",
                lambda d: d["data"]["daemon"]["events"][0].__setitem__("extra", "bad"),
            ),
            (
                "event.kind.extra",
                lambda d: d["data"]["daemon"]["events"][4]["kind"].__setitem__(
                    "score", 0.88
                ),
            ),
            (
                "event_query.filtered_count",
                lambda d: d["data"]["event_query"].__setitem__("filtered_count", 4),
            ),
            (
                "readiness.backend_generation",
                lambda d: d["data"]["readiness"].__setitem__(
                    "backend_generation", "deadbeef"
                ),
            ),
            (
                "environment.hostname",
                lambda d: d["data"]["environment"].__setitem__("hostname", "host1"),
            ),
            (
                "environment.confinement.raw_label",
                lambda d: d["data"]["environment"]["confinement"].__setitem__(
                    "raw_label", "irlumed (enforce)"
                ),
            ),
            (
                "environment.pam.surface.path",
                lambda d: d["data"]["environment"]["pam"]["surfaces"][0].__setitem__(
                    "path", "/etc/pam.d/sddm"
                ),
            ),
        ]
        for label, mutate in nested_extra_mutations:
            with self.subTest(extra=label):
                mutated = copy.deepcopy(full_doc)
                mutate(mutated)
                self.assertTrue(
                    validate_strict(mutated),
                    f"strict validator must reject undocumented field {label}",
                )
                self.assertEqual(
                    validate_open(mutated),
                    [],
                    f"published schema stays additive for {label}",
                )

        # Zero effective_since_ms matches retention_ceiling_ms=0 and queried_since_ms=0.
        zero_window = copy.deepcopy(full_doc)
        zero_window["data"]["daemon"]["queried_since_ms"] = 0
        zero_window["data"]["event_query"]["effective_since_ms"] = 0
        zero_window["data"]["event_query"]["retention_ceiling_ms"] = 0
        self.assertEqual(
            validate_strict(zero_window),
            [],
            "effective_since_ms=0 must be allowed alongside retention_ceiling_ms=0",
        )

        # Every CaptureContextAge wire spelling passes strict validation, while
        # serde's default digit-eliding spellings (under1m, etc.) are rejected.
        for age_value in (
            "current_operation",
            "under_1m",
            "minutes_1_to_5",
            "minutes_5_to_30",
            "over_30m",
            "unknown",
        ):
            with self.subTest(context_age=age_value):
                aged = copy.deepcopy(full_doc)
                aged["data"]["daemon"]["capture"]["context_age"] = age_value
                self.assertEqual(
                    validate_strict(aged),
                    [],
                    f"strict validator must accept context_age={age_value}",
                )
        for bad_age in ("under1m", "minutes1_to5", "minutes5_to30", "over30m"):
            with self.subTest(bad_context_age=bad_age):
                aged = copy.deepcopy(full_doc)
                aged["data"]["daemon"]["capture"]["context_age"] = bad_age
                self.assertTrue(
                    validate_strict(aged),
                    f"strict validator must reject bad context_age={bad_age}",
                )

        # Current daemon omitting events_truncated_by_cap on watermark overflow
        # surfaces eviction_tracking_overflow + truncation_coverage_unknown=true.
        overflow_doc = copy.deepcopy(full_doc)
        overflow_doc["data"]["daemon"].pop("events_truncated_by_cap", None)
        overflow_doc["data"]["event_query"]["incomplete_reasons"] = [
            "eviction_tracking_overflow"
        ]
        overflow_doc["data"]["event_query"]["truncation_coverage_unknown"] = True
        self.assertEqual(
            validate_strict(overflow_doc),
            [],
            "strict validator must accept unknown overflow coverage metadata",
        )

        # Invalid nested types, token formats, and bounds fail both open and strict.
        invalid_shape_mutations = [
            ("daemon.events=string", lambda d: d["data"]["daemon"].__setitem__("events", "bad")),
            (
                "daemon.support_schema=2",
                lambda d: d["data"]["daemon"].__setitem__("support_schema", 2),
            ),
            (
                "camera.descriptor_token_upper",
                lambda d: d["data"]["daemon"]["cameras"][0].__setitem__(
                    "descriptor_token", "121212121212121F"
                ),
            ),
            (
                "camera.usb_port_chain_too_deep",
                lambda d: d["data"]["daemon"]["cameras"][0].__setitem__(
                    "usb_port_chain", [1, 2, 3, 4, 5, 6, 7, 8, 9]
                ),
            ),
            (
                "camera.ms_xu.unit_id_zero",
                lambda d: d["data"]["daemon"]["cameras"][0]["uvc_descriptor"][
                    "ms_xu"
                ].__setitem__("unit_id", 0),
            ),
            (
                "event.age_ms_over_ceiling",
                lambda d: d["data"]["daemon"]["events"][0].__setitem__("age_ms", 1800001),
            ),
            (
                "event.operation_id_short",
                lambda d: d["data"]["daemon"]["events"][0].__setitem__(
                    "operation_id", "0123456789abcdef"
                ),
            ),
            (
                "event.kind.unknown_event",
                lambda d: d["data"]["daemon"]["events"][0].__setitem__(
                    "kind", {"event": "debug_dump", "text": "raw"}
                ),
            ),
            (
                "readiness.invalid_state",
                lambda d: d["data"]["readiness"].__setitem__("state", "offline"),
            ),
            (
                "environment.bad_kernel_series",
                lambda d: d["data"]["environment"].__setitem__(
                    "kernel_series", "6.12.1-secret-hostname"
                ),
            ),
        ]
        for label, mutate in invalid_shape_mutations:
            with self.subTest(invalid=label):
                mutated = copy.deepcopy(full_doc)
                mutate(mutated)
                self.assertTrue(
                    validate_strict(mutated),
                    f"strict validator must reject malformed shape {label}",
                )
                self.assertTrue(
                    validate_open(mutated),
                    f"open validator must reject malformed shape {label}",
                )

    def test_doctor_check_reason_is_optional_and_strictly_validated(self):
        validate_strict, strict_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        validate_open, open_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=False
        )
        self.assertIsNotNone(validate_strict, strict_note)
        self.assertIsNotNone(validate_open, open_note)

        base = fixture("doctor.json")
        self.assertEqual(validate_strict(base), [])

        with_reason = copy.deepcopy(base)
        with_reason["data"]["checks"][0]["reason"] = "requires_admin"
        self.assertEqual(validate_open(with_reason), [])
        self.assertEqual(validate_strict(with_reason), [])

        additive = copy.deepcopy(with_reason)
        additive["data"]["checks"][0]["future_meta"] = True
        self.assertEqual(validate_open(additive), [])
        self.assertTrue(validate_strict(additive))

        for bad_reason in (None, "timeout", "unknown", 1, True):
            with self.subTest(bad_reason=bad_reason):
                bad = copy.deepcopy(base)
                bad["data"]["checks"][0]["reason"] = bad_reason
                self.assertTrue(validate_strict(bad))

    def test_support_stream_geometry_u32_bounds_and_channel_observation(self):
        # R2-DIAG-BUG-012: width, height, and ExactFraction numerator/denominator
        # must be bounded to Rust u32 (1..=4294967295) on both requested and accepted.
        validate_strict, strict_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        validate_open, open_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=False
        )
        self.assertIsNotNone(validate_strict, strict_note)
        self.assertIsNotNone(validate_open, open_note)

        base = {
            "contract_version": 1,
            "engine_version": "0.21.0",
            "command": "support-report",
            "ok": True,
            "data": {
                "report_schema": 1,
                "engine_version": "0.21.0",
                "created_utc": "2026-12-30T12:00:00Z",
                "effective_privilege": "user",
                "platform": "Fedora-family",
                "kernel_release": "6.12.0",
                "install_channel": "fedora_copr",
                "checks": [
                    {"id": "install_channel", "state": "info"},
                    {"id": "daemon_reachable", "state": "pass"},
                ],
                "daemon": {
                    "support_schema": 1,
                    "daemon_uptime_ms": 1000,
                    "retained_history_ms": 60000,
                    "cameras": [
                        {
                            "vid": 1000,
                            "pid": 2000,
                            "role": "rgb",
                            "interface_number": 0,
                            "driver": "uvcvideo",
                            "backend": "v4l2",
                            "speed_millimbps": 480000,
                            "controller": "xhci_hcd",
                            "usb_bus": 1,
                            "usb_port_chain": [1],
                            "lifecycle_generation": 1,
                            "serial_present": False,
                            "descriptor_token": "0123456789abcdef",
                            "requested": {
                                "width": 640,
                                "height": 480,
                                "fourcc": "YUYV",
                                "interval": {"numerator": 1, "denominator": 30},
                            },
                            "accepted": {
                                "width": 640,
                                "height": 480,
                                "fourcc": "YUYV",
                                "interval": {"numerator": 1, "denominator": 30},
                            },
                        }
                    ],
                    "events": [],
                    "unavailable": [],
                },
                "unavailable": [],
            },
        }
        self.assertEqual(validate_strict(base), [])

        # Positive boundaries: 1 and u32::MAX (4294967295) on both requested and accepted.
        for side in ("requested", "accepted"):
            for value in (1, 4294967295):
                doc = copy.deepcopy(base)
                stream = doc["data"]["daemon"]["cameras"][0][side]
                stream["width"] = value
                stream["height"] = value
                stream["interval"]["numerator"] = value
                stream["interval"]["denominator"] = value
                with self.subTest(side=side, valid_value=value):
                    self.assertEqual(validate_strict(doc), [])
                    self.assertEqual(validate_open(doc), [])

        # Negative boundaries: 0 and u32::MAX + 1 (4294967296) on each component.
        for side in ("requested", "accepted"):
            for field in ("width", "height", "numerator", "denominator"):
                for bad_value in (0, 4294967296):
                    doc = copy.deepcopy(base)
                    stream = doc["data"]["daemon"]["cameras"][0][side]
                    if field in ("width", "height"):
                        stream[field] = bad_value
                    else:
                        stream["interval"][field] = bad_value
                    with self.subTest(side=side, field=field, bad_value=bad_value):
                        self.assertTrue(validate_strict(doc))
                        self.assertTrue(validate_open(doc))

        # FourCC boundaries: space-padded V4L2 codes (Y8  , Y10 , Y12 , Y16 ) are valid;
        # all-space and control characters are rejected.
        for side in ("requested", "accepted"):
            for good_fourcc in ("Y8  ", "Y10 ", "Y12 ", "Y16 ", "YUYV"):
                doc = copy.deepcopy(base)
                doc["data"]["daemon"]["cameras"][0][side]["fourcc"] = good_fourcc
                with self.subTest(side=side, good_fourcc=good_fourcc):
                    self.assertEqual(validate_strict(doc), [])
                    self.assertEqual(validate_open(doc), [])
            for bad_fourcc in ("    ", "Y8\t ", "Y8\n ", "Y8 \n", "YUY\n", "Y8", "YUYVX"):
                doc = copy.deepcopy(base)
                doc["data"]["daemon"]["cameras"][0][side]["fourcc"] = bad_fourcc
                with self.subTest(side=side, bad_fourcc=bad_fourcc):
                    self.assertTrue(validate_strict(doc))
                    self.assertTrue(validate_open(doc))

        # Additive install_channel_observation enum.
        for obs in ("confirmed", "partial", "unverified"):
            doc = copy.deepcopy(base)
            doc["data"]["install_channel_observation"] = obs
            self.assertEqual(validate_strict(doc), [], obs)
        for bad_obs in (None, "unknown", 1, True):
            doc = copy.deepcopy(base)
            doc["data"]["install_channel_observation"] = bad_obs
            self.assertTrue(validate_strict(doc), bad_obs)

    def test_status_compatible_scans_and_login_status_additive_fields(self):
        validate_strict, strict_note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate_strict, strict_note)

        # 1. status --json: data.enrollment.has_compatible_scans
        status_doc = fixture("status-daemon-running.json")
        self.assertEqual(validate_strict(status_doc), [])
        for val in (True, False):
            doc = copy.deepcopy(status_doc)
            doc["data"]["enrollment"]["has_compatible_scans"] = val
            self.assertEqual(validate_strict(doc), [], val)
        for bad in (None, 0, "true", []):
            doc = copy.deepcopy(status_doc)
            doc["data"]["enrollment"]["has_compatible_scans"] = bad
            self.assertTrue(validate_strict(doc), bad)
        # When enrollment.known is false, has_compatible_scans must be rejected.
        unknown_enrollment = copy.deepcopy(status_doc)
        unknown_enrollment["data"]["enrollment"] = {
            "known": False,
            "has_compatible_scans": False,
        }
        self.assertTrue(validate_strict(unknown_enrollment))

        # 2. login status --json: data.declarative_pam & data.surfaces[].blocked_reason
        login_doc = fixture("login-status.json")
        self.assertEqual(validate_strict(login_doc), [])
        for val in (True, False):
            doc = copy.deepcopy(login_doc)
            doc["data"]["declarative_pam"] = val
            self.assertEqual(validate_strict(doc), [], val)
        for bad in (None, "nixos", 1):
            doc = copy.deepcopy(login_doc)
            doc["data"]["declarative_pam"] = bad
            self.assertTrue(validate_strict(doc), bad)

        blocked = copy.deepcopy(login_doc)
        blocked["data"]["surfaces"][0]["blocked_reason"] = "remote_seat_lightdm"
        self.assertEqual(validate_strict(blocked), [])
        for bad_reason in (None, "other", "remote-seat", True, 1):
            doc = copy.deepcopy(login_doc)
            doc["data"]["surfaces"][0]["blocked_reason"] = bad_reason
            self.assertTrue(validate_strict(doc), bad_reason)


if __name__ == "__main__":
    unittest.main()

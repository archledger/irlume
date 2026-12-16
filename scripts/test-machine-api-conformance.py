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
        for invalid in ({}, {"hint": "unknown"}, {"hint": None, "score": 0.5}):
            line["data"] = invalid
            self.assertTrue(validate(line, event=True))
        line["data"] = {"hint": None}
        line["terminal"] = True
        self.assertTrue(validate(line, event=True))

    def test_status_observation_fields_are_optional_booleans(self):
        validate, note = CONFORMANCE.load_validator(
            ROOT / "schemas/machine-api-v1.schema.json", strict=True
        )
        self.assertIsNotNone(validate, note)
        original = fixture("status-daemon-running.json")
        self.assertEqual(validate(original), [])
        for parent, key in [("camera", "known"), (None, "fingerprint_known")]:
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


if __name__ == "__main__":
    unittest.main()

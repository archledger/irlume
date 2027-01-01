#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Unit tests for scripts/ci/check-kcm-parity.py (stdlib only, offline)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check-kcm-parity.py")
ROOT = SCRIPT.resolve().parents[2]
CI_WORKFLOW = ROOT / ".github/workflows/ci.yml"
JOB_HEADER_RE = re.compile(r"^  [A-Za-z0-9_-]+:\s*$")


def load():
    spec = importlib.util.spec_from_file_location("check_kcm_parity", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def write_fixture(
    root: Path,
    *,
    doctor_rows: list[tuple[str, str]],
    census_classes: list[str],
    titles: dict[str, str] | None = None,
    hidden: list[str] | None = None,
    kcm_cases: list[str] | None = None,
    include_default: bool = True,
    extra_title_comment: str = "",
    extra_case_comment: str = "",
    raw_api_text: str | None = None,
    raw_schema_text: str | None = None,
    raw_labels_text: str | None = None,
) -> None:
    api_path = root / "docs/reference/MACHINE-API.md"
    api_path.parent.mkdir(parents=True, exist_ok=True)
    if raw_api_text is not None:
        api_path.write_text(raw_api_text, encoding="utf-8")
    else:
        table_lines = [
            "# Machine API",
            "",
            "### `irlume doctor --json`",
            "",
            "| Check id | Reports on |",
            "|---|---|",
            *(f"| `{check_id}` | {desc} |" for check_id, desc in doctor_rows),
            "",
            "### `irlume camera census --json`",
            "",
        ]
        api_path.write_text("\n".join(table_lines), encoding="utf-8")

    schema_path = root / "schemas/machine-api-v1.schema.json"
    schema_path.parent.mkdir(parents=True, exist_ok=True)
    if raw_schema_text is not None:
        schema_path.write_text(raw_schema_text, encoding="utf-8")
    else:
        schema = {
            "$defs": {
                "censusEntry": {
                    "properties": {
                        "class": {
                            "type": "string",
                            "enum": census_classes,
                        }
                    }
                }
            }
        }
        schema_path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")

    labels_path = root / "kcm/src/ui/labels.js"
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    if raw_labels_text is not None:
        labels_path.write_text(raw_labels_text, encoding="utf-8")
    else:
        title_entries = [
            f"    {json.dumps(k)}: {json.dumps(v)}," for k, v in (titles or {}).items()
        ]
        if extra_title_comment:
            title_entries.append(f"    // {extra_title_comment}")
        hidden_items = ", ".join(json.dumps(item) for item in (hidden or []))
        cases = list(census_classes if kcm_cases is None else kcm_cases)
        case_lines = []
        for cls in cases:
            if cls == "mipi_isp":
                case_lines.extend([
                    '    case "mipi_isp": {',
                    "        const platform = text(entry.platform).trim();",
                    '        return platform.length > 0 ? (platform + " MIPI") : "MIPI";',
                    "    }",
                ])
            else:
                case_lines.append(
                    f'    case {json.dumps(cls)}: return {json.dumps(cls + " label")};'
                )
        if extra_case_comment:
            case_lines.append(f"    // {extra_case_comment}")
        if include_default:
            case_lines.append('    default: return text(entry["class"]);')

        labels_lines = [
            ".pragma library",
            "var checkTitles = {",
            *title_entries,
            "};",
            f"var hiddenChecks = [{hidden_items}];",
            "function censusClass(entry) {",
            '    switch (entry["class"]) {',
            *case_lines,
            "    }",
            "}",
        ]
        labels_path.write_text("\n".join(labels_lines) + "\n", encoding="utf-8")


class KcmParityTests(unittest.TestCase):
    def test_real_repository_passes_parity(self):
        parity = load()
        problems, stats = parity.check_parity(ROOT)
        self.assertEqual(problems, [])
        self.assertGreaterEqual(stats["doctor_registered"], 51)
        self.assertGreaterEqual(stats["census_registered"], 11)

        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPT)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("KCM parity OK:", proc.stdout)

    def test_synthetic_passing_fixture_handles_nested_braces_comments_and_hidden_checks(self):
        parity = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            write_fixture(
                root,
                doctor_rows=[
                    ("platform", "distro family"),
                    ("camera-profiles", "shipped profiles"),
                    ("credential-release-challenge", "reserved legacy check"),
                ],
                census_classes=["uvc_rgb", "mipi_isp", "usb_camera_without_driver"],
                titles={
                    "platform": "Distribution family",
                    "camera-profiles": "Camera profiles",
                },
                hidden=["credential-release-challenge"],
                extra_title_comment='"fake-commented": "Ignored",',
                extra_case_comment='case "fake_commented": return "ignored";',
            )
            problems, stats = parity.check_parity(root)
            self.assertEqual(problems, [])
            self.assertEqual(stats["doctor_registered"], 3)
            self.assertEqual(stats["doctor_titled"], 2)
            self.assertEqual(stats["doctor_hidden"], 1)
            self.assertEqual(stats["census_registered"], 3)
            self.assertEqual(stats["census_handled"], 3)

    def test_missing_doctor_check_id_fails_with_actionable_message(self):
        parity = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            write_fixture(
                root,
                doctor_rows=[
                    ("platform", "distro family"),
                    ("camera-profiles", "shipped profiles"),
                    ("capture-blocked", "stream shutdown refusal"),
                ],
                census_classes=["uvc_rgb"],
                titles={"platform": "Distribution family"},
                extra_title_comment='"camera-profiles": "Commented out must not count",',
            )
            problems, _ = parity.check_parity(root)
            self.assertEqual(len(problems), 1)
            self.assertIn("camera-profiles", problems[0])
            self.assertIn("capture-blocked", problems[0])

            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), "--root", str(root)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("camera-profiles", proc.stderr)
            self.assertIn("capture-blocked", proc.stderr)

    def test_missing_census_class_fails_with_actionable_message(self):
        parity = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            write_fixture(
                root,
                doctor_rows=[("platform", "distro family")],
                census_classes=["uvc_rgb", "mipi_isp", "new_sensor_class"],
                titles={"platform": "Distribution family"},
                kcm_cases=["uvc_rgb", "mipi_isp"],
                extra_case_comment='case "new_sensor_class": return "commented out";',
            )
            problems, _ = parity.check_parity(root)
            self.assertEqual(len(problems), 1)
            self.assertIn("new_sensor_class", problems[0])

    def test_stale_ids_empty_placeholder_titles_overlap_and_missing_default_fail(self):
        parity = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            write_fixture(
                root,
                doctor_rows=[
                    ("platform", "distro family"),
                    ("foo-bar", "placeholder title test"),
                    ("overlap-check", "overlap test"),
                ],
                census_classes=["uvc_rgb"],
                titles={
                    "platform": "   ",
                    "foo-bar": "foo-bar",
                    "overlap-check": "Overlap check",
                    "typo-check": "Typo",
                },
                hidden=["overlap-check", "stale-hidden"],
                kcm_cases=["uvc_rgb", "stale_class"],
                include_default=False,
            )
            problems, _ = parity.check_parity(root)
            joined = "\n".join(problems)
            self.assertIn("empty checkTitles", joined)
            self.assertIn("repeat the raw check ID", joined)
            self.assertIn("foo-bar", joined)
            self.assertIn("both checkTitles and hiddenChecks", joined)
            self.assertIn("overlap-check", joined)
            self.assertIn("typo-check", joined)
            self.assertIn("stale-hidden", joined)
            self.assertIn("stale_class", joined)
            self.assertIn("default:", joined)

    def test_hidden_checks_parse_error_does_not_cascade_into_missing_doctor_errors(self):
        parity = load()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            raw_labels = (
                ".pragma library\n"
                'var checkTitles = { "platform": "Distribution family" };\n'
                "var hiddenChecks = [123];\n"
                "function censusClass(entry) {\n"
                '    switch (entry["class"]) {\n'
                '    case "uvc_rgb": return "RGB";\n'
                '    default: return text(entry["class"]);\n'
                "    }\n"
                "}\n"
            )
            write_fixture(
                root,
                doctor_rows=[
                    ("platform", "distro family"),
                    ("credential-release-challenge", "legacy"),
                ],
                census_classes=["uvc_rgb"],
                raw_labels_text=raw_labels,
            )
            problems, _ = parity.check_parity(root)
            self.assertEqual(len(problems), 1)
            self.assertIn("hiddenChecks", problems[0])
            self.assertNotIn("missing checkTitles", problems[0])

    def test_duplicate_ids_keys_and_cases_fail_across_all_sources(self):
        parity = load()
        with self.subTest("duplicate doctor ID in MACHINE-API.md"):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                write_fixture(
                    root,
                    doctor_rows=[("platform", "one"), ("platform", "two")],
                    census_classes=["uvc_rgb"],
                    titles={"platform": "Distribution family"},
                )
                problems, _ = parity.check_parity(root)
                self.assertTrue(any("duplicate doctor check IDs" in p for p in problems), problems)

        with self.subTest("duplicate census class in schema"):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                write_fixture(
                    root,
                    doctor_rows=[("platform", "one")],
                    census_classes=["uvc_rgb", "uvc_rgb"],
                    titles={"platform": "Distribution family"},
                    kcm_cases=["uvc_rgb"],
                )
                problems, _ = parity.check_parity(root)
                self.assertTrue(any("duplicate values" in p for p in problems), problems)

        with self.subTest("duplicate key in checkTitles"):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                raw_labels = (
                    'var checkTitles = { "platform": "A", "platform": "B" };\n'
                    'function censusClass(e) { switch (e["class"]) { case "uvc_rgb": return "R"; default: return ""; } }\n'
                )
                write_fixture(
                    root,
                    doctor_rows=[("platform", "one")],
                    census_classes=["uvc_rgb"],
                    raw_labels_text=raw_labels,
                )
                problems, _ = parity.check_parity(root)
                self.assertTrue(any("duplicate key in checkTitles" in p for p in problems), problems)

        with self.subTest("duplicate entry in hiddenChecks"):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                raw_labels = (
                    'var checkTitles = { "platform": "A" };\n'
                    'var hiddenChecks = ["legacy", "legacy"];\n'
                    'function censusClass(e) { switch (e["class"]) { case "uvc_rgb": return "R"; default: return ""; } }\n'
                )
                write_fixture(
                    root,
                    doctor_rows=[("platform", "one"), ("legacy", "old")],
                    census_classes=["uvc_rgb"],
                    raw_labels_text=raw_labels,
                )
                problems, _ = parity.check_parity(root)
                self.assertTrue(any("duplicate entry in hiddenChecks" in p for p in problems), problems)

        with self.subTest("duplicate case in censusClass"):
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                raw_labels = (
                    'var checkTitles = { "platform": "A" };\n'
                    "function censusClass(e) {\n"
                    '    switch (e["class"]) {\n'
                    '    case "uvc_rgb": return "R";\n'
                    '    case "uvc_rgb": return "R2";\n'
                    '    default: return "";\n'
                    "    }\n"
                    "}\n"
                )
                write_fixture(
                    root,
                    doctor_rows=[("platform", "one")],
                    census_classes=["uvc_rgb"],
                    raw_labels_text=raw_labels,
                )
                problems, _ = parity.check_parity(root)
                self.assertTrue(any("duplicate case in censusClass" in p for p in problems), problems)

    def test_js_comments_strings_escapes_and_unquoted_keys(self):
        parity = load()
        labels = (
            ".pragma library\n"
            "/* block comment with var checkTitles = { fake: \"nope\" }; */\n"
            "var checkTitles = {\n"
            '    platform: "http://example.invalid \\"quoted\\" \\x41\\u0042\\u{43}",\n'
            "    'camera-profiles': '/* keep */ \\'profiles\\'',\n"
            '    /* "commented-out": "ignored", */\n'
            "};\n"
            "var hiddenChecks = [\n"
            "    /* 'commented-hidden', */\n"
            "    'legacy-id',\n"
            "];\n"
            "function censusClass(entry) {\n"
            '    switch (entry["class"]) {\n'
            "    case 'uvc_rgb': return 'case \"fake\": default:';\n"
            '    /* case "commented_cls": return "nope"; */\n'
            '    default: return text(entry["class"]);\n'
            "    }\n"
            "}\n"
        )
        titles = parity.parse_check_titles(labels)
        self.assertEqual(
            titles,
            {
                "platform": 'http://example.invalid "quoted" ABC',
                "camera-profiles": "/* keep */ 'profiles'",
            },
        )
        self.assertEqual(parity.parse_hidden_checks(labels), ["legacy-id"])
        cases, has_default = parity.parse_census_classes_kcm(labels)
        self.assertEqual(cases, ["uvc_rgb"])
        self.assertTrue(has_default)

        for bad_literal in (r'"\x4"', r'"\x+1"', r'"\x 1"', r'"\u00"', r'"\u+041"', r'"\u{}"', r'"\u{110000}"'):
            with self.subTest(bad_literal=bad_literal):
                with self.assertRaises(ValueError):
                    parity._decode_js_string(bad_literal)

        with self.assertRaises(ValueError):
            parity.tokenize_js("var x = 1; /* unterminated")

    def test_js_regex_template_literals_and_nested_switch_or_object_default_in_census_class(self):
        parity = load()
        labels_with_real_default = (
            ".pragma library\n"
            "function helper(s) {\n"
            "    const a = /[/*]/.test(s) && /[//]/.test(s) && /\"/.test(s) && /\\}/.test(s);\n"
            "    const ratio = (10 + 2) / 3;\n"
            "    const tpl = `can't ${a ? `nested ${/[}]/g}` : ratio} // /* } case \"bogus\": default:`;\n"
            "    return tpl;\n"
            "}\n"
            'var checkTitles = { "platform": "Distribution family" };\n'
            "function censusClass(entry) {\n"
            '    switch (entry["class"]) {\n'
            '    case "uvc_rgb": {\n'
            '        const obj = { default: "not-a-switch-default" };\n'
            '        const s = `case "bogus_tpl": default: ${/[}]/g.test("a")}`;\n'
            "        switch (entry.sub) {\n"
            '        case "nested_case": return obj.default;\n'
            '        default: return s;\n'
            "        }\n"
            "    }\n"
            '    case "mipi_isp":\n'
            "        switch (entry.platform) {\n"
            '        case "AMD": return "AMD";\n'
            '        default: return entry.flag ? entry.default : "MIPI";\n'
            "        }\n"
            '    default: return text(entry["class"]);\n'
            "    }\n"
            "}\n"
        )
        cases, has_default = parity.parse_census_classes_kcm(labels_with_real_default)
        self.assertEqual(cases, ["uvc_rgb", "mipi_isp"])
        self.assertTrue(has_default)

        # Removing the real top-level default: must fail even though nested
        # switches, object literals, template literals, and ternary `obj.default :`
        # are present inside case bodies.
        labels_without_top_default = labels_with_real_default.replace(
            '    default: return text(entry["class"]);\n',
            '    case "y8_ir": return entry.ok ? entry.default : "Y8";\n',
        )
        cases_no_def, has_default_no_def = parity.parse_census_classes_kcm(labels_without_top_default)
        self.assertEqual(cases_no_def, ["uvc_rgb", "mipi_isp", "y8_ir"])
        self.assertFalse(has_default_no_def)

        with self.assertRaises(ValueError):
            parity.parse_census_classes_kcm("function censusClass(entry) { return entry['class']; }\n")

    def test_markdown_fences_and_malformed_table_rows(self):
        parity = load()
        md_with_fences = (
            "# Machine API\n\n"
            "```md\n"
            "### `irlume doctor --json`\n"
            "| Check id | Reports on |\n"
            "|---|---|\n"
            "| `fake-in-earlier-fence` | ignored |\n"
            "```\n\n"
            "### `irlume doctor --json`\n\n"
            "```inline``` text on column zero is not a fence.\n\n"
            "~~~md\n"
            "### `fake heading inside tilde fence`\n"
            "| Check id | Reports on |\n"
            "|---|---|\n"
            "| `fake-in-doctor-fence` | ignored |\n"
            "~~~\n\n"
            "| Check id | Reports on |\n"
            "|---|---|\n"
            "| `platform` | distro family |\n"
            "| `login-overrides` | notes joined with ` \\| ` |\n\n"
            "### `irlume camera census --json`\n"
        )
        self.assertEqual(
            parity.parse_doctor_check_ids(md_with_fences),
            ["platform", "login-overrides"],
        )

        # Empty first cell `|| `foo` | bar |` must not be hidden by strip("|").
        md_empty_first_cell = (
            "### `irlume doctor --json`\n\n"
            "| Check id | Reports on |\n"
            "|---|---|\n"
            "|| `foo` | bar |\n"
        )
        with self.assertRaises(ValueError):
            parity.parse_doctor_check_ids(md_empty_first_cell)

        # Unclosed fence must raise an error.
        md_unclosed_fence = (
            "### `irlume doctor --json`\n\n"
            "```json\n"
            '{"checks": []}\n'
            "``` trailing-info-does-not-close\n"
            "| Check id | Reports on |\n"
            "|---|---|\n"
            "| `platform` | distro family |\n"
        )
        with self.assertRaises(ValueError):
            parity.parse_doctor_check_ids(md_unclosed_fence)

    def test_ci_workflow_runs_parity_check_and_tests_in_required_check_job(self):
        lines = CI_WORKFLOW.read_text(encoding="utf-8").splitlines()

        def job_body(job_id: str) -> list[str]:
            start = next(
                idx for idx, line in enumerate(lines)
                if re.fullmatch(rf"  {re.escape(job_id)}:\s*", line)
            )
            end = next(
                (
                    idx
                    for idx in range(start + 1, len(lines))
                    if JOB_HEADER_RE.match(lines[idx])
                ),
                len(lines),
            )
            return [
                line.strip()
                for line in lines[start + 1 : end]
                if line.strip() and not line.lstrip().startswith("#")
            ]

        check_lines = job_body("check")
        self.assertIn("name: fmt · clippy · build · test", check_lines)
        needs_line = next(line for line in check_lines if line.startswith("needs:"))
        self.assertIn("check-lint", needs_line)
        self.assertTrue(
            any("needs.check-lint.result" in line for line in check_lines),
            "check aggregator must verify check-lint result",
        )
        lint_lines = job_body("check-lint")
        self.assertIn("python3 -B scripts/ci/check-kcm-parity.py", lint_lines)
        self.assertIn("python3 -B scripts/ci/test-check-kcm-parity.py", lint_lines)


if __name__ == "__main__":
    unittest.main()

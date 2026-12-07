"""Contract tests for Rung 3 Book 2 lab CI workflow, Meson pins, and CI subset helper."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import ci_book2_lab as ci_lab
import run_discovery as rd
import verify_op as vo
import verify_stream as vs


REPO = Path(__file__).resolve().parents[3]
WORKFLOW = REPO / ".github" / "workflows" / "book2-lab.yml"
REQUIREMENTS = Path(__file__).resolve().with_name("meson-requirements.txt")
SHA_PIN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")

try:
    import yaml
except ImportError:
    yaml = None


class WorkflowContractTests(unittest.TestCase):
    def test_meson_requirements_are_hash_pinned_for_ci_and_local_python(self):
        text = REQUIREMENTS.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)
        joined = text.replace("\\\n", " ")
        entries = {}
        for line in joined.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            tokens = stripped.split()
            pkg = tokens[0]
            self.assertIn("==", pkg, stripped)
            hashes = [tok.removeprefix("--hash=sha256:") for tok in tokens[1:] if tok.startswith("--hash=sha256:")]
            self.assertGreaterEqual(len(hashes), 1, stripped)
            self.assertEqual(len(hashes), len(tokens) - 1, stripped)
            for digest in hashes:
                self.assertRegex(digest, HEX64)
            entries[pkg] = hashes
        self.assertEqual(
            set(entries),
            {"meson==1.9.1", "Jinja2==3.1.6", "MarkupSafe==3.0.3", "ply==3.11", "PyYAML==6.0.3"},
        )
        # Binary wheel dependencies carry both cp312 (Ubuntu 24.04) and cp314 (Arch).
        self.assertEqual(len(entries["MarkupSafe==3.0.3"]), 2)
        self.assertEqual(len(entries["PyYAML==6.0.3"]), 2)

    def test_ci_cases_cover_all_four_stages_in_real_tables(self):
        self.assertEqual(len(ci_lab.CI_CASES), 15)
        self.assertEqual(len(set(ci_lab.CI_CASES)), 15)
        known = {
            "b03": set(rd.CASES),
            "stage_a": set(vs.STREAM_CASES),
            "stage_b": set(rd.RGB_CASES),
            "stage_c": set(vo.OP_CASES),
        }
        counts = {stage: 0 for stage in known}
        for case in ci_lab.CI_CASES:
            matched = [stage for stage, names in known.items() if case in names]
            self.assertEqual(len(matched), 1, (case, matched))
            counts[matched[0]] += 1
        self.assertEqual(counts, {"b03": 3, "stage_a": 3, "stage_b": 3, "stage_c": 6})

    def test_run_subset_verifies_distinct_nonces_and_fails_closed_on_duplicate_or_error(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            build = root / "build"
            build.mkdir()
            receipts = root / "receipts"
            summary_out = root / "step_summary.md"

            def fake_run(bdir, rdir, case, development=False):
                self.assertEqual(bdir, build)
                self.assertFalse(development)
                rdir.mkdir(parents=True, exist_ok=True)
                idx = ci_lab.CI_CASES.index(case) + 1
                nonce = f"{idx:032x}"
                (rdir / "verified.txt").write_text(f"{nonce} {case}\n", encoding="utf-8")
                return rd.Receipt(("PID1",), ("1 supervisor control canary",), ())

            with mock.patch.object(ci_lab.run_discovery, "run_discovery", side_effect=fake_run):
                results, summary = ci_lab.run_subset(build, receipts, summary_out=summary_out)
            self.assertEqual(len(results), 15)
            self.assertIn("15/15 cases, 15 distinct nonces", summary)
            self.assertEqual((receipts / "summary.md").read_text(encoding="utf-8"), summary)
            self.assertEqual(summary_out.read_text(encoding="utf-8"), summary)

            dup_dir = root / "dup"

            def dup_nonce(bdir, rdir, case, development=False):
                rdir.mkdir(parents=True, exist_ok=True)
                (rdir / "verified.txt").write_text(f"{'a' * 32} {case}\n", encoding="utf-8")
                return rd.Receipt(("PID1",), (), ())

            with mock.patch.object(ci_lab.run_discovery, "run_discovery", side_effect=dup_nonce), \
                    self.assertRaisesRegex(ValueError, "duplicate receipt nonce"):
                ci_lab.run_subset(build, dup_dir)
            self.assertIn("FAIL", (dup_dir / "summary.md").read_text(encoding="utf-8"))

    def test_workflow_contract_matches_repo_security_and_design_rules(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("\t", text)
        self.assertNotIn("\u2014", text)
        self.assertNotIn("actions/cache@v", text)

        # Verify every uses: reference is SHA-pinned and every checkout sets persist-credentials: false.
        uses_refs = re.findall(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)", text, re.M)
        self.assertGreaterEqual(len(uses_refs), 5)
        for ref in uses_refs:
            self.assertRegex(ref, SHA_PIN)

        capture_dir = REPO / "scripts" / "research" / "1379-lab-capture"
        stage_a_dir = REPO / "scripts" / "research" / "1379-stage-a"
        prev_no_bytecode = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            with mock.patch.object(sys, "path", [str(capture_dir), str(stage_a_dir), *sys.path]):
                import guards as lab_guards
                import run_host as lab_run_host
        finally:
            sys.dont_write_bytecode = prev_no_bytecode

        self.assertNotIn("scripts/research/1379-stage-a/", lab_guards.ALLOWED)
        self.assertNotIn("scripts/ci-bubblewrap.sh", lab_guards.ALLOWED_EXACT)
        self.assertNotIn("scripts/ci/prefer-ubuntu-archive.py", lab_guards.ALLOWED_EXACT)
        ci_allowed = lab_guards.ALLOWED + lab_run_host.CI_TRIGGER_ALLOWED
        ci_exact = lab_guards.ALLOWED_EXACT | lab_run_host.CI_TRIGGER_EXACT

        if yaml is not None:
            data = yaml.safe_load(text)
        else:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                self.fail("PyYAML is required in CI so workflow YAML assertions cannot be skipped")
            # Fallback if optional PyYAML is absent locally: structural checks still hold.
            data = None

        if data is not None:
            on_block = data.get("on") or data.get(True)
            self.assertIsInstance(on_block, dict)
            expected_paths = {
                ".github/workflows/book2-lab.yml",
                "scripts/ci-bubblewrap.sh",
                "scripts/ci/prefer-ubuntu-archive.py",
                "scripts/research/1379-lab-boot/**",
                "scripts/research/1379-lab-capture/**",
                "scripts/research/1379-lab-discovery/**",
                "scripts/research/1379-stage-a/**",
            }
            self.assertEqual(set(on_block["pull_request"]["paths"]), expected_paths)
            self.assertEqual(set(on_block["push"]["paths"]), expected_paths)
            for trigger_path in expected_paths:
                normalized = trigger_path.removesuffix("**")
                covered = (
                    normalized in ci_allowed
                    or normalized.startswith(ci_allowed)
                    or normalized in ci_exact
                )
                self.assertTrue(covered, f"trigger path not covered by CI guard scope: {trigger_path}")
            self.assertEqual(on_block["push"]["branches"], ["main"])
            self.assertIn("workflow_dispatch", on_block)
            self.assertEqual(data["permissions"], {"contents": "read"})
            jobs = data["jobs"]
            self.assertEqual(list(jobs), ["book2-lab"])
            job = jobs["book2-lab"]
            self.assertEqual(job["runs-on"], "ubuntu-24.04")
            self.assertLessEqual(job["timeout-minutes"], 60)
            host_step = None
            for step in job["steps"]:
                if "uses" in step and step["uses"].startswith("actions/checkout@"):
                    self.assertIs(step["with"]["persist-credentials"], False)
                if "run" in step:
                    self.assertNotIn("${{", step["run"], f"expression in run block: {step.get('name')}")
                if step.get("name") == "Run lab crate static checks and B11 host runner":
                    host_step = step
            self.assertIsNotNone(host_step)
            self.assertRegex(
                host_step["run"],
                r"python3\s+-B\s+scripts/research/1379-lab-capture/run_host\.py\s+--allow-ci-trigger-deps\s+",
            )


if __name__ == "__main__":
    unittest.main()

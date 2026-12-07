# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Unit and tamper-rejection tests for Rung 4 (G1) stack-integrity verification."""

import contextlib
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lab_cio2  # noqa: E402
import verify_g1_stack as vgs  # noqa: E402

REPO = Path(__file__).resolve().parents[3]
ENV_LINUX = os.environ.get("IRLUME_LAB_LINUX")
PINNED_LINUX = Path(ENV_LINUX) if ENV_LINUX else None
HAVE_PINNED_LINUX = PINNED_LINUX is not None and (PINNED_LINUX / lab_cio2.DRIVER_DIR / "ipu3-cio2.c").is_file()


def _copy_g1_subset(dst: Path) -> None:
    """Copy the repository files checked by verify_g1_stack into an isolated temp tree."""
    needed = {
        vgs.G1_PLAN_REL,
        vgs.G1_SPEC_REL,
        vgs.PRE_G3Q_PLAN_REL,
        vgs.PRE_G3Q_SPEC_REL,
        vgs.DESIGN_SPEC_REL,
        vgs.BUILD_SCRIPT_REL,
        vgs.WORKFLOW_REL,
        Path("docs/architecture/adr/0041-admission-first-embedded-ir.md"),
        Path("docs/architecture/adr/0042-embedded-book2-rgb-ir-class.md"),
        Path("docs/superpowers/specs/2026-11-27-embedded-book2-experimental-design.md"),
        Path("docs/superpowers/specs/2026-11-28-embedded-book2-lab-boundary-design.md"),
        Path("docs/superpowers/plans/2026-12-05-embedded-book2-native-backend-rung-2-stage-c.md"),
        Path("scripts/research/1379-lab-discovery/verify_g1_stack.py"),
        Path("scripts/research/1379-lab-discovery/test_verify_g1_stack.py"),
    }
    needed.update(Path(rel) for rel in vgs.discover_lab_stack_files(REPO))
    needed.update(Path(rel) for rel in vgs.MANDATORY_AUDITED_FILES)
    for rel in sorted(needed):
        src = REPO / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def _make_synthetic_linux_tree(dst: Path) -> tuple[Path, dict[str, str]]:
    """Create a minimal synthetic Linux tree with valid pristine ipu3-cio2.{c,h} and ov7251.c."""
    cio2_dir = dst / lab_cio2.DRIVER_DIR
    cio2_dir.mkdir(parents=True, exist_ok=True)
    i2c_dir = dst / "drivers/media/i2c"
    i2c_dir.mkdir(parents=True, exist_ok=True)

    c_text = (
        "#include <linux/kernel.h>\n"
        "int sample_fn(int x)\n"
        "{\n"
        "    return x + 1;\n"
        "}\n"
    )
    h_text = "#define SAMPLE_H 1\n"
    ov_text = "/* synthetic ov7251 */\n"
    (cio2_dir / "ipu3-cio2.c").write_text(c_text, encoding="utf-8")
    (cio2_dir / "ipu3-cio2.h").write_text(h_text, encoding="utf-8")
    (i2c_dir / "ov7251.c").write_text(ov_text, encoding="utf-8")

    digests = {
        "linux:drivers/media/pci/intel/ipu3/ipu3-cio2.c": hashlib.sha256(c_text.encode("utf-8")).hexdigest(),
        "linux:drivers/media/pci/intel/ipu3/ipu3-cio2.h": hashlib.sha256(h_text.encode("utf-8")).hexdigest(),
        "linux:drivers/media/i2c/ov7251.c": hashlib.sha256(ov_text.encode("utf-8")).hexdigest(),
    }
    return dst, digests


class VerifyG1StackLiveTests(unittest.TestCase):
    def test_live_repo_offline_passes(self):
        findings = vgs.verify_all(REPO, linux_dir=None)
        self.assertEqual(findings, [], "\n".join(findings))

    def test_cli_offline_exits_zero(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("IRLUME_LAB_LINUX", None)
            os.environ.pop("IRLUME_LAB_BACKPORT_OV7251", None)
            with contextlib.redirect_stdout(out):
                rc = vgs.main(["--repo", str(REPO)])
        self.assertEqual(rc, 0)
        self.assertIn("G1 stack-integrity verification passed", out.getvalue())
        self.assertIn("offline (IRLUME_LAB_LINUX unset)", out.getvalue())

    def test_cli_missing_linux_dir_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = vgs.main(["--repo", str(REPO), "--linux", str(missing)])
            self.assertNotEqual(rc, 0)
            self.assertIn("does not exist", err.getvalue())

    @unittest.skipUnless(HAVE_PINNED_LINUX, "pinned Linux 988117cc checkout unavailable (set IRLUME_LAB_LINUX)")
    def test_live_repo_with_pinned_linux_passes_without_mutating_linux(self):
        assert PINNED_LINUX is not None
        cio2_c = PINNED_LINUX / lab_cio2.DRIVER_DIR / "ipu3-cio2.c"
        before_digest = hashlib.sha256(cio2_c.read_bytes()).hexdigest()
        findings = vgs.verify_all(REPO, linux_dir=PINNED_LINUX)
        after_digest = hashlib.sha256(cio2_c.read_bytes()).hexdigest()
        self.assertEqual(before_digest, after_digest)
        self.assertEqual(findings, [], "\n".join(findings))


class VerifyG1StackTamperRejectionTests(unittest.TestCase):
    def test_single_byte_file_drift_fails_digest_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            drifted = root / "scripts/research/1379-lab-discovery/libcamera/book2-lab.patch"
            drifted.write_bytes(drifted.read_bytes() + b"\n")
            findings = vgs.check_stack_digests(root)
            self.assertTrue(
                any("drift for scripts/research/1379-lab-discovery/libcamera/book2-lab.patch" in f for f in findings),
                findings,
            )

    def test_deleted_mandatory_digest_row_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            spec = root / vgs.G1_SPEC_REL
            lines = [
                line for line in spec.read_text(encoding="utf-8").splitlines()
                if "scripts/research/1379-lab-capture/src/operation.rs" not in line
            ]
            spec.write_text("\n".join(lines) + "\n", encoding="utf-8")
            findings = vgs.check_stack_digests(root)
            self.assertTrue(
                any("missing mandatory audited file: scripts/research/1379-lab-capture/src/operation.rs" in f
                    for f in findings),
                findings,
            )

    def test_duplicate_digest_row_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            spec = root / vgs.G1_SPEC_REL
            text = spec.read_text(encoding="utf-8")
            target_line = next(
                line for line in text.splitlines()
                if "scripts/research/1379-lab-discovery/lab_cio2.py" in line
            )
            spec.write_text(text.replace(target_line, target_line + "\n" + target_line, 1), encoding="utf-8")
            findings = vgs.check_stack_digests(root)
            self.assertTrue(any("duplicate path" in f for f in findings), findings)

    def test_drifted_upstream_sha_pin_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            spec = root / vgs.G1_SPEC_REL
            text = spec.read_text(encoding="utf-8")
            bad_sha = "0" * 40
            spec.write_text(text.replace(vgs.EXPECTED_UPSTREAM_PINS["linux"], bad_sha), encoding="utf-8")
            _, findings = vgs.check_upstream_pins(root)
            self.assertTrue(any("g1-upstream-pins mismatch for linux" in f for f in findings), findings)

    def test_drifted_workflow_pin_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            wf = root / vgs.WORKFLOW_REL
            text = wf.read_text(encoding="utf-8")
            wf.write_text(text.replace(vgs.EXPECTED_UPSTREAM_PINS["libcamera"], "f" * 40), encoding="utf-8")
            _, findings = vgs.check_upstream_pins(root)
            self.assertTrue(any("libcamera_pin" in f for f in findings), findings)

    def test_drifted_upstream_file_digest_in_spec_fails_offline(self):
        for key in (
            "linux:drivers/media/i2c/ov7251.c",
            "surface-ir-camera:kernel/backport/ov7251.c",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _copy_g1_subset(root)
                spec = root / vgs.G1_SPEC_REL
                text = spec.read_text(encoding="utf-8")
                expected = vgs.EXPECTED_UPSTREAM_DIGESTS[key]
                spec.write_text(text.replace(expected, "b" * 64), encoding="utf-8")
                _, findings = vgs.check_upstream_pins(root)
                self.assertTrue(
                    any(f"g1-upstream-digests mismatch for {key}" in f for f in findings),
                    (key, findings),
                )

    def test_backport_ov7251_file_verification_passes_and_rejects_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root / "ov7251.c"
            content = b"/* synthetic backport snapshot */\n"
            sample.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            custom_digests = {vgs.BACKPORT_OV7251_KEY: digest}
            self.assertEqual(vgs.check_backport_ov7251(sample, upstream_digests=custom_digests), [])

            sample.write_bytes(content + b"drift\n")
            drift_findings = vgs.check_backport_ov7251(sample, upstream_digests=custom_digests)
            self.assertTrue(any("backport ov7251 drift" in f for f in drift_findings), drift_findings)

            missing_findings = vgs.check_backport_ov7251(root / "missing.c", upstream_digests=custom_digests)
            self.assertTrue(any("does not exist" in f for f in missing_findings), missing_findings)

    def test_dirty_pinned_linux_git_checkout_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            linux_root, digests = _make_synthetic_linux_tree(root / "dirty-linux")
            git_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "LC_ALL": "C",
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
            }
            for cmd in (
                ("git", "-C", str(linux_root), "init", "-q"),
                ("git", "-C", str(linux_root), "add", "."),
                ("git", "-C", str(linux_root), "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"),
            ):
                subprocess.run(cmd, check=True, env=git_env)

            # Untracked file must trip git status --porcelain check.
            (linux_root / "untracked.tmp").write_text("dirty\n", encoding="utf-8")
            findings_untracked = vgs.check_cio2_patch(root, linux_dir=linux_root, upstream_digests=digests)
            self.assertTrue(any("linux checkout is not clean" in f for f in findings_untracked), findings_untracked)

            # Modified tracked file outside cio2 must also trip git status --porcelain check.
            (linux_root / "untracked.tmp").unlink()
            (linux_root / "drivers/media/i2c/ov7251.c").write_text("/* modified */\n", encoding="utf-8")
            findings_modified = vgs.check_cio2_patch(root, linux_dir=linux_root, upstream_digests=digests)
            self.assertTrue(any("linux checkout is not clean" in f for f in findings_modified), findings_modified)

    def test_tampered_cio2_instrumentation_patch_fails_lab_cio2_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            instr = root / vgs.INSTR_PATCH_REL
            original = instr.read_text(encoding="utf-8")
            # Inject a forbidden behavioral mutation inside an existing hunk.
            tampered = original.replace(
                '+       book2_lab_record(dev, "stage cio2 %u %u receiver-disable enter",',
                '+       return;\n+       book2_lab_record(dev, "stage cio2 %u %u receiver-disable enter",',
                1,
            )
            if tampered == original:
                tampered = original.replace(
                    '+\tbook2_lab_record(dev, "stage cio2 %u %u receiver-disable enter",',
                    '+\treturn;\n+\tbook2_lab_record(dev, "stage cio2 %u %u receiver-disable enter",',
                    1,
                )
            self.assertNotEqual(tampered, original)
            instr.write_text(tampered, encoding="utf-8")

            findings = vgs.check_cio2_patch(root, linux_dir=None)
            self.assertTrue(any("lab_cio2 check" in f for f in findings), findings)

    def test_synthetic_git_apply_distinguishes_clean_vs_tampered_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            linux_root, digests = _make_synthetic_linux_tree(root / "fake-linux")
            clean_patch = root / "clean.patch"
            clean_patch.write_text(
                "diff --git a/ipu3-cio2.c b/ipu3-cio2.c\n"
                "--- a/ipu3-cio2.c\n"
                "+++ b/ipu3-cio2.c\n"
                "@@ -1,5 +1,6 @@\n"
                " #include <linux/kernel.h>\n"
                "+/* probe */\n"
                " int sample_fn(int x)\n"
                " {\n"
                "     return x + 1;\n"
                " }\n",
                encoding="utf-8",
            )
            clean_findings = vgs.check_cio2_patch(
                root, linux_dir=linux_root, upstream_digests=digests, instr_patch=clean_patch,
            )
            self.assertFalse(any("git apply --check failed" in f for f in clean_findings), clean_findings)

            tampered_patch = root / "tampered.patch"
            tampered_patch.write_text(
                clean_patch.read_text(encoding="utf-8").replace("return x + 1;", "return x + 999;"),
                encoding="utf-8",
            )
            bad_findings = vgs.check_cio2_patch(
                root, linux_dir=linux_root, upstream_digests=digests, instr_patch=tampered_patch,
            )
            self.assertTrue(any("git apply --check failed" in f for f in bad_findings), bad_findings)

    def test_non_git_pinned_linux_dir_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            linux_root, digests = _make_synthetic_linux_tree(root / "plain-linux")
            findings = vgs.check_cio2_patch(root, linux_dir=linux_root, upstream_digests=digests)
            self.assertTrue(
                any("not a git checkout (missing .git)" in f for f in findings),
                findings,
            )

    @unittest.skipUnless(HAVE_PINNED_LINUX, "pinned Linux 988117cc checkout unavailable (set IRLUME_LAB_LINUX)")
    def test_tampered_cio2_port_patch_fails_materialize_on_real_pinned_linux(self):
        assert PINNED_LINUX is not None
        cio2_c = PINNED_LINUX / lab_cio2.DRIVER_DIR / "ipu3-cio2.c"
        before_digest = hashlib.sha256(cio2_c.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            upstream_digests, pin_findings = vgs.check_upstream_pins(root)
            self.assertEqual(pin_findings, [])

            port = root / vgs.PORT_PATCH_REL
            original = port.read_text(encoding="utf-8")
            tampered = original.replace("cio2_pci_probe", "cio2_pci_probe_drifted", 1)
            self.assertNotEqual(tampered, original)
            port.write_text(tampered, encoding="utf-8")

            bad_findings = vgs.check_cio2_patch(
                root, linux_dir=PINNED_LINUX, upstream_digests=upstream_digests,
            )
            self.assertTrue(any("lab_cio2 materialize failed" in f for f in bad_findings), bad_findings)
        after_digest = hashlib.sha256(cio2_c.read_bytes()).hexdigest()
        self.assertEqual(before_digest, after_digest)

    @unittest.skipUnless(HAVE_PINNED_LINUX, "pinned Linux 988117cc checkout unavailable (set IRLUME_LAB_LINUX)")
    def test_tampered_cio2_instrumentation_patch_fails_git_apply_on_real_pinned_linux(self):
        assert PINNED_LINUX is not None
        cio2_c = PINNED_LINUX / lab_cio2.DRIVER_DIR / "ipu3-cio2.c"
        before_digest = hashlib.sha256(cio2_c.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            upstream_digests, pin_findings = vgs.check_upstream_pins(root)
            self.assertEqual(pin_findings, [])

            # Untampered patch must pass cleanly against real pinned Linux 988117cc.
            clean_findings = vgs.check_cio2_patch(
                root, linux_dir=PINNED_LINUX, upstream_digests=upstream_digests,
            )
            self.assertEqual(clean_findings, [], "\n".join(clean_findings))

            # Corrupt a context line in a temporary copy of cio2-instrumentation.patch.
            instr = root / vgs.INSTR_PATCH_REL
            original = instr.read_text(encoding="utf-8")
            tampered = original.replace(" void cio2_hw_exit(", " void cio2_hw_exit_drifted(", 1)
            if tampered == original:
                tampered = original.replace("cio2_hw_exit(", "cio2_hw_exit_drifted(", 1)
            self.assertNotEqual(tampered, original)
            instr.write_text(tampered, encoding="utf-8")

            bad_findings = vgs.check_cio2_patch(
                root, linux_dir=PINNED_LINUX, upstream_digests=upstream_digests,
            )
            self.assertTrue(any("git apply --check failed" in f for f in bad_findings), bad_findings)
            self.assertTrue(any("lab_cio2 check-pristine failed" in f for f in bad_findings), bad_findings)
        after_digest = hashlib.sha256(cio2_c.read_bytes()).hexdigest()
        self.assertEqual(before_digest, after_digest)

    def test_synthetic_pristine_linux_digest_drift_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            linux_root, digests = _make_synthetic_linux_tree(root / "fake-linux")
            digests["linux:drivers/media/i2c/ov7251.c"] = "a" * 64
            findings = vgs.check_cio2_patch(root, linux_dir=linux_root, upstream_digests=digests)
            self.assertTrue(
                any("pinned Linux drift for drivers/media/i2c/ov7251.c" in f for f in findings),
                findings,
            )

    def test_em_dash_in_g1_doc_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            spec = root / vgs.G1_SPEC_REL
            spec.write_text(spec.read_text(encoding="utf-8") + "\nBad \u2014 dash.\n", encoding="utf-8")
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("U+2014" in f for f in findings), findings)

    def test_forbidden_scratch_path_in_g1_doc_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            plan = root / vgs.G1_PLAN_REL
            plan.write_text(
                plan.read_text(encoding="utf-8") + f"\nLeak {vgs.FORBIDDEN_SCRATCH_PREFIX}/scratch.\n",
                encoding="utf-8",
            )
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("forbidden scratch path" in f for f in findings), findings)

    def test_forbidden_issue_close_wording_fails(self):
        for phrase in ("Does not clo" + "se #1379.", "Clo" + "ses: #1379."):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _copy_g1_subset(root)
                spec = root / vgs.G1_SPEC_REL
                spec.write_text(
                    spec.read_text(encoding="utf-8") + f"\n{phrase}\n",
                    encoding="utf-8",
                )
                findings = vgs.check_g1_documents(root)
                self.assertTrue(any("forbidden issue-closing phrase" in f for f in findings), (phrase, findings))

    def test_missing_no_cutoff_marker_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            spec = root / vgs.G1_SPEC_REL
            text = spec.read_text(encoding="utf-8")
            scrubbed = text.replace("independent physical end-of-emission cutoff", "software hold")
            spec.write_text(scrubbed, encoding="utf-8")
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("explicit absence of physical cutoff" in f for f in findings), findings)

    def test_prohibited_overclaim_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            spec = root / vgs.G1_SPEC_REL
            spec.write_text(
                spec.read_text(encoding="utf-8") + "\nG1 authorizes B12 on the unit.\n",
                encoding="utf-8",
            )
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("prohibited overclaim" in f for f in findings), findings)

    def test_positive_cutoff_overclaim_fails_while_negated_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            spec = root / vgs.G1_SPEC_REL
            spec.write_text(
                spec.read_text(encoding="utf-8") + "\nAn independent physical end-of-emission cutoff exists today.\n",
                encoding="utf-8",
            )
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("cutoff exists or verified" in f for f in findings), findings)

    def test_broken_relative_link_and_anchor_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            plan = root / vgs.G1_PLAN_REL
            plan.write_text(
                plan.read_text(encoding="utf-8")
                + "\n[bad file](../specs/nonexistent.md)\n"
                + "[bad anchor](../specs/2026-12-06-embedded-book2-g1-instrumented-stack-and-safety-review.md#no-such-heading)\n",
                encoding="utf-8",
            )
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("broken link target" in f for f in findings), findings)
            self.assertTrue(any("broken heading anchor" in f for f in findings), findings)

    def test_pre_g3q_docs_reject_overclaims_and_em_dashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            pre_spec = root / vgs.PRE_G3Q_SPEC_REL
            pre_spec.write_text(
                pre_spec.read_text(encoding="utf-8") + "\nBad \u2014 dash.\nG1 authorizes B12 on hardware.\n",
                encoding="utf-8",
            )
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("2026-12-07" in f and "U+2014" in f for f in findings), findings)
            self.assertTrue(any("2026-12-07" in f and "prohibited overclaim" in f for f in findings), findings)

    def test_pre_g3q_markers_require_negative_context_and_ignore_comments_and_fences(self):
        # Stripping the negative lead-in ("This specification **does not**:") while keeping the
        # bullet list must fail REQUIRED_PRE_G3Q_MARKERS.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            pre_spec = root / vgs.PRE_G3Q_SPEC_REL
            original = pre_spec.read_text(encoding="utf-8")
            stripped = original.replace("This specification **does not**:", "This specification covers:")
            self.assertNotEqual(stripped, original)
            pre_spec.write_text(stripped, encoding="utf-8")
            findings = vgs.check_g1_documents(root)
            self.assertTrue(any("explicit negative non-authorization" in f for f in findings), findings)

        # Hiding a required marker inside an HTML comment or fenced code block must fail.
        for wrapper in ("<!--\n{}\n-->", "```text\n{}\n```"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _copy_g1_subset(root)
                pre_spec = root / vgs.PRE_G3Q_SPEC_REL
                text = pre_spec.read_text(encoding="utf-8")
                hidden = text.replace("O_RDONLY", "READONLY_ONLY") + "\n" + wrapper.format("O_RDONLY") + "\n"
                pre_spec.write_text(hidden, encoding="utf-8")
                findings = vgs.check_g1_documents(root)
                self.assertTrue(any("O_RDONLY" in f for f in findings), (wrapper, findings))

    def test_rgb_phase_files_are_mandatory_in_audited_digests(self):
        self.assertEqual(len(vgs.MANDATORY_AUDITED_FILES), 44)
        self.assertEqual(len(vgs.discover_lab_stack_files(REPO)), 119)
        for rel in (
            "scripts/research/1379-lab-capture/examples/rgb_phase.rs",
            "scripts/research/1379-lab-capture/src/rgb_phase.rs",
            "scripts/research/1379-lab-discovery/passive_inventory.py",
        ):
            self.assertIn(rel, vgs.MANDATORY_AUDITED_FILES)
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _copy_g1_subset(root)
                spec = root / vgs.G1_SPEC_REL
                lines = [
                    line for line in spec.read_text(encoding="utf-8").splitlines()
                    if rel not in line
                ]
                spec.write_text("\n".join(lines) + "\n", encoding="utf-8")
                findings = vgs.check_stack_digests(root)
                self.assertTrue(any(f"missing mandatory audited file: {rel}" in f for f in findings), findings)

    def test_unlisted_new_file_and_supporting_file_drift_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            rogue = root / "scripts/research/1379-lab-discovery/guest/unreviewed_helper.c"
            rogue.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            findings = vgs.check_stack_digests(root)
            self.assertTrue(
                any("unlisted lab stack file on disk: scripts/research/1379-lab-discovery/guest/unreviewed_helper.c"
                    in f for f in findings),
                findings,
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            support_rel = "scripts/research/1379-lab-discovery/guest/ir_stub.c"
            target = root / support_rel
            target.write_bytes(target.read_bytes() + b"\n")
            drift_findings = vgs.check_stack_digests(root)
            self.assertTrue(any(f"drift for {support_rel}" in f for f in drift_findings), drift_findings)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            support_rel = "scripts/research/1379-lab-capture/src/channel.rs"
            spec = root / vgs.G1_SPEC_REL
            lines = [
                line for line in spec.read_text(encoding="utf-8").splitlines()
                if support_rel not in line
            ]
            spec.write_text("\n".join(lines) + "\n", encoding="utf-8")
            drop_findings = vgs.check_stack_digests(root)
            self.assertTrue(
                any(f"unlisted lab stack file on disk: {support_rel}" in f for f in drop_findings),
                drop_findings,
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            rogue_target = root / "scripts/research/1379-lab-discovery/target/unreviewed.py"
            rogue_target.parent.mkdir(parents=True, exist_ok=True)
            rogue_target.write_text("# unreviewed target dir file\n", encoding="utf-8")
            findings = vgs.check_stack_digests(root)
            self.assertTrue(
                any(
                    "unlisted lab stack file on disk: scripts/research/1379-lab-discovery/target/unreviewed.py" in f
                    for f in findings
                ),
                findings,
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            support_rel = "scripts/research/1379-lab-discovery/guest/ir_stub.c"
            target = root / support_rel
            target.unlink()
            target.symlink_to(root / "scripts/research/1379-lab-discovery/README.md")
            findings = vgs.check_stack_digests(root)
            self.assertTrue(
                any(f"symlink forbidden: {support_rel}" in f for f in findings),
                findings,
            )

    def test_contrast_clause_overclaim_is_not_masked_by_earlier_negation(self):
        for sentence in (
            "No cutoff exists but G1 authorizes B12.",
            "G1 does not authorize Rung 5 but G1 authorizes B12.",
            "No physical cutoff exists, yet a calibrated optical detector exists.",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _copy_g1_subset(root)
                spec = root / vgs.G1_SPEC_REL
                spec.write_text(spec.read_text(encoding="utf-8") + f"\n{sentence}\n", encoding="utf-8")
                findings = vgs.check_g1_documents(root)
                self.assertTrue(any("prohibited overclaim" in f for f in findings), (sentence, findings))

    def test_prohibited_overclaim_in_design_spec_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            design = root / vgs.DESIGN_SPEC_REL
            design.write_text(
                design.read_text(encoding="utf-8") + "\nG1 authorizes B12 on the unit.\n",
                encoding="utf-8",
            )
            findings = vgs.check_g1_documents(root)
            self.assertTrue(
                any("2026-11-28-embedded-book2-native-backend-design.md: prohibited overclaim" in f
                    for f in findings),
                findings,
            )

    def test_github_slug_preserves_underscores_in_heading_anchors(self):
        self.assertEqual(vgs._github_slug("Surface_Book_1832 Contract"), "surface_book_1832-contract")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _copy_g1_subset(root)
            plan = root / vgs.G1_PLAN_REL
            plan.write_text(
                plan.read_text(encoding="utf-8")
                + "\n## Surface_Book_1832 Anchor Check\n\n[ok](#surface_book_1832-anchor-check)\n",
                encoding="utf-8",
            )
            findings = vgs.check_g1_documents(root)
            self.assertEqual(findings, [], findings)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Exercise namespace refusal paths without running an irlume binary."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("isolated_cli", HERE / "isolated-cli.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class IsolationTests(unittest.TestCase):
    def test_preflight_failure_retains_bounded_diagnostics(self):
        original = subprocess.run

        def refuse(command, *args, **kwargs):
            if Path(command[0]).name == "bwrap":
                return subprocess.CompletedProcess(command, 125, b"", b"synthetic denied" + b"x" * 20000)
            return original(command, *args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary, patch.object(
            runner.subprocess, "run", refuse
        ), self.assertRaisesRegex(RuntimeError, "synthetic denied") as failure:
            runner.run(Path(shutil.which("true")), None, [], Path(temporary) / "receipt.json")
        self.assertLess(len(str(failure.exception)), 4300)

    def test_sanitizer_policy_is_explicit_not_inherited(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ, {"ASAN_OPTIONS": "UNTRUSTED-PARENT-VALUE"}
        ):
            result = runner.run(
                Path(shutil.which("env")), None, [], Path(temporary) / "receipt.json"
            )
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"ASAN_OPTIONS=detect_stack_use_after_return=1\n", result.stdout)
            self.assertNotIn(b"UNTRUSTED-PARENT-VALUE", result.stdout)

    def inject_mount(self, source, destination):
        original = subprocess.run

        def injected(command, *args, **kwargs):
            if Path(command[0]).name == "bwrap":
                command = list(command)
                command[command.index("--chdir"):command.index("--chdir")] = [
                    "--ro-bind", str(source), destination]
            return original(command, *args, **kwargs)

        return patch.object(runner.subprocess, "run", injected)

    def test_parent_stdin_cannot_reach_subject(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(
                [sys.executable, str(HERE / "isolated-cli.py"), "--subject", shutil.which("cat"),
                 "--receipt", str(Path(temporary) / "receipt.json")],
                input=b"SYNTHETIC-STDIN-MUST-NOT-CROSS\n", capture_output=True, check=True,
                timeout=60,
            )
            self.assertEqual(result.stdout, b"")

    def test_positive_preflight_exposes_only_file_mounts(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "receipt.json"
            self.assertEqual(runner.run(Path(shutil.which("true")), None, [], path).returncode, 0)
            receipt = json.loads(path.read_text())
            self.assertTrue(all(receipt["preflight"].values()))
            for destination, entry in receipt["mounts"].items():
                # The temporary compiled probe was removed after execution.
                if destination != "/work/probe":
                    self.assertTrue(Path(entry["source"]).is_file())
                self.assertNotIn(destination, ["/", "/usr", "/lib", "/lib64", "/nix/store"])
                self.assertEqual(len(entry["sha256"]), 64)

    def test_populated_sysfs_refuses_subject(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "synthetic").touch()
            with self.inject_mount(root, "/sys"), self.assertRaises(RuntimeError):
                runner.run(Path(shutil.which("true")), None, [], root / "receipt.json")

    def test_device_spelling_refuses_even_a_regular_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "video99"
            marker.touch()
            with self.inject_mount(marker, "/dev/video99"), self.assertRaises(RuntimeError):
                runner.run(Path(shutil.which("true")), None, [], root / "receipt.json")

    def test_writable_input_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input"
            path.touch(mode=0o770)
            path.chmod(0o770)
            with self.assertRaises(ValueError):
                runner.checked_file(path)

    def test_compiled_probe_succeeds_under_umask_0002(self):
        old_umask = os.umask(0o002)
        try:
            with tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "receipt.json"
                result = runner.run(Path(shutil.which("true")), None, [], path)
                self.assertEqual(result.returncode, 0, result.stderr)
        finally:
            os.umask(old_umask)

    def test_symlinked_preflight_json_is_refused(self):
        original = subprocess.run
        with tempfile.TemporaryDirectory() as temporary:
            temp_dir = Path(temporary)
            target = temp_dir / "outside-preflight.json"
            target.write_text('{"clean": true}\n')

            def plant_symlink(command, *args, **kwargs):
                if Path(command[0]).name == "bwrap":
                    bind_idx = command.index("--bind")
                    state_dir = Path(command[bind_idx + 1])
                    (state_dir / "preflight.json").symlink_to(target)
                    return subprocess.CompletedProcess(command, 0, b"", b"")
                return original(command, *args, **kwargs)

            with patch.object(runner.subprocess, "run", plant_symlink), \
                    self.assertRaisesRegex(RuntimeError, "refusing unsafe preflight file"):
                runner.run(Path(shutil.which("true")), None, [], temp_dir / "receipt.json")

    def test_symlinked_forbidden_dependency_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp_dir = Path(temporary)
            forbidden_real = temp_dir / "libonnxruntime.so.1.32.0"
            forbidden_real.write_bytes(b"synthetic\n")
            forbidden_real.chmod(0o644)
            benign_alias = temp_dir / "libbenign.so"
            benign_alias.symlink_to(forbidden_real)
            with patch.object(runner, "dependencies", return_value=[str(benign_alias)]), \
                    self.assertRaisesRegex(RuntimeError, "unresolved or forbidden test dependency"):
                runner.run(Path(shutil.which("true")), None, [], temp_dir / "receipt.json")

    def test_ccache_style_compiler_symlink_preserves_argv0(self):
        real_cc = shutil.which("cc")
        self.assertIsNotNone(real_cc, "host C compiler required")
        with tempfile.TemporaryDirectory() as temporary:
            temp_dir = Path(temporary)
            marker = temp_dir / "wrapper-ran"
            src = temp_dir / "fake-ccache.c"
            wrapper = temp_dir / "fake-ccache"
            src.write_text(
                "#include <stdio.h>\n"
                "#include <string.h>\n"
                "#include <unistd.h>\n"
                "int main(int argc, char **argv) {\n"
                "    (void)argc;\n"
                "    const char *base = strrchr(argv[0], '/');\n"
                "    base = base ? base + 1 : argv[0];\n"
                "    if (strcmp(base, \"cc\") != 0) {\n"
                "        fprintf(stderr, \"unexpected argv0: %s\\n\", argv[0]);\n"
                "        return 97;\n"
                "    }\n"
                f"    FILE *f = fopen({json.dumps(str(marker))}, \"w\");\n"
                "    if (f) { fputs(\"ok\\n\", f); fclose(f); }\n"
                f"    argv[0] = {json.dumps(real_cc)};\n"
                f"    execv({json.dumps(real_cc)}, argv);\n"
                "    perror(\"execv\");\n"
                "    return 98;\n"
                "}\n"
            )
            subprocess.run([real_cc, "-std=c11", "-O2", str(src), "-o", str(wrapper)], check=True)
            wrapper.chmod(0o755)
            cc_link = temp_dir / "cc"
            cc_link.symlink_to(wrapper)

            real_which = shutil.which

            def fake_which(cmd, *args, **kwargs):
                if cmd == "cc":
                    return str(cc_link)
                return real_which(cmd, *args, **kwargs)

            with patch.object(runner.shutil, "which", fake_which):
                result = runner.run(Path(real_which("true")), None, [], temp_dir / "receipt.json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(marker.is_file(), "masquerade wrapper was not executed")


if __name__ == "__main__":
    unittest.main()

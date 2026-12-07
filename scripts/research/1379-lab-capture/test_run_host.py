import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import run_host
from artifact_receipt import executable_receipt

SCRATCH = "/tmp/opencode"
PIN = "988117cc1bb17338c586a4e21ade88b5397eac33"
HEAD = "0123456789abcdef0123456789abcdef01234567"
GOOD_RUN = (
    "\nrunning 3 tests\n"
    "test a::one ... ok\n"
    "test a::two ... ok\n"
    "test b::three ... ok\n"
    "\n"
    "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; "
    "finished in 0.01s\n\n"
)
OUTER = [os.readlink("/proc/self/ns/user"), os.readlink("/proc/self/ns/net")]
SANDBOXED = "user:[1]\nnet:[2]\n"


def write(path: Path, text: str, mode: int = 0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def fake_test_binary(root: Path) -> tuple[Path, Path]:
    """An executable that leaves a marker if anything runs it, with its receipt."""
    marker = root / "ran-on-host"
    binary = write(root / "lab-test", f"#!/bin/sh\ntouch '{marker}'\n", 0o755)
    binary.with_name("lab-test.sha256").write_text(executable_receipt(binary), encoding="utf-8")
    return binary, marker


def run_main(scratch: Path, uapi: Path, *extra: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = run_host.main([*extra, str(scratch), str(uapi)])
    return code, out.getvalue(), err.getvalue()


class Case(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="run-host-test.", dir=SCRATCH))
        self.addCleanup(subprocess.run, ("rm", "-rf", "--", str(self.root)), check=True)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.uapi = self.root / "uapi"
        write(self.uapi / "source.txt", f"source: {PIN}\ndirty_lines: 0\nmake: 7.3.5.\n")

    def patch(self, name, **kwargs):
        patcher = mock.patch.object(run_host, name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def pass_gates_before_isolation(self, binary: Path):
        """Every gate before the sandbox passes, without the real toolchain."""
        self.patch("repo_root", return_value=self.root)
        self.patch("check_tree", return_value=HEAD)
        self.patch("resolve_base", return_value="base")
        for guard in run_host.GUARDS:
            self.patch(guard, return_value=[])
        self.patch("export_tree", return_value=self.root / "export")
        self.patch("check_witness", return_value=None)
        self.patch("build_oracle", return_value=self.root / "oracle")
        self.patch("check_oracle", return_value=(4, 3))
        self.patch("build_tests", return_value=binary)


class RunHostTests(Case):
    def test_isolation_unavailable_fails_closed(self):
        binary, marker = fake_test_binary(self.root)
        self.pass_gates_before_isolation(binary)
        lab_runs = []

        def namespaces_shared(argv, **_):
            if argv[0] == "/lab-test":
                lab_runs.append(argv)
                return subprocess.CompletedProcess(argv, 0, GOOD_RUN, "")
            return subprocess.CompletedProcess(argv, 0, "\n".join(OUTER) + "\n", "")

        def preflight_then_lab_fails(argv, **_):
            if argv[0] == "/lab-test":
                lab_runs.append(argv)
                raise subprocess.CalledProcessError(1, argv, "", "bwrap: setting up uid map")
            return subprocess.CompletedProcess(argv, 0, SANDBOXED, "")

        cases = {
            "bubblewrap missing": FileNotFoundError(2, "No such file", "/usr/bin/bwrap"),
            "bubblewrap refuses": subprocess.CalledProcessError(
                1, ("bwrap",), "", "bwrap: No permissions to create a new namespace"),
            "namespaces not unshared": namespaces_shared,
            "sandboxed run fails": preflight_then_lab_fails,
        }
        for name, effect in cases.items():
            with self.subTest(name):
                lab_runs.clear()
                with mock.patch.object(run_host, "sandbox_run", side_effect=effect):
                    code, out, err = run_main(self.scratch, self.uapi)
                self.assertEqual(code, 1)
                self.assertIn("Host run refused at", err)
                self.assertNotIn("Host run passed", out)
                self.assertFalse(marker.exists(), "the test executable ran on the host")
                if name != "sandboxed run fails":
                    self.assertEqual(lab_runs, [])

    def test_host_devices_and_paths_are_absent_in_the_sandbox(self):
        result = run_host.sandbox_run(("/usr/bin/python3", "-I", "-c", run_host.PREFLIGHT))
        inner = result.stdout.splitlines()
        self.assertEqual(len(inner), 2)
        self.assertTrue(inner[0].startswith("user:["))
        self.assertTrue(inner[1].startswith("net:["))
        for ours, host in zip(inner, OUTER, strict=True):
            self.assertNotEqual(ours, host)
        # The runner's own gate passes on the same sandbox; each run unshares anew.
        checked = run_host.check_isolation()
        self.assertEqual([line.split(":")[0] for line in checked], ["user", "net"])
        self.assertTrue(set(checked).isdisjoint(OUTER))

    def test_guard_failure_stops_before_any_build(self):
        later = ("export_tree", "check_uapi_source", "check_witness", "build_oracle",
                 "check_oracle", "build_tests", "check_isolation", "run_sandboxed",
                 "sandbox_run")
        cases = {
            "finding": {"return_value": ["changed outside the allowlist: Cargo.toml"]},
            "guard cannot run": {"side_effect": subprocess.CalledProcessError(128, ("git",))},
        }
        for name, behaviour in cases.items():
            with self.subTest(name), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(run_host, "repo_root", return_value=self.root))
                stack.enter_context(mock.patch.object(run_host, "check_tree", return_value=HEAD))
                stack.enter_context(mock.patch.object(run_host, "resolve_base", return_value="b"))
                for guard in run_host.GUARDS:
                    stack.enter_context(mock.patch.object(run_host, guard, return_value=[]))
                stack.enter_context(
                    mock.patch.object(run_host, "changes_outside_allowlist", **behaviour))
                mocks = [stack.enter_context(mock.patch.object(run_host, step)) for step in later]
                code, out, err = run_main(self.scratch, self.uapi)
                self.assertEqual(code, 1)
                self.assertIn("Host run refused at guards", err)
                if name == "finding":
                    self.assertIn("changed outside the allowlist: Cargo.toml", err)
                for step, called in zip(later, mocks, strict=True):
                    self.assertFalse(called.called, f"{step} ran after a failed guard")

    def test_uapi_drift_fails(self):
        golden = write(self.root / "golden.txt", "size v4l2_capability 104\nconst VIDIOC_X 0x1\n")
        # Stands in for check_uapi.sh: copies UAPI/derived.txt to OUT/uapi.txt.
        script = write(self.root / "check.sh", 'cp -- "$1/derived.txt" "$2/uapi.txt"\n')
        failing = write(self.root / "fail.sh", "echo 'missing exported Linux media.h' >&2; exit 1\n")
        silent = write(self.root / "silent.sh", "exit 0\n")

        def witness(derived, check=script):
            if derived is not None:
                write(self.uapi / "derived.txt", derived)
            work = Path(tempfile.mkdtemp(dir=self.root))
            run_host.check_witness(self.uapi, work, script=check, golden=golden)

        witness(golden.read_text())  # the same bytes pass
        drifted = {
            "one value": "size v4l2_capability 105\nconst VIDIOC_X 0x1\n",
            "missing line": "size v4l2_capability 104\n",
            "trailing newline": "size v4l2_capability 104\nconst VIDIOC_X 0x1",
        }
        for name, derived in drifted.items():
            with self.subTest(name), self.assertRaisesRegex(run_host.GateFailure, "differs"):
                witness(derived)
        for name, check in {"witness fails": failing, "no output": silent}.items():
            with self.subTest(name), self.assertRaises(run_host.GateFailure):
                witness(None, check)
        sources = {
            "another commit": "source: 0000000000000000000000000000000000000000\ndirty_lines: 0\n",
            "dirty checkout": f"source: {PIN}\ndirty_lines: 3\n",
        }
        for name, text in sources.items():
            with self.subTest(name), self.assertRaises(run_host.GateFailure):
                write(self.uapi / "source.txt", text)
                run_host.check_uapi_source(self.uapi)

    def test_oracle_disagreement_fails(self):
        oracle = write(self.root / "oracle", "#!/bin/sh\nexec cat\n", 0o755)
        refusing = write(self.root / "refusing", "#!/bin/sh\nexit 1\n", 0o755)
        header = "# one\n# two\n# three\n"

        def check(files, validity, binary=oracle):
            fixtures = Path(tempfile.mkdtemp(dir=self.root))
            for name, text in files.items():
                write(fixtures / name, text)
            write(fixtures / "validity.txt", header + validity)
            return run_host.check_oracle(binary, fixtures)

        # The fake oracle answers with each fixture's content.
        files = {"a.txt": "valid\n", "b.txt": "invalid\n", "c.txt": "invalid\n"}
        agree = "a.txt valid\nb.txt invalid\nc.txt cpp-unknown\n"
        self.assertEqual(check(files, agree), (2, 1))
        bad = {
            "disagreement": (files, "a.txt valid\nb.txt valid\nc.txt cpp-unknown\n", oracle),
            "fixture without a verdict": (files, "a.txt valid\nb.txt invalid\n", oracle),
            "verdict without a fixture": (files, agree + "d.txt valid\n", oracle),
            "unknown verdict": (files, "a.txt valid\nb.txt maybe\nc.txt cpp-unknown\n", oracle),
            "unsorted": (files, "b.txt invalid\na.txt valid\nc.txt cpp-unknown\n", oracle),
            "oracle fails": (files, agree, refusing),
            "unexpected answer": ({**files, "a.txt": "yes\n"}, agree, oracle),
            "nothing compared": (files, "a.txt cpp-unknown\nb.txt cpp-unknown\n"
                                 "c.txt cpp-unknown\n", oracle),
        }
        for name, (fixtures, validity, binary) in bad.items():
            with self.subTest(name), self.assertRaises(run_host.GateFailure):
                check(fixtures, validity, binary)

    def test_zero_ignored_or_filtered_tests_fail(self):
        def result(passed, ignored=0, filtered=0, status="ok", failed=0):
            return (f"test result: {status}. {passed} passed; {failed} failed; {ignored} ignored; "
                    f"0 measured; {filtered} filtered out; finished in 0.01s\n")

        oks = "test a::one ... ok\ntest a::two ... ok\ntest b::three ... ok\n"
        bad = {
            "empty output": "",
            "zero tests": "running 0 tests\n\n" + result(0),
            "one ignored": ("running 3 tests\n" + oks.replace("three ... ok", "three ... ignored")
                            + result(2, ignored=1)),
            "filtered out": "running 3 tests\n" + oks + result(3, filtered=2),
            "failed": ("running 3 tests\n" + oks.replace("three ... ok", "three ... FAILED")
                       + result(2, status="FAILED", failed=1)),
            "no running line": oks + result(3),
            "no result line": "running 3 tests\n" + oks,
            "counts disagree": "running 4 tests\n" + oks + result(3),
            "two runs": "running 3 tests\n" + oks + result(3) + "running 3 tests\n" + result(3),
            "names missing": "running 3 tests\n" + result(3),
        }
        self.assertEqual(run_host.count_tests(GOOD_RUN), 3)
        for name, output in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                run_host.count_tests(output)

    def build_with_fake_cargo(self, artifacts):
        """build_tests against a fake cargo on PATH that reports `artifacts`.

        Each artifact is (name, kinds, test, executable); with an executable
        the fake creates it under CARGO_TARGET_DIR/debug/deps.
        """
        bin_dir = Path(tempfile.mkdtemp(dir=self.root))
        lines, files = [], []
        for name, kinds, test, executable in artifacts:
            path = f"@T@/debug/deps/{name}-0123456789abcdef" if executable else None
            if path:
                files.append(path)
            lines.append(json.dumps({
                "reason": "compiler-artifact", "profile": {"test": test},
                "target": {"name": name, "kind": kinds}, "executable": path,
            }))
        lines.append(json.dumps({"reason": "build-finished", "success": True}))
        write(bin_dir / "messages.jsonl", "\n".join(lines) + "\n")
        make = "".join(
            f'f="{f}"; f="$T${{f#@T@}}"; printf "#!/bin/sh\\n" >"$f"; chmod 755 "$f"\n'
            for f in files)
        write(bin_dir / "bin" / "cargo", (
            '#!/bin/sh\nset -e\nT=$CARGO_TARGET_DIR\nmkdir -p "$T/debug/deps"\n' + make
            + f'sed "s|@T@|$T|g" "{bin_dir}/messages.jsonl"\n'), 0o755)
        work = Path(tempfile.mkdtemp(dir=self.root))
        crate = Path(tempfile.mkdtemp(dir=self.root))
        with mock.patch.dict(os.environ, {"CARGO_HOME": str(bin_dir)}):
            return run_host.build_tests(work, crate), work

    def test_second_test_executable_fails(self):
        lab = ("irlume_book2_lab_capture", ["lib"], True, True)
        # The lab crate's real shape: libc built normally, the library's tests.
        built, work = self.build_with_fake_cargo([("libc", ["lib"], False, False), lab])
        self.assertEqual(built.parent, work / "rust-target" / "debug" / "deps")
        self.assertTrue(built.name.startswith("irlume_book2_lab_capture-"))
        self.assertTrue(built.with_name(built.name + ".sha256").is_file())
        # A binary built normally has no test executable and is not counted.
        self.build_with_fake_cargo([("tool", ["bin"], False, True), lab])
        refused = {
            "integration test": ([lab, ("extra", ["test"], True, True)], "extra"),
            "binary in test mode": ([lab, ("tool", ["bin"], True, True)], "tool"),
            "none": ([("libc", ["lib"], False, False)], "built none"),
            "wrong name": ([("other", ["lib"], True, True)], "other"),
            "wrong kind": ([("irlume_book2_lab_capture", ["bin"], True, True)], "bin"),
        }
        for name, (artifacts, named) in refused.items():
            with self.subTest(name), self.assertRaisesRegex(run_host.GateFailure, named):
                self.build_with_fake_cargo(artifacts)

    def build_in_scratch(self, config: str | None, home_config: str | None = None,
                         env: dict[str, str] | None = None):
        """build_tests of a crate in an export under the scratch directory,
        with `.cargo/<config>` in the scratch directory and `<home_config>`
        in the Cargo home, against a fake cargo in that home's `bin` that
        leaves a marker and reports the lab's test executable.

        The Cargo home is a directory outside the export's ancestors, named
        by `CARGO_HOME` unless `env` replaces the runner's environment.
        Returns the build's result or its refusal, and whether cargo ran.
        """
        work = self.scratch / "run-host.test"
        home = self.root / "cargo-home"
        subprocess.run(("rm", "-rf", "--", str(self.scratch / ".cargo"), str(work), str(home),
                        str(self.root / "cargo-ran")), check=True)
        crate = work / "export" / run_host.CRATE
        crate.mkdir(parents=True)
        if config is not None:
            write(self.scratch / ".cargo" / config, '[build]\nrustflags = ["-Cdebuginfo=0"]\n')
        if home_config is not None:
            write(home / home_config, '[build]\nrustflags = ["-Cdebuginfo=0"]\n')
        bin_dir = home / "bin"
        bin_dir.mkdir(parents=True)
        marker = self.root / "cargo-ran"
        artifact = json.dumps({
            "reason": "compiler-artifact", "profile": {"test": True},
            "target": {"name": "irlume_book2_lab_capture", "kind": ["lib"]},
            "executable": "@T@/debug/deps/irlume_book2_lab_capture-0123456789abcdef",
        })
        write(bin_dir / "cargo", (
            f'#!/bin/sh\nset -e\ntouch "{marker}"\nT=$CARGO_TARGET_DIR\n'
            'mkdir -p "$T/debug/deps"\n'
            'f="$T/debug/deps/irlume_book2_lab_capture-0123456789abcdef"\n'
            'printf "#!/bin/sh\\n" >"$f"; chmod 755 "$f"\n'
            f"echo '{artifact}' | sed \"s|@T@|$T|g\"\n"), 0o755)
        environ = {"CARGO_HOME": str(home)} if env is None else env
        with mock.patch.dict(os.environ, environ, clear=env is not None):
            try:
                result = run_host.build_tests(work, crate)
            except run_host.GateFailure as error:
                result = error
        return result, marker.exists()

    def test_a_cargo_configuration_above_the_export_refuses(self):
        # Cargo, run in the export's crate directory, reads `.cargo/config.toml`
        # and `.cargo/config` from that directory and every ancestor, so one
        # in the scratch directory would shape the build from outside the
        # commit: the runner refuses before cargo starts, naming the file.
        for name in ("config.toml", "config"):
            with self.subTest(name):
                result, ran = self.build_in_scratch(name)
                self.assertIsInstance(result, run_host.GateFailure)
                self.assertIn(str(self.scratch / ".cargo" / name), str(result))
                self.assertFalse(ran)

    def test_no_cargo_configuration_above_the_export_builds(self):
        result, ran = self.build_in_scratch(None)
        self.assertNotIsInstance(result, run_host.GateFailure)
        self.assertTrue(ran)
        self.assertTrue(result.name.startswith("irlume_book2_lab_capture-"))

    def test_a_cargo_configuration_in_the_cargo_home_refuses(self):
        # Cargo also reads `config.toml` and `config` in its home, which is
        # not an ancestor of the export: the runner refuses before cargo
        # starts, naming the file, whether CARGO_HOME names the home or
        # HOME/.cargo is the home.
        home = self.root / "cargo-home"
        for name in ("config.toml", "config"):
            with self.subTest(name):
                result, ran = self.build_in_scratch(None, name)
                self.assertIsInstance(result, run_host.GateFailure)
                self.assertIn(f"Cargo would read {home / name} into the test build", str(result))
                self.assertFalse(ran)
        user = self.root / "user"
        subprocess.run(("rm", "-rf", "--", str(user)), check=True)
        write(user / ".cargo" / "config.toml", "[build]\n")
        result, ran = self.build_in_scratch(None, env={"HOME": str(user)})
        self.assertIsInstance(result, run_host.GateFailure)
        self.assertIn(f"Cargo would read {user / '.cargo' / 'config.toml'}", str(result))
        self.assertFalse(ran)

    def test_no_cargo_home_refuses(self):
        # With neither CARGO_HOME nor HOME naming a directory there is no
        # registry cache to build from, and the gate says so.
        missing = str(self.root / "missing")
        for name, env in {"neither set": {}, "HOME missing": {"HOME": missing},
                          "CARGO_HOME missing": {"CARGO_HOME": missing}}.items():
            with self.subTest(name):
                result, ran = self.build_in_scratch(None, env=env)
                self.assertIsInstance(result, run_host.GateFailure)
                self.assertIn("names no Cargo home", str(result))
                self.assertFalse(ran)

    def test_a_directory_where_cargo_should_be_refuses(self):
        # A directory passes os.access(X_OK); the gate refuses it as it does
        # a missing or non-executable cargo, before anything runs.
        home = self.root / "cargo-home"
        (home / "bin" / "cargo").mkdir(parents=True)
        work = Path(tempfile.mkdtemp(dir=self.root))
        crate = Path(tempfile.mkdtemp(dir=self.root))
        with mock.patch.dict(os.environ, {"CARGO_HOME": str(home)}), \
                self.assertRaisesRegex(run_host.GateFailure,
                                       f"{home / 'bin' / 'cargo'} is not an executable"):
            run_host.build_tests(work, crate)
        self.assertFalse((work / "rust-target").exists())

    def test_cargo_runs_with_an_explicit_environment(self):
        # Nothing of the runner's own environment but HOME, CARGO_HOME and
        # RUSTUP_HOME reaches Cargo: a RUSTFLAGS, RUSTC_WRAPPER or CARGO_*
        # variable there would shape what is built.
        home, user = self.root / "cargo-home", self.root / "user"
        rustup = self.root / "rustup"
        seen = []

        def refuse(argv, **kwargs):
            seen.append((argv, kwargs.get("env")))
            return subprocess.CompletedProcess(argv, 1, "", "")

        ambient = {"RUSTFLAGS": "-Cdebuginfo=0", "CARGO_BUILD_RUSTFLAGS": "-Copt-level=3",
                   "RUSTC_WRAPPER": "/usr/bin/false", "CARGO_INCREMENTAL": "1",
                   "PATH": "/opt/elsewhere/bin:/usr/bin", "LC_ALL": "de_DE.UTF-8"}
        cases = {
            "every home set": ({"HOME": str(user), "CARGO_HOME": str(home),
                                "RUSTUP_HOME": str(rustup)},
                               {"HOME": str(user), "CARGO_HOME": str(home),
                                "RUSTUP_HOME": str(rustup)}),
            "HOME only": ({"HOME": str(self.root)}, {"HOME": str(self.root)}),
        }
        for directory in (home, self.root / ".cargo"):
            write(directory / "bin" / "cargo", "#!/bin/sh\n", 0o755)
        for name, (given, passed) in cases.items():
            with self.subTest(name):
                seen.clear()
                work = Path(tempfile.mkdtemp(dir=self.root))
                crate = Path(tempfile.mkdtemp(dir=self.root))
                with mock.patch.dict(os.environ, {**ambient, **given}, clear=True), \
                        mock.patch.object(run_host.subprocess, "run", refuse), \
                        self.assertRaises(run_host.GateFailure):
                    run_host.build_tests(work, crate)
                (argv, env), = seen
                cargo_home = Path(passed.get("CARGO_HOME", f"{passed['HOME']}/.cargo"))
                self.assertEqual(argv[0], str(cargo_home / "bin" / "cargo"))
                self.assertEqual(env, {"PATH": "/usr/bin", "LC_ALL": "C",
                                       "CARGO_TARGET_DIR": str(work / "rust-target"),
                                       **passed})

    def test_nonzero_test_count_is_recorded(self):
        binary, marker = fake_test_binary(self.root)
        self.pass_gates_before_isolation(binary)
        self.patch("check_isolation", return_value=SANDBOXED.splitlines())
        sandbox = self.patch(
            "sandbox_run",
            return_value=subprocess.CompletedProcess(("/lab-test",), 0, GOOD_RUN, ""))
        code, out, err = run_main(self.scratch, self.uapi)
        self.assertEqual((code, err), (0, ""))
        sandbox.assert_called_once_with(
            ("/lab-test",), mounts=((binary, "/lab-test"),), timeout=600)
        self.assertFalse(marker.exists())
        work, = self.scratch.glob("run-host.*")
        summary = (work / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("lab-tests 3 passed in the sandbox\n", summary)
        self.assertIn(f"test-executable {executable_receipt(binary)}", summary)
        self.assertIn("lab-tests 3 passed in the sandbox", out)
        self.assertEqual((work / "lab-test.out").read_text(encoding="utf-8"), GOOD_RUN)
        self.assertIn(f"commit {HEAD} with a clean tree\n", summary)
        self.assertIn(f"export {self.root / 'export'} holds commit {HEAD}", summary)
        self.assertTrue(summary.endswith(
            f"tree-end commit {HEAD} with a clean tree, checked again after the last gate\n"))
        self.assertEqual(run_host.check_tree.call_count, 2)
        self.assertIn("Host run passed: every runner gate, 3 tests in the sandbox.", out)

    def test_tree_changed_during_the_run_fails(self):
        other = "f" * 40
        cases = {
            "HEAD moved": [HEAD, other],
            "tree dirty": [HEAD, run_host.GateFailure("the tree has uncommitted changes: x.rs")],
        }
        for name, checks in cases.items():
            with self.subTest(name):
                binary, _ = fake_test_binary(self.root / name.replace(" ", "-"))
                self.pass_gates_before_isolation(binary)
                self.patch("check_tree", side_effect=checks)
                self.patch("check_isolation", return_value=SANDBOXED.splitlines())
                self.patch(
                    "sandbox_run",
                    return_value=subprocess.CompletedProcess(("/lab-test",), 0, GOOD_RUN, ""))
                code, out, err = run_main(self.scratch, self.uapi)
                self.assertEqual(code, 1)
                self.assertIn("Host run refused at tree-end", err)
                self.assertNotIn("Host run passed", out)
                if name == "HEAD moved":
                    self.assertIn(f"HEAD moved from {HEAD} to {other}", err)
                else:
                    self.assertIn("x.rs", err)

    def git_repo(self, files=None, name: str = "repo") -> Path:
        """A repository at `name` whose one commit holds tracked.txt and `files`."""
        repo = self.root / name
        env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@invalid",
               "PATH": os.environ.get("PATH", "/usr/bin")}
        write(repo / "tracked.txt", "one\n")
        for name, text in (files or {}).items():
            write(repo / name, text)
        for args in (("init", "-q", "-b", "main"), ("add", "-A"),
                     ("commit", "-q", "--no-gpg-sign", "-m", "base")):
            subprocess.run(("git", "-C", str(repo), *args), check=True, env=env,
                           capture_output=True)
        return repo

    def head_of(self, repo: Path) -> str:
        return subprocess.run(("git", "-C", str(repo), "rev-parse", "HEAD"), check=True,
                              capture_output=True, text=True).stdout.strip()

    def export_files(self) -> dict[str, str]:
        """One committed file under each exported path, and one outside them."""
        files = {f"{path}/x.txt" if path.endswith(("capture", "discovery")) else path:
                 f"committed {path}\n" for path in run_host.EXPORTED}
        files[f"{run_host.CRATE}/Cargo.toml"] = "committed manifest\n"
        files[f"{run_host.LAB_DIR}/lab/lab_contract.cpp"] = "committed lab\n"
        files["scripts/research/1379-stage-a/run_isolated.py"] = "not exported\n"
        return files

    def test_export_holds_the_recorded_commit_not_the_working_tree(self):
        files = self.export_files()
        repo = self.git_repo(files)
        head = self.head_of(repo)
        manifest = repo / run_host.CRATE / "Cargo.toml"
        # Edited and untracked before the export: neither reaches it.
        write(manifest, "edited manifest\n")
        write(repo / run_host.CRATE / "untracked.rs", "new\n")
        work = Path(tempfile.mkdtemp(dir=self.root))
        export = run_host.export_tree(repo, head, work)
        self.assertEqual(export, work / "export")
        got = {p.relative_to(export).as_posix(): p.read_text(encoding="utf-8")
               for p in export.rglob("*") if p.is_file()}
        want = {name: text for name, text in files.items()
                if name != "scripts/research/1379-stage-a/run_isolated.py"}
        self.assertEqual(got, want)
        # An edit of the working tree after the export changes nothing in it.
        write(manifest, "edited again\n")
        exported = export / run_host.CRATE / "Cargo.toml"
        self.assertEqual(exported.read_text(encoding="utf-8"), "committed manifest\n")
        with self.assertRaises(subprocess.CalledProcessError):
            run_host.export_tree(repo, "f" * 40, Path(tempfile.mkdtemp(dir=self.root)))

    def test_gates_take_their_input_from_the_export(self):
        repo = self.git_repo(self.export_files())
        head = self.head_of(repo)
        manifest = repo / run_host.CRATE / "Cargo.toml"
        binary, marker = fake_test_binary(self.root)
        self.patch("repo_root", return_value=repo)
        self.patch("resolve_base", return_value="base")
        for guard in run_host.GUARDS:
            self.patch(guard, return_value=[])
        calls = {}

        def witness(*args, **kwargs):
            calls["check_witness"] = (args, kwargs)
            # An edit that a later gate could read, reverted before tree-end.
            write(manifest, "edited during the run\n")

        def tests(*args, **kwargs):
            calls["build_tests"] = (args, kwargs)
            crate = Path(args[1])
            calls["manifest seen"] = (crate / "Cargo.toml").read_text(encoding="utf-8")
            write(manifest, "committed manifest\n")
            return binary

        def recorder(name, value=None):
            def record(*args, **kwargs):
                calls[name] = (args, kwargs)
                return value
            return record

        self.patch("check_uapi_source", return_value=None)
        self.patch("check_witness", side_effect=witness)
        self.patch("build_oracle", side_effect=recorder("build_oracle", self.root / "oracle"))
        self.patch("check_oracle", side_effect=recorder("check_oracle", (4, 3)))
        self.patch("build_tests", side_effect=tests)
        self.patch("check_isolation", return_value=SANDBOXED.splitlines())
        self.patch("sandbox_run",
                   return_value=subprocess.CompletedProcess(("/lab-test",), 0, GOOD_RUN, ""))
        code, out, err = run_main(self.scratch, self.uapi)
        self.assertEqual((code, err), (0, ""))
        self.assertFalse(marker.exists())
        work, = self.scratch.glob("run-host.*")
        export = work / "export"
        crate, lab = export / run_host.CRATE, export / run_host.LAB_DIR / "lab"
        self.assertEqual(calls["check_witness"],
                         ((self.uapi, work), {"script": crate / "native" / "check_uapi.sh",
                                              "golden": crate / "fixtures" / "uapi-host.txt"}))
        self.assertEqual(calls["build_oracle"], ((self.uapi, work, crate, lab), {}))
        self.assertEqual(calls["check_oracle"],
                         ((self.root / "oracle", crate / "fixtures" / "reservation"), {}))
        self.assertEqual(calls["build_tests"], ((work, crate), {}))
        self.assertEqual(calls.pop("manifest seen"), "committed manifest\n")
        for name, (args, kwargs) in calls.items():
            for value in (*args, *kwargs.values()):
                self.assertFalse(Path(value).is_relative_to(repo), f"{name}: {value}")
        summary = (work / "summary.txt").read_text(encoding="utf-8")
        self.assertIn(f"export {export} holds commit {head}", summary)

    def test_each_command_names_paths_under_the_export(self):
        export = self.root / "export"
        crate, lab = export / run_host.CRATE, export / run_host.LAB_DIR / "lab"
        tree = run_host.HERE.parent
        argvs = []

        def refuse(argv, **kwargs):
            argvs.append((argv, kwargs.get("cwd")))
            return subprocess.CompletedProcess(argv, 1, "", "")

        steps = {
            "check_witness": lambda work: run_host.check_witness(
                self.uapi, work, script=crate / "native" / "check_uapi.sh",
                golden=crate / "fixtures" / "uapi-host.txt"),
            "build_oracle": lambda work: run_host.build_oracle(self.uapi, work, crate, lab),
            "build_tests": lambda work: run_host.build_tests(work, crate),
        }
        sources = {
            "check_witness": [crate / "native" / "check_uapi.sh"],
            "build_oracle": [crate / "native" / "reservation_oracle.cpp",
                             lab / "lab_contract.cpp", lab],
            "build_tests": [crate / "Cargo.toml"],
        }
        # build_tests refuses a Cargo configuration in the Cargo home and
        # needs rustup's cargo there before it runs anything: give it a home
        # of its own, with no configuration and an executable stub, so the
        # developer's own Cargo home plays no part.
        cargo_home = Path(tempfile.mkdtemp(dir=self.root))
        write(cargo_home / "bin" / "cargo", "#!/bin/sh\nexit 1\n", 0o755)
        environ = {"build_tests": {"CARGO_HOME": str(cargo_home)}}
        for name, step in steps.items():
            with self.subTest(name), mock.patch.object(run_host.subprocess, "run", refuse), \
                    mock.patch.dict(os.environ, environ.get(name, {})):
                argvs.clear()
                work = Path(tempfile.mkdtemp(dir=self.root))
                with self.assertRaises(run_host.GateFailure):
                    step(work)
                (argv, cwd), = argvs
                for source in sources[name]:
                    self.assertIn(str(source), argv)
                # Cargo reads its configuration from its directory upward.
                self.assertEqual(cwd, crate if name == "build_tests" else work)
                if name == "build_tests":
                    self.assertEqual(argv[0], str(cargo_home / "bin" / "cargo"))
                for arg in (*argv, cwd):
                    self.assertFalse(str(arg).startswith(str(tree)), f"{name}: {arg}")

    def test_run_is_bound_to_a_clean_commit(self):
        repo = self.git_repo()
        head = subprocess.run(("git", "-C", str(repo), "rev-parse", "HEAD"), check=True,
                              capture_output=True, text=True).stdout.strip()
        self.assertEqual(run_host.check_tree(repo), head)
        write(repo / "tracked.txt", "two\n")
        write(repo / "untracked.txt", "new\n")
        with self.assertRaisesRegex(run_host.GateFailure, "tracked.txt") as raised:
            run_host.check_tree(repo)
        self.assertIn("untracked.txt", str(raised.exception))

        # The dirty tree stops the run before the guards.
        self.patch("repo_root", return_value=repo)
        guards = [self.patch(guard, return_value=[]) for guard in run_host.GUARDS]
        code, out, err = run_main(self.scratch, self.uapi)
        self.assertEqual(code, 1)
        self.assertIn("Host run refused at commit", err)
        self.assertIn("untracked.txt", err)
        for guard in guards:
            self.assertFalse(guard.called)

    def test_git_runs_with_an_explicit_environment(self):
        # A GIT_DIR and GIT_WORK_TREE in the runner's own environment would
        # point every git call at another repository: the run would record
        # its commit and export its files. The runner passes git an
        # environment of its own, so the run stays on the repository given.
        repo = self.git_repo(self.export_files())
        head = self.head_of(repo)
        other = self.git_repo({f"{run_host.CRATE}/Cargo.toml": "other manifest\n"}, "other")
        self.assertNotEqual(self.head_of(other), head)
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        toplevel = subprocess.run(
            ("git", "-C", str(run_host.HERE), "rev-parse", "--show-toplevel"),
            check=True, capture_output=True, text=True, env=clean).stdout.strip()
        ambient = {"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other)}
        self.patch("resolve_base", return_value="base")
        for guard in run_host.GUARDS:
            self.patch(guard, return_value=[])
        binary, marker = fake_test_binary(self.root)
        self.patch("check_uapi_source", return_value=None)
        self.patch("check_witness", return_value=None)
        self.patch("build_oracle", return_value=self.root / "oracle")
        self.patch("check_oracle", return_value=(4, 3))
        self.patch("build_tests", return_value=binary)
        self.patch("check_isolation", return_value=SANDBOXED.splitlines())
        self.patch("sandbox_run",
                   return_value=subprocess.CompletedProcess(("/lab-test",), 0, GOOD_RUN, ""))
        with mock.patch.dict(os.environ, ambient):
            self.assertEqual(run_host.repo_root(), Path(toplevel))
            with mock.patch.object(run_host, "repo_root", return_value=repo):
                code, out, err = run_main(self.scratch, self.uapi)
        self.assertEqual((code, err), (0, ""))
        self.assertFalse(marker.exists())
        work, = self.scratch.glob("run-host.*")
        summary = (work / "summary.txt").read_text(encoding="utf-8")
        self.assertIn(f"commit {head} with a clean tree\n", summary)
        self.assertIn(f"tree-end commit {head} with a clean tree", summary)
        export = work / "export"
        self.assertEqual((export / run_host.CRATE / "Cargo.toml").read_text(encoding="utf-8"),
                         "committed manifest\n")
        self.assertEqual((export / run_host.CRATE / "x.txt").read_text(encoding="utf-8"),
                         f"committed {run_host.CRATE}\n")

    def test_should_panic_test_line_counts_as_passing(self):
        run = GOOD_RUN.replace("test b::three ... ok", "test b::three - should panic ... ok")
        self.assertEqual(run_host.count_tests(run), 3)

    def test_no_bytecode_is_written_without_dash_b(self):
        # Without -B, any bytecode the imports write lands under the prefix.
        prefix = Path(tempfile.mkdtemp(dir=self.root))
        env = {k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"}
        env["PYTHONPYCACHEPREFIX"] = str(prefix)
        run = subprocess.run(("python3", str(Path(run_host.__file__))), env=env,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 2, run.stderr)
        # The prefix mirrors each source's absolute path; the standard
        # library's own bytecode may land there and is not the runner's.
        here = Path(run_host.__file__).resolve().parent
        for source in (here, here.parent / "1379-stage-a"):
            mirrored = prefix / source.relative_to("/")
            self.assertEqual(sorted(p.name for p in mirrored.rglob("*.pyc")), [], source)

    def test_sandbox_run_accepts_reviewed_loader_targets_and_refuses_others(self):
        seen = []

        def fake_run(argv, **_):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")

        def resolve_ubuntu(self, strict=False):
            return Path("/usr/lib") if str(self) == "/lib" else Path("/usr/lib64")

        with mock.patch.object(run_host.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(Path, "resolve", resolve_ubuntu):
            run_host.sandbox_run(("/bin/true",))
        argv, = seen
        self.assertIn("--symlink", argv)
        symlinks = [(argv[i + 1], argv[i + 2]) for i, tok in enumerate(argv) if tok == "--symlink"]
        self.assertEqual(symlinks, [("usr/lib", "/lib"), ("usr/lib64", "/lib64")])

        def resolve_bad(self, strict=False):
            return Path("/usr/lib") if str(self) == "/lib" else Path("/opt/lib64")

        with mock.patch.object(run_host.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(Path, "resolve", resolve_bad):
            with self.assertRaisesRegex(ValueError, "unexpected loader path /lib64"):
                run_host.sandbox_run(("/bin/true",))

    def test_allow_ci_trigger_deps_flag_and_argument_errors(self):
        binary, marker = fake_test_binary(self.root)
        self.pass_gates_before_isolation(binary)
        self.patch("check_isolation", return_value=SANDBOXED.splitlines())
        self.patch(
            "sandbox_run",
            return_value=subprocess.CompletedProcess(("/lab-test",), 0, GOOD_RUN, ""),
        )
        code, out, err = run_main(self.scratch, self.uapi, "--allow-ci-trigger-deps")
        self.assertEqual((code, err), (0, ""))
        self.assertFalse(marker.exists())
        run_host.changes_outside_allowlist.assert_called_once_with(
            self.root,
            "base",
            extra_allowed=run_host.CI_TRIGGER_ALLOWED,
            extra_exact=run_host.CI_TRIGGER_EXACT,
        )
        for guard in run_host.GUARDS[1:]:
            self.assertEqual(getattr(run_host, guard).call_count, 1, guard)
        work, = self.scratch.glob("run-host.*")
        summary = (work / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("guards 4 passed against base base (ci-trigger-deps)\n", summary)
        self.assertIn("Host run passed: every runner gate, 3 tests in the sandbox.", out)

        for bad_args in (
            ["--unknown", str(self.scratch), str(self.uapi)],
            ["--allow-ci-trigger-deps", "--allow-ci-trigger-deps", str(self.scratch), str(self.uapi)],
            ["--allow-ci-trigger-deps", str(self.scratch)],
        ):
            with self.subTest(bad_args):
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    self.assertEqual(run_host.main(bad_args), 2)
                self.assertIn("usage: run_host.py [--allow-ci-trigger-deps] SCRATCH UAPI", err_buf.getvalue())

    def test_run_guards_end_to_end_with_ci_trigger_deps(self):
        repo = self.git_repo(self.export_files())
        env = {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@invalid",
            "PATH": "/usr/bin",
        }
        subprocess.run(("git", "-C", str(repo), "tag", "base"), check=True, env=env, capture_output=True)
        for rel in (
            "scripts/ci-bubblewrap.sh",
            "scripts/ci/prefer-ubuntu-archive.py",
            "scripts/research/1379-stage-a/x.py",
        ):
            write(repo / rel, "# ci dep\n")
        for args in (("add", "-A"), ("commit", "-q", "--no-gpg-sign", "-m", "ci-deps")):
            subprocess.run(("git", "-C", str(repo), *args), check=True, env=env, capture_output=True)
        self.patch("no_workspace_dependency", return_value=[])
        self.patch("no_lab_types_in_product", return_value=[])
        self.patch("no_environment_reads", return_value=[])
        with self.assertRaises(run_host.GateFailure) as strict_err:
            run_host.run_guards(repo, "base")
        for rel in (
            "scripts/ci-bubblewrap.sh",
            "scripts/ci/prefer-ubuntu-archive.py",
            "scripts/research/1379-stage-a/x.py",
        ):
            self.assertIn(rel, str(strict_err.exception))
        run_host.run_guards(repo, "base", allow_ci_trigger_deps=True)
        write(repo / "crates/x/src/lib.rs", "pub fn x() {}\n")
        write(repo / "scripts/ci/other.sh", "exit 0\n")
        for args in (("add", "-A"), ("commit", "-q", "--no-gpg-sign", "-m", "outside")):
            subprocess.run(("git", "-C", str(repo), *args), check=True, env=env, capture_output=True)
        with self.assertRaises(run_host.GateFailure) as ci_err:
            run_host.run_guards(repo, "base", allow_ci_trigger_deps=True)
        self.assertIn("crates/x/src/lib.rs", str(ci_err.exception))
        self.assertIn("scripts/ci/other.sh", str(ci_err.exception))


if __name__ == "__main__":
    unittest.main()

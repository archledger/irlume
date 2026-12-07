import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import guards
from guards import (
    changes_outside_allowlist,
    no_environment_reads,
    no_lab_types_in_product,
    no_workspace_dependency,
)

SCRATCH = Path("/tmp/opencode")
LAB = "scripts/research/1379-lab-capture"
GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "fixture",
    "GIT_AUTHOR_EMAIL": "fixture@invalid",
    "GIT_COMMITTER_NAME": "fixture",
    "GIT_COMMITTER_EMAIL": "fixture@invalid",
}
FILES = {
    "Cargo.toml": '[workspace]\nmembers = ["crates/x"]\nresolver = "2"\n',
    "crates/x/Cargo.toml": (
        '[package]\nname = "x"\nversion = "0.0.0"\nedition = "2021"\n'
        "publish = false\n"
    ),
    "crates/x/src/lib.rs": "pub fn x() {}\n",
    "kcm/CMakeLists.txt": "cmake_minimum_required(VERSION 3.16)\n",
    f"{LAB}/Cargo.toml": (
        '[package]\nname = "irlume-book2-lab-capture"\nversion = "0.0.0"\n'
        'edition = "2021"\npublish = false\n\n[workspace]\n'
    ),
    f"{LAB}/src/lib.rs": "",
}
ENV_READ = 'pub fn f() -> bool {\n    std::env::var("HOME").is_ok()\n}\n'


def write_file(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


class Fixture:
    def __init__(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self._dir = tempfile.TemporaryDirectory(dir=SCRATCH, prefix="lab-guards-")
        self.root = Path(self._dir.name)
        self.git("init", "-q", "-b", "main")
        self.write(FILES)
        self.commit("base")
        self.git("tag", "base")

    def git(self, *args):
        subprocess.run(
            ("git", "-C", str(self.root), *args),
            check=True, env=GIT_ENV, capture_output=True,
        )

    def write(self, files):
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--no-gpg-sign", "--allow-empty", "-m", message)

    def close(self):
        self._dir.cleanup()


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)

    def test_change_outside_the_allowlist_is_a_finding(self):
        changed = (
            "crates/x/src/lib.rs",
            "kcm/CMakeLists.txt",
            "scripts/research/1379-stage-a/README.md",
            "flake.lock",
        )
        self.fixture.write({name: "changed\n" for name in changed})
        self.fixture.commit("outside")
        findings = changes_outside_allowlist(self.fixture.root, "base")
        self.assertEqual(len(findings), 4)
        for name in changed:
            self.assertEqual(sum(name in f for f in findings), 1, (name, findings))

    def test_uncommitted_and_untracked_changes_are_findings(self):
        # Committed, staged, unstaged and untracked changes outside the
        # allowlist are each a finding; untracked files inside it and
        # ignored files are not.
        self.fixture.write({".gitignore": "/ignored/\n"})
        self.fixture.commit("ignore")
        self.fixture.write({"crates/x/committed.rs": "x\n", "kcm/CMakeLists.txt": "changed\n"})
        self.fixture.commit("committed")
        # Committed, then put back in the working tree only: HEAD differs.
        self.fixture.write({"kcm/CMakeLists.txt": FILES["kcm/CMakeLists.txt"]})
        self.fixture.write({"crates/x/staged.rs": "x\n"})
        self.fixture.git("add", "crates/x/staged.rs")
        self.fixture.write({
            "crates/x/src/lib.rs": "pub fn y() {}\n",
            "crates/x/build.rs": "fn main() {}\n",
            ".cargo/config.toml": "[build]\n",
            f"{LAB}/src/new.rs": "",
            "ignored/output.rs": "x\n",
        })
        findings = changes_outside_allowlist(self.fixture.root, "base")
        named = sorted(f.removeprefix("changed outside the allowlist: ") for f in findings)
        self.assertEqual(named, sorted([
            ".cargo/config.toml", ".gitignore", "crates/x/build.rs",
            "crates/x/committed.rs", "crates/x/src/lib.rs", "crates/x/staged.rs",
            "kcm/CMakeLists.txt",
        ]))

    def test_staged_change_the_working_tree_reverts_is_a_finding(self):
        # Staged, then put back in the working tree only: the index differs
        # from the base while the working tree and HEAD do not.
        self.fixture.write({"crates/x/src/lib.rs": "pub fn staged() {}\n"})
        self.fixture.git("add", "crates/x/src/lib.rs")
        self.fixture.write({"crates/x/src/lib.rs": FILES["crates/x/src/lib.rs"]})
        self.assertEqual(
            changes_outside_allowlist(self.fixture.root, "base"),
            ["changed outside the allowlist: crates/x/src/lib.rs"],
        )

    def test_untouched_tree_passes(self):
        self.fixture.write({
            f"{LAB}/src/lib.rs": "pub mod a;\n",
            f"{LAB}/src/a.rs": "",
            "docs/superpowers/plans/plan.md": "plan\n",
        })
        self.fixture.commit("inside")
        self.assertEqual(changes_outside_allowlist(self.fixture.root, "base"), [])

    def test_change_in_the_discovery_lab_is_not_a_finding(self):
        # Rung 2 extends the discovery lab beside the crate; Rung 3 adds lab boot and book2-lab workflow.
        self.fixture.write({
            "scripts/research/1379-lab-discovery/contract/front.contract": "x\n",
            "scripts/research/1379-lab-discovery/lab/lab_contract.cpp": "",
            "scripts/research/1379-lab-boot/run_guest.py": "# boot\n",
            ".github/workflows/book2-lab.yml": "name: Book 2 lab\n",
        })
        self.fixture.commit("discovery")
        self.assertEqual(changes_outside_allowlist(self.fixture.root, "base"), [])

    def test_change_elsewhere_in_scripts_is_still_a_finding(self):
        changed = (
            ".github/workflows/book2-lab.yml.extra",
            ".github/workflows/ci.yml",
            "scripts/ci/x.sh",
            "scripts/research/1379-lab-boot-extra/x",
            "scripts/research/other/x.py",
        )
        self.fixture.write({name: "x\n" for name in changed})
        self.fixture.commit("elsewhere")
        self.assertEqual(
            changes_outside_allowlist(self.fixture.root, "base"),
            [f"changed outside the allowlist: {name}" for name in changed],
        )

    def test_sibling_sharing_the_discovery_prefix_is_still_a_finding(self):
        # The match is on the directory with its trailing slash, so a path
        # that only begins with the directory's name is outside it.
        changed = (
            "scripts/research/1379-lab-discovery-extra/x",
            "scripts/research/1379-lab-discovery-other.md",
        )
        self.fixture.write({name: "x\n" for name in changed})
        self.fixture.commit("siblings")
        self.assertEqual(
            changes_outside_allowlist(self.fixture.root, "base"),
            [f"changed outside the allowlist: {name}" for name in changed],
        )

    def test_git_dir_in_the_environment_does_not_redirect_the_guard(self):
        # A GIT_DIR (with or without GIT_WORK_TREE) in the caller's
        # environment would point the guard's git calls at another
        # repository. The guard passes git an environment of its own, so it
        # reports the change of the repository it was given and nothing of
        # the other's.
        self.fixture.write({"crates/x/src/lib.rs": "pub fn changed() {}\n"})
        self.fixture.commit("outside")
        other = Fixture()
        self.addCleanup(other.close)
        other.write({"flake.lock": "other\n", "kcm/CMakeLists.txt": "other\n"})
        other.commit("other outside")
        cases = {
            "GIT_DIR": {"GIT_DIR": str(other.root / ".git")},
            "GIT_DIR and GIT_WORK_TREE": {"GIT_DIR": str(other.root / ".git"),
                                          "GIT_WORK_TREE": str(other.root)},
        }
        for name, ambient in cases.items():
            with self.subTest(name), mock.patch.dict(os.environ, ambient):
                self.assertEqual(
                    changes_outside_allowlist(self.fixture.root, "base"),
                    ["changed outside the allowlist: crates/x/src/lib.rs"],
                )

    def test_missing_base_ref_is_an_error(self):
        with self.assertRaises(subprocess.CalledProcessError):
            changes_outside_allowlist(self.fixture.root, "no-such-ref")

    def test_extra_allowlist_stays_opt_in_and_keeps_default_strict(self):
        deps = (
            "scripts/ci-bubblewrap.sh",
            "scripts/ci/prefer-ubuntu-archive.py",
            "scripts/research/1379-stage-a/README.md",
        )
        outside = (
            "scripts/research/1379-stage-a-extra/x",
            "scripts/ci-bubblewrap.sh.extra",
            "scripts/ci/x.sh",
            "crates/x/src/lib.rs",
            ".github/workflows/ci.yml",
        )
        self.fixture.write({name: "x\n" for name in (*deps, *outside)})
        self.fixture.commit("deps-and-outside")
        # Default guard contract still rejects all three dependency paths.
        default_findings = changes_outside_allowlist(self.fixture.root, "base")
        self.assertEqual(
            default_findings,
            [f"changed outside the allowlist: {name}" for name in sorted((*deps, *outside))],
        )
        # Opting into extra CI trigger dependencies admits only those exact paths.
        ci_findings = changes_outside_allowlist(
            self.fixture.root,
            "base",
            extra_allowed=("scripts/research/1379-stage-a/",),
            extra_exact=frozenset({
                "scripts/ci-bubblewrap.sh",
                "scripts/ci/prefer-ubuntu-archive.py",
            }),
        )
        self.assertEqual(
            ci_findings,
            [f"changed outside the allowlist: {name}" for name in sorted(outside)],
        )

    def test_extra_allowed_prefix_requires_trailing_slash(self):
        for bad in ("", "scripts/research/1379-stage-a"):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "trailing|end with '/'"):
                changes_outside_allowlist(self.fixture.root, "base", extra_allowed=(bad,))

    def test_path_dependency_is_a_finding(self):
        self.assertEqual(no_workspace_dependency(self.fixture.root), [])
        self.fixture.write({
            "crates/x/Cargo.toml": FILES["crates/x/Cargo.toml"] + (
                "\n[dependencies]\n"
                'irlume-book2-lab-capture = { path = "../../' + LAB + '" }\n'
            ),
        })
        findings = no_workspace_dependency(self.fixture.root)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("irlume-book2-lab-capture", findings[0])

    def test_lab_type_in_product_is_a_finding(self):
        self.assertEqual(no_lab_types_in_product(self.fixture.root), [])
        texts = ("use irlume_book2_lab_capture::uapi;\n", 'const N: &str = "book2_lab_x";\n')
        for text in texts:
            with self.subTest(text=text):
                self.fixture.write({"crates/x/src/lib.rs": text})
                findings = no_lab_types_in_product(self.fixture.root)
                self.assertEqual(len(findings), 1, findings)
                self.assertIn("crates/x/src/lib.rs", findings[0])

    def test_lab_package_and_directory_names_in_product_are_findings(self):
        # A fuzz target depending on the lab crate by package name, and a
        # product module taken from the lab directory by #[path].
        cases = {
            "fuzz/Cargo.toml": (
                "[dependencies]\n"
                'lab = { package = "irlume-book2-lab-capture", path = "../x" }\n', 2),
            "crates/x/src/lib.rs": (
                '#[path = "../../../scripts/research/1379-lab-capture/src/sha256.rs"]\n'
                "mod sha256;\n", 1),
        }
        for name, (text, line) in cases.items():
            with self.subTest(name):
                self.fixture.write({name: text})
                findings = no_lab_types_in_product(self.fixture.root)
                self.assertEqual(findings, [f"{name}:{line}: names the lab crate"])
                self.fixture.write({name: FILES.get(name, "\n")})

    def test_workspace_dependency_by_package_or_directory_name_is_a_finding(self):
        # By the package name under another key, and by a path that spells
        # the lab directory another way.
        deps = (
            'lab = { package = "irlume-book2-lab-capture", path = "../../' + LAB + '" }\n',
            'irlume-book2-lab-capture = { path = "../../scripts/research/./1379-lab-capture" }\n',
        )
        for dep in deps:
            with self.subTest(dep):
                self.fixture.write({
                    "crates/x/Cargo.toml": FILES["crates/x/Cargo.toml"] + "\n[dependencies]\n" + dep,
                })
                findings = no_workspace_dependency(self.fixture.root)
                self.assertEqual(len(findings), 1, findings)
                self.assertIn("irlume-book2-lab-capture", findings[0])

    def decoy_on_path(self):
        """A `cargo` first on a PATH that leaves a marker when it runs, with
        the variables that would shape a Cargo call; the PATH and the
        variables to set, and the marker."""
        decoy = self.fixture.root / "decoy"
        marker = self.fixture.root / "decoy-ran"
        write_file(decoy / "cargo", f"#!/bin/sh\ntouch '{marker}'\nexit 1\n", 0o755)
        ambient = {
            "PATH": f"{decoy}:/usr/bin", "LC_ALL": "de_DE.UTF-8",
            "RUSTFLAGS": "-Cdebuginfo=0", "CARGO_BUILD_RUSTFLAGS": "-Copt-level=3",
            "RUSTC_WRAPPER": "/usr/bin/false", "CARGO_TARGET_DIR": str(decoy / "target"),
            "CARGO_NET_OFFLINE": "false",
        }
        return ambient, marker

    def test_guard_runs_the_cargo_home_cargo_with_an_explicit_environment(self):
        # Guard 2 runs the Cargo of the runner's test build: rustup's cargo by
        # absolute path in the Cargo home, with `cargo_env` as its whole
        # environment, never the `cargo` first on the caller's PATH and
        # nothing of the caller's CARGO_* or RUSTFLAGS.
        home = self.fixture.root / "cargo-home"
        record = self.fixture.root / "cargo-call.json"
        write_file(home / "bin" / "cargo", (
            "#!/usr/bin/python3 -I\nimport json, os, sys\n"
            f"open({str(record)!r}, 'w').write(json.dumps("
            "[sys.argv, os.getcwd(), dict(os.environ)]))\n"
            "print(json.dumps({'packages': []}))\n"), 0o755)
        user = self.fixture.root / "user"
        user.mkdir()
        rustup = self.fixture.root / "rustup"
        ambient, marker = self.decoy_on_path()
        given = {"HOME": str(user), "CARGO_HOME": str(home), "RUSTUP_HOME": str(rustup)}
        with mock.patch.dict(os.environ, {**ambient, **given}, clear=True):
            self.assertEqual(no_workspace_dependency(self.fixture.root), [])
        argv, cwd, env = json.loads(record.read_text())
        self.assertEqual(argv, [str(home / "bin" / "cargo"), "+1.88.0", "metadata",
                                "--format-version", "1", "--no-deps", "--offline",
                                "--manifest-path", "Cargo.toml"])
        self.assertEqual(Path(cwd), self.fixture.root.resolve())
        self.assertEqual(env, {"PATH": "/usr/bin", "LC_ALL": "C", **given})
        self.assertFalse(marker.exists())

    def test_guard_with_the_real_cargo_home_still_finds_a_path_dependency(self):
        # The same call with this host's own Cargo home, under a caller whose
        # PATH and variables would otherwise steer it: the root workspace
        # reaching the lab crate by path is still the finding.
        self.fixture.write({
            "crates/x/Cargo.toml": FILES["crates/x/Cargo.toml"] + (
                "\n[dependencies]\n"
                'irlume-book2-lab-capture = { path = "../../' + LAB + '" }\n'
            ),
        })
        ambient, marker = self.decoy_on_path()
        with mock.patch.dict(os.environ, ambient):
            findings = no_workspace_dependency(self.fixture.root)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("root workspace reaches irlume-book2-lab-capture by path", findings[0])
        self.assertFalse(marker.exists())

    def test_guard_refuses_without_the_cargo_home_cargo(self):
        # No Cargo home, or no executable cargo in its `bin`, is the test
        # build's refusal, raised by the guard; a `cargo` on PATH is never
        # taken instead.
        home = self.fixture.root / "cargo-home"
        ambient, marker = self.decoy_on_path()
        missing = str(self.fixture.root / "missing")
        cases = {
            "neither home set": ({}, None, "names no Cargo home"),
            "CARGO_HOME missing": ({"CARGO_HOME": missing}, None, "names no Cargo home"),
            "no cargo": ({"CARGO_HOME": str(home)}, None, "is not an executable"),
            "not executable": ({"CARGO_HOME": str(home)}, 0o644, "is not an executable"),
            "a directory": ({"CARGO_HOME": str(home)}, "dir", "is not an executable"),
        }
        for name, (given, cargo, refusal) in cases.items():
            with self.subTest(name):
                subprocess.run(("rm", "-rf", "--", str(home)), check=True)
                home.mkdir()
                if cargo == "dir":
                    (home / "bin" / "cargo").mkdir(parents=True)
                elif cargo is not None:
                    write_file(home / "bin" / "cargo", "#!/bin/sh\nexit 0\n", cargo)
                with mock.patch.dict(os.environ, {**ambient, **given}, clear=True), \
                        self.assertRaisesRegex(guards.GateFailure, refusal):
                    no_workspace_dependency(self.fixture.root)
                self.assertFalse(marker.exists())

    def test_env_read_in_library_code_is_a_finding(self):
        crate = self.fixture.root / LAB
        self.fixture.write({f"{LAB}/src/a.rs": ENV_READ})
        findings = no_environment_reads(crate)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("src/a.rs:2", findings[0])

    def test_guard_4_scans_examples(self):
        # The launcher example runs in the guest like library code: no environment read there either.
        crate = self.fixture.root / LAB
        self.fixture.write({f"{LAB}/src/lib.rs": "pub fn a() {}\n",
                            f"{LAB}/examples/rgb_phase.rs": "fn main() {}\n" + ENV_READ,
                            f"{LAB}/examples/nested/more.rs": "fn main() { let _ = std::env::args(); }\n"})
        findings = no_environment_reads(crate)
        self.assertEqual(len(findings), 2, findings)
        self.assertIn("examples/nested/more.rs:1", findings[0])
        self.assertIn("examples/rgb_phase.rs:3", findings[1])
        # Test-only code in an example is skipped as in the library.
        self.fixture.write({f"{LAB}/examples/rgb_phase.rs": "fn main() {}\n\n#[cfg(test)]\nmod tests {\n" + ENV_READ + "}\n",
                            f"{LAB}/examples/nested/more.rs": "fn main() {}\n"})
        self.assertEqual(no_environment_reads(crate), [])

    def test_cfg_test_field_does_not_hide_library_code(self):
        crate = self.fixture.root / LAB
        field = "pub struct S {\n    #[cfg(test)]\n    probe: u8,\n}\n\n"
        self.fixture.write({f"{LAB}/src/a.rs": field + ENV_READ})
        findings = no_environment_reads(crate)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("src/a.rs:7", findings[0])

    def test_env_read_in_test_code_is_allowed(self):
        crate = self.fixture.root / LAB
        self.fixture.write({
            f"{LAB}/src/a.rs": (
                "pub fn a() {}\n\n#[cfg(test)]\nmod tests {\n"
                "    #[test]\n    fn reads() {\n"
                '        let _ = std::env::var("HOME");\n'
                "    }\n}\n"
            ),
            f"{LAB}/src/b.rs": (
                "// SPDX-License-Identifier: GPL-3.0-or-later\n"
                "// Copyright the irlume contributors.\n\n"
                "#![cfg(test)]\n\n" + ENV_READ
            ),
        })
        self.assertEqual(no_environment_reads(crate), [])
        after = "pub fn a() {}\n\n#[cfg(test)]\nmod tests {}\n\n" + ENV_READ
        self.fixture.write({f"{LAB}/src/a.rs": after})
        self.assertEqual(len(no_environment_reads(crate)), 1)

    def test_any_env_path_in_library_code_is_a_finding(self):
        crate = self.fixture.root / LAB
        reads = (
            "use std::{env::var, fs};\n",
            "pub fn t() -> std::path::PathBuf { std::env::temp_dir() }\n",
            "pub fn h() { let _ = std::env::home_dir(); }\n",
            "pub fn a() { let _ = std :: env :: args(); }\n",
        )
        for text in reads:
            with self.subTest(text):
                self.fixture.write({f"{LAB}/src/a.rs": text})
                self.assertEqual(len(no_environment_reads(crate)), 1, text)

    def test_env_under_another_name_is_a_finding(self):
        # Each form imports env as e. A read through e is found on its line;
        # the form or the read only in a comment or a string is not.
        forms = (
            "use std::env as e;",
            "use ::std::env as e;",
            "use std::{env as e};",
            "use std::{env as e, fs};",
            "use std::{env::{self as e}};",
        )
        crate = self.fixture.root / LAB
        read = 'pub fn f() -> bool { e::var("X").is_ok() }\n'
        for form in forms:
            with self.subTest(form):
                self.fixture.write({f"{LAB}/src/a.rs": f"{form}\n{read}"})
                findings = no_environment_reads(crate)
                at_read = [f for f in findings if f.startswith("src/a.rs:2:")]
                self.assertEqual(len(at_read), 1, findings)
                self.assertIn("alias e", at_read[0])
                for quiet in (
                    f"// {form}\n{read}",
                    f'pub const S: &str = "{form}";\n{read}',
                    f"/* {form} */\n{read}",
                ):
                    self.fixture.write({f"{LAB}/src/a.rs": quiet})
                    self.assertEqual(no_environment_reads(crate), [], quiet)
                for unused in ('// e::var("X")\n', 'pub const S: &str = "e::var";\n'):
                    self.fixture.write({f"{LAB}/src/a.rs": f"{form}\n{unused}"})
                    findings = no_environment_reads(crate)
                    self.assertFalse(
                        [f for f in findings if f.startswith("src/a.rs:2:")], findings,
                    )

    def test_env_alias_in_test_code_is_allowed(self):
        crate = self.fixture.root / LAB
        self.fixture.write({
            f"{LAB}/src/a.rs": (
                "pub fn a() {}\n\n#[cfg(test)]\nmod tests {\n"
                "    use std::{env as e, fs};\n"
                "    #[test]\n    fn reads() {\n"
                '        let _ = e::var("HOME");\n'
                "    }\n}\n"
            ),
        })
        self.assertEqual(no_environment_reads(crate), [])

    def test_lexer_blanks_comments_and_literals_only(self):
        # Each construct holds an env path that must not be found, then the
        # same construct followed by a real read that must be found once.
        constructs = (
            "// std::env::var(\"X\")\n",
            "/* a /* nested std::env::var */ still std::env::var */",
            'r#"std::env::var " quote"#',
            'br"std::env::var"',
            'cr"std::env::var"',
            'cr#"std::env::var " quote"#',
            'c"std::env::var \\" quote"',
            "\"std::env::var \\\" quote\"",
            "fn g<'a>(x: &'a str) -> char { let _ = x; '\"' }",
            "b'\\''",
        )
        crate = self.fixture.root / LAB
        read = 'pub fn f() { let _ = std::env::var("X"); }\n'
        for construct in constructs:
            with self.subTest(construct):
                quiet = f"pub const C: () = ();\n{construct}\n"
                self.fixture.write({f"{LAB}/src/a.rs": quiet})
                self.assertEqual(no_environment_reads(crate), [], construct)
                self.fixture.write({f"{LAB}/src/a.rs": quiet + read})
                self.assertEqual(len(no_environment_reads(crate)), 1, construct)


class LockTests(unittest.TestCase):
    def test_lab_libc_matches_the_root_lockfile(self):
        here = Path(__file__).resolve().parent
        root = here.parents[2]

        def libc(lock):
            text = lock.read_text(encoding="utf-8")
            block = text.split('[[package]]\nname = "libc"\n', 1)[1].split("\n\n", 1)[0]
            fields = dict(line.split(" = ", 1) for line in block.splitlines())
            return fields["version"], fields["checksum"]

        self.assertEqual(libc(here / "Cargo.lock"), libc(root / "Cargo.lock"))


if __name__ == "__main__":
    unittest.main()

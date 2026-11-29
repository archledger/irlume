import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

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

    def test_env_read_in_library_code_is_a_finding(self):
        crate = self.fixture.root / LAB
        self.fixture.write({f"{LAB}/src/a.rs": ENV_READ})
        findings = no_environment_reads(crate)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("src/a.rs:2", findings[0])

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

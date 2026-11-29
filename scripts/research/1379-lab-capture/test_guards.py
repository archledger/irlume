import os
from pathlib import Path
import subprocess
import tempfile
import unittest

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

    def test_untouched_tree_passes(self):
        self.fixture.write({
            f"{LAB}/src/lib.rs": "pub mod a;\n",
            f"{LAB}/src/a.rs": "",
            "docs/superpowers/plans/plan.md": "plan\n",
        })
        self.fixture.commit("inside")
        self.assertEqual(changes_outside_allowlist(self.fixture.root, "base"), [])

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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""The irlume-git recipe keeps the release recipe's build (ADR-0037 section 3).

Checks what scripts/arch-git-pkgbuild.py must keep true of its output: the
nightly names, provides and conflicts, main as the source with no signature
check, a pkgver() from the last release tag, and package functions identical
to the release recipe's apart from those lines.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("arch_git_pkgbuild", ROOT / "scripts" / "arch-git-pkgbuild.py")
GENERATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR)

RELEASE = (ROOT / "packaging" / "arch" / "PKGBUILD").read_text()
NIGHTLY = GENERATOR.generate(RELEASE)


def function(text: str, name: str) -> str:
    """The body of shell function `name` in a PKGBUILD."""
    match = re.search(rf"^{re.escape(name)}\(\) {{\n(.*?)^}}\n", text, re.S | re.M)
    if not match:
        raise AssertionError(f"no function {name}")
    return match.group(1)


class ArchGitRecipe(unittest.TestCase):
    def test_srcinfo_mount_is_private_labelled_read_only_and_offline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(GENERATOR.shutil, "which", side_effect=lambda name:
                              "/tools/podman" if name == "podman" else None), \
                    patch.object(GENERATOR.tempfile, "TemporaryDirectory",
                                 return_value=nullcontext(temporary)), \
                    patch.object(GENERATOR.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout="generated metadata", stderr="")) as run:
                self.assertEqual(GENERATOR.srcinfo("recipe", "hooks"), "generated metadata")
            run.assert_called_once_with(
                ["/tools/podman", "run", "--rm", "--network=none", "-v",
                 f"{temporary}:/recipe:ro,Z", GENERATOR.ARCH_IMAGE, "bash", "-euc",
                 "useradd -m builder && cp -r /recipe /home/builder/recipe"
                 " && chown -R builder /home/builder/recipe"
                 " && su builder -c 'cd /home/builder/recipe && makepkg --printsrcinfo'"],
                check=False, capture_output=True, text=True)
            self.assertEqual(Path(temporary, "PKGBUILD").read_text(), "recipe")
            self.assertEqual(Path(temporary, "irlume.install").read_text(), "hooks")

    def test_names_provides_and_conflicts(self) -> None:
        self.assertIn("pkgbase=irlume-git\n", NIGHTLY)
        self.assertIn("pkgname=(irlume-git irlume-kcm-git)\n", NIGHTLY)
        main = function(NIGHTLY, "package_irlume-git")
        self.assertIn('provides=("irlume=${pkgver}")', main)
        self.assertIn("conflicts=('irlume')", main)
        kcm = function(NIGHTLY, "package_irlume-kcm-git")
        self.assertIn('provides=("irlume-kcm=${pkgver}")', kcm)
        self.assertIn("conflicts=('irlume-kcm')", kcm)
        self.assertIn('"irlume-git=${pkgver}"', kcm)

    def test_main_over_https_without_a_signature_check(self) -> None:
        self.assertIn('"irlume::git+https://github.com/archledger/irlume.git#branch=main"', NIGHTLY)
        self.assertNotIn("?signed", NIGHTLY)
        self.assertNotIn("validpgpkeys", NIGHTLY)
        self.assertIn("'git'", NIGHTLY.split("makedepends=", 1)[1].split("\n", 1)[0])

    def test_pkgver_follows_the_last_release_tag(self) -> None:
        body = function(NIGHTLY, "pkgver")
        self.assertIn("git describe --long --tags --match 'v[0-9]*'", body)
        sed = re.search(r"sed '([^']*)'", body).group(1)
        # The sed program applied to a describe line, as POSIX sed would.
        version = "v0.15.0-139-g3c162b83"
        for command in sed.split(";"):
            _, pattern, replacement, flags = command.split("/")
            pattern = pattern.replace("\\(", "(").replace("\\)", ")")
            replacement = replacement.replace("\\1", r"\1")
            version = re.sub(pattern, replacement, version, count=0 if "g" in flags else 1)
        self.assertEqual(version, "0.15.0.r139.g3c162b83")

    def test_the_build_is_the_release_recipes(self) -> None:
        for name in ("prepare", "build"):
            self.assertEqual(function(NIGHTLY, name), function(RELEASE, name), name)
        added = {
            '    provides=("irlume=${pkgver}")\n',
            "    conflicts=('irlume')\n",
        }
        main = "".join(l for l in function(NIGHTLY, "package_irlume-git").splitlines(True) if l not in added)
        self.assertEqual(main, function(RELEASE, "package_irlume"))
        for marker in ("sha256sums=(", "depends=('onnxruntime'", "backup=("):
            self.assertEqual(
                NIGHTLY.split(marker, 1)[1].split(")", 1)[0],
                RELEASE.split(marker, 1)[1].split(")", 1)[0],
                marker,
            )

    def test_build_passes_path_remapping_in_the_flags_cargo_reads(self) -> None:
        # rustc stores each source file's path for panic locations, in .rodata
        # with or without debug information (#1524). Cargo takes its flags from
        # the first of its sources that is set: CARGO_ENCODED_RUSTFLAGS, then
        # RUSTFLAGS, then the target.*.rustflags entries, then build.rustflags
        # (CARGO_BUILD_RUSTFLAGS in the environment). So build() keeps the
        # flags of the first, second or last kind that are set, reads a value
        # to its end so that a newline loses nothing, adds the two mappings
        # and passes the whole in CARGO_ENCODED_RUSTFLAGS, where the unit
        # separator keeps a flag with a space in it whole. A target-specific
        # variable is not read, as the recipe says. Rustc applies the last
        # matching mapping, so the checkout's must follow the home directory's.
        unit = "\x1f"
        stub = (
            'cargo() {\n'
            '  printf "RUSTFLAGS=%s\\nCARGO_ENCODED_RUSTFLAGS=%s\\n"'
            ' "${RUSTFLAGS-<unset>}" "${CARGO_ENCODED_RUSTFLAGS-<unset>}"\n'
            '  IFS="$unit" read -r -d \'\' -a args < <(printf \'%s\\0\' "${CARGO_ENCODED_RUSTFLAGS-}")\n'
            '  printf "ARG:%s\\n" "${args[@]}"\n'
            '}\n'
            "cmake() { :; }\n"
        )
        native = ["-C", "target-cpu=native"]
        tuned = ["-C", "opt-level=3"]
        for recipe, capable in ((RELEASE, ""), (NIGHTLY, ""), (NIGHTLY, "1")):
            for spaced in ("", "src dir "):
                with self.subTest(nightly=recipe == NIGHTLY, capable=capable, spaces=bool(spaced)), \
                        tempfile.TemporaryDirectory(prefix=spaced) as srcdir:
                    Path(srcdir, "irlume").mkdir()
                    for name, home, variables, rustflags, kept in (
                        ("nothing set", "/home/alice", {}, "<unset>", []),
                        ("makepkg.conf RUSTFLAGS", "/home/alice", {"RUSTFLAGS": " ".join(native)},
                         " ".join(native), native),
                        ("RUSTFLAGS split as cargo splits it", "/home/alice",
                         {"RUSTFLAGS": "  -C   opt-level=3  "}, "  -C   opt-level=3  ", tuned),
                        ("an empty RUSTFLAGS", "/home/alice", {"RUSTFLAGS": ""}, "", []),
                        ("encoded flags", "/home/alice", {"CARGO_ENCODED_RUSTFLAGS": unit.join(tuned)},
                         "<unset>", tuned),
                        ("an empty encoded value wins over RUSTFLAGS", "/home/alice",
                         {"CARGO_ENCODED_RUSTFLAGS": "", "RUSTFLAGS": " ".join(native)}, " ".join(native), []),
                        ("a home directory with a space in it", "/home/al ice", {"RUSTFLAGS": " ".join(native)},
                         " ".join(native), native),
                        ("RUSTFLAGS with a newline between two flags", "/home/alice",
                         {"RUSTFLAGS": "-C opt-level=3\n-C overflow-checks=yes"},
                         "-C opt-level=3\n-C overflow-checks=yes", ["-C", "opt-level=3", "-C", "overflow-checks=yes"]),
                        ("an encoded flag with a newline in it", "/home/alice",
                         {"CARGO_ENCODED_RUSTFLAGS": unit.join(["-C", "link-arg=-Wl,\n-z,now"])},
                         "<unset>", ["-C", "link-arg=-Wl,\n-z,now"]),
                        ("CARGO_BUILD_RUSTFLAGS", "/home/alice", {"CARGO_BUILD_RUSTFLAGS": " ".join(tuned)},
                         "<unset>", tuned),
                        ("RUSTFLAGS wins over CARGO_BUILD_RUSTFLAGS", "/home/alice",
                         {"RUSTFLAGS": " ".join(native), "CARGO_BUILD_RUSTFLAGS": " ".join(tuned)},
                         " ".join(native), native),
                        ("the encoded value wins over CARGO_BUILD_RUSTFLAGS", "/home/alice",
                         {"CARGO_ENCODED_RUSTFLAGS": unit.join(tuned), "CARGO_BUILD_RUSTFLAGS": " ".join(native)},
                         "<unset>", tuned),
                        ("a CARGO_TARGET_*_RUSTFLAGS variable is not read", "/home/alice",
                         {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-C overflow-checks=yes"}, "<unset>", []),
                    ):
                        with self.subTest(case=name):
                            args = kept + [
                                f"--remap-path-prefix={home}=/build",
                                f"--remap-path-prefix={srcdir}/irlume=/build",
                            ]
                            result = subprocess.run(
                                ["bash", "-ec",
                                 'unit=$1; IRLUME_LITERT_CAPABLE=$2; source /dev/stdin; build', "bash", unit, capable],
                                input=stub + f"srcdir={shlex.quote(srcdir)}\n" + recipe,
                                env={"PATH": os.environ.get("PATH", ""), "HOME": home, **variables},
                                capture_output=True, text=True,
                            )
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(
                                result.stdout,
                                f"RUSTFLAGS={rustflags}\nCARGO_ENCODED_RUSTFLAGS={unit.join(args)}\n"
                                + "".join(f"ARG:{arg}\n" for arg in args),
                            )

    def test_build_binds_cargo_target_dir_over_inherited_override(self) -> None:
        # Externally inherited CARGO_TARGET_DIR and CARGO_BUILD_TARGET must not
        # redirect cargo build while package_* collects stale flat target/release/
        # binaries. Both build() and package_* use target/x86_64-unknown-linux-gnu/release.
        for recipe, pkg_fn in ((RELEASE, "package_irlume"), (NIGHTLY, "package_irlume-git")):
            with self.subTest(nightly=recipe == NIGHTLY), tempfile.TemporaryDirectory() as tmp:
                srcdir = Path(tmp) / "src"
                checkout = srcdir / "irlume"
                stale = checkout / "target/release"
                stale.mkdir(parents=True)
                (stale / "irlumed").write_text("stale\n")
                external = Path(tmp) / "external-target"
                stub = (
                    'cargo() {\n'
                    '  printf "TARGET=%s\\n" "${CARGO_TARGET_DIR-<unset>}"\n'
                    '  printf "ARGS=%s\\n" "$*"\n'
                    '  local triple="${CARGO_BUILD_TARGET:-}" prev="" arg\n'
                    '  for arg in "$@"; do\n'
                    '    if [[ "$prev" == "--target" ]]; then triple="$arg"; prev="";\n'
                    '    elif [[ "$arg" == "--target" ]]; then prev="--target"; fi\n'
                    '  done\n'
                    '  local outdir="$CARGO_TARGET_DIR/${triple:+$triple/}release"\n'
                    '  mkdir -p "$outdir"\n'
                    '  printf "fresh\\n" > "$outdir/irlumed"\n'
                    '}\n'
                    "cmake() { :; }\n"
                )
                result = subprocess.run(
                    ["bash", "-ec", 'source /dev/stdin; build', "bash"],
                    input=stub + f"srcdir={shlex.quote(str(srcdir))}\n" + recipe,
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "HOME": tmp,
                        "CARGO_TARGET_DIR": str(external),
                        "CARGO_BUILD_TARGET": "x86_64-unknown-linux-gnu",
                    },
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"TARGET={checkout / 'target'}\n", result.stdout)
                self.assertIn("--target x86_64-unknown-linux-gnu", result.stdout)
                self.assertEqual(
                    (checkout / "target/x86_64-unknown-linux-gnu/release/irlumed").read_text(),
                    "fresh\n",
                )
                self.assertEqual((stale / "irlumed").read_text(), "stale\n")
                self.assertFalse(external.exists())
                # Confirm package_* collects from that same explicit target tree.
                self.assertIn(
                    'install -Dm0755 target/x86_64-unknown-linux-gnu/release/irlumed ',
                    function(recipe, pkg_fn),
                )

                # An incompatible CARGO_BUILD_TARGET must fail before invoking cargo.
                bad = subprocess.run(
                    ["bash", "-ec", 'source /dev/stdin; build', "bash"],
                    input=stub + f"srcdir={shlex.quote(str(srcdir))}\n" + recipe,
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "HOME": tmp,
                        "CARGO_BUILD_TARGET": "aarch64-unknown-linux-gnu",
                    },
                    capture_output=True, text=True,
                )
                self.assertNotEqual(bad.returncode, 0)
                self.assertIn("unsupported CARGO_BUILD_TARGET=aarch64-unknown-linux-gnu", bad.stderr)
                self.assertEqual(bad.stdout, "")

    def test_only_nightly_accepts_litert_opt_in(self) -> None:
        for recipe, capable, expected_options in (
            (RELEASE, "", ""),
            (RELEASE, "1", None),
            (NIGHTLY, "", ""),
            (NIGHTLY, "1", "!strip !debug"),
        ):
            with self.subTest(nightly=recipe == NIGHTLY, capable=capable):
                result = subprocess.run(
                    ["bash", "-ec", 'IRLUME_LITERT_CAPABLE=$1; source /dev/stdin; printf "%s" "${options[*]}"',
                     "bash", capable],
                    input=recipe, capture_output=True, text=True,
                )
                if expected_options is None:
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("irlume-git", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected_options)

    def test_machine_docs_install_from_the_release_tag_and_current_layout(self) -> None:
        for recipe, name, canonical in (
            (RELEASE, "package_irlume", False),
            (RELEASE, "package_irlume", True),
            (NIGHTLY, "package_irlume-git", True),
        ):
            with self.subTest(name=name, canonical=canonical), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "schemas").mkdir()
                (root / "schemas/machine-api-v1.schema.json").write_text("{}\n")
                (root / "docs").mkdir()
                if canonical:
                    (root / "docs/reference").mkdir()
                pages = ("MACHINE-API.md", "INTEGRATION.md")
                for page in pages:
                    (root / "docs" / page).write_text("tag layout\n")
                    if canonical:
                        (root / "docs/reference" / page).write_text("current layout\n")
                body = function(recipe, name)
                offset = body.index("    install -Dm0644 schemas/machine-api-v1.schema.json")
                result = subprocess.run(
                    ["bash", "-euc", "package_tail() {\n" + body[offset:] +
                     "\n}\npkgdir=$PWD/out\npkgname=$1\npackage_tail\n", "bash",
                     name.removeprefix("package_")],
                    cwd=root, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                for page in pages:
                    installed = root / "out/usr/share/doc" / name.removeprefix("package_") / page
                    self.assertEqual(installed.read_text(), "current layout\n" if canonical else "tag layout\n")

    def test_only_the_main_package_carries_the_install_hooks(self) -> None:
        # Set before the package functions, install= gave the KCM package
        # irlume's pre_remove, so removing only the KCM stopped irlumed;
        # backup= and optdepends= name what only irlume ships or uses.
        for text, main, kcm in (
            (RELEASE, "package_irlume", "package_irlume-kcm"),
            (NIGHTLY, "package_irlume-git", "package_irlume-kcm-git"),
        ):
            header = text.split("\nprepare() {", 1)[0]
            for name in ("install=", "backup=", "optdepends="):
                self.assertNotIn("\n" + name, header, name)
                self.assertNotIn(name, function(text, kcm), name)
            self.assertIn("    install=irlume.install\n", function(text, main))

    def test_the_committed_srcinfo_describes_the_split_packages(self) -> None:
        # Its exact content is checked by `arch-git-pkgbuild.py --check`,
        # which runs makepkg; here, what AUR helpers read from it.
        info = (ROOT / "packaging" / "arch-git" / ".SRCINFO").read_text()
        self.assertIn("pkgbase = irlume-git\n", info)
        for line in (
            "pkgname = irlume-git\n",
            "\tconflicts = irlume\n",
            "pkgname = irlume-kcm-git\n",
            "\tconflicts = irlume-kcm\n",
        ):
            self.assertIn(line, info)
        self.assertIn("\tsource = irlume::git+https://github.com/archledger/irlume.git#branch=main\n", info)
        main, kcm = info.split("pkgname = irlume-git\n", 1)[1].split("pkgname = irlume-kcm-git\n", 1)
        self.assertIn("\tinstall = irlume.install\n", main)
        self.assertNotIn("install =", kcm)
        self.assertNotIn("install =", info.split("pkgname = ", 1)[0])

    def test_a_missing_anchor_is_an_error(self) -> None:
        with self.assertRaises(SystemExit):
            GENERATOR.generate(RELEASE.replace("package_irlume() {", "package_irlume () {"))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)

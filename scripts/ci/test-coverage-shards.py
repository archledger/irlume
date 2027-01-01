#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Offline tests for scripts/ci/coverage-shards.py (fixtures + real LLVM check)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("coverage-shards.py")


def load_module():
    spec = importlib.util.spec_from_file_location("coverage_shards", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FAKE_LLVM_PROFDATA = r"""#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == "merge" and "-sparse" in args
list_path = Path(args[args.index("-f") + 1])
out_path = Path(args[args.index("-o") + 1])
inputs = [Path(line.strip()) for line in list_path.read_text().splitlines() if line.strip()]
assert inputs, "empty input list"
parts = []
for p in inputs:
    parts.append(p.read_bytes())
out_path.write_bytes(b"|".join(sorted(parts)))
"""

FAKE_CARGO_TEMPLATE = r"""#!/usr/bin/env python3
import json, os, sys
assert sys.argv[1:] == ["metadata", "--no-deps", "--format-version", "1"]
root = os.environ["FAKE_WORKSPACE_ROOT"]
print(json.dumps({
    "workspace_root": root,
    "workspace_members": ["pkg-a", "pkg-pam"],
    "packages": [
        {
            "id": "pkg-a",
            "name": "irlume-core",
            "targets": [
                {"name": "irlume_core", "kind": ["lib"]},
                {"name": "irlumed", "kind": ["bin"]},
            ],
        },
        {
            "id": "pkg-pam",
            "name": "irlume-pam",
            "targets": [
                {"name": "pam_irlume", "kind": ["cdylib", "lib"]},
                {"name": "pamwrap", "kind": ["test"]},
            ],
        },
    ],
}))
"""


class CoverageShardsFixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="coverage-shards-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "irlume"
        self.repo.mkdir()
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.profdata_bin = self.bin_dir / "llvm-profdata"
        self.profdata_bin.write_text(FAKE_LLVM_PROFDATA, encoding="utf-8")
        self.profdata_bin.chmod(0o755)
        self.cargo_bin = self.bin_dir / "cargo"
        self.cargo_bin.write_text(FAKE_CARGO_TEMPLATE, encoding="utf-8")
        self.cargo_bin.chmod(0o755)
        self.env = dict(
            os.environ,
            LLVM_PROFDATA=str(self.profdata_bin),
            CARGO=str(self.cargo_bin),
            FAKE_WORKSPACE_ROOT=str(self.repo),
        )

    def run_cli(self, *args: str, env_override: dict[str, str] | None = None):
        env = dict(self.env)
        if env_override:
            env.update(env_override)
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def make_exec(self, path: Path, content: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(0o755)

    def test_pkg_hash_regex_has_no_double_replacement(self):
        mod = load_module()
        metadata = {
            "workspace_members": ["p1", "p2"],
            "packages": [
                {"id": "p1", "name": "irlume-core", "targets": [{"name": "irlume_core"}]},
                {"id": "p2", "name": "irlume-pam", "targets": [{"name": "pam_irlume"}]},
            ],
        }
        rx = mod.pkg_hash_regex(metadata)
        self.assertNotIn("(?:-|_)|_", rx.pattern)
        self.assertIsNotNone(rx.match("irlume-core-a1b2c3"))
        self.assertIsNotNone(rx.match("irlume_core-a1b2c3"))
        self.assertIsNotNone(rx.match("libpam_irlume"))
        self.assertIsNone(rx.match("serde-a1b2c3"))

    def test_discover_object_files_handles_cargo_v1_and_v2_build_layouts(self):
        mod = load_module()
        metadata = {
            "workspace_members": ["p1"],
            "packages": [
                {"id": "p1", "name": "irlume-core", "targets": [{"name": "irlume_core"}]},
            ],
        }
        rx = mod.pkg_hash_regex(metadata)
        debug_dir = self.root / "layout-debug"
        # Cargo v1: build/<pkg>/out and build-script-build* must be ignored.
        self.make_exec(debug_dir / "build/irlume-core-1111/build-script-build", b"v1-bs")
        self.make_exec(debug_dir / "build/irlume-core-1111/build-script-build-aaaa", b"v1-bs-h")
        self.make_exec(debug_dir / "build/irlume-core-1111/out/irlume_core", b"v1-out")
        # Cargo v2 build-script run unit (has both fingerprint and run): out must be ignored.
        (debug_dir / "build/unit-bs/fingerprint").mkdir(parents=True)
        (debug_dir / "build/unit-bs/run").mkdir(parents=True)
        self.make_exec(debug_dir / "build/unit-bs/out/irlume_core", b"v2-bs-out")
        # Cargo v2 normal compilation unit (has fingerprint, no run): out must be kept.
        (debug_dir / "build/unit-lib/fingerprint").mkdir(parents=True)
        self.make_exec(debug_dir / "build/unit-lib/out/irlume_core-2222", b"v2-compiled-out")
        self.make_exec(debug_dir / "deps/irlume_core-1111", b"v1-compiled-deps")

        found = [p.as_posix() for p in mod.discover_object_files(debug_dir, rx)]
        self.assertEqual(found, ["build/unit-lib/out/irlume_core-2222", "deps/irlume_core-1111"])

    def test_pack_and_merge_preserve_distinct_unhashed_cdylibs_and_dedup_identical(self):
        # Shard 1 ("workspace"): includes unhashed deps/libpam_irlume.so (H1,
        # never executed by pamwrap), hard-linked top-level binary, and noise.
        s1_target = self.root / "s1-target"
        s1_debug = s1_target / "debug"
        self.make_exec(s1_debug / "deps/irlume_core-aaaa1111", b"ELF-core-ws")
        self.make_exec(s1_debug / "deps/irlumed-bbbb2222", b"ELF-daemon-shared")
        os.link(s1_debug / "deps/irlumed-bbbb2222", s1_debug / "irlumed")
        self.make_exec(s1_debug / "deps/libpam_irlume.so", b"ELF-pam-so-workspace-H1")
        os.link(s1_debug / "deps/libpam_irlume.so", s1_debug / "libpam_irlume.so")
        # Noise that must not be packed.
        self.make_exec(s1_debug / "deps/serde-99999999", b"ELF-third-party")
        self.make_exec(s1_debug / "build/irlume-pam-1111/build-script-build", b"ELF-build")
        (s1_debug / "deps/libirlume_core-aaaa1111.rlib").write_bytes(b"rlib")
        (s1_debug / "deps/irlume_core-aaaa1111.d").write_text("dep", encoding="utf-8")
        (s1_target / "irlume-1-1.profraw").write_bytes(b"prof-ws")

        s1_out = self.root / "shards/shard-workspace"
        res1 = self.run_cli(
            "pack", "--shard", "workspace",
            "--target-dir", str(s1_target),
            "--out-dir", str(s1_out),
            "--repo-root", str(self.repo),
        )
        self.assertEqual(res1.returncode, 0, res1.stderr)
        m1 = json.loads((s1_out / "workspace.manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(
            m1["objects"],
            ["deps/irlume_core-aaaa1111", "deps/irlumed-bbbb2222", "deps/libpam_irlume.so"],
        )

        # Shard 2 ("tpm-pam"): different unhashed deps/libpam_irlume.so (H2,
        # executed by pamwrap), a byte-identical shared irlumed binary, and
        # distinct hashed irlume_core + pamwrap binaries.
        s2_target = self.root / "s2-target"
        s2_debug = s2_target / "debug"
        self.make_exec(s2_debug / "deps/irlume_core-cccc3333", b"ELF-core-swtpm")
        self.make_exec(s2_debug / "deps/irlumed-bbbb2222", b"ELF-daemon-shared")
        self.make_exec(s2_debug / "deps/pamwrap-dddd4444", b"ELF-pamwrap")
        self.make_exec(s2_debug / "deps/libpam_irlume.so", b"ELF-pam-so-tpm-pam-H2")
        (s2_target / "irlume-2-1.profraw").write_bytes(b"prof-tpm-pam")

        s2_out = self.root / "shards/shard-tpm-pam"
        res2 = self.run_cli(
            "pack", "--shard", "tpm-pam",
            "--target-dir", str(s2_target),
            "--out-dir", str(s2_out),
            "--repo-root", str(self.repo),
        )
        self.assertEqual(res2.returncode, 0, res2.stderr)

        # Merge into fresh target dir with a pre-existing stale binary that must be wiped.
        merged_target = self.root / "merged-target"
        self.make_exec(merged_target / "debug/deps/irlume_core-stale0000", b"STALE")
        (merged_target / "stale.profraw").write_bytes(b"STALE")

        res_merge = self.run_cli(
            "merge",
            "--shards-dir", str(self.root / "shards"),
            "--target-dir", str(merged_target),
            "--repo-root", str(self.repo),
            "--require-shards", "workspace,tpm-pam",
        )
        self.assertEqual(res_merge.returncode, 0, res_merge.stderr)
        self.assertFalse((merged_target / "debug/deps/irlume_core-stale0000").exists())
        self.assertFalse((merged_target / "stale.profraw").exists())
        self.assertEqual(
            (merged_target / "irlume.profdata").read_bytes(),
            b"prof-tpm-pam|prof-ws",
        )

        # Both distinct unhashed deps/libpam_irlume.so binaries MUST survive
        # in their own shard-scoped subdirectories without overwriting!
        pam_tpm = merged_target / "debug/shards/tpm-pam/deps/libpam_irlume.so"
        pam_ws = merged_target / "debug/shards/workspace/deps/libpam_irlume.so"
        self.assertTrue(pam_tpm.is_file())
        self.assertTrue(pam_ws.is_file())
        self.assertEqual(pam_tpm.read_bytes(), b"ELF-pam-so-tpm-pam-H2")
        self.assertEqual(pam_ws.read_bytes(), b"ELF-pam-so-workspace-H1")
        self.assertTrue(pam_tpm.stat().st_mode & 0o111)
        self.assertTrue(pam_ws.stat().st_mode & 0o111)

        # Byte-identical irlumed-bbbb2222 is kept only once (in alphabetically first shard).
        kept_files = sorted(
            p.relative_to(merged_target / "debug").as_posix()
            for p in (merged_target / "debug").rglob("*")
            if p.is_file()
        )
        self.assertEqual(
            kept_files,
            [
                "shards/tpm-pam/deps/irlume_core-cccc3333",
                "shards/tpm-pam/deps/irlumed-bbbb2222",
                "shards/tpm-pam/deps/libpam_irlume.so",
                "shards/tpm-pam/deps/pamwrap-dddd4444",
                "shards/workspace/deps/irlume_core-aaaa1111",
                "shards/workspace/deps/libpam_irlume.so",
            ],
        )

    def test_pack_fails_closed_when_empty_unless_allow_empty(self):
        empty_target = self.root / "empty-target"
        empty_target.mkdir()
        out = self.root / "out-empty"
        fail = self.run_cli(
            "pack", "--shard", "workspace",
            "--target-dir", str(empty_target),
            "--out-dir", str(out),
            "--repo-root", str(self.repo),
        )
        self.assertNotEqual(fail.returncode, 0)
        self.assertIn("no *.profraw", fail.stderr)

        ok = self.run_cli(
            "pack", "--shard", "workspace",
            "--target-dir", str(empty_target),
            "--out-dir", str(out),
            "--repo-root", str(self.repo),
            "--allow-empty",
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertFalse(out.exists())

        # Early failure before setup-coverage-tools exports LLVM_PROFDATA must
        # still exit 0 with --allow-empty so the real setup error is not masked.
        ok_no_env = self.run_cli(
            "pack", "--shard", "workspace",
            "--target-dir", str(empty_target),
            "--out-dir", str(out),
            "--repo-root", str(self.repo),
            "--allow-empty",
            env_override={"LLVM_PROFDATA": ""},
        )
        self.assertEqual(ok_no_env.returncode, 0, ok_no_env.stderr)
        self.assertFalse(out.exists())

    def test_write_objects_archive_rejects_leading_dash_and_overwrites_existing(self):
        mod = load_module()
        debug_dir = self.root / "arch-debug"
        self.make_exec(debug_dir / "deps/irlume_core-1111", b"ELF-1")
        out_dir = self.root / "arch-out"
        out_dir.mkdir()
        with self.assertRaises(RuntimeError):
            mod.write_objects_archive(debug_dir, [Path("-evil")], out_dir, "workspace")
        first = mod.write_objects_archive(debug_dir, [Path("deps/irlume_core-1111")], out_dir, "workspace")
        # Calling again over an existing archive must succeed (zstd -f).
        second = mod.write_objects_archive(debug_dir, [Path("deps/irlume_core-1111")], out_dir, "workspace")
        self.assertEqual(first, second)
        self.assertGreater((out_dir / second).stat().st_size, 0)

    def test_merge_fails_closed_on_missing_duplicate_or_tampered_manifest(self):
        shards_dir = self.root / "missing-shards"
        shards_dir.mkdir()
        merged_target = self.root / "merged-fail"
        fail = self.run_cli(
            "merge",
            "--shards-dir", str(shards_dir),
            "--target-dir", str(merged_target),
            "--repo-root", str(self.repo),
            "--require-shards", "workspace,camera,tpm-pam",
        )
        self.assertNotEqual(fail.returncode, 0)
        self.assertIn("missing required coverage shard", fail.stderr)

        # Duplicate shard manifest must fail closed.
        for sub in ("a", "b"):
            d = shards_dir / sub
            d.mkdir()
            (d / "workspace.manifest.json").write_text(
                json.dumps({"shard": "workspace", "profdata": "w.profdata", "objects_archive": "w.tar.gz", "object_count": 1}),
                encoding="utf-8",
            )
        dup = self.run_cli(
            "merge",
            "--shards-dir", str(shards_dir),
            "--target-dir", str(merged_target),
            "--repo-root", str(self.repo),
            "--allow-partial",
        )
        self.assertNotEqual(dup.returncode, 0)
        self.assertIn("duplicate coverage shard", dup.stderr)

        # Non-dict manifest, bad filename (".", "..", ""), symlinked manifest/profdata,
        # and object_count mismatch must all fail closed.
        bad_cases = [
            ("non-dict", lambda d: (d / "w.manifest.json").write_text("[]", encoding="utf-8")),
            ("dot-profdata", lambda d: (d / "w.manifest.json").write_text(
                json.dumps({"shard": "workspace", "profdata": ".", "objects_archive": "w.tar.gz", "object_count": 1}),
                encoding="utf-8",
            )),
            ("dotdot-archive", lambda d: (d / "w.manifest.json").write_text(
                json.dumps({"shard": "workspace", "profdata": "w.profdata", "objects_archive": "..", "object_count": 1}),
                encoding="utf-8",
            )),
            ("empty-profdata", lambda d: (d / "w.manifest.json").write_text(
                json.dumps({"shard": "workspace", "profdata": "", "objects_archive": "w.tar.gz", "object_count": 1}),
                encoding="utf-8",
            )),
            ("bool-object-count", lambda d: (d / "w.manifest.json").write_text(
                json.dumps({"shard": "workspace", "profdata": "w.profdata", "objects_archive": "w.tar.gz", "object_count": True}),
                encoding="utf-8",
            )),
            ("symlink-manifest", lambda d: (d / "w.manifest.json").symlink_to("/etc/passwd")),
        ]
        for label, setup in bad_cases:
            with self.subTest(case=label):
                case_dir = self.root / f"bad-{label}"
                case_dir.mkdir()
                setup(case_dir)
                res = self.run_cli(
                    "merge",
                    "--shards-dir", str(case_dir),
                    "--target-dir", str(self.root / f"out-{label}"),
                    "--repo-root", str(self.repo),
                    "--allow-partial",
                )
                self.assertNotEqual(res.returncode, 0, f"{label} unexpectedly succeeded")

        # Symlinked profdata and mismatched object_count.
        mismatch_dir = self.root / "bad-mismatch"
        mismatch_dir.mkdir()
        (mismatch_dir / "w.profdata").write_bytes(b"p")
        arch = mismatch_dir / "w.tar.gz"
        with tarfile.open(arch, "w:gz") as tf:
            info = tarfile.TarInfo("deps/irlumed-1111")
            info.size = 4
            tf.addfile(info, io.BytesIO(b"ELF1"))
        (mismatch_dir / "w.manifest.json").write_text(
            json.dumps({"shard": "workspace", "profdata": "w.profdata", "objects_archive": "w.tar.gz", "object_count": 2}),
            encoding="utf-8",
        )
        res_mm = self.run_cli(
            "merge",
            "--shards-dir", str(mismatch_dir),
            "--target-dir", str(self.root / "out-mismatch"),
            "--repo-root", str(self.repo),
            "--require-shards", "workspace",
        )
        self.assertNotEqual(res_mm.returncode, 0)
        self.assertIn("manifest declared 2", res_mm.stderr)

        sym_dir = self.root / "bad-sym-prof"
        sym_dir.mkdir()
        outside = self.root / "outside.profdata"
        outside.write_bytes(b"p")
        (sym_dir / "w.profdata").symlink_to(outside)
        shutil.copy2(arch, sym_dir / "w.tar.gz")
        (sym_dir / "w.manifest.json").write_text(
            json.dumps({"shard": "workspace", "profdata": "w.profdata", "objects_archive": "w.tar.gz", "object_count": 1}),
            encoding="utf-8",
        )
        res_sym = self.run_cli(
            "merge",
            "--shards-dir", str(sym_dir),
            "--target-dir", str(self.root / "out-sym-prof"),
            "--repo-root", str(self.repo),
            "--require-shards", "workspace",
        )
        self.assertNotEqual(res_sym.returncode, 0)
        self.assertIn("unsafe shard profdata", res_sym.stderr)

    def test_merge_rejects_traversal_dot_segments_nul_and_symlinks(self):
        mod = load_module()
        for label, setup in (
            ("traversal", lambda tf: _add_file(tf, "../escape", b"x")),
            ("nested-traversal", lambda tf: _add_file(tf, "deps/../escape", b"x")),
            ("absolute", lambda tf: _add_file(tf, "/etc/evil", b"x")),
            ("dot", lambda tf: _add_dir(tf, ".")),
            ("dot-slash", lambda tf: _add_dir(tf, "./")),
            ("leading-dot-segment", lambda tf: _add_file(tf, "./deps/foo", b"x")),
            ("empty-segment", lambda tf: _add_file(tf, "deps//foo", b"x")),
            ("symlink", lambda tf: _add_symlink(tf, "deps/link", "/etc/passwd")),
            ("hardlink", lambda tf: _add_hardlink(tf, "deps/hard", "deps/other")),
            ("duplicate-member", lambda tf: (_add_file(tf, "deps/a", b"1"), _add_file(tf, "deps/a", b"2"))),
        ):
            with self.subTest(label=label):
                archive = self.root / f"{label}.tar.gz"
                with tarfile.open(archive, "w:gz") as tf:
                    setup(tf)
                dest = self.root / f"dest-{label}"
                dest.mkdir()
                with self.assertRaises(RuntimeError):
                    mod.extract_objects_archive(archive, dest)

        # POSIX tar headers NUL-terminate names on write, so test NUL rejection
        # directly on TarInfo as well as PAX-parsed names.
        for bad_name in ("deps/foo\x00bar", ".", "./", "./deps/foo", "", "deps\\foo"):
            with self.subTest(validate_name=bad_name):
                with self.assertRaises(RuntimeError):
                    mod.validate_tar_member(tarfile.TarInfo(bad_name))

        # Pre-existing symlink inside dest_root must also be rejected.
        archive = self.root / "normal.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            _add_file(tf, "deps/bin", b"ELF")
        dest_sym = self.root / "dest-preexisting-symlink"
        dest_sym.mkdir()
        outside_dir = self.root / "outside-dir"
        outside_dir.mkdir()
        (dest_sym / "deps").symlink_to(outside_dir)
        with self.assertRaises(RuntimeError):
            mod.extract_objects_archive(archive, dest_sym)
        self.assertFalse((outside_dir / "bin").exists())


def _add_file(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def _add_dir(tf: tarfile.TarFile, name: str) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    tf.addfile(info)


def _add_symlink(tf: tarfile.TarFile, name: str, linkname: str) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = linkname
    tf.addfile(info)


def _add_hardlink(tf: tarfile.TarFile, name: str, linkname: str) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE
    info.linkname = linkname
    tf.addfile(info)


@unittest.skipUnless(
    shutil.which("rustc") and shutil.which("llvm-profdata") and shutil.which("llvm-cov"),
    "needs rustc, llvm-profdata, and llvm-cov for live LLVM merge check",
)
class RealLlvmMergeTests(unittest.TestCase):
    """Prove sharded pack + merge matches single-runner llvm-cov report identically."""

    def test_real_llvm_sharded_merge_matches_single_runner_with_unhashed_collision(self):
        rustc_ver = subprocess.check_output(["rustc", "-vV"], text=True)
        prof_ver = subprocess.check_output(["llvm-profdata", "--version"], text=True)
        cov_ver = subprocess.check_output(["llvm-cov", "--version"], text=True)
        m_rust = next((l.split("LLVM version: ")[1].split(".")[0] for l in rustc_ver.splitlines() if l.startswith("LLVM version: ")), None)
        m_prof = next((l.split("version ")[1].split(".")[0] for l in prof_ver.splitlines() if "version " in l), None)
        m_cov = next((l.split("version ")[1].split(".")[0] for l in cov_ver.splitlines() if "version " in l), None)
        if not (m_rust and m_rust == m_prof == m_cov):
            self.skipTest(f"system LLVM ({m_prof}/{m_cov}) differs from default rustc LLVM ({m_rust})")

        mod = load_module()
        with tempfile.TemporaryDirectory(prefix="llvm-shard-e2e-") as td:
            root = Path(td)
            repo = root / "samplews"
            repo.mkdir()
            src = root / "sample.rs"
            src.write_text(
                "pub fn f(x: i32) -> i32 {\n"
                "    if x > 0 {\n"
                "        x + 1\n"
                "    } else {\n"
                "        x - 1\n"
                "    }\n"
                "}\n"
                "#[test] fn t1() { assert_eq!(f(1), 2); }\n"
                "#[test] fn t2() { assert_eq!(f(-1), -2); }\n",
                encoding="utf-8",
            )
            fake_cargo = root / "fake-cargo"
            fake_cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                f"print(json.dumps({{'workspace_root': {str(repo)!r}, 'workspace_members': ['p1'], "
                "'packages': [{'id': 'p1', 'name': 'irlume-pam', 'targets': [{'name': 'pam_irlume'}]}]}))\n",
                encoding="utf-8",
            )
            fake_cargo.chmod(0o755)
            llvm_profdata = shutil.which("llvm-profdata")
            assert llvm_profdata is not None

            # Single-runner ground truth (100% line coverage).
            gt_bin = root / "gt_bin"
            subprocess.run(
                ["rustc", "--test", "-C", "instrument-coverage", "-C", "metadata=gt", str(src), "-o", str(gt_bin)],
                check=True,
            )
            subprocess.run(
                [str(gt_bin)],
                env=dict(os.environ, LLVM_PROFILE_FILE=str(root / "gt.profraw")),
                check=True,
                stdout=subprocess.DEVNULL,
            )
            mod.run_llvm_profdata_merge(llvm_profdata, [root / "gt.profraw"], root / "gt.profdata")
            gt_report = subprocess.check_output(
                ["llvm-cov", "report", f"-instr-profile={root / 'gt.profdata'}", "-object", str(gt_bin)],
                text=True,
            )

            # Two shards producing DISTINCT binaries at the EXACT SAME unhashed
            # relative path `deps/libpam_irlume.so` (simulating workspace vs
            # tpm-pam feature unification). Shard `workspace` compiles H1 and
            # runs only t1; shard `tpm-pam` compiles H2 and runs only t2.
            env = dict(os.environ, LLVM_PROFDATA=llvm_profdata, CARGO=str(fake_cargo))
            for shard, meta, test_name in (
                ("workspace", "h1_workspace", "t1"),
                ("tpm-pam", "h2_tpm_pam", "t2"),
            ):
                tdir = root / f"target-{shard}"
                (tdir / "debug/deps").mkdir(parents=True)
                out_bin = tdir / "debug/deps/libpam_irlume.so"
                subprocess.run(
                    [
                        "rustc",
                        "--test",
                        "-C",
                        "instrument-coverage",
                        "-C",
                        f"metadata={meta}",
                        str(src),
                        "-o",
                        str(out_bin),
                    ],
                    check=True,
                )
                subprocess.run(
                    [str(out_bin), test_name, "--exact"],
                    env=dict(os.environ, LLVM_PROFILE_FILE=str(tdir / f"{shard}.profraw")),
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
                res_pack = subprocess.run(
                    [
                        sys.executable, "-B", str(SCRIPT),
                        "pack", "--shard", shard,
                        "--target-dir", str(tdir),
                        "--out-dir", str(root / "shards" / shard),
                        "--repo-root", str(repo),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_pack.returncode, 0, res_pack.stderr)

            merged_target = root / "merged-target"
            res_merge = subprocess.run(
                [
                    sys.executable, "-B", str(SCRIPT),
                    "merge",
                    "--shards-dir", str(root / "shards"),
                    "--target-dir", str(merged_target),
                    "--repo-root", str(repo),
                    "--require-shards", "workspace,tpm-pam",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_merge.returncode, 0, res_merge.stderr)

            # Both unhashed binaries must exist under debug/shards/<shard>/deps/libpam_irlume.so.
            b_ws = merged_target / "debug/shards/workspace/deps/libpam_irlume.so"
            b_tpm = merged_target / "debug/shards/tpm-pam/deps/libpam_irlume.so"
            self.assertTrue(b_ws.is_file())
            self.assertTrue(b_tpm.is_file())
            self.assertNotEqual(mod.sha256_file(b_ws), mod.sha256_file(b_tpm))

            # Discover objects via the exact cargo-llvm-cov WalkDir parity helper.
            rx = mod.pkg_hash_regex({
                "workspace_members": ["p1"],
                "packages": [{"id": "p1", "name": "irlume-pam", "targets": [{"name": "pam_irlume"}]}],
            })
            discovered = [merged_target / "debug" / rel for rel in mod.discover_object_files(merged_target / "debug", rx)]
            self.assertEqual(len(discovered), 2)

            cmd = ["llvm-cov", "report", f"-instr-profile={merged_target / 'samplews.profdata'}"]
            for obj in discovered:
                cmd.extend(["-object", str(obj)])
            sharded_report = subprocess.check_output(cmd, text=True)

            gt_total = [l for l in gt_report.splitlines() if l.startswith("TOTAL")][0]
            sh_total = [l for l in sharded_report.splitlines() if l.startswith("TOTAL")][0]
            # Extract lines total, missed, and line coverage percentage (columns 8..10).
            self.assertIn("100.00%", gt_total)
            self.assertEqual(gt_total.split()[-3:], sh_total.split()[-3:], f"\ngt: {gt_total}\nsh: {sh_total}")


if __name__ == "__main__":
    unittest.main()

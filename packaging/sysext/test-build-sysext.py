#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Unit and integration tests for packaging/sysext/build-sysext.sh."""

import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "packaging/sysext/build-sysext.sh"


def make_staging(base: Path, *, with_opt: bool = False, with_etc: bool = False,
                 with_var: bool = False, with_retry_pam: bool = False) -> Path:
    staging = base / "staging"
    (staging / "usr/bin").mkdir(parents=True)
    (staging / "usr/bin/irlume").write_text("#!/bin/sh\necho irlume\n", encoding="utf-8")
    (staging / "usr/bin/irlume").chmod(0o755)
    (staging / "usr/lib/systemd/system").mkdir(parents=True)
    (staging / "usr/lib/systemd/system/irlumed.service").write_text("[Unit]\n", encoding="utf-8")
    (staging / "usr/share/irlume/onnxruntime/lib").mkdir(parents=True)
    (staging / "usr/share/irlume/onnxruntime/lib/libonnxruntime.so.1.32.0").write_bytes(b"ELF")
    # Legitimate internal relative symlink (must be accepted and preserved).
    (staging / "usr/share/irlume/onnxruntime/lib/libonnxruntime.so").symlink_to(
        "libonnxruntime.so.1.32.0"
    )
    if with_opt:
        (staging / "opt/irlume").mkdir(parents=True)
        (staging / "opt/irlume/README").write_text("opt payload\n", encoding="utf-8")
    if with_etc or with_retry_pam:
        (staging / "etc/pam.d").mkdir(parents=True)
        if with_retry_pam:
            (staging / "etc/pam.d/irlume-retry-reset").write_text(
                "auth required pam_unix.so nodelay\n", encoding="utf-8"
            )
    if with_var:
        (staging / "var/lib/irlume").mkdir(parents=True)
    return staging


def parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        k, v = line.split("=", 1)
        out[k] = v
    return out


class BuildSysextTests(unittest.TestCase):
    def run_builder(self, args: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        run_env = os.environ.copy()
        if env is not None:
            run_env.update(env)
        return subprocess.run(
            ["/bin/sh", str(BUILDER), *args],
            env=run_env,
            capture_output=True,
            text=True,
            check=False,
        )

    def make_stub_mksquashfs(self, fake_bin: Path, expected_meta_name: str) -> Path:
        stub = fake_bin / "mksquashfs"
        stub.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            "if [ -n \"${SOURCE_DATE_EPOCH+x}\" ]; then\n"
            "  printf 'ERROR: SOURCE_DATE_EPOCH leaked into mksquashfs env (%s)\\n' \"$SOURCE_DATE_EPOCH\" >&2\n"
            "  exit 91\n"
            "fi\n"
            "printf '%s\\n' \"$*\" > \"$TOOL_LOG\"\n"
            "src=\"$1\"; img=\"$2\"\n"
            "[ ! -e \"$src/etc\" ] && [ ! -e \"$src/var\" ]\n"
            "[ ! -e \"$src/usr/lib/os-release\" ] && [ ! -e \"$src/usr/lib/initrd-release\" ]\n"
            f"test -f \"$src/usr/lib/extension-release.d/{expected_meta_name}\"\n"
            "printf 'stub-squashfs-image\\n' > \"$img\"\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
        return stub

    def make_stub_mkfs_erofs(self, fake_bin: Path, expected_meta_name: str) -> Path:
        stub = fake_bin / "mkfs.erofs"
        stub.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            "if [ -n \"${SOURCE_DATE_EPOCH+x}\" ]; then\n"
            "  printf 'ERROR: SOURCE_DATE_EPOCH leaked into mkfs.erofs env (%s)\\n' \"$SOURCE_DATE_EPOCH\" >&2\n"
            "  exit 91\n"
            "fi\n"
            "printf '%s\\n' \"$*\" > \"$TOOL_LOG\"\n"
            "eval \"img=\\${$(($# - 1))}; src=\\${$#}\"\n"
            "[ ! -e \"$src/etc\" ] && [ ! -e \"$src/var\" ]\n"
            "[ ! -e \"$src/usr/lib/os-release\" ] && [ ! -e \"$src/usr/lib/initrd-release\" ]\n"
            f"test -f \"$src/usr/lib/extension-release.d/{expected_meta_name}\"\n"
            "printf 'stub-erofs-image\\n' > \"$img\"\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
        return stub

    def test_script_is_executable(self):
        mode = stat.S_IMODE(BUILDER.stat().st_mode)
        self.assertEqual(mode & 0o111, 0o111, f"{BUILDER} must be executable (mode {oct(mode)})")

    def test_dir_only_default_metadata_and_layout(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
            base = Path(tmp)
            staging = make_staging(base, with_opt=True)
            out_dir = base / "out/irlume"
            res = self.run_builder(
                ["--staging-dir", str(staging), "--output", str(out_dir), "--dir-only"],
                env={"SOURCE_DATE_EPOCH": "1700000000"},
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["opt", "usr"])
            meta = out_dir / "usr/lib/extension-release.d/extension-release.irlume"
            self.assertTrue(meta.is_file() and not meta.is_symlink())
            self.assertEqual(stat.S_IMODE(meta.stat().st_mode), 0o644)
            kv = parse_kv(meta.read_text(encoding="utf-8"))
            self.assertEqual(
                kv,
                {
                    "ID": "_any",
                    "ARCHITECTURE": "x86-64",
                    "EXTENSION_RELOAD_MANAGER": "1",
                    "SYSEXT_SCOPE": "system",
                },
            )
            self.assertNotIn("VERSION_ID", kv)
            ort_link = out_dir / "usr/share/irlume/onnxruntime/lib/libonnxruntime.so"
            self.assertTrue(ort_link.is_symlink())
            self.assertEqual(os.readlink(ort_link), "libonnxruntime.so.1.32.0")

    def test_dir_only_custom_os_id_os_version_and_derived_extension_name(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
            base = Path(tmp)
            staging = make_staging(base)
            out_dir = base / "out/irlume-steamos"
            res = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(out_dir),
                "--os-id", "steamos",
                "--os-version-id", "3.6",
                "--version", "0.22.0",
                "--dir-only",
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            meta = out_dir / "usr/lib/extension-release.d/extension-release.irlume-steamos"
            self.assertTrue(meta.is_file())
            self.assertFalse((out_dir / "usr/lib/extension-release.d/extension-release.irlume").exists())
            kv = parse_kv(meta.read_text(encoding="utf-8"))
            self.assertEqual(
                kv,
                {
                    "ID": "steamos",
                    "VERSION_ID": "3.6",
                    "ARCHITECTURE": "x86-64",
                    "EXTENSION_RELOAD_MANAGER": "1",
                    "SYSEXT_SCOPE": "system",
                    "IMAGE_VERSION": "0.22.0",
                },
            )

    def test_image_name_matching_and_raw_suffix_rules(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-names-") as tmp:
            base = Path(tmp)
            staging = make_staging(base)
            fake_bin = base / "fake-bin"
            fake_bin.mkdir()
            tool_log = base / "tool.log"
            env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "SOURCE_DATE_EPOCH": "1700000000",
                "TOOL_LOG": str(tool_log),
            }

            # 1. Default --name from hyphenated filename -> extension-release.irlume-0.22.0
            self.make_stub_mksquashfs(fake_bin, "extension-release.irlume-0.22.0")
            img1 = base / "dist1/irlume-0.22.0.raw"
            res1 = self.run_builder(
                ["--staging-dir", str(staging), "--output", str(img1)],
                env=env,
            )
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertTrue(img1.is_file())

            # 2. Underscore-versioned filename with explicit --name irlume -> extension-release.irlume
            self.make_stub_mksquashfs(fake_bin, "extension-release.irlume")
            img2 = base / "dist2/irlume_0.22.0.raw"
            res2 = self.run_builder(
                ["--staging-dir", str(staging), "--output", str(img2), "--name", "irlume"],
                env=env,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertTrue(img2.is_file())

            # 3. Hyphenated filename with --name irlume MUST be rejected (systemd-sysext mismatch)
            img3 = base / "dist3/irlume-0.22.0.raw"
            res3 = self.run_builder(
                ["--staging-dir", str(staging), "--output", str(img3), "--name", "irlume"],
                env=env,
            )
            self.assertEqual(res3.returncode, 2)
            self.assertIn("does not match --name 'irlume'", res3.stderr)
            self.assertFalse(img3.exists())

            # 4. Missing .raw extension in image mode MUST be rejected with exit 2
            img4 = base / "dist4/irlume.sqfs"
            res4 = self.run_builder(
                ["--staging-dir", str(staging), "--output", str(img4)],
                env=env,
            )
            self.assertEqual(res4.returncode, 2)
            self.assertIn("must end with .raw", res4.stderr)
            self.assertFalse(img4.exists())

            # 5. Custom --checksum-file in a not-yet-created nested directory succeeds
            cs_path = base / "checksums/nested/irlume.sha256"
            img5 = base / "dist5/irlume.raw"
            res5 = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(img5),
                    "--checksum-file", str(cs_path),
                ],
                env=env,
            )
            self.assertEqual(res5.returncode, 0, res5.stderr)
            self.assertTrue(cs_path.is_file())
            self.assertIn("  irlume.raw\n", cs_path.read_text(encoding="utf-8"))

    def test_os_release_and_initrd_release_rejected(self):
        for rel in ("usr/lib/os-release", "usr/lib/initrd-release"):
            for as_symlink in (False, True):
                with self.subTest(rel=rel, as_symlink=as_symlink):
                    with tempfile.TemporaryDirectory(prefix="irlume-sysext-osrel-") as tmp:
                        base = Path(tmp)
                        staging = make_staging(base)
                        target = staging / rel
                        if as_symlink:
                            target.symlink_to("extension-release.d")
                        else:
                            target.write_text("ID=spoofed\n", encoding="utf-8")
                        out_dir = base / "out/irlume"
                        res = self.run_builder([
                            "--staging-dir", str(staging),
                            "--output", str(out_dir),
                            "--dir-only",
                        ])
                        self.assertNotEqual(res.returncode, 0)
                        self.assertIn("must not override host OS identity", res.stderr)
                        self.assertFalse(out_dir.exists())

    def test_os_version_id_and_sysext_level_rules(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
            base = Path(tmp)
            staging = make_staging(base)

            # 1. --os-version-id with --os-id _any rejected
            out1 = base / "out/any-ver"
            res1 = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(out1),
                "--os-id", "_any",
                "--os-version-id", "44",
                "--dir-only",
            ])
            self.assertEqual(res1.returncode, 2)
            self.assertIn("--os-version-id cannot be combined with --os-id _any", res1.stderr)
            self.assertFalse(out1.exists())

            # 2. --sysext-level with --os-id _any rejected
            out2 = base / "out/any-level"
            res2 = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(out2),
                "--os-id", "_any",
                "--sysext-level", "3",
                "--dir-only",
            ])
            self.assertEqual(res2.returncode, 2)
            self.assertIn("--sysext-level cannot be combined with --os-id _any", res2.stderr)
            self.assertFalse(out2.exists())

            # 3. Non-_any --os-id without --os-version-id or --sysext-level rejected
            out3 = base / "out/fedora-bare"
            res3 = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(out3),
                "--os-id", "fedora",
                "--dir-only",
            ])
            self.assertEqual(res3.returncode, 2)
            self.assertIn("requires --os-version-id or --sysext-level", res3.stderr)
            self.assertFalse(out3.exists())

            # 4. --os-id fedora --os-version-id 44 --dir-only --allow-unlabeled-selinux succeeds
            out4 = base / "out/irlume-fedora"
            res4 = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(out4),
                "--os-id", "fedora",
                "--os-version-id", "44",
                "--dir-only",
                "--allow-unlabeled-selinux",
            ])
            self.assertEqual(res4.returncode, 0, res4.stderr)
            kv4 = parse_kv(
                (out4 / "usr/lib/extension-release.d/extension-release.irlume-fedora").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(kv4["ID"], "fedora")
            self.assertEqual(kv4["VERSION_ID"], "44")
            self.assertNotIn("SYSEXT_LEVEL", kv4)

            # 5. --os-id steamos --sysext-level 3 succeeds and emits SYSEXT_LEVEL=3
            out5 = base / "out/irlume-level"
            res5 = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(out5),
                "--os-id", "steamos",
                "--sysext-level", "3",
                "--dir-only",
            ])
            self.assertEqual(res5.returncode, 0, res5.stderr)
            kv5 = parse_kv(
                (out5 / "usr/lib/extension-release.d/extension-release.irlume-level").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(kv5["ID"], "steamos")
            self.assertEqual(kv5["SYSEXT_LEVEL"], "3")
            self.assertNotIn("VERSION_ID", kv5)

    def test_checksum_file_colliding_with_output_rejected(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-collide-") as tmp:
            base = Path(tmp)
            staging = make_staging(base)
            fake_bin = base / "fake-bin"
            fake_bin.mkdir()
            tool_log = base / "tool.log"
            self.make_stub_mksquashfs(fake_bin, "extension-release.irlume")
            env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "SOURCE_DATE_EPOCH": "1700000000",
                "TOOL_LOG": str(tool_log),
            }

            # 1. Exact identical path
            out1 = base / "dist1/irlume.raw"
            res1 = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out1),
                    "--checksum-file", str(out1),
                ],
                env=env,
            )
            self.assertEqual(res1.returncode, 2)
            self.assertIn("resolves to the same path as --output", res1.stderr)
            self.assertFalse(out1.exists())
            self.assertFalse(tool_log.exists())

            # 2. Relative / non-normalized alias (./dist2/../dist2/irlume.raw)
            dist2 = base / "dist2"
            dist2.mkdir()
            out2 = dist2 / "irlume.raw"
            alias2 = f"{base}/./dist2/../dist2/irlume.raw"
            res2 = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out2),
                    "--checksum-file", alias2,
                ],
                env=env,
            )
            self.assertEqual(res2.returncode, 2)
            self.assertIn("resolves to the same path as --output", res2.stderr)
            self.assertFalse(out2.exists())
            self.assertFalse(tool_log.exists())

            # 3. Direct symlinked parent directory
            dist3 = base / "dist3"
            dist3.mkdir()
            link_dist3 = base / "link-dist3"
            link_dist3.symlink_to(dist3)
            out3 = dist3 / "irlume.raw"
            res3 = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out3),
                    "--checksum-file", str(link_dist3 / "irlume.raw"),
                ],
                env=env,
            )
            self.assertNotEqual(res3.returncode, 0)
            self.assertIn("symlink", res3.stderr)
            self.assertFalse(out3.exists())
            self.assertFalse(tool_log.exists())

            # 4. Symlinked ancestor directory resolving physically to same file
            real_parent = base / "real-parent"
            (real_parent / "sub").mkdir(parents=True)
            link_parent = base / "link-parent"
            link_parent.symlink_to(real_parent)
            out4 = real_parent / "sub/irlume.raw"
            res4 = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out4),
                    "--checksum-file", str(link_parent / "sub/irlume.raw"),
                ],
                env=env,
            )
            self.assertEqual(res4.returncode, 2)
            self.assertIn("resolves to the same path as --output", res4.stderr)
            self.assertFalse(out4.exists())
            self.assertFalse(tool_log.exists())

    def test_invalid_os_id_name_and_version_tokens_rejected(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
            base = Path(tmp)
            staging = make_staging(base)
            for bad_args in (
                ["--os-id", "Fedora"],
                ["--os-id", "bad\nid"],
                ["--os-id", "bad;id"],
                ["--name", ".hidden"],
                ["--name", "bad/name"],
                ["--version", "0.22.0;rm"],
                ["--os-id", "fedora", "--os-version-id", "44 bad"],
                ["--os-id", "steamos", "--sysext-level", "3 bad"],
                ["--format", "ext4"],
            ):
                with self.subTest(bad_args=bad_args):
                    out_dir = base / "out/nope"
                    res = self.run_builder([
                        "--staging-dir", str(staging),
                        "--output", str(out_dir),
                        "--dir-only",
                        *bad_args,
                    ])
                    self.assertNotEqual(res.returncode, 0)
                    self.assertFalse(out_dir.exists())

    def test_etc_and_var_refused_by_default_with_companion_notice(self):
        for kwargs in (
            {"with_etc": True, "with_retry_pam": True},
            {"with_var": True},
            {"with_etc": True, "with_var": True, "with_retry_pam": True},
        ):
            with self.subTest(kwargs=kwargs):
                with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
                    base = Path(tmp)
                    staging = make_staging(base, **kwargs)
                    out_dir = base / "out/irlume"
                    res = self.run_builder([
                        "--staging-dir", str(staging),
                        "--output", str(out_dir),
                        "--dir-only",
                    ])
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("/etc/pam.d/irlume-retry-reset", res.stderr)
                    self.assertIn("--strip-host-state", res.stderr)
                    self.assertFalse(out_dir.exists())

    def test_strip_host_state_excludes_etc_and_var_cleanly(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
            base = Path(tmp)
            staging = make_staging(base, with_etc=True, with_var=True, with_retry_pam=True)
            out_dir = base / "out/irlume"
            res = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(out_dir),
                "--strip-host-state",
                "--dir-only",
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["usr"])
            self.assertFalse((out_dir / "etc").exists())
            self.assertFalse((out_dir / "var").exists())
            self.assertIn("/etc/pam.d/irlume-retry-reset", res.stderr)

    def test_unexpected_top_level_entries_refused_even_with_strip_host_state(self):
        for name in ("bin", "root", ".hidden"):
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
                    base = Path(tmp)
                    staging = make_staging(base)
                    (staging / name).mkdir()
                    out_dir = base / "out/irlume"
                    res = self.run_builder([
                        "--staging-dir", str(staging),
                        "--output", str(out_dir),
                        "--strip-host-state",
                        "--dir-only",
                    ])
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("unexpected top-level entries", res.stderr)
                    self.assertFalse(out_dir.exists())

    def test_symlink_and_path_traversal_and_trailing_newline_rejected(self):
        cases = (
            ("relative-escape", "usr/bin/bad", "../../../../etc/passwd", "escaping or out-of-scope symlink"),
            ("absolute-etc", "usr/bin/bad", "/etc/shadow", "escaping or out-of-scope symlink"),
            ("absolute-traversal", "usr/bin/bad", "/usr/../../etc/passwd", "escaping or out-of-scope symlink"),
            ("opt-when-absent", "usr/bin/bad", "/opt/irlume/foo", "escaping or out-of-scope symlink"),
            ("trailing-newline", "usr/bin/bad", "irlume\n", "refusing symlink with newline"),
        )
        for label, rel_link, target, expected_err in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
                    base = Path(tmp)
                    staging = make_staging(base)
                    (staging / rel_link).symlink_to(target)
                    out_dir = base / "out/irlume"
                    res = self.run_builder([
                        "--staging-dir", str(staging),
                        "--output", str(out_dir),
                        "--dir-only",
                    ])
                    self.assertNotEqual(res.returncode, 0, f"{label} should have failed")
                    self.assertIn(expected_err, res.stderr)
                    self.assertFalse(out_dir.exists())

    def test_metadata_path_symlink_and_fifo_and_preexisting_output_rejected(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-test-") as tmp:
            base = Path(tmp)
            staging = make_staging(base / "case1")
            (staging / "usr/lib/extension-release.d").symlink_to("/tmp")
            res = self.run_builder([
                "--staging-dir", str(staging),
                "--output", str(base / "out1"),
                "--dir-only",
            ])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing symlink at metadata path", res.stderr)

            staging2 = make_staging(base / "case2")
            os.mkfifo(staging2 / "usr/bin/pipe")
            res2 = self.run_builder([
                "--staging-dir", str(staging2),
                "--output", str(base / "out2"),
                "--dir-only",
            ])
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("special file", res2.stderr)

            staging3 = make_staging(base / "case3")
            existing = base / "already-there"
            existing.mkdir()
            res3 = self.run_builder([
                "--staging-dir", str(staging3),
                "--output", str(existing),
                "--dir-only",
            ])
            self.assertNotEqual(res3.returncode, 0)
            self.assertIn("already exists", res3.stderr)

    def test_stubbed_squashfs_and_erofs_modes_emit_verified_sha256sums(self):
        for fmt, tool_name in (("squashfs", "mksquashfs"), ("erofs", "mkfs.erofs")):
            with self.subTest(fmt=fmt):
                with tempfile.TemporaryDirectory(prefix=f"irlume-sysext-{fmt}-") as tmp:
                    base = Path(tmp)
                    staging = make_staging(base, with_etc=True, with_retry_pam=True)
                    fake_bin = base / "fake-bin"
                    fake_bin.mkdir()
                    tool_log = base / "tool.log"
                    if fmt == "squashfs":
                        self.make_stub_mksquashfs(fake_bin, "extension-release.irlume")
                    else:
                        self.make_stub_mkfs_erofs(fake_bin, "extension-release.irlume")
                    out_img = base / "dist/irlume.raw"
                    res = self.run_builder(
                        [
                            "--staging-dir", str(staging),
                            "--output", str(out_img),
                            "--format", fmt,
                            "--version", "0.22.0",
                            "--strip-host-state",
                        ],
                        env={
                            "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                            "SOURCE_DATE_EPOCH": "1700000000",
                            "TOOL_LOG": str(tool_log),
                        },
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertIn("do not merge unlabeled images on SELinux-enforcing hosts", res.stderr)
                    self.assertTrue(out_img.is_file())
                    self.assertEqual(stat.S_IMODE(out_img.stat().st_mode), 0o644)
                    sums_path = out_img.parent / "SHA256SUMS"
                    self.assertTrue(sums_path.is_file())
                    expected_digest = hashlib.sha256(out_img.read_bytes()).hexdigest()
                    self.assertEqual(
                        sums_path.read_text(encoding="utf-8"),
                        f"{expected_digest}  irlume.raw\n",
                    )
                    verify = subprocess.run(
                        ["sha256sum", "-c", "SHA256SUMS"],
                        cwd=out_img.parent,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(verify.returncode, 0, verify.stderr)
                    logged = tool_log.read_text(encoding="utf-8")
                    if fmt == "squashfs":
                        self.assertIn("-all-root", logged)
                        self.assertIn("-mkfs-time 1700000000", logged)
                        self.assertIn("-all-time 1700000000", logged)
                    else:
                        self.assertIn("-T 1700000000", logged)
                        self.assertIn("--force-uid=0", logged)
                        self.assertIn("--force-gid=0", logged)
                        self.assertNotIn("--file-contexts=", logged)

    def test_selinux_file_contexts_enforcement_and_erofs_forwarding(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-selinux-") as tmp:
            base = Path(tmp)
            staging = make_staging(base)
            fake_bin = base / "fake-bin"
            fake_bin.mkdir()
            tool_log = base / "tool.log"
            self.make_stub_mksquashfs(fake_bin, "extension-release.irlume")
            self.make_stub_mkfs_erofs(fake_bin, "extension-release.irlume")
            fc = base / "file_contexts"
            fc.write_text("/usr(/.*)? system_u:object_r:usr_t:s0\n", encoding="utf-8")
            env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "SOURCE_DATE_EPOCH": "1700000000",
                "TOOL_LOG": str(tool_log),
            }

            # 1. Known SELinux-enforcing --os-id image build fails closed without --selinux-file-contexts
            for os_id, fmt in (("fedora", "squashfs"), ("fedora", "erofs"), ("fedora-coreos", "erofs"), ("bazzite", "squashfs")):
                with self.subTest(case="fail-closed", os_id=os_id, fmt=fmt):
                    out_img = base / f"blocked-{os_id}-{fmt}/irlume.raw"
                    res = self.run_builder(
                        [
                            "--staging-dir", str(staging),
                            "--output", str(out_img),
                            "--os-id", os_id,
                            "--os-version-id", "44",
                            "--format", fmt,
                        ],
                        env=env,
                    )
                    self.assertEqual(res.returncode, 2)
                    self.assertIn("unlabeled_t", res.stderr)
                    self.assertIn("--selinux-file-contexts", res.stderr)
                    self.assertIn("--allow-unlabeled-selinux", res.stderr)
                    self.assertFalse(out_img.exists())
                    self.assertFalse(out_img.parent.exists())
                    self.assertFalse(tool_log.exists())

            # 2. --os-id fedora --os-version-id 44 --format erofs --selinux-file-contexts succeeds and forwards flag
            out_labeled = base / "labeled/irlume.raw"
            res_ok = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out_labeled),
                    "--os-id", "fedora",
                    "--os-version-id", "44",
                    "--format", "erofs",
                    "--selinux-file-contexts", str(fc),
                ],
                env=env,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertTrue(out_labeled.is_file())
            self.assertTrue((out_labeled.parent / "SHA256SUMS").is_file())
            self.assertNotIn("do not merge unlabeled images", res_ok.stderr)
            logged = tool_log.read_text(encoding="utf-8")
            self.assertIn(f"--file-contexts={fc.resolve()}", logged)

            # 3. --os-id fedora --os-version-id 44 --dir-only fails closed without --allow-unlabeled-selinux,
            #    and succeeds when --allow-unlabeled-selinux is explicitly provided.
            out_dir = base / "dir-only/irlume"
            res_dir_refused = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out_dir),
                    "--os-id", "fedora",
                    "--os-version-id", "44",
                    "--dir-only",
                ],
                env=env,
            )
            self.assertEqual(res_dir_refused.returncode, 2, res_dir_refused.stderr)
            self.assertIn("refusing to build an unlabeled sysext directory", res_dir_refused.stderr)
            self.assertIn("--allow-unlabeled-selinux", res_dir_refused.stderr)
            self.assertFalse(out_dir.exists())

            res_dir_ok = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out_dir),
                    "--os-id", "fedora",
                    "--os-version-id", "44",
                    "--dir-only",
                    "--allow-unlabeled-selinux",
                ],
                env=env,
            )
            self.assertEqual(res_dir_ok.returncode, 0, res_dir_ok.stderr)
            self.assertTrue((out_dir / "usr/lib/extension-release.d/extension-release.irlume").is_file())

            # 4. --selinux-file-contexts rejected with --format squashfs, --dir-only, missing, directory, or FIFO
            fc_dir = base / "fc-dir"
            fc_dir.mkdir()
            fc_fifo = base / "fc-fifo"
            os.mkfifo(fc_fifo)
            bad_fc_cases = (
                ("squashfs", ["--format", "squashfs", "--selinux-file-contexts", str(fc)], "mksquashfs -no-xattrs"),
                ("dir-only", ["--dir-only", "--format", "erofs", "--selinux-file-contexts", str(fc)], "cannot be combined with --dir-only"),
                ("missing", ["--format", "erofs", "--selinux-file-contexts", str(base / "no-such-fc")], "must be an existing readable regular file"),
                ("directory", ["--format", "erofs", "--selinux-file-contexts", str(fc_dir)], "must be an existing readable regular file"),
                ("fifo", ["--format", "erofs", "--selinux-file-contexts", str(fc_fifo)], "must be an existing readable regular file"),
                ("empty", ["--format", "erofs", "--selinux-file-contexts", ""], "must be an existing readable regular file"),
            )
            for label, extra_args, needle in bad_fc_cases:
                with self.subTest(case="bad-fc", label=label):
                    out_bad = base / f"bad-{label}/irlume.raw"
                    if label == "dir-only":
                        out_bad = base / f"bad-{label}/irlume"
                    res_bad = self.run_builder(
                        ["--staging-dir", str(staging), "--output", str(out_bad), *extra_args],
                        env=env,
                    )
                    self.assertEqual(res_bad.returncode, 2, res_bad.stderr)
                    self.assertIn(needle, res_bad.stderr)
                    self.assertFalse(out_bad.exists())

            # 5. Explicit --allow-unlabeled-selinux permits unlabeled build on --os-id fedora
            tool_log.unlink()
            out_opt_in = base / "opt-in/irlume.raw"
            res_opt = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out_opt_in),
                    "--os-id", "fedora",
                    "--os-version-id", "44",
                    "--allow-unlabeled-selinux",
                ],
                env=env,
            )
            self.assertEqual(res_opt.returncode, 0, res_opt.stderr)
            self.assertTrue(out_opt_in.is_file())

            # 6. --os-id _any without --selinux-file-contexts warns; with --format erofs --selinux-file-contexts does not warn
            out_any_unlabeled = base / "any-unlabeled/irlume.raw"
            res_any_warn = self.run_builder(
                ["--staging-dir", str(staging), "--output", str(out_any_unlabeled)],
                env=env,
            )
            self.assertEqual(res_any_warn.returncode, 0, res_any_warn.stderr)
            self.assertIn("do not merge unlabeled images on SELinux-enforcing hosts", res_any_warn.stderr)

            out_any_labeled = base / "any-labeled/irlume.raw"
            res_any_ok = self.run_builder(
                [
                    "--staging-dir", str(staging),
                    "--output", str(out_any_labeled),
                    "--format", "erofs",
                    "--selinux-file-contexts", str(fc),
                ],
                env=env,
            )
            self.assertEqual(res_any_ok.returncode, 0, res_any_ok.stderr)
            self.assertNotIn("do not merge unlabeled images", res_any_ok.stderr)
            self.assertIn(f"--file-contexts={fc.resolve()}", tool_log.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("mksquashfs"), "mksquashfs not installed on host")
    def test_real_mksquashfs_reproducible_build_and_checksums(self):
        with tempfile.TemporaryDirectory(prefix="irlume-sysext-real-") as tmp:
            base = Path(tmp)
            staging = make_staging(base, with_opt=True)
            img1 = base / "run1/irlume.raw"
            img2 = base / "run2/irlume.raw"
            for img in (img1, img2):
                res = self.run_builder(
                    [
                        "--staging-dir", str(staging),
                        "--output", str(img),
                        "--format", "squashfs",
                        "--version", "0.22.0",
                    ],
                    env={"SOURCE_DATE_EPOCH": "1700000000"},
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertTrue((img.parent / "SHA256SUMS").is_file())
            self.assertEqual(img1.read_bytes(), img2.read_bytes())
            if shutil.which("unsquashfs"):
                listing = subprocess.run(
                    ["unsquashfs", "-ll", str(img1)],
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
                self.assertIn("usr/lib/extension-release.d/extension-release.irlume", listing)
                self.assertNotIn("squashfs-root/etc", listing)
                self.assertNotIn("squashfs-root/var", listing)


if __name__ == "__main__":
    unittest.main()

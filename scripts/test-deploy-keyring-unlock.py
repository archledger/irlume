#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Isolated bubblewrap regressions for scripts/deploy-keyring-unlock.sh."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/deploy-keyring-unlock.sh"
VENDOR_PLASMALOGIN = """\
#%PAM-1.0
auth       substack    password-auth
account    include     password-auth
password   include     password-auth
session    include     password-auth
"""
CUSTOM_ADMIN_PLASMALOGIN = """\
#%PAM-1.0
# custom admin hardening
auth       optional    pam_custom_audit.so
auth       substack    password-auth
account    include     password-auth
password   include     password-auth
session    include     password-auth
"""
CUSTOM_NO_ANCHOR_PLASMALOGIN = """\
#%PAM-1.0
# completely bespoke admin stack without password-auth
auth       required    pam_unix.so
session    required    pam_unix.so
"""
LOCK_PAM = """\
#%PAM-1.0
auth       substack    fingerprint-auth
"""


def _mirror_top_path(cmd: list[str], path: str) -> None:
    if os.path.islink(path):
        cmd.extend(["--symlink", os.readlink(path), path])
    elif os.path.isdir(path):
        cmd.extend(["--ro-bind", path, path])


def _mount_lib_dir(
    cmd: list[str],
    host_dir: str,
    guest_dir: str,
    overrides: dict[str, tuple[str, Path]],
) -> None:
    """Mount a host library directory read-only while overlaying child targets safely."""
    host_path = Path(host_dir)
    if not host_path.exists():
        cmd.extend(["--dir", guest_dir])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])
        return

    if all((host_path / name).exists() for name in overrides):
        cmd.extend(["--ro-bind", host_dir, guest_dir])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])
        return

    entries = sorted(os.scandir(host_dir), key=lambda e: e.name)
    if len(entries) <= 256:
        cmd.extend(["--dir", guest_dir])
        for entry in entries:
            if entry.name in overrides:
                continue
            target = f"{guest_dir}/{entry.name}"
            if entry.is_symlink():
                cmd.extend(["--symlink", os.readlink(entry.path), target])
            else:
                cmd.extend(["--ro-bind", entry.path, target])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])
    else:
        cmd.extend(["--overlay-src", host_dir, "--tmp-overlay", guest_dir])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])


def _build_bwrap_sandbox(root: Path, fs: Path, *, uid: int = 0) -> list[str]:
    """Assemble a clean tmpfs-root bwrap filesystem without host mountpoint assumptions."""
    cmd = [
        "bwrap",
        "--die-with-parent",
        "--unshare-user",
        "--uid", str(uid),
        "--gid", str(uid),
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--dir", "/usr",
        "--ro-bind", "/usr/bin", "/usr/bin",
    ]
    _mirror_top_path(cmd, "/usr/sbin")
    _mirror_top_path(cmd, "/bin")
    _mirror_top_path(cmd, "/sbin")
    _mirror_top_path(cmd, "/lib")
    _mirror_top_path(cmd, "/lib64")

    lib_overrides: dict[str, tuple[str, Path]] = {
        "pam.d": ("--ro-bind", fs / "usr/lib/pam.d"),
    }
    lib64_overrides: dict[str, tuple[str, Path]] = {
        "security": ("--bind", fs / "usr/lib64/security"),
    }
    if os.path.islink("/usr/lib64") and os.path.realpath("/usr/lib64") == os.path.realpath("/usr/lib"):
        lib_overrides.update(lib64_overrides)
        _mount_lib_dir(cmd, "/usr/lib", "/usr/lib", lib_overrides)
        cmd.extend(["--symlink", os.readlink("/usr/lib64"), "/usr/lib64"])
    else:
        _mount_lib_dir(cmd, "/usr/lib", "/usr/lib", lib_overrides)
        _mount_lib_dir(cmd, "/usr/lib64", "/usr/lib64", lib64_overrides)

    py_real = Path(sys.executable).resolve()
    if len(py_real.parts) >= 2 and py_real.parts[1] not in ("usr", "bin", "sbin", "lib", "lib64", "tmp"):
        top = f"/{py_real.parts[1]}"
        cmd.extend(["--ro-bind", top, top])

    cmd.extend([
        "--bind", str(fs / "usr/local"), "/usr/local",
        "--bind", str(fs / "usr/libexec"), "/usr/libexec",
        "--dir", "/etc",
        "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--ro-bind-try", "/etc/passwd", "/etc/passwd",
        "--ro-bind-try", "/etc/group", "/etc/group",
        "--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
        "--bind", str(fs / "etc/pam.d"), "/etc/pam.d",
        "--bind", str(root), str(root),
    ])
    return cmd


class DeployKeyringUnlockTests(unittest.TestCase):
    def _setup_env(self):
        temp = tempfile.TemporaryDirectory(prefix="irlume-deploy-keyring-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        repo = root / "repo"
        (repo / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, repo / "scripts/deploy-keyring-unlock.sh")
        (repo / "target/release").mkdir(parents=True)
        for binary in (
            "irlumed",
            "irlume",
            "libpam_irlume.so",
            "irlume-kwallet-init",
            "irlume-gkr-unlock",
        ):
            p = repo / "target/release" / binary
            p.write_bytes(f"synthetic {binary}\n".encode())
            p.chmod(0o755)
        (repo / "packaging/selinux").mkdir(parents=True)
        (repo / "packaging/selinux/irlume.pp").write_bytes(b"synthetic pp\n")

        fs = root / "fs"
        for rel in (
            "etc/pam.d",
            "usr/lib/pam.d",
            "usr/local/bin",
            "usr/lib64/security",
            "usr/libexec/irlume",
            "shims",
        ):
            (fs / rel).mkdir(parents=True, exist_ok=True)
        (fs / "usr/lib/pam.d/plasmalogin").write_text(VENDOR_PLASMALOGIN)
        (fs / "etc/pam.d/kde-fingerprint").write_text(LOCK_PAM)

        for name, body in {
            "semodule": "if [ \"$1\" = -l ]; then echo irlume; fi\nexit 0\n",
            "systemctl": "exit 0\n",
            "sleep": "exit 0\n",
        }.items():
            shim = fs / "shims" / name
            shim.write_text("#!/bin/sh\n" + body)
            shim.chmod(0o755)
        return root, repo, fs

    def _run(self, root: Path, repo: Path, fs: Path, *args: str, uid: int = 0):
        cmd = _build_bwrap_sandbox(root, fs, uid=uid) + [
            "bash", str(repo / "scripts/deploy-keyring-unlock.sh"), *args,
        ]
        env = {
            "PATH": f"{fs / 'shims'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "LC_ALL": "C",
        }
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)

    def test_apply_and_revert_preserves_custom_admin_greeter_config(self):
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)

        # Apply backs up original and wires while keeping custom admin lines.
        res = self._run(root, repo, fs)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(backup.is_file())
        self.assertEqual(backup.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        wired = greeter.read_text()
        self.assertIn("pam_irlume.so unseal defer_wallet", wired)
        self.assertIn("pam_custom_audit.so", wired)
        self.assertIn("# custom admin hardening", wired)

        # Re-apply is idempotent and never overwrites the saved backup.
        res2 = self._run(root, repo, fs)
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertEqual(backup.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(greeter.read_text(), wired)

        # Revert restores original custom greeter config byte-for-byte instead of deleting it.
        rev = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev.returncode, 0, rev.stdout + rev.stderr)
        self.assertTrue(greeter.is_file())
        self.assertEqual(greeter.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertFalse(backup.exists())
        self.assertEqual((fs / "etc/pam.d/kde-fingerprint").read_text(), LOCK_PAM)

    def test_custom_greeter_without_anchors_fails_without_clobbering(self):
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_NO_ANCHOR_PLASMALOGIN)

        res = self._run(root, repo, fs)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(greeter.read_text(), CUSTOM_NO_ANCHOR_PLASMALOGIN)
        self.assertFalse(backup.exists())

    def test_vendor_greeter_override_is_removed_on_revert(self):
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        self.assertFalse(greeter.exists())

        res = self._run(root, repo, fs)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(greeter.is_file())
        self.assertFalse(backup.exists())
        self.assertIn("pam_irlume.so unseal defer_wallet", greeter.read_text())

        rev = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev.returncode, 0, rev.stdout + rev.stderr)
        self.assertFalse(greeter.exists())
        self.assertFalse(backup.exists())

    def test_revert_never_deletes_unmanaged_custom_greeter(self):
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)

        rev = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev.returncode, 0, rev.stdout + rev.stderr)
        self.assertEqual(greeter.read_text(), CUSTOM_ADMIN_PLASMALOGIN)

    def test_revert_requires_root(self):
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        greeter.write_text("# irlume: face-unlock wiring\n" + VENDOR_PLASMALOGIN)

        rev = self._run(root, repo, fs, "--revert", uid=1000)
        self.assertNotEqual(rev.returncode, 0)
        self.assertIn("must run as root", rev.stderr)
        self.assertTrue(greeter.is_file())

    def test_refuses_symlinks_on_all_pam_and_backup_paths_for_apply_and_revert(self):
        targets = (
            ("greeter", "etc/pam.d/plasmalogin"),
            ("greeter_backup", "etc/pam.d/plasmalogin.pre-irlume"),
            ("lock", "etc/pam.d/kde-fingerprint"),
            ("lock_backup", "etc/pam.d/kde-fingerprint.pre-irlume"),
        )
        for mode_label, cli_args in (("apply", ()), ("revert", ("--revert",))):
            for label, rel in targets:
                with self.subTest(mode=mode_label, path=label):
                    root, repo, fs = self._setup_env()
                    decoy = root / "decoy.txt"
                    decoy.write_text("decoy\n")
                    p = fs / rel
                    if p.exists() or p.is_symlink():
                        p.unlink()
                    p.symlink_to(decoy)

                    res = self._run(root, repo, fs, *cli_args)
                    self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertIn("refusing symlink", res.stderr)
                    self.assertEqual(decoy.read_text(), "decoy\n")

    def test_refuses_non_regular_backup_directory_on_apply_and_revert(self):
        for mode_label, cli_args in (("apply", ()), ("revert", ("--revert",))):
            for rel in ("etc/pam.d/plasmalogin.pre-irlume", "etc/pam.d/kde-fingerprint.pre-irlume"):
                with self.subTest(mode=mode_label, path=rel):
                    root, repo, fs = self._setup_env()
                    (fs / "etc/pam.d/plasmalogin").write_text(CUSTOM_ADMIN_PLASMALOGIN)
                    (fs / rel).mkdir()

                    res = self._run(root, repo, fs, *cli_args)
                    self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertIn("refusing non-regular file", res.stderr)


if __name__ == "__main__":
    unittest.main()

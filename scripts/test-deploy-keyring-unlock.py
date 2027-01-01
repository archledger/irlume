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

from bwrap_mount_helpers import _mirror_top_path, _mount_lib_dir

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


def _build_bwrap_sandbox(
    root: Path,
    fs: Path,
    *,
    uid: int = 0,
    pam_security_symlink: str | None = None,
    lib64_symlink_override: str | None = None,
) -> list[str]:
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
    if (
        (pam_security_symlink is not None or lib64_symlink_override is not None)
        and os.path.exists("/lib64")
        and os.path.realpath("/lib64") == os.path.realpath("/usr/lib64")
    ):
        # On Ubuntu/Debian, /lib64 -> usr/lib64 holds ld-linux-x86-64.so.2.
        # Bind host's real /lib64 directory directly at /lib64 so the ELF
        # dynamic linker stays reachable while /usr/lib64 carries the test override.
        cmd.extend(["--ro-bind", os.path.realpath("/lib64"), "/lib64"])
    else:
        _mirror_top_path(cmd, "/lib64")

    lib_overrides: dict[str, tuple[str, Path]] = {
        "pam.d": ("--ro-bind", fs / "usr/lib/pam.d"),
    }
    lib64_overrides: dict[str, tuple[str, Path]] = {
        "security": ("--bind", fs / "usr/lib64/security"),
    }
    if pam_security_symlink is not None:
        # Mount a clean real /usr/lib64 whose leaf `security` entry is a symlink.
        _mount_lib_dir(cmd, "/usr/lib", "/usr/lib", lib_overrides)
        cmd.extend([
            "--dir", "/usr/lib64",
            "--symlink", pam_security_symlink, "/usr/lib64/security",
        ])
    elif lib64_symlink_override is not None:
        _mount_lib_dir(cmd, "/usr/lib", "/usr/lib", lib_overrides)
        cmd.extend(["--symlink", lib64_symlink_override, "/usr/lib64"])
    elif os.path.islink("/usr/lib64") and os.path.realpath("/usr/lib64") == os.path.realpath("/usr/lib"):
        lib_overrides.update(lib64_overrides)
        _mount_lib_dir(cmd, "/usr/lib", "/usr/lib", lib_overrides, need_root_dir=True)
        cmd.extend(["--symlink", os.readlink("/usr/lib64"), "/usr/lib64"])
    else:
        _mount_lib_dir(cmd, "/usr/lib", "/usr/lib", lib_overrides)
        _mount_lib_dir(cmd, "/usr/lib64", "/usr/lib64", lib64_overrides, need_root_dir=True)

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
        "--dir", "/var",
        "--bind", str(fs / "var/lib"), "/var/lib",
        "--bind", str(root), str(root),
    ])
    return cmd


class DeployKeyringUnlockTests(unittest.TestCase):
    def _populate_release_dir(self, release_dir: Path, *, tag: str = "synthetic") -> None:
        release_dir.mkdir(parents=True, exist_ok=True)
        for binary in (
            "irlumed",
            "irlume",
            "libpam_irlume.so",
            "irlume-kwallet-init",
            "irlume-gkr-unlock",
        ):
            p = release_dir / binary
            p.write_bytes(f"{tag} {binary}\n".encode())
            p.chmod(0o755)

    def _setup_env(self):
        temp = tempfile.TemporaryDirectory(prefix="irlume-deploy-keyring-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        repo = root / "repo"
        (repo / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, repo / "scripts/deploy-keyring-unlock.sh")
        self._populate_release_dir(repo / "target/release", tag="synthetic")
        (repo / "packaging/selinux").mkdir(parents=True)
        (repo / "packaging/selinux/irlume.pp").write_bytes(b"synthetic pp\n")

        fs = root / "fs"
        for rel in (
            "etc/pam.d",
            "usr/lib/pam.d",
            "usr/local/bin",
            "usr/lib64/security",
            "usr/libexec/irlume",
            "var/lib",
            "shims",
        ):
            (fs / rel).mkdir(parents=True, exist_ok=True)
        for d in (
            fs / "etc",
            fs / "etc/pam.d",
            fs / "usr",
            fs / "usr/local",
            fs / "usr/local/bin",
            fs / "usr/lib64",
            fs / "usr/lib64/security",
            fs / "usr/libexec",
            fs / "usr/libexec/irlume",
            fs / "var",
            fs / "var/lib",
        ):
            d.chmod(0o755)
        (fs / "usr/lib/pam.d/plasmalogin").write_text(VENDOR_PLASMALOGIN)
        (fs / "usr/lib/pam.d/plasmalogin").chmod(0o644)
        (fs / "etc/pam.d/kde-fingerprint").write_text(LOCK_PAM)
        (fs / "etc/pam.d/kde-fingerprint").chmod(0o644)
        repo.chmod(0o755)
        root.chmod(0o755)

        for name, body in {
            "semodule": "if [ \"$1\" = -l ]; then echo irlume; fi\nexit 0\n",
            "systemctl": "exit 0\n",
            "sleep": "exit 0\n",
        }.items():
            shim = fs / "shims" / name
            shim.write_text("#!/bin/sh\n" + body)
            shim.chmod(0o755)
        return root, repo, fs

    def _run(
        self,
        root: Path,
        repo: Path,
        fs: Path,
        *args: str,
        uid: int = 0,
        path_override: str | None = None,
        extra_env: dict[str, str] | None = None,
        pam_security_symlink: str | None = None,
        lib64_symlink_override: str | None = None,
    ):
        inner_path = (
            path_override
            if path_override is not None
            else f"{fs / 'shims'}:{os.environ.get('PATH', '/usr/bin:/bin')}"
        )
        cmd = _build_bwrap_sandbox(
            root,
            fs,
            uid=uid,
            pam_security_symlink=pam_security_symlink,
            lib64_symlink_override=lib64_symlink_override,
        ) + [
            "--setenv", "PATH", inner_path,
            "--setenv", "LC_ALL", "C",
        ]
        if extra_env:
            for k, v in extra_env.items():
                cmd.extend(["--setenv", k, v])
        cmd.extend(["bash", str(repo / "scripts/deploy-keyring-unlock.sh"), *args])
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15)

    def _plant_sentinel_binaries(self, fs: Path) -> dict[Path, bytes]:
        sentinels = {
            fs / "usr/local/bin/irlumed": b"original-irlumed\n",
            fs / "usr/local/bin/irlume": b"original-irlume\n",
            fs / "usr/lib64/security/pam_irlume.so": b"original-pam\n",
            fs / "usr/libexec/irlume/irlume-kwallet-init": b"original-kwallet\n",
            fs / "usr/libexec/irlume/irlume-gkr-unlock": b"original-gkr\n",
        }
        for path, content in sentinels.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        return sentinels

    def _make_minimal_path(self, root: Path, fs: Path, *, exclude: set[str]) -> str:
        minimal = root / "minimal-bin"
        minimal.mkdir(exist_ok=True)
        for name in (
            "awk", "basename", "bash", "cat", "chmod", "chown", "cmp", "cp", "dirname",
            "grep", "id", "install", "ls", "mktemp", "mv", "readlink", "realpath", "rm",
            "sed", "sh", "sha256sum", "sleep", "stat", "sync", "tail",
        ):
            if name in exclude:
                continue
            target = shutil.which(name)
            if target:
                link = minimal / name
                if not link.exists():
                    link.symlink_to(target)
        for shim in (fs / "shims").iterdir():
            if shim.name in exclude:
                continue
            dest = minimal / shim.name
            if dest.exists() or dest.is_symlink():
                dest.unlink()
            dest.symlink_to(shim)
        return str(minimal)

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
        self.assertIn("pam_irlume.so unseal ondemand defer_wallet", wired)
        self.assertIn("auth        optional      pam_permit.so   # irlume-landing", wired)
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
        sentinels = self._plant_sentinel_binaries(fs)
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_NO_ANCHOR_PLASMALOGIN)

        res = self._run(root, repo, fs)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(greeter.read_text(), CUSTOM_NO_ANCHOR_PLASMALOGIN)
        self.assertFalse(backup.exists())
        for path, content in sentinels.items():
            self.assertEqual(path.read_bytes(), content, f"binary mutated on anchor failure: {path}")

    def test_preflight_refuses_missing_semodule_or_make_before_mutating_binaries(self):
        # Missing semodule must abort before installing any privileged binaries.
        root, repo, fs = self._setup_env()
        sentinels = self._plant_sentinel_binaries(fs)
        no_semodule_path = self._make_minimal_path(root, fs, exclude={"semodule"})
        res = self._run(root, repo, fs, path_override=no_semodule_path)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("semodule not found", res.stderr)
        for path, content in sentinels.items():
            self.assertEqual(path.read_bytes(), content, f"binary mutated without semodule: {path}")

        # Missing make when SELinux module is unloaded and .pp is absent must abort first.
        root2, repo2, fs2 = self._setup_env()
        sentinels2 = self._plant_sentinel_binaries(fs2)
        (repo2 / "packaging/selinux/irlume.pp").unlink()
        (fs2 / "shims/semodule").write_text("#!/bin/sh\nexit 0\n")
        (fs2 / "shims/semodule").chmod(0o755)
        no_make_path = self._make_minimal_path(root2, fs2, exclude={"make"})
        res2 = self._run(root2, repo2, fs2, path_override=no_make_path)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("make not found", res2.stderr)
        for path, content in sentinels2.items():
            self.assertEqual(path.read_bytes(), content, f"binary mutated without make: {path}")

    def test_refuses_conflicting_stale_backups_before_installation(self):
        # Case 1: stale greeter backup while admin replaced live plasmalogin.
        root, repo, fs = self._setup_env()
        sentinels = self._plant_sentinel_binaries(fs)
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        backup.write_text(VENDOR_PLASMALOGIN)

        res = self._run(root, repo, fs)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("conflicting pre-existing backup", res.stderr)
        self.assertEqual(greeter.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(backup.read_text(), VENDOR_PLASMALOGIN)
        for path, content in sentinels.items():
            self.assertEqual(path.read_bytes(), content)

        # Case 2: stale lock backup while admin edited live kde-fingerprint.
        root2, repo2, fs2 = self._setup_env()
        sentinels2 = self._plant_sentinel_binaries(fs2)
        lock = fs2 / "etc/pam.d/kde-fingerprint"
        lock_backup = fs2 / "etc/pam.d/kde-fingerprint.pre-irlume"
        edited_lock = LOCK_PAM + "# admin custom lock rule\n"
        lock.write_text(edited_lock)
        lock_backup.write_text(LOCK_PAM)

        res2 = self._run(root2, repo2, fs2)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("conflicting pre-existing backup", res2.stderr)
        self.assertEqual(lock.read_text(), edited_lock)
        self.assertEqual(lock_backup.read_text(), LOCK_PAM)
        self.assertFalse((fs2 / "etc/pam.d/plasmalogin").exists())
        for path, content in sentinels2.items():
            self.assertEqual(path.read_bytes(), content)

    def test_revert_refuses_missing_backup_or_vendor_without_deleting_greeter(self):
        # Backup-marked greeter with missing .pre-irlume backup must NEVER delete live PAM file.
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        res = self._run(root, repo, fs)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        wired = greeter.read_text()
        backup.unlink()

        rev = self._run(root, repo, fs, "--revert")
        self.assertNotEqual(rev.returncode, 0)
        self.assertIn("is missing; refusing to delete", rev.stderr)
        self.assertTrue(greeter.is_file())
        self.assertEqual(greeter.read_text(), wired)

        # Vendor-marked greeter with missing vendor file must NEVER delete live PAM file.
        root2, repo2, fs2 = self._setup_env()
        res2 = self._run(root2, repo2, fs2)
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        greeter2 = fs2 / "etc/pam.d/plasmalogin"
        wired2 = greeter2.read_text()
        (fs2 / "usr/lib/pam.d/plasmalogin").unlink()

        rev2 = self._run(root2, repo2, fs2, "--revert")
        self.assertNotEqual(rev2.returncode, 0)
        self.assertIn("is missing; refusing to delete", rev2.stderr)
        self.assertTrue(greeter2.is_file())
        self.assertEqual(greeter2.read_text(), wired2)

        # Loose unrecognized marker must NEVER delete live PAM file.
        root3, repo3, fs3 = self._setup_env()
        greeter3 = fs3 / "etc/pam.d/plasmalogin"
        loose = "# irlume: face-unlock wiring\n" + CUSTOM_ADMIN_PLASMALOGIN
        greeter3.write_text(loose)
        rev3 = self._run(root3, repo3, fs3, "--revert")
        self.assertNotEqual(rev3.returncode, 0)
        self.assertIn("unrecognized irlume marker", rev3.stderr)
        self.assertEqual(greeter3.read_text(), loose)

    def test_revert_refuses_drifted_managed_files_and_mismatched_backups(self):
        # Backup-backed greeter edited after deploy must refuse revert without clobbering.
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        lock = fs / "etc/pam.d/kde-fingerprint"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(self._run(root, repo, fs).returncode, 0)
        drifted_greeter = greeter.read_text() + "# admin post-deploy edit\n"
        greeter.write_text(drifted_greeter)
        wired_lock = lock.read_text()

        rev = self._run(root, repo, fs, "--revert")
        self.assertNotEqual(rev.returncode, 0)
        self.assertIn("drifted after deploy", rev.stderr)
        self.assertEqual(greeter.read_text(), drifted_greeter)
        self.assertTrue(backup.is_file())
        self.assertEqual(lock.read_text(), wired_lock)

        # Vendor-backed greeter edited after deploy must refuse delete.
        root2, repo2, fs2 = self._setup_env()
        self.assertEqual(self._run(root2, repo2, fs2).returncode, 0)
        greeter2 = fs2 / "etc/pam.d/plasmalogin"
        drifted_vendor = greeter2.read_text() + "# admin post-deploy edit\n"
        greeter2.write_text(drifted_vendor)

        rev2 = self._run(root2, repo2, fs2, "--revert")
        self.assertNotEqual(rev2.returncode, 0)
        self.assertIn("drifted from vendor-generated wiring", rev2.stderr)
        self.assertEqual(greeter2.read_text(), drifted_vendor)

        # Lock file drifted after deploy must abort before mutating greeter too.
        root3, repo3, fs3 = self._setup_env()
        greeter3 = fs3 / "etc/pam.d/plasmalogin"
        lock3 = fs3 / "etc/pam.d/kde-fingerprint"
        greeter3.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(self._run(root3, repo3, fs3).returncode, 0)
        wired_greeter3 = greeter3.read_text()
        drifted_lock3 = lock3.read_text() + "# admin lock edit\n"
        lock3.write_text(drifted_lock3)

        rev3 = self._run(root3, repo3, fs3, "--revert")
        self.assertNotEqual(rev3.returncode, 0)
        self.assertIn("drifted after deploy", rev3.stderr)
        self.assertEqual(lock3.read_text(), drifted_lock3)
        self.assertEqual(greeter3.read_text(), wired_greeter3)

        # Stale greeter backup next to unmanaged admin greeter must refuse overwrite.
        root4, repo4, fs4 = self._setup_env()
        greeter4 = fs4 / "etc/pam.d/plasmalogin"
        backup4 = fs4 / "etc/pam.d/plasmalogin.pre-irlume"
        greeter4.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        backup4.write_text(VENDOR_PLASMALOGIN)

        rev4 = self._run(root4, repo4, fs4, "--revert")
        self.assertNotEqual(rev4.returncode, 0)
        self.assertIn("does not carry the irlume backup marker", rev4.stderr)
        self.assertEqual(greeter4.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(backup4.read_text(), VENDOR_PLASMALOGIN)

    def test_vendor_greeter_override_is_removed_on_revert(self):
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        self.assertFalse(greeter.exists())

        res = self._run(root, repo, fs)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(greeter.is_file())
        self.assertFalse(backup.exists())
        wired = greeter.read_text()
        self.assertIn("pam_irlume.so unseal ondemand defer_wallet", wired)
        self.assertIn("auth        optional      pam_permit.so   # irlume-landing", wired)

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

    def test_rejects_unknown_or_extra_arguments_without_deploying(self):
        for bad_args in (("--revet",), ("--help",), ("--revert", "extra")):
            with self.subTest(args=bad_args):
                root, repo, fs = self._setup_env()
                sentinels = self._plant_sentinel_binaries(fs)
                res = self._run(root, repo, fs, *bad_args)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("usage:", res.stderr)
                self.assertFalse((fs / "etc/pam.d/plasmalogin").exists())
                for path, content in sentinels.items():
                    self.assertEqual(path.read_bytes(), content)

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

    def test_pre_commit_drift_aborts_before_overwriting_concurrent_edits(self):
        # Case 1: custom greeter edited concurrently during step 3 (systemctl restart).
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        concurrent_edit = CUSTOM_ADMIN_PLASMALOGIN + "# concurrent admin edit\n"
        (fs / "shims/systemctl").write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = restart ]; then\n"
            "  printf '# concurrent admin edit\\n' >> /etc/pam.d/plasmalogin\n"
            "fi\n"
            "exit 0\n"
        )
        (fs / "shims/systemctl").chmod(0o755)

        res = self._run(root, repo, fs)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("changed between preflight and commit", res.stderr)
        self.assertEqual(greeter.read_text(), concurrent_edit)
        self.assertFalse(backup.exists())

        # Case 2: vendor-mode deploy where /etc/pam.d/plasmalogin appears mid-run.
        root2, repo2, fs2 = self._setup_env()
        greeter2 = fs2 / "etc/pam.d/plasmalogin"
        (fs2 / "shims/systemctl").write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = restart ]; then\n"
            "  printf '%s\\n' '#%PAM-1.0' '# concurrent new file' > /etc/pam.d/plasmalogin\n"
            "fi\n"
            "exit 0\n"
        )
        (fs2 / "shims/systemctl").chmod(0o755)

        res2 = self._run(root2, repo2, fs2)
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("appeared between preflight and commit", res2.stderr)
        self.assertIn("concurrent new file", greeter2.read_text())

        # Case 3: lock file edited concurrently during step 3 (systemctl restart).
        root3, repo3, fs3 = self._setup_env()
        lock3 = fs3 / "etc/pam.d/kde-fingerprint"
        lock_backup3 = fs3 / "etc/pam.d/kde-fingerprint.pre-irlume"
        concurrent_lock = LOCK_PAM + "# concurrent lock edit\n"
        (fs3 / "shims/systemctl").write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = restart ]; then\n"
            "  printf '# concurrent lock edit\\n' >> /etc/pam.d/kde-fingerprint\n"
            "fi\n"
            "exit 0\n"
        )
        (fs3 / "shims/systemctl").chmod(0o755)

        res3 = self._run(root3, repo3, fs3)
        self.assertNotEqual(res3.returncode, 0)
        self.assertIn("changed between preflight and commit", res3.stderr)
        self.assertEqual(lock3.read_text(), concurrent_lock)
        self.assertFalse(lock_backup3.exists())

    def test_interrupted_identical_backup_recovers_on_retry_and_revert(self):
        # Part A: --revert cleans up redundant identical backups from an interrupted deploy.
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        greeter_backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        lock = fs / "etc/pam.d/kde-fingerprint"
        lock_backup = fs / "etc/pam.d/kde-fingerprint.pre-irlume"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        greeter_backup.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        lock_backup.write_text(LOCK_PAM)

        rev = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev.returncode, 0, rev.stdout + rev.stderr)
        self.assertEqual(greeter.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertFalse(greeter_backup.exists())
        self.assertEqual(lock.read_text(), LOCK_PAM)
        self.assertFalse(lock_backup.exists())

        # Part B: retry deploy reuses identical untouched backups and wires cleanly.
        root2, repo2, fs2 = self._setup_env()
        greeter2 = fs2 / "etc/pam.d/plasmalogin"
        greeter_backup2 = fs2 / "etc/pam.d/plasmalogin.pre-irlume"
        lock2 = fs2 / "etc/pam.d/kde-fingerprint"
        lock_backup2 = fs2 / "etc/pam.d/kde-fingerprint.pre-irlume"
        greeter2.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        greeter_backup2.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        lock_backup2.write_text(LOCK_PAM)

        res2 = self._run(root2, repo2, fs2)
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertEqual(greeter_backup2.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertIn("pam_irlume.so unseal ondemand defer_wallet", greeter2.read_text())
        self.assertIn("auth        optional      pam_permit.so   # irlume-landing", greeter2.read_text())
        self.assertEqual(lock_backup2.read_text(), LOCK_PAM)
        self.assertIn("pam_irlume.so wait", lock2.read_text())

        rev2 = self._run(root2, repo2, fs2, "--revert")
        self.assertEqual(rev2.returncode, 0, rev2.stdout + rev2.stderr)
        self.assertEqual(greeter2.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertFalse(greeter_backup2.exists())
        self.assertEqual(lock2.read_text(), LOCK_PAM)
        self.assertFalse(lock_backup2.exists())

    def test_vendor_greeter_revert_survives_distro_vendor_update_and_keeps_legacy_fallback(self):
        # Deploy vendor-backed greeter -> update vendor file -> --revert still succeeds.
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        vendor = fs / "usr/lib/pam.d/plasmalogin"
        res = self._run(root, repo, fs)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        first_line = greeter.read_text().splitlines()[0]
        self.assertIn("; body-sha256=", first_line)

        # Simulate a distro package update to /usr/lib/pam.d/plasmalogin.
        updated_vendor = VENDOR_PLASMALOGIN + "# Fedora package update\n"
        vendor.write_text(updated_vendor)

        rev = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev.returncode, 0, rev.stdout + rev.stderr)
        self.assertFalse(greeter.exists())
        self.assertEqual(vendor.read_text(), updated_vendor)

        # Legacy unhashed vendor marker still reverts via vendor re-render fallback.
        root2, repo2, fs2 = self._setup_env()
        greeter2 = fs2 / "etc/pam.d/plasmalogin"
        self.assertEqual(self._run(root2, repo2, fs2).returncode, 0)
        lines2 = greeter2.read_text().splitlines(keepends=True)
        lines2[0] = "# irlume: face-unlock wiring; delete this file to restore the vendor copy\n"
        greeter2.write_text("".join(lines2))

        rev2 = self._run(root2, repo2, fs2, "--revert")
        self.assertEqual(rev2.returncode, 0, rev2.stdout + rev2.stderr)
        self.assertFalse(greeter2.exists())

    def test_legacy_pre_ondemand_greeter_reverts_cleanly_and_rejects_drift(self):
        # 1. Backup-backed pre-ondemand greeter (without `ondemand` or `# irlume-landing`)
        #    reverts cleanly via the legacy=1 fallback and restores the backup byte-for-byte.
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(self._run(root, repo, fs).returncode, 0)
        legacy_body = (
            greeter.read_text()
            .replace("pam_irlume.so unseal ondemand defer_wallet", "pam_irlume.so unseal defer_wallet")
            .replace("auth        optional      pam_permit.so   # irlume-landing", "auth        optional      pam_permit.so")
        )
        greeter.write_text(legacy_body)
        rev = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev.returncode, 0, rev.stdout + rev.stderr)
        self.assertEqual(greeter.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertFalse(backup.exists())

        # 2. Unhashed vendor-backed pre-ondemand greeter reverts cleanly via vendor legacy=1.
        root2, repo2, fs2 = self._setup_env()
        greeter2 = fs2 / "etc/pam.d/plasmalogin"
        self.assertEqual(self._run(root2, repo2, fs2).returncode, 0)
        lines2 = greeter2.read_text().splitlines(keepends=True)
        lines2[0] = "# irlume: face-unlock wiring; delete this file to restore the vendor copy\n"
        legacy_vendor = (
            "".join(lines2)
            .replace("pam_irlume.so unseal ondemand defer_wallet", "pam_irlume.so unseal defer_wallet")
            .replace("auth        optional      pam_permit.so   # irlume-landing", "auth        optional      pam_permit.so")
        )
        greeter2.write_text(legacy_vendor)
        rev2 = self._run(root2, repo2, fs2, "--revert")
        self.assertEqual(rev2.returncode, 0, rev2.stdout + rev2.stderr)
        self.assertFalse(greeter2.exists())

        # 3. A drifted pre-ondemand greeter (admin appended a custom rule) still aborts revert.
        root3, repo3, fs3 = self._setup_env()
        greeter3 = fs3 / "etc/pam.d/plasmalogin"
        backup3 = fs3 / "etc/pam.d/plasmalogin.pre-irlume"
        greeter3.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(self._run(root3, repo3, fs3).returncode, 0)
        drifted_legacy = (
            greeter3.read_text()
            .replace("pam_irlume.so unseal ondemand defer_wallet", "pam_irlume.so unseal defer_wallet")
            .replace("auth        optional      pam_permit.so   # irlume-landing", "auth        optional      pam_permit.so")
            + "auth optional pam_admin_custom_drift.so\n"
        )
        greeter3.write_text(drifted_legacy)
        rev3 = self._run(root3, repo3, fs3, "--revert")
        self.assertNotEqual(rev3.returncode, 0)
        self.assertEqual(greeter3.read_text(), drifted_legacy)
        self.assertEqual(backup3.read_text(), CUSTOM_ADMIN_PLASMALOGIN)

    def test_atomic_pam_publication_preserves_live_stack_on_failure_and_leaves_no_temp_files(self):
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        backup = fs / "etc/pam.d/plasmalogin.pre-irlume"
        greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)

        # Log every `install` invocation: live PAM stacks must NEVER be written via `install`.
        install_log = root / "install-calls.log"
        real_install = shutil.which("install")
        assert real_install is not None
        (fs / "shims/install").write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {install_log}\nexec {real_install} \"$@\"\n"
        )
        (fs / "shims/install").chmod(0o755)

        res = self._run(root, repo, fs)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        if install_log.exists():
            self.assertNotIn("/etc/pam.d/", install_log.read_text())
        self.assertEqual(list((fs / "etc/pam.d").glob("*.irlume-tmp.*")), [])
        self.assertEqual(os.stat(greeter).st_mode & 0o777, 0o644)
        self.assertEqual(backup.read_text(), CUSTOM_ADMIN_PLASMALOGIN)

        # Inject a failure when renaming onto /etc/pam.d/plasmalogin: original live file
        # and backup must remain completely intact and no temp file left behind.
        root2, repo2, fs2 = self._setup_env()
        greeter2 = fs2 / "etc/pam.d/plasmalogin"
        backup2 = fs2 / "etc/pam.d/plasmalogin.pre-irlume"
        greeter2.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        real_mv = shutil.which("mv")
        assert real_mv is not None
        (fs2 / "shims/mv").write_text(
            "#!/bin/sh\n"
            "for a in \"$@\"; do last=\"$a\"; done\n"
            "if [ \"$last\" = /etc/pam.d/plasmalogin ]; then exit 1; fi\n"
            f"exec {real_mv} \"$@\"\n"
        )
        (fs2 / "shims/mv").chmod(0o755)
        res2 = self._run(root2, repo2, fs2)
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual(greeter2.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(backup2.read_text(), CUSTOM_ADMIN_PLASMALOGIN)
        self.assertEqual(list((fs2 / "etc/pam.d").glob("*.irlume-tmp.*")), [])

    def test_refuses_group_writable_or_symlink_usr_local_ancestors(self):
        for label, rel, mode in (
            ("usr_local_2775_staff", "usr/local", 0o2775),
            ("usr_local_bin_0775", "usr/local/bin", 0o0775),
            ("usr_local_0777", "usr/local", 0o0777),
        ):
            with self.subTest(case=label):
                root, repo, fs = self._setup_env()
                sentinels = self._plant_sentinel_binaries(fs)
                os.chmod(fs / rel, mode)
                res = self._run(root, repo, fs)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("group-writable or world-writable", res.stderr)
                self.assertIn("local privilege escalation", res.stderr)
                self.assertFalse((fs / "etc/pam.d/plasmalogin").exists())
                for path, content in sentinels.items():
                    self.assertEqual(path.read_bytes(), content)

        # Symlink at /usr/local/bin must fail closed before mutating anything.
        root_s, repo_s, fs_s = self._setup_env()
        decoy = root_s / "bin-decoy"
        decoy.mkdir()
        shutil.rmtree(fs_s / "usr/local/bin")
        (fs_s / "usr/local/bin").symlink_to(decoy)
        res_s = self._run(root_s, repo_s, fs_s)
        self.assertNotEqual(res_s.returncode, 0)
        self.assertIn("refusing symlink", res_s.stderr)
        self.assertEqual(list(decoy.iterdir()), [])

    def test_selinux_revert_respects_deployment_ownership_and_surfaces_removal_errors(self):
        # Case 1: Pre-existing irlume SELinux module (e.g. Fedora RPM) must NOT be removed by --revert.
        root1, repo1, fs1 = self._setup_env()
        se_log1 = root1 / "semodule.log"
        (fs1 / "shims/semodule").write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {se_log1}\n"
            "if [ \"$1\" = -l ]; then echo irlume; fi\nexit 0\n"
        )
        (fs1 / "shims/semodule").chmod(0o755)
        self.assertEqual(self._run(root1, repo1, fs1).returncode, 0)
        marker1 = fs1 / "var/lib/irlume/.deploy-keyring-unlock-selinux-owned"
        self.assertFalse(marker1.exists())
        rev1 = self._run(root1, repo1, fs1, "--revert")
        self.assertEqual(rev1.returncode, 0, rev1.stdout + rev1.stderr)
        self.assertNotIn("-r irlume", se_log1.read_text())

        # Case 2: Module installed by THIS script IS recorded and removed on --revert
        # (and preserved across an idempotent re-deploy).
        root2, repo2, fs2 = self._setup_env()
        se_state2 = root2 / "semodule-loaded"
        se_log2 = root2 / "semodule.log"
        (fs2 / "shims/semodule").write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> {se_log2}\n"
            f"if [ \"$1\" = -l ]; then [ -f {se_state2} ] && echo irlume; exit 0; fi\n"
            f"if [ \"$1\" = -i ]; then touch {se_state2}; exit 0; fi\n"
            f"if [ \"$1\" = -r ]; then rm -f {se_state2}; exit 0; fi\n"
            "exit 0\n"
        )
        (fs2 / "shims/semodule").chmod(0o755)
        marker2 = fs2 / "var/lib/irlume/.deploy-keyring-unlock-selinux-owned"
        res2 = self._run(root2, repo2, fs2)
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertTrue(marker2.is_file())
        self.assertTrue(se_state2.exists())
        # Idempotent re-deploy keeps the ownership marker intact.
        res2b = self._run(root2, repo2, fs2)
        self.assertEqual(res2b.returncode, 0, res2b.stdout + res2b.stderr)
        self.assertTrue(marker2.is_file())
        # Revert removes module and clears ownership marker.
        rev2 = self._run(root2, repo2, fs2, "--revert")
        self.assertEqual(rev2.returncode, 0, rev2.stdout + rev2.stderr)
        self.assertIn("-r irlume", se_log2.read_text())
        self.assertFalse(se_state2.exists())
        self.assertFalse(marker2.exists())

        # Case 3: Genuine semodule -r failure fails loudly and retains marker.
        root3, repo3, fs3 = self._setup_env()
        marker3 = fs3 / "var/lib/irlume/.deploy-keyring-unlock-selinux-owned"
        marker3.parent.mkdir(parents=True, exist_ok=True)
        marker3.parent.chmod(0o700)
        marker3.write_text("installed-by=deploy-keyring-unlock.sh\n")
        (fs3 / "shims/semodule").write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = -l ]; then echo irlume; exit 0; fi\n"
            "if [ \"$1\" = -r ]; then echo 'policy store locked' >&2; exit 1; fi\n"
            "exit 0\n"
        )
        (fs3 / "shims/semodule").chmod(0o755)
        rev3 = self._run(root3, repo3, fs3, "--revert")
        self.assertNotEqual(rev3.returncode, 0)
        self.assertIn("failed to remove SELinux module", rev3.stderr)
        self.assertIn("policy store locked", rev3.stderr)
        self.assertTrue(marker3.is_file())

        # Case 4: Owned marker present, but module already externally removed -> succeeds and clears marker.
        root4, repo4, fs4 = self._setup_env()
        marker4 = fs4 / "var/lib/irlume/.deploy-keyring-unlock-selinux-owned"
        marker4.parent.mkdir(parents=True, exist_ok=True)
        marker4.parent.chmod(0o700)
        marker4.write_text("installed-by=deploy-keyring-unlock.sh\n")
        (fs4 / "shims/semodule").write_text("#!/bin/sh\nexit 0\n")
        (fs4 / "shims/semodule").chmod(0o755)
        rev4 = self._run(root4, repo4, fs4, "--revert")
        self.assertEqual(rev4.returncode, 0, rev4.stdout + rev4.stderr)
        self.assertIn("already absent", rev4.stdout)
        self.assertFalse(marker4.exists())

    def test_comment_only_pam_files_and_unmanaged_wiring_ownership(self):
        # Comment-only pam_irlume.so in lock and greeter stacks must NOT count as wired.
        root, repo, fs = self._setup_env()
        greeter = fs / "etc/pam.d/plasmalogin"
        lock = fs / "etc/pam.d/kde-fingerprint"
        commented_greeter = "# note: pam_irlume.so unseal example\n" + CUSTOM_ADMIN_PLASMALOGIN
        commented_lock = "# note: pam_irlume.so wait could go here\n" + LOCK_PAM
        greeter.write_text(commented_greeter)
        lock.write_text(commented_lock)

        # Revert before deploy must succeed cleanly without demanding backups.
        rev0 = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev0.returncode, 0, rev0.stdout + rev0.stderr)
        self.assertEqual(greeter.read_text(), commented_greeter)
        self.assertEqual(lock.read_text(), commented_lock)

        # Deploy must wire both stacks (not skip them!) and back up original comments.
        res = self._run(root, repo, fs)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        wired_greeter = greeter.read_text()
        self.assertIn(
            "auth     [success=1 default=ignore]   pam_irlume.so unseal ondemand defer_wallet",
            wired_greeter,
        )
        self.assertIn("auth        optional      pam_permit.so   # irlume-landing", wired_greeter)
        self.assertIn("auth        sufficient    pam_irlume.so wait", lock.read_text())
        self.assertEqual((fs / "etc/pam.d/plasmalogin.pre-irlume").read_text(), commented_greeter)
        self.assertEqual((fs / "etc/pam.d/kde-fingerprint.pre-irlume").read_text(), commented_lock)

        # Revert restores both original comment-bearing files byte-for-byte.
        rev = self._run(root, repo, fs, "--revert")
        self.assertEqual(rev.returncode, 0, rev.stdout + rev.stderr)
        self.assertEqual(greeter.read_text(), commented_greeter)
        self.assertEqual(lock.read_text(), commented_lock)

        # Externally wired active pam_irlume.so (no deployment marker, no backup) is
        # left untouched by both deploy and --revert.
        root2, repo2, fs2 = self._setup_env()
        lock2 = fs2 / "etc/pam.d/kde-fingerprint"
        external_lock = "#%PAM-1.0\nauth sufficient pam_irlume.so wait\nauth substack fingerprint-auth\n"
        lock2.write_text(external_lock)
        res2 = self._run(root2, repo2, fs2)
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertEqual(lock2.read_text(), external_lock)
        self.assertFalse((fs2 / "etc/pam.d/kde-fingerprint.pre-irlume").exists())
        rev2 = self._run(root2, repo2, fs2, "--revert")
        self.assertEqual(rev2.returncode, 0, rev2.stdout + rev2.stderr)
        self.assertEqual(lock2.read_text(), external_lock)

        # Deployment-owned lock file missing its backup MUST refuse --revert.
        root3, repo3, fs3 = self._setup_env()
        lock3 = fs3 / "etc/pam.d/kde-fingerprint"
        self.assertEqual(self._run(root3, repo3, fs3).returncode, 0)
        wired_lock3 = lock3.read_text()
        (fs3 / "etc/pam.d/kde-fingerprint.pre-irlume").unlink()
        rev3 = self._run(root3, repo3, fs3, "--revert")
        self.assertNotEqual(rev3.returncode, 0)
        self.assertIn("is missing; refusing to edit", rev3.stderr)
        self.assertEqual(lock3.read_text(), wired_lock3)

    def test_cargo_artifact_directory_binding(self):
        # 1. CARGO_TARGET_DIR + CARGO_BUILD_TARGET installs bound binaries, ignoring stale target/release.
        root, repo, fs = self._setup_env()
        ext_target = root / "ext-target"
        self._populate_release_dir(ext_target / "x86_64-unknown-linux-gnu/release", tag="bound")
        res = self._run(
            root, repo, fs,
            extra_env={
                "CARGO_TARGET_DIR": str(ext_target),
                "CARGO_BUILD_TARGET": "x86_64-unknown-linux-gnu",
            },
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((fs / "usr/local/bin/irlumed").read_bytes(), b"bound irlumed\n")
        self.assertEqual((fs / "usr/lib64/security/pam_irlume.so").read_bytes(), b"bound libpam_irlume.so\n")

        # 2. .cargo/config.toml [build] target-dir and target bind deployment artifacts.
        root2, repo2, fs2 = self._setup_env()
        ext_target2 = root2 / "cfg-target"
        self._populate_release_dir(ext_target2 / "x86_64-unknown-linux-gnu/release", tag="cfgbound")
        (repo2 / ".cargo").mkdir()
        (repo2 / ".cargo").chmod(0o755)
        (repo2 / ".cargo/config.toml").write_text(
            f'[build]\ntarget-dir = "{ext_target2}"\ntarget = "x86_64-unknown-linux-gnu"\n'
        )
        (repo2 / ".cargo/config.toml").chmod(0o644)
        res2 = self._run(root2, repo2, fs2)
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        self.assertEqual((fs2 / "usr/local/bin/irlume").read_bytes(), b"cfgbound irlume\n")

        # 3. Ambiguous flat target/release + target/<triple>/release refuses without --target.
        root3, repo3, fs3 = self._setup_env()
        sentinels3 = self._plant_sentinel_binaries(fs3)
        self._populate_release_dir(repo3 / "target/x86_64-unknown-linux-gnu/release", tag="triple")
        res3 = self._run(root3, repo3, fs3)
        self.assertNotEqual(res3.returncode, 0)
        self.assertIn("ambiguous Cargo release artifacts", res3.stderr)
        for path, content in sentinels3.items():
            self.assertEqual(path.read_bytes(), content)

        # 4. World-writable ancestor .cargo/config.toml is skipped (cannot hijack deploy).
        root4, repo4, fs4 = self._setup_env()
        nested = root4 / "untrusted-parent/nested-repo"
        shutil.move(str(repo4), str(nested))
        (root4 / "untrusted-parent/.cargo").mkdir(parents=True)
        (root4 / "untrusted-parent/.cargo/config.toml").write_text(
            '[build]\ntarget-dir = "/nonexistent-attacker-target"\n'
        )
        os.chmod(root4 / "untrusted-parent", 0o0777)
        res4 = self._run(root4, nested, fs4)
        self.assertEqual(res4.returncode, 0, res4.stdout + res4.stderr)
        self.assertIn("skipping untrusted ancestor Cargo config", res4.stderr)
        self.assertEqual((fs4 / "usr/local/bin/irlumed").read_bytes(), b"synthetic irlumed\n")

        # 5. Malformed/unsupported Cargo config syntaxes and symlinked in-repo config fail closed.
        for label, bad_cfg in (
            ("top_level_dotted", 'build.target-dir = "/tmp/x"\n'),
            ("inline_table", 'build = { target = "x86_64-unknown-linux-gnu" }\n'),
            ("internal_quotes", '[build]\ntarget-dir = "/a" "b"\n'),
        ):
            with self.subTest(case=label):
                root5, repo5, fs5 = self._setup_env()
                (repo5 / ".cargo").mkdir()
                (repo5 / ".cargo").chmod(0o755)
                (repo5 / ".cargo/config.toml").write_text(bad_cfg)
                (repo5 / ".cargo/config.toml").chmod(0o644)
                res5 = self._run(root5, repo5, fs5)
                self.assertNotEqual(res5.returncode, 0)
                self.assertIn("failed to parse [build] settings", res5.stderr)

        root6, repo6, fs6 = self._setup_env()
        (repo6 / ".cargo").mkdir()
        (repo6 / ".cargo").chmod(0o755)
        real_cfg6 = root6 / "outside.toml"
        real_cfg6.write_text('[build]\ntarget = "x86_64-unknown-linux-gnu"\n')
        real_cfg6.chmod(0o644)
        (repo6 / ".cargo/config.toml").symlink_to(real_cfg6)
        res6 = self._run(root6, repo6, fs6)
        self.assertNotEqual(res6.returncode, 0)
        self.assertIn("refusing untrusted in-repo Cargo config", res6.stderr)

        # 6. Relative target-dir in CARGO_HOME always resolves relative to dirname(CARGO_HOME),
        # regardless of whether basename(CARGO_HOME) is ".cargo".
        root7, repo7, fs7 = self._setup_env()
        ch7 = root7 / "home7/.cargo"
        ch7.mkdir(parents=True)
        (root7 / "home7").chmod(0o755)
        ch7.chmod(0o755)
        (ch7 / "config.toml").write_text('[build]\ntarget-dir = "rel-target"\n')
        (ch7 / "config.toml").chmod(0o644)
        self._populate_release_dir(root7 / "home7/rel-target/release", tag="ch7")
        res7 = self._run(root7, repo7, fs7, extra_env={"CARGO_HOME": str(ch7)})
        self.assertEqual(res7.returncode, 0, res7.stdout + res7.stderr)
        self.assertEqual((fs7 / "usr/local/bin/irlume").read_bytes(), b"ch7 irlume\n")

        root8, repo8, fs8 = self._setup_env()
        ch8 = root8 / "custom8/my-cargo-home"
        ch8.mkdir(parents=True)
        (root8 / "custom8").chmod(0o755)
        ch8.chmod(0o755)
        (ch8 / "config.toml").write_text('[build]\ntarget-dir = "rel-target"\n')
        (ch8 / "config.toml").chmod(0o644)
        self._populate_release_dir(root8 / "custom8/rel-target/release", tag="ch8-parent")
        self._populate_release_dir(ch8 / "rel-target/release", tag="ch8-wrong-subdir")
        res8 = self._run(root8, repo8, fs8, extra_env={"CARGO_HOME": str(ch8)})
        self.assertEqual(res8.returncode, 0, res8.stdout + res8.stderr)
        self.assertEqual((fs8 / "usr/local/bin/irlume").read_bytes(), b"ch8-parent irlume\n")

        # 7. Cargo config precedence: extensionless `config` wins over `config.toml`
        # in both `.cargo/` and `$CARGO_HOME/`.
        root9, repo9, fs9 = self._setup_env()
        (repo9 / ".cargo").mkdir()
        (repo9 / ".cargo").chmod(0o755)
        winner9 = root9 / "legacy-config-target"
        self._populate_release_dir(winner9 / "release", tag="legacy-cfg")
        (repo9 / ".cargo/config").write_text(f'[build]\ntarget-dir = "{winner9}"\n')
        (repo9 / ".cargo/config").chmod(0o644)
        (repo9 / ".cargo/config.toml").write_text('[build]\ntarget-dir = "/nonexistent-toml-loser"\n')
        (repo9 / ".cargo/config.toml").chmod(0o644)
        res9 = self._run(root9, repo9, fs9)
        self.assertEqual(res9.returncode, 0, res9.stdout + res9.stderr)
        self.assertEqual((fs9 / "usr/local/bin/irlume").read_bytes(), b"legacy-cfg irlume\n")

        root10, repo10, fs10 = self._setup_env()
        ch10 = root10 / "home10/.cargo"
        ch10.mkdir(parents=True)
        (root10 / "home10").chmod(0o755)
        ch10.chmod(0o755)
        self._populate_release_dir(root10 / "home10/legacy-rel/release", tag="ch10-legacy")
        (ch10 / "config").write_text('[build]\ntarget-dir = "legacy-rel"\n')
        (ch10 / "config").chmod(0o644)
        (ch10 / "config.toml").write_text('[build]\ntarget-dir = "/nonexistent-toml-loser"\n')
        (ch10 / "config.toml").chmod(0o644)
        res10 = self._run(root10, repo10, fs10, extra_env={"CARGO_HOME": str(ch10)})
        self.assertEqual(res10.returncode, 0, res10.stdout + res10.stderr)
        self.assertEqual((fs10 / "usr/local/bin/irlume").read_bytes(), b"ch10-legacy irlume\n")

    def test_pam_module_dir_ancestor_validation(self):
        # 1. Group-writable /usr/lib64/security refuses before mutating binaries.
        root1, repo1, fs1 = self._setup_env()
        sentinels1 = self._plant_sentinel_binaries(fs1)
        os.chmod(fs1 / "usr/lib64/security", 0o0775)
        res1 = self._run(root1, repo1, fs1)
        self.assertNotEqual(res1.returncode, 0)
        self.assertIn("group-writable or world-writable", res1.stderr)
        for path, content in sentinels1.items():
            self.assertEqual(path.read_bytes(), content)

        # 2. Symlink at leaf /usr/lib64/security refuses.
        root2, repo2, fs2 = self._setup_env()
        res2 = self._run(
            root2, repo2, fs2,
            pam_security_symlink=str(fs2 / "usr/lib64/security"),
        )
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn("refusing symlink", res2.stderr)

        # 3. Symlinked /usr/lib64 pointing into a group-writable directory refuses.
        root3, repo3, fs3 = self._setup_env()
        os.chmod(fs3 / "usr/lib64", 0o0775)
        res3 = self._run(
            root3, repo3, fs3,
            lib64_symlink_override=str(fs3 / "usr/lib64"),
        )
        self.assertNotEqual(res3.returncode, 0)
        self.assertIn("group-writable or world-writable", res3.stderr)

    def test_pam_directive_parser_edge_cases_and_mode_hardening(self):
        # Active pam_irlume.so forms (-auth, bracketed control, backslash continuation) MUST be detected.
        for label, lock_text in (
            ("optional_dash_auth", "#%PAM-1.0\n-auth sufficient pam_irlume.so wait\nauth substack fingerprint-auth\n"),
            ("bracketed_ctrl", "#%PAM-1.0\nauth [success=1 default=ignore] pam_irlume.so wait\nauth substack fingerprint-auth\n"),
            ("backslash_continuation", "#%PAM-1.0\nauth sufficient \\\npam_irlume.so wait\nauth substack fingerprint-auth\n"),
        ):
            with self.subTest(active_case=label):
                root, repo, fs = self._setup_env()
                lock = fs / "etc/pam.d/kde-fingerprint"
                lock.write_text(lock_text)
                lock.chmod(0o644)
                res = self._run(root, repo, fs)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                # Already active externally -> left untouched without backup.
                self.assertEqual(lock.read_text(), lock_text)
                self.assertFalse((fs / "etc/pam.d/kde-fingerprint.pre-irlume").exists())

        # Non-matching forms (@include, include, substack, pam_irlume_view.so, bracketed mod) MUST NOT count as wired.
        for label, lock_text in (
            ("at_include", "#%PAM-1.0\n@include pam_irlume.so\nauth substack fingerprint-auth\n"),
            ("include_ctrl", "#%PAM-1.0\nauth include pam_irlume.so\nauth substack fingerprint-auth\n"),
            ("substack_ctrl", "#%PAM-1.0\nauth substack pam_irlume.so\nauth substack fingerprint-auth\n"),
            ("pam_irlume_view", "#%PAM-1.0\nsession optional pam_irlume_view.so\nauth substack fingerprint-auth\n"),
        ):
            with self.subTest(non_match_case=label):
                root, repo, fs = self._setup_env()
                lock = fs / "etc/pam.d/kde-fingerprint"
                lock.write_text(lock_text)
                lock.chmod(0o644)
                res = self._run(root, repo, fs)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("auth        sufficient    pam_irlume.so wait", lock.read_text())
                self.assertTrue((fs / "etc/pam.d/kde-fingerprint.pre-irlume").is_file())

        # Group-writable / world-writable live PAM files MUST be refused on apply and --revert.
        for mode_val in (0o664, 0o666):
            for mode_label, cli_args in (("apply", ()), ("revert", ("--revert",))):
                with self.subTest(pam_mode=oct(mode_val), action=mode_label):
                    root, repo, fs = self._setup_env()
                    greeter = fs / "etc/pam.d/plasmalogin"
                    greeter.write_text(CUSTOM_ADMIN_PLASMALOGIN)
                    os.chmod(greeter, mode_val)
                    res = self._run(root, repo, fs, *cli_args)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("group-writable or world-writable PAM file", res.stderr)

        # Restrictive 0600 live PAM file preserves 0600 on both backup and published live file.
        root_m, repo_m, fs_m = self._setup_env()
        greeter_m = fs_m / "etc/pam.d/plasmalogin"
        lock_m = fs_m / "etc/pam.d/kde-fingerprint"
        greeter_m.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        os.chmod(greeter_m, 0o600)
        os.chmod(lock_m, 0o600)
        res_m = self._run(root_m, repo_m, fs_m)
        self.assertEqual(res_m.returncode, 0, res_m.stdout + res_m.stderr)
        self.assertEqual(os.stat(greeter_m).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(fs_m / "etc/pam.d/plasmalogin.pre-irlume").st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(lock_m).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(fs_m / "etc/pam.d/kde-fingerprint.pre-irlume").st_mode & 0o777, 0o600)

        # Missing semodule when ownership marker exists fails in --revert preflight BEFORE mutating PAM!
        root_s, repo_s, fs_s = self._setup_env()
        greeter_s = fs_s / "etc/pam.d/plasmalogin"
        greeter_s.write_text(CUSTOM_ADMIN_PLASMALOGIN)
        greeter_s.chmod(0o644)
        (fs_s / "shims/semodule").write_text("#!/bin/sh\nexit 0\n")
        (fs_s / "shims/semodule").chmod(0o755)
        self.assertEqual(self._run(root_s, repo_s, fs_s).returncode, 0)
        wired_greeter_s = greeter_s.read_text()
        no_semodule_path = self._make_minimal_path(root_s, fs_s, exclude={"semodule"})
        rev_s = self._run(root_s, repo_s, fs_s, "--revert", path_override=no_semodule_path)
        self.assertNotEqual(rev_s.returncode, 0)
        self.assertIn("semodule is not installed", rev_s.stderr)
        # Live PAM stack and backup MUST remain untouched because preflight aborted before mutation!
        self.assertEqual(greeter_s.read_text(), wired_greeter_s)
        self.assertTrue((fs_s / "etc/pam.d/plasmalogin.pre-irlume").is_file())


if __name__ == "__main__":
    unittest.main()

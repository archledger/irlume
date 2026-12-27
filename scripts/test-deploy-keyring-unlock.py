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

    def _run(
        self,
        root: Path,
        repo: Path,
        fs: Path,
        *args: str,
        uid: int = 0,
        path_override: str | None = None,
    ):
        inner_path = (
            path_override
            if path_override is not None
            else f"{fs / 'shims'}:{os.environ.get('PATH', '/usr/bin:/bin')}"
        )
        cmd = _build_bwrap_sandbox(root, fs, uid=uid) + [
            "--setenv", "PATH", inner_path,
            "--setenv", "LC_ALL", "C",
            "bash", str(repo / "scripts/deploy-keyring-unlock.sh"), *args,
        ]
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
            "awk", "basename", "bash", "cat", "chmod", "cmp", "cp", "dirname", "grep",
            "install", "ls", "mktemp", "mv", "rm", "sed", "sh", "sha256sum", "sleep", "tail",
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
        self.assertIn("pam_irlume.so unseal defer_wallet", greeter2.read_text())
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


if __name__ == "__main__":
    unittest.main()

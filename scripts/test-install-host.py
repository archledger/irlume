#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Isolated bubblewrap regressions for scripts/install-host.sh; never touch the host."""

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts/install-host.sh"
MODELS = (
    "face_detection_yunet_2023mar.onnx",
    "glintr100.onnx",
    "face_landmark.onnx",
    "blaze_face_short_range.onnx",
    "liveness_vit.onnx",
    "flir.onnx",
)
BINS = ("irlumed", "irlume", "irlume-password-verify", "libpam_irlume_view.so")

SHIM_BODY = r'''
import json
import os
from pathlib import Path
import sys

log_path = Path(os.environ["TEST_CALLS"])
calls = json.loads(log_path.read_text()) if log_path.exists() else []
name = Path(sys.argv[0]).name
args = sys.argv[1:]
calls.append([name, *args])
log_path.write_text(json.dumps(calls))

state_path = Path(os.environ["TEST_STATE"])
state = json.loads(state_path.read_text())
rc = 0
if name == "systemctl":
    if args == ["is-active", "--quiet", "irlumed.service"]:
        rc = 0 if state["active"] else 3
    elif args == ["is-active", "irlumed.service"]:
        if state["active"]:
            print("active")
        else:
            print("inactive")
            rc = 3
    elif args == ["enable", "--now", "irlumed.socket", "irlumed.service"]:
        state["active"] = True
        state["enabled"] = True
    elif args == ["enable", "irlumed.socket", "irlumed.service"]:
        state["enabled"] = True
    elif args == ["restart", "irlumed.service"]:
        state["active"] = True
        state["restarts"] += 1
    elif args == ["show", "-p", "MainPID", "--value", "irlumed.service"]:
        print(state.get("main_pid", "0"))
    elif args == ["daemon-reload"]:
        state["reloads"] += 1
    else:
        rc = 99
elif name in ("systemd-tmpfiles", "apparmor_parser", "journalctl"):
    pass
else:
    rc = 99
state_path.write_text(json.dumps(state))
sys.exit(rc)
'''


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


def _build_bwrap_sandbox(root: Path, fs: Path) -> list[str]:
    """Assemble a clean tmpfs-root bwrap filesystem that needs no host /etc or /usr/share targets."""
    cmd = [
        "bwrap",
        "--die-with-parent",
        "--unshare-user",
        "--uid", "0",
        "--gid", "0",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--dir", "/usr",
        "--ro-bind", "/usr/bin", "/usr/bin",
    ]
    _mirror_top_path(cmd, "/usr/sbin")
    _mirror_top_path(cmd, "/bin")
    _mirror_top_path(cmd, "/sbin")
    _mirror_top_path(cmd, "/lib")
    _mirror_top_path(cmd, "/lib64")

    lib_overrides: dict[str, tuple[str, Path]] = {}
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

    # Bind host python prefix if it lives outside /usr (e.g. hosted toolcache).
    py_real = Path(sys.executable).resolve()
    if len(py_real.parts) >= 2 and py_real.parts[1] not in ("usr", "bin", "sbin", "lib", "lib64", "tmp"):
        top = f"/{py_real.parts[1]}"
        cmd.extend(["--ro-bind", top, top])

    cmd.extend([
        "--bind", str(fs / "usr/local"), "/usr/local",
        "--bind", str(fs / "usr/libexec"), "/usr/libexec",
        "--bind", str(fs / "usr/share"), "/usr/share",
        "--dir", "/etc",
        "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--ro-bind-try", "/etc/passwd", "/etc/passwd",
        "--ro-bind-try", "/etc/group", "/etc/group",
        "--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
        "--bind", str(fs / "etc/systemd/system"), "/etc/systemd/system",
        "--bind", str(fs / "etc/tmpfiles.d"), "/etc/tmpfiles.d",
        "--bind", str(fs / "etc/pam.d"), "/etc/pam.d",
        "--bind", str(fs / "etc/apparmor.d"), "/etc/apparmor.d",
        "--dir", "/var",
        "--bind", str(fs / "var/lib"), "/var/lib",
        "--dir", "/sys/module/apparmor/parameters",
        "--ro-bind", str(fs / "sys-aa/enabled"), "/sys/module/apparmor/parameters/enabled",
        "--bind", str(root), str(root),
    ])
    return cmd


class InstallHostTests(unittest.TestCase):
    def _build_fixture_repo(self, base: Path) -> Path:
        repo = base / "repo"
        (repo / "scripts").mkdir(parents=True)
        shutil.copy2(INSTALLER, repo / "scripts/install-host.sh")
        shutil.copytree(ROOT / "packaging", repo / "packaging")
        (repo / "cameras.d").mkdir()
        (repo / "cameras.d/README.md").write_text("docs\n")
        (repo / "cameras.d/04f2-b6bf.toml").write_text("schema_version = 1\n")
        (repo / "target/release/examples").mkdir(parents=True)
        for name in BINS:
            p = repo / "target/release" / name
            p.write_bytes(f"synthetic {name}\n".encode())
            p.chmod(0o755)
        probe = repo / "target/release/examples/tflite_runtime_probe"
        probe.write_text("#!/bin/sh\nexit 1\n")
        probe.chmod(0o755)
        (repo / "models").mkdir()
        for name in MODELS:
            (repo / "models" / name).write_bytes(f"model {name}\n".encode())
        return repo

    def _run_installer(
        self,
        *,
        already_active: bool = False,
        apparmor_enabled: bool = True,
        ort_symlink: bool = False,
        model_symlink: bool = False,
        dest_symlink: str | None = None,
        main_pid: str = "0",
        with_companion_ort: bool = True,
        existing_unit_state_dir: str | None = None,
        populate_legacy_state: bool = False,
        populate_var_lib_state: bool = False,
    ):
        temp = tempfile.TemporaryDirectory(prefix="irlume-install-host-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        repo = self._build_fixture_repo(root)

        ort_dir = root / "ort"
        ort_dir.mkdir()
        ort_real = ort_dir / "libonnxruntime.so.1.32.0"
        ort_real.write_bytes(b"synthetic onnxruntime\n")
        if ort_symlink:
            ort_arg = ort_dir / "libonnxruntime.so"
            ort_arg.symlink_to(ort_real)
        else:
            ort_arg = ort_real
        if with_companion_ort:
            (ort_dir / "libonnxruntime_providers_shared.so").write_bytes(b"synthetic providers\n")

        if model_symlink:
            target = root / "outside-model.onnx"
            target.write_bytes(b"outside\n")
            m = repo / "models" / MODELS[0]
            m.unlink()
            m.symlink_to(target)

        # Writable mount targets mirroring the system paths install-host.sh writes.
        fs = root / "fs"
        for rel in (
            "etc/systemd/system",
            "etc/tmpfiles.d",
            "etc/pam.d",
            "etc/apparmor.d",
            "usr/local/bin",
            "usr/local/share",
            "usr/libexec",
            "usr/share/polkit-1/actions",
            "usr/share/irlume",
            "usr/lib64/security",
            "var/lib",
            "sys-aa",
            "shims",
        ):
            (fs / rel).mkdir(parents=True, exist_ok=True)
        (fs / "usr/lib64/security/pam_permit.so").write_bytes(b"synthetic pam_permit\n")
        (fs / "sys-aa/enabled").write_text("Y\n" if apparmor_enabled else "N\n")

        if dest_symlink == "usr_local_share_irlume":
            (fs / "usr/local/share/irlume").symlink_to(root)
        elif dest_symlink == "var_lib_irlume":
            (fs / "var/lib/irlume").symlink_to(root)

        if existing_unit_state_dir is not None:
            legacy_dir = root / existing_unit_state_dir
            legacy_dir.mkdir(parents=True, exist_ok=True)
            if populate_legacy_state:
                (legacy_dir / "profiles.json").write_text('{"profiles":[]}\n')
            (fs / "etc/systemd/system/irlumed.service").write_text(
                "[Unit]\nDescription=legacy irlumed\n[Service]\n"
                f'Environment="IRLUME_STATE_DIR={legacy_dir}"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            )
        if populate_var_lib_state:
            (fs / "var/lib/irlume").mkdir(parents=True, exist_ok=True)
            (fs / "var/lib/irlume/profiles.json").write_text('{"profiles":[]}\n')

        calls_path = root / "calls.json"
        state_path = root / "state.json"
        state_path.write_text(
            json.dumps(
                {
                    "active": already_active,
                    "enabled": False,
                    "restarts": 0,
                    "reloads": 0,
                    "main_pid": main_pid,
                }
            )
        )
        for cmd in ("systemctl", "systemd-tmpfiles", "apparmor_parser", "journalctl"):
            shim = fs / "shims" / cmd
            shim.write_text(f"#!{sys.executable}\n{SHIM_BODY}")
            shim.chmod(0o755)

        bwrap_cmd = _build_bwrap_sandbox(root, fs) + [
            "bash", str(repo / "scripts/install-host.sh"), "--ort", str(ort_arg),
        ]
        env = {
            "PATH": f"{fs / 'shims'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "TEST_CALLS": str(calls_path),
            "TEST_STATE": str(state_path),
            "LC_ALL": "C",
        }
        proc = subprocess.run(bwrap_cmd, env=env, capture_output=True, text=True, timeout=30)
        calls = json.loads(calls_path.read_text()) if calls_path.exists() else []
        state = json.loads(state_path.read_text())
        return proc, fs, calls, state

    def test_fresh_install_stages_hardened_unit_root_assets_tmpfiles_and_apparmor(self):
        proc, fs, calls, state = self._run_installer(already_active=False, apparmor_enabled=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # Root-owned 0755/0644 staged ORT + models under /usr/local/share/irlume
        for d in (
            fs / "usr/local/share/irlume",
            fs / "usr/local/share/irlume/onnxruntime",
            fs / "usr/local/share/irlume/models",
        ):
            self.assertTrue(d.is_dir() and not d.is_symlink(), d)
            self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o755, d)

        staged_ort = fs / "usr/local/share/irlume/onnxruntime/libonnxruntime.so"
        self.assertEqual(staged_ort.read_bytes(), b"synthetic onnxruntime\n")
        self.assertEqual(stat.S_IMODE(staged_ort.stat().st_mode), 0o644)
        staged_companion = fs / "usr/local/share/irlume/onnxruntime/libonnxruntime_providers_shared.so"
        self.assertEqual(staged_companion.read_bytes(), b"synthetic providers\n")
        self.assertEqual(stat.S_IMODE(staged_companion.stat().st_mode), 0o644)
        for m in MODELS:
            p = fs / "usr/local/share/irlume/models" / m
            self.assertEqual(p.read_bytes(), f"model {m}\n".encode())
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o644)

        # 0700 /var/lib/irlume and tmpfiles.d rule
        state_dir = fs / "var/lib/irlume"
        self.assertTrue(state_dir.is_dir() and not state_dir.is_symlink())
        self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)
        self.assertEqual(
            (fs / "etc/tmpfiles.d/irlume.conf").read_bytes(),
            (ROOT / "packaging/tmpfiles.d/irlume.conf").read_bytes(),
        )
        self.assertIn(["systemd-tmpfiles", "--create", "/etc/tmpfiles.d/irlume.conf"], calls)

        # AppArmor profile installed and loaded when enabled
        aa_dest = fs / "etc/apparmor.d/usr.local.bin.irlumed"
        self.assertEqual(aa_dest.read_bytes(), (ROOT / "packaging/apparmor/usr.local.bin.irlumed").read_bytes())
        self.assertIn(["apparmor_parser", "-r", "/etc/apparmor.d/usr.local.bin.irlumed"], calls)

        # Hardened unit derived from packaging/systemd/irlumed.service
        unit_path = fs / "etc/systemd/system/irlumed.service"
        unit = unit_path.read_text()
        self.assertIn("ExecStart=/usr/local/bin/irlumed\n", unit)
        self.assertIn(
            'Environment="ORT_DYLIB_PATH=/usr/local/share/irlume/onnxruntime/libonnxruntime.so"\n',
            unit,
        )
        self.assertIn('Environment="IRLUME_STATE_DIR=/var/lib/irlume"\n', unit)
        self.assertIn(
            'Environment="IRLUME_MESH_MODEL=/usr/local/share/irlume/models/face_landmark.onnx"\n',
            unit,
        )
        self.assertNotIn("/usr/bin/irlumed", unit)
        self.assertNotIn("=/usr/share/irlume/models/", unit)
        self.assertNotIn("/.local/share/irlume", unit)
        for directive in (
            "NoNewPrivileges=yes",
            "ProtectSystem=full",
            "ConfigurationDirectory=irlume",
            "PrivateTmp=yes",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_FOWNER",
            "UMask=0027",
            "LimitCORE=0",
        ):
            self.assertIn(directive, unit)
        self.assertEqual(
            (fs / "etc/systemd/system/irlumed.socket").read_bytes(),
            (ROOT / "packaging/systemd/irlumed.socket").read_bytes(),
        )

        # Exposure score meets the repo's <= 37 ratchet
        if shutil.which("systemd-analyze"):
            sec = subprocess.run(
                ["systemd-analyze", "security", "--offline=true", "--threshold=37", str(unit_path)],
                capture_output=True, text=True,
            )
            self.assertEqual(sec.returncode, 0, sec.stdout + sec.stderr)

        # Fresh install uses enable --now, not restart
        self.assertIn(["systemctl", "daemon-reload"], calls)
        self.assertIn(["systemctl", "enable", "--now", "irlumed.socket", "irlumed.service"], calls)
        self.assertEqual(state["restarts"], 0)
        self.assertTrue(state["active"])

    def test_upgrade_restarts_already_running_daemon(self):
        proc, fs, calls, state = self._run_installer(already_active=True, apparmor_enabled=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((fs / "etc/apparmor.d/usr.local.bin.irlumed").exists())
        self.assertNotIn(["apparmor_parser", "-r", "/etc/apparmor.d/usr.local.bin.irlumed"], calls)
        reload_idx = calls.index(["systemctl", "daemon-reload"])
        restart_idx = calls.index(["systemctl", "restart", "irlumed.service"])
        self.assertLess(reload_idx, restart_idx)
        self.assertIn(["systemctl", "enable", "irlumed.socket", "irlumed.service"], calls)
        self.assertNotIn(["systemctl", "enable", "--now", "irlumed.socket", "irlumed.service"], calls)
        self.assertEqual(state["restarts"], 1)

    def test_upgrade_rejects_stale_or_unreadable_running_executable(self):
        # PID 1 inside the bwrap pid namespace is our bash process, whose
        # /proc/1/exe is /usr/bin/bash, not /usr/local/bin/irlumed.
        proc, _, _, _ = self._run_installer(already_active=True, apparmor_enabled=False, main_pid="1")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("expected /usr/local/bin/irlumed", proc.stderr)

        # A non-existent/unreadable MainPID must fail closed rather than skip verification.
        proc_missing, _, _, _ = self._run_installer(
            already_active=True, apparmor_enabled=False, main_pid="999999"
        )
        self.assertNotEqual(proc_missing.returncode, 0)
        self.assertIn("failed to inspect /proc/999999/exe", proc_missing.stderr)

    def test_refuses_symlink_sources_and_destinations(self):
        for label, kwargs, needle in (
            ("ort_symlink", {"ort_symlink": True}, "concrete versioned shared object"),
            ("model_symlink", {"model_symlink": True}, "missing or non-regular"),
            ("dest_usr_local_symlink", {"dest_symlink": "usr_local_share_irlume"}, "refusing symlink"),
            ("dest_var_lib_symlink", {"dest_symlink": "var_lib_irlume"}, "refusing symlink"),
        ):
            with self.subTest(case=label):
                proc, _, calls, _ = self._run_installer(**kwargs)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(needle, proc.stderr)
                self.assertNotIn(["systemctl", "daemon-reload"], calls)

    def test_refuses_stranding_non_empty_legacy_state_dir_until_migrated(self):
        proc, fs, calls, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-home/.local/share/irlume",
            populate_legacy_state=True,
            populate_var_lib_state=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("would be stranded", proc.stderr)
        self.assertIn("Migrate state manually", proc.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls)
        # Original unit must remain untouched on refusal.
        unit = (fs / "etc/systemd/system/irlumed.service").read_text()
        self.assertIn("legacy-home/.local/share/irlume", unit)
        self.assertNotIn('Environment="IRLUME_STATE_DIR=/var/lib/irlume"', unit)

        # Once /var/lib/irlume contains migrated state, upgrade succeeds.
        ok, fs_ok, calls_ok, state_ok = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-home/.local/share/irlume",
            populate_legacy_state=True,
            populate_var_lib_state=True,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn(
            'Environment="IRLUME_STATE_DIR=/var/lib/irlume"\n',
            (fs_ok / "etc/systemd/system/irlumed.service").read_text(),
        )
        self.assertEqual(state_ok["restarts"], 1)
        self.assertIn(["systemctl", "daemon-reload"], calls_ok)


if __name__ == "__main__":
    unittest.main()

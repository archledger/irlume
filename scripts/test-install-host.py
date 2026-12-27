#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Isolated bubblewrap regressions for scripts/install-host.sh; never touch the host."""

import functools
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
BINS = (
    "irlumed",
    "irlume",
    "irlume-password-verify",
    "libpam_irlume.so",
    "libpam_irlume_view.so",
)

SHIM_BODY = r'''
import json
import os
from pathlib import Path
import subprocess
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


def spawn_detached(exe: str) -> str:
    proc = subprocess.Popen(
        [exe, "60"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )
    return str(proc.pid)


def resolve_pid_token(token: str) -> str:
    if token == "auto":
        if not state.get("daemon_pid"):
            state["daemon_pid"] = spawn_detached("/usr/local/bin/irlumed")
        return state["daemon_pid"]
    if token == "executor":
        if not state.get("executor_pid"):
            state["executor_pid"] = spawn_detached("/usr/local/libexec/systemd-executor")
        return state["executor_pid"]
    if token == "systemd":
        if not state.get("systemd_pid"):
            state["systemd_pid"] = spawn_detached("/usr/local/libexec/systemd")
        return state["systemd_pid"]
    if token == "executor_deleted":
        if not state.get("executor_deleted_pid"):
            import shutil
            tmp_exe = Path("/tmp/systemd-executor")
            shutil.copy2("/usr/local/libexec/systemd-executor", tmp_exe)
            tmp_exe.chmod(0o755)
            state["executor_deleted_pid"] = spawn_detached(str(tmp_exe))
            tmp_exe.unlink()
        return state["executor_deleted_pid"]
    return token


if name == "systemctl":
    if args == ["is-active", "--quiet", "irlumed.service"]:
        rc = 0 if state["active"] else 3
    elif args == ["is-active", "irlumed.service"]:
        aseq = state.get("active_sequence")
        if aseq:
            aidx = state.get("active_index", 0)
            st = aseq[min(aidx, len(aseq) - 1)]
            state["active_index"] = aidx + 1
            print(st)
            rc = 0 if st == "active" else 3
        elif state["active"]:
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
        state["daemon_pid"] = ""
    elif args == ["show", "-p", "MainPID", "--value", "irlumed.service"]:
        if state.get("show_fails", False):
            rc = 1
        else:
            seq = state.get("main_pid_sequence")
            if seq:
                idx = state.get("show_index", 0)
                token = seq[min(idx, len(seq) - 1)]
                state["show_index"] = idx + 1
            else:
                token = state.get("main_pid", "auto")
            print(resolve_pid_token(token))
    elif args == ["daemon-reload"]:
        state["reloads"] += 1
    else:
        rc = 99
elif name in ("systemd-tmpfiles", "apparmor_parser", "journalctl", "sleep"):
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


@functools.lru_cache(maxsize=1)
def _bwrap_supports_overlay() -> bool:
    res = subprocess.run(
        ["bwrap", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    help_text = (res.stdout or "") + (res.stderr or "")
    return "--overlay-src" in help_text and "--tmp-overlay" in help_text


def _mount_lib_dir(
    cmd: list[str],
    host_dir: str,
    guest_dir: str,
    overrides: dict[str, tuple[str, Path]],
    *,
    need_root_dir: bool = False,
) -> None:
    """Mount a host library directory read-only while overlaying child targets safely."""
    host_path = Path(host_dir)
    if not host_path.exists():
        cmd.extend(["--dir", guest_dir])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])
        return

    if not overrides:
        cmd.extend(["--ro-bind", host_dir, guest_dir])
        return

    all_overrides_exist = all(
        (host_path / name).exists() and not (host_path / name).is_symlink()
        for name in overrides
    )
    if not need_root_dir and all_overrides_exist:
        cmd.extend(["--ro-bind", host_dir, guest_dir])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])
        return

    entries = sorted(os.scandir(host_dir), key=lambda e: e.name)
    if len(entries) <= 1500:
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
    elif _bwrap_supports_overlay():
        cmd.extend(["--overlay-src", host_dir, "--tmp-overlay", guest_dir])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])
    elif all_overrides_exist:
        cmd.extend(["--ro-bind", host_dir, guest_dir])
        for name, (mode, src) in overrides.items():
            cmd.extend([mode, str(src), f"{guest_dir}/{name}"])
    else:
        raise RuntimeError(
            f"Cannot mount {guest_dir} with overrides {sorted(overrides)}: "
            f"{host_dir} has {len(entries)} entries and bwrap lacks --overlay-src/--tmp-overlay"
        )


def _build_bwrap_sandbox(
    root: Path,
    fs: Path,
    *,
    pam_security_symlink: str | None = None,
    lib64_symlink_override: str | None = None,
) -> list[str]:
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

    lib_overrides: dict[str, tuple[str, Path]] = {}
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
    def _populate_release_dir(
        self,
        release_dir: Path,
        *,
        tag: str = "synthetic",
        omit_bins: set[str] | None = None,
        probe_exit: int = 1,
        probe_marker: Path | None = None,
    ) -> None:
        (release_dir / "examples").mkdir(parents=True, exist_ok=True)
        real_sleep = shutil.which("sleep")
        assert real_sleep is not None, "sleep executable required for MainPID exe fixture"
        omit = omit_bins or set()
        for name in BINS:
            if name in omit:
                continue
            p = release_dir / name
            if name == "irlumed":
                shutil.copy2(real_sleep, p)
            else:
                p.write_bytes(f"{tag} {name}\n".encode())
            p.chmod(0o755)
        probe = release_dir / "examples/tflite_runtime_probe"
        if probe_marker is not None:
            probe.write_text(f"#!/bin/sh\necho {tag} > {probe_marker}\nexit {probe_exit}\n")
        else:
            probe.write_text(f"#!/bin/sh\nexit {probe_exit}\n")
        probe.chmod(0o755)

    def _build_fixture_repo(
        self,
        base: Path,
        *,
        repo_subdir: str = "repo",
        omit_bins: set[str] | None = None,
        target_triple: str | None = None,
        external_target_dir: Path | None = None,
        plant_stale_flat: bool = False,
        cargo_config: str | None = None,
        cargo_config_legacy: str | None = None,
        cargo_config_symlink: bool = False,
        probe_marker: Path | None = None,
    ) -> Path:
        repo = base / repo_subdir
        (repo / "scripts").mkdir(parents=True)
        for p in (base, *repo.parents, repo):
            if p == base or base in p.parents:
                p.chmod(0o755)
        shutil.copy2(INSTALLER, repo / "scripts/install-host.sh")
        shutil.copytree(ROOT / "packaging", repo / "packaging")
        (repo / "cameras.d").mkdir()
        (repo / "cameras.d/README.md").write_text("docs\n")
        (repo / "cameras.d/04f2-b6bf.toml").write_text("schema_version = 1\n")
        target_root = external_target_dir if external_target_dir is not None else (repo / "target")
        release_dir = (
            target_root / target_triple / "release"
            if target_triple is not None
            else target_root / "release"
        )
        self._populate_release_dir(
            release_dir,
            tag="bound",
            omit_bins=omit_bins,
            probe_marker=probe_marker,
        )
        if plant_stale_flat:
            self._populate_release_dir(repo / "target/release", tag="stale")
        if cargo_config is not None or cargo_config_legacy is not None:
            (repo / ".cargo").mkdir(parents=True, exist_ok=True)
            (repo / ".cargo").chmod(0o755)
        if cargo_config is not None:
            cfg_path = repo / ".cargo/config.toml"
            if cargo_config_symlink:
                target_cfg = base / "symlinked-cargo-config.toml"
                target_cfg.write_text(cargo_config)
                target_cfg.chmod(0o644)
                cfg_path.symlink_to(target_cfg)
            else:
                cfg_path.write_text(cargo_config)
                cfg_path.chmod(0o644)
        if cargo_config_legacy is not None:
            legacy_cfg_path = repo / ".cargo/config"
            legacy_cfg_path.write_text(cargo_config_legacy)
            legacy_cfg_path.chmod(0o644)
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
        main_pid: str = "auto",
        main_pid_sequence: list[str] | None = None,
        active_sequence: list[str] | None = None,
        show_fails: bool = False,
        with_companion_ort: bool = True,
        existing_unit_state_dir: str | None = None,
        existing_unit_text: str | None = None,
        existing_unit_rel: str = "etc/systemd/system/irlumed.service",
        dropin_files: dict[str, str] | None = None,
        env_files: dict[str, str] | None = None,
        populate_legacy_state: bool = False,
        legacy_files: dict[str, str] | None = None,
        populate_var_lib_state: bool = False,
        var_lib_files: dict[str, str] | None = None,
        ort_mode: str = "external",
        omit_bins: set[str] | None = None,
        dir_modes: dict[str, int] | None = None,
        dir_symlinks: list[str] | None = None,
        target_triple: str | None = None,
        use_external_target_dir: bool = False,
        plant_stale_flat: bool = False,
        cargo_config: str | None = None,
        cargo_config_legacy: str | None = None,
        cargo_config_symlink: bool = False,
        ancestor_cargo_config: tuple[str, int, str] | None = None,
        cargo_home_rel: str | None = None,
        cargo_home_config: str | None = None,
        cargo_home_config_legacy: str | None = None,
        cargo_home_rel_target_dir: str | None = None,
        repo_subdir: str = "repo",
        pam_security_symlink: str | None = None,
        lib64_symlink_override: str | None = None,
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        with_tflite_so: bool = False,
    ):
        temp = tempfile.TemporaryDirectory(prefix="irlume-install-host-")
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        ext_target = (root / "ext-cargo-target") if use_external_target_dir else None
        probe_marker = root / "probe-ran.txt" if with_tflite_so else None
        rendered_cargo_cfg = (
            cargo_config.format(root=root, ext_target=ext_target)
            if cargo_config is not None
            else None
        )
        rendered_cargo_cfg_legacy = (
            cargo_config_legacy.format(root=root, ext_target=ext_target)
            if cargo_config_legacy is not None
            else None
        )
        repo = self._build_fixture_repo(
            root,
            repo_subdir=repo_subdir,
            omit_bins=omit_bins,
            target_triple=target_triple,
            external_target_dir=ext_target,
            plant_stale_flat=plant_stale_flat,
            cargo_config=rendered_cargo_cfg,
            cargo_config_legacy=rendered_cargo_cfg_legacy,
            cargo_config_symlink=cargo_config_symlink,
            probe_marker=probe_marker,
        )
        if ancestor_cargo_config is not None:
            anc_rel, anc_mode, anc_text = ancestor_cargo_config
            anc_dir = root / anc_rel
            anc_dir.mkdir(parents=True, exist_ok=True)
            (anc_dir / ".cargo").mkdir(parents=True, exist_ok=True)
            (anc_dir / ".cargo").chmod(0o755)
            anc_cfg = anc_dir / ".cargo/config.toml"
            anc_cfg.write_text(anc_text.format(root=root, ext_target=ext_target))
            anc_cfg.chmod(0o644)
            os.chmod(anc_dir, anc_mode)
        cargo_home_dir = None
        if cargo_home_rel is not None:
            cargo_home_dir = root / cargo_home_rel
            cargo_home_dir.mkdir(parents=True, exist_ok=True)
            for p in (*cargo_home_dir.parents, cargo_home_dir):
                if p == root or root in p.parents:
                    p.chmod(0o755)
            if cargo_home_config is not None:
                ch_cfg = cargo_home_dir / "config.toml"
                ch_cfg.write_text(cargo_home_config.format(root=root, ext_target=ext_target))
                ch_cfg.chmod(0o644)
            if cargo_home_config_legacy is not None:
                ch_legacy = cargo_home_dir / "config"
                ch_legacy.write_text(cargo_home_config_legacy.format(root=root, ext_target=ext_target))
                ch_legacy.chmod(0o644)
            if cargo_home_rel_target_dir is not None:
                self._populate_release_dir(root / cargo_home_rel_target_dir / "release", tag="cargo-home-rel")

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
            "usr/local/libexec",
            "usr/local/share",
            "usr/libexec",
            "usr/share/polkit-1/actions",
            "usr/share/irlume",
            "usr/lib64/security",
            "var/lib",
            "sys-aa",
            "shims",
        ):
            p = fs / rel
            p.mkdir(parents=True, exist_ok=True)
        for d in (
            fs / "usr",
            fs / "usr/local",
            fs / "usr/local/bin",
            fs / "usr/local/libexec",
            fs / "usr/local/share",
            fs / "usr/libexec",
            fs / "usr/share",
            fs / "usr/share/polkit-1",
            fs / "usr/share/polkit-1/actions",
            fs / "usr/share/irlume",
            fs / "usr/lib64",
            fs / "usr/lib64/security",
            fs / "var",
            fs / "var/lib",
        ):
            d.chmod(0o755)
        if with_tflite_so:
            (fs / "usr/share/irlume/tflite").mkdir(parents=True, exist_ok=True)
            (fs / "usr/share/irlume/tflite/libtensorflowlite_c.so").write_bytes(b"synthetic tflite\n")
        (fs / "usr/lib64/security/pam_permit.so").write_bytes(b"synthetic pam_permit\n")
        (fs / "sys-aa/enabled").write_text("Y\n" if apparmor_enabled else "N\n")
        real_sleep = shutil.which("sleep")
        assert real_sleep is not None
        shutil.copy2(real_sleep, fs / "usr/local/libexec/systemd-executor")
        (fs / "usr/local/libexec/systemd-executor").chmod(0o755)
        shutil.copy2(real_sleep, fs / "usr/local/libexec/systemd")
        (fs / "usr/local/libexec/systemd").chmod(0o755)

        if ort_mode == "inplace":
            staged_dir = fs / "usr/local/share/irlume/onnxruntime"
            staged_dir.mkdir(parents=True, exist_ok=True)
            (staged_dir / "libonnxruntime.so").write_bytes(b"synthetic onnxruntime\n")
            if with_companion_ort:
                (staged_dir / "libonnxruntime_providers_shared.so").write_bytes(b"synthetic providers\n")
            ort_arg = Path("/usr/local/share/irlume/onnxruntime/libonnxruntime.so")
        elif ort_mode == "hardlink":
            staged_dir = fs / "usr/local/share/irlume/onnxruntime"
            staged_dir.mkdir(parents=True, exist_ok=True)
            staged_ort = staged_dir / "libonnxruntime.so"
            os.link(ort_real, staged_ort)
            if with_companion_ort:
                os.link(
                    ort_dir / "libonnxruntime_providers_shared.so",
                    staged_dir / "libonnxruntime_providers_shared.so",
                )
        elif ort_mode == "dest_symlink_to_dir":
            staged_dir = fs / "usr/local/share/irlume/onnxruntime"
            staged_dir.mkdir(parents=True, exist_ok=True)
            decoy_dir = root / "ort-decoy-dir"
            decoy_dir.mkdir(parents=True, exist_ok=True)
            (staged_dir / "libonnxruntime.so").symlink_to(decoy_dir)

        if dest_symlink == "usr_local_share_irlume":
            (fs / "usr/local/share/irlume").symlink_to(root)
        elif dest_symlink == "var_lib_irlume":
            (fs / "var/lib/irlume").symlink_to(root)

        if dir_symlinks:
            decoy = root / "symlink-decoy"
            decoy.mkdir(exist_ok=True)
            for rel in dir_symlinks:
                p = fs / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                if p.exists() or p.is_symlink():
                    if p.is_dir() and not p.is_symlink():
                        shutil.rmtree(p)
                    else:
                        p.unlink()
                p.symlink_to(decoy)

        if dir_modes:
            for rel, mode in dir_modes.items():
                p = fs / rel
                p.mkdir(parents=True, exist_ok=True)
                os.chmod(p, mode)

        if existing_unit_state_dir is not None:
            legacy_dir = root / existing_unit_state_dir
            legacy_dir.mkdir(parents=True, exist_ok=True)
            if populate_legacy_state:
                (legacy_dir / "profiles.json").write_text('{"profiles":[]}\n')
            if legacy_files:
                for rel_name, content in legacy_files.items():
                    dest_p = legacy_dir / rel_name
                    dest_p.parent.mkdir(parents=True, exist_ok=True)
                    dest_p.write_text(content)
            if existing_unit_text is None:
                unit_target = fs / existing_unit_rel
                unit_target.parent.mkdir(parents=True, exist_ok=True)
                unit_target.write_text(
                    "[Unit]\nDescription=legacy irlumed\n[Service]\n"
                    f'Environment="IRLUME_STATE_DIR={legacy_dir}"\n'
                    "ExecStart=/usr/local/bin/irlumed\n"
                )
        if existing_unit_text is not None:
            unit_target = fs / existing_unit_rel
            unit_target.parent.mkdir(parents=True, exist_ok=True)
            unit_target.write_text(existing_unit_text.format(root=root))
        if dropin_files:
            dropin_dir = fs / "etc/systemd/system/irlumed.service.d"
            dropin_dir.mkdir(parents=True, exist_ok=True)
            for fname, content in dropin_files.items():
                (dropin_dir / fname).write_text(content.format(root=root))
        if env_files:
            for rel_name, content in env_files.items():
                ef = root / rel_name
                ef.parent.mkdir(parents=True, exist_ok=True)
                ef.write_text(content.format(root=root))
        if populate_var_lib_state:
            (fs / "var/lib/irlume").mkdir(parents=True, exist_ok=True)
            (fs / "var/lib/irlume").chmod(0o700)
            (fs / "var/lib/irlume/profiles.json").write_text('{"profiles":[]}\n')
        if var_lib_files:
            (fs / "var/lib/irlume").mkdir(parents=True, exist_ok=True)
            (fs / "var/lib/irlume").chmod(0o700)
            for rel_name, content in var_lib_files.items():
                dest_p = fs / "var/lib/irlume" / rel_name
                dest_p.parent.mkdir(parents=True, exist_ok=True)
                dest_p.write_text(content)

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
                    "main_pid_sequence": main_pid_sequence,
                    "active_sequence": active_sequence,
                    "show_fails": show_fails,
                    "show_index": 0,
                    "active_index": 0,
                }
            )
        )
        for cmd in ("systemctl", "systemd-tmpfiles", "apparmor_parser", "journalctl"):
            shim = fs / "shims" / cmd
            shim.write_text(f"#!{sys.executable}\n{SHIM_BODY}")
            shim.chmod(0o755)
        sleep_shim = fs / "shims" / "sleep"
        sleep_shim.write_text("#!/bin/sh\nexit 0\n")
        sleep_shim.chmod(0o755)

        rendered_extra_args = [
            a.format(root=root, ext_target=ext_target) for a in (extra_args or [])
        ]
        rendered_pam_sym = pam_security_symlink.format(root=root) if pam_security_symlink else None
        rendered_lib64_sym = lib64_symlink_override.format(root=root) if lib64_symlink_override else None
        bwrap_cmd = _build_bwrap_sandbox(
            root,
            fs,
            pam_security_symlink=rendered_pam_sym,
            lib64_symlink_override=rendered_lib64_sym,
        ) + [
            "bash", str(repo / "scripts/install-host.sh"), "--ort", str(ort_arg),
            *rendered_extra_args,
        ]
        env = {
            "PATH": f"{fs / 'shims'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "TEST_CALLS": str(calls_path),
            "TEST_STATE": str(state_path),
            "LC_ALL": "C",
        }
        if cargo_home_dir is not None:
            env["CARGO_HOME"] = str(cargo_home_dir)
        if extra_env:
            for k, v in extra_env.items():
                env[k] = v.format(root=root, ext_target=ext_target)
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

        # Both PAM modules are installed (0644) without modifying /etc/pam.d/* greeter stacks.
        pam_auth = fs / "usr/lib64/security/pam_irlume.so"
        pam_view = fs / "usr/lib64/security/pam_irlume_view.so"
        self.assertEqual(pam_auth.read_bytes(), b"bound libpam_irlume.so\n")
        self.assertEqual(stat.S_IMODE(pam_auth.stat().st_mode), 0o644)
        self.assertEqual(pam_view.read_bytes(), b"bound libpam_irlume_view.so\n")
        self.assertEqual(stat.S_IMODE(pam_view.stat().st_mode), 0o644)
        self.assertEqual(sorted(p.name for p in (fs / "etc/pam.d").iterdir()), ["irlume-retry-reset"])

        # Desktop entry was staged with rewritten /usr/local/bin paths and icon installed at 0644.
        desktop = fs / "usr/local/share/applications/io.github.archledger.Irlume.desktop"
        desktop_text = desktop.read_text()
        self.assertIn("Exec=/usr/local/bin/irlume tui\n", desktop_text)
        self.assertIn("TryExec=/usr/local/bin/irlume\n", desktop_text)
        self.assertEqual(stat.S_IMODE(desktop.stat().st_mode), 0o644)
        icon = fs / "usr/local/share/icons/hicolor/scalable/apps/io.github.archledger.Irlume.svg"
        self.assertEqual(icon.read_bytes(), (ROOT / "packaging/desktop/io.github.archledger.Irlume.svg").read_bytes())
        self.assertEqual(stat.S_IMODE(icon.stat().st_mode), 0o644)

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

    def test_legacy_state_guard_handles_multi_assignment_dropins_envfile_and_marker_only_dest(self):
        # Multi-assignment Environment= line must not slip past the guard.
        proc_multi, _, calls_multi, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-multi",
            populate_legacy_state=True,
            existing_unit_text=(
                "[Unit]\nDescription=legacy\n[Service]\n"
                'Environment="IRLUME_LOG=debug" "IRLUME_STATE_DIR={root}/legacy-multi"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            ),
        )
        self.assertNotEqual(proc_multi.returncode, 0)
        self.assertIn("would be stranded", proc_multi.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_multi)

        # Systemd drop-in overriding IRLUME_STATE_DIR must not slip past the guard.
        proc_dropin, _, calls_dropin, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-dropin",
            populate_legacy_state=True,
            existing_unit_text="[Service]\nExecStart=/usr/local/bin/irlumed\n",
            dropin_files={
                "10-state.conf": '[Service]\nEnvironment="IRLUME_STATE_DIR={root}/legacy-dropin"\n',
            },
        )
        self.assertNotEqual(proc_dropin.returncode, 0)
        self.assertIn("would be stranded", proc_dropin.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_dropin)

        # EnvironmentFile= supplying IRLUME_STATE_DIR must not slip past the guard.
        proc_envf, _, calls_envf, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-envfile",
            populate_legacy_state=True,
            existing_unit_text="[Service]\nEnvironmentFile={root}/irlume.env\nExecStart=/usr/local/bin/irlumed\n",
            env_files={"irlume.env": 'IRLUME_STATE_DIR="{root}/legacy-envfile"\n'},
        )
        self.assertNotEqual(proc_envf.returncode, 0)
        self.assertIn("would be stranded", proc_envf.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_envf)

        # Destination containing ONLY .reconcile-timer-armed is NOT migrated state.
        proc_marker, _, calls_marker, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-marker",
            populate_legacy_state=True,
            populate_var_lib_state=False,
            var_lib_files={".reconcile-timer-armed": ""},
        )
        self.assertNotEqual(proc_marker.returncode, 0)
        self.assertIn("would be stranded", proc_marker.stderr)
        self.assertIn("profiles.json", proc_marker.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_marker)

        # Partial migration (missing keyring dir or missing file inside keyring/) must refuse.
        proc_partial, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-partial",
            legacy_files={"profiles.json": '{"profiles":[]}\n', "keyring/alice.sealed": "sealed\n"},
            var_lib_files={"profiles.json": '{"profiles":[]}\n', ".reconcile-timer-armed": ""},
        )
        self.assertNotEqual(proc_partial.returncode, 0)
        self.assertIn("directory keyring not migrated", proc_partial.stderr)

        # Diverged content between legacy state and destination must refuse with a
        # non-destructive reconciliation warning (NEVER a blind cp -a hint).
        proc_diverged, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-diverged",
            legacy_files={"profiles.json": '{"profiles":["alice"]}\n'},
            var_lib_files={"profiles.json": '{"profiles":[]}\n'},
        )
        self.assertNotEqual(proc_diverged.returncode, 0)
        self.assertIn("profiles.json differs", proc_diverged.stderr)
        self.assertIn("Do NOT blindly copy", proc_diverged.stderr)
        self.assertIn("Reconcile state manually", proc_diverged.stderr)
        self.assertNotIn("cp -a", proc_diverged.stderr)

        # Mixed missing + diverged entries must still emit the conflict warning
        # (never cp -a) regardless of traversal order.
        proc_mixed, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-mixed",
            legacy_files={
                "a_missing.json": "missing\n",
                "z_profiles.json": '{"profiles":["legacy"]}\n',
            },
            var_lib_files={
                "z_profiles.json": '{"profiles":["newer"]}\n',
            },
        )
        self.assertNotEqual(proc_mixed.returncode, 0)
        self.assertIn("z_profiles.json differs", proc_mixed.stderr)
        self.assertIn("Do NOT blindly copy", proc_mixed.stderr)
        self.assertNotIn("cp -a", proc_mixed.stderr)

        # Type conflict (regular file vs directory) must also emit conflict warning.
        proc_type, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-type-conflict",
            legacy_files={"keyring": "file-not-dir\n"},
            var_lib_files={"keyring/alice.sealed": "sealed\n"},
        )
        self.assertNotEqual(proc_type.returncode, 0)
        self.assertIn("conflicts with non-regular", proc_type.stderr)
        self.assertIn("Do NOT blindly copy", proc_type.stderr)
        self.assertNotIn("cp -a", proc_type.stderr)

        # Complete verified migration succeeds even with extra marker in /var/lib/irlume.
        proc_complete, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-complete",
            legacy_files={"profiles.json": '{"profiles":[]}\n', "keyring/alice.sealed": "sealed\n"},
            var_lib_files={
                "profiles.json": '{"profiles":[]}\n',
                "keyring/alice.sealed": "sealed\n",
                ".reconcile-timer-armed": "",
            },
        )
        self.assertEqual(proc_complete.returncode, 0, proc_complete.stderr)

    def test_legacy_state_guard_hardening_globs_dropin_overrides_paths_and_usr_local_unit(self):
        # Optional globbed EnvironmentFile= must fail closed BEFORE optional skip.
        for pattern in ("{root}/*.env", "{root}/env?.conf", "{root}/env[0-9].conf"):
            with self.subTest(glob_pattern=pattern):
                proc_glob, _, calls_glob, _ = self._run_installer(
                    already_active=True,
                    apparmor_enabled=False,
                    existing_unit_text=(
                        "[Service]\n"
                        f"EnvironmentFile=-{pattern}\n"
                        "ExecStart=/usr/local/bin/irlumed\n"
                    ),
                )
                self.assertNotEqual(proc_glob.returncode, 0)
                self.assertIn("globbed EnvironmentFile=", proc_glob.stderr)
                self.assertNotIn(["systemctl", "daemon-reload"], calls_glob)

        # Drop-in overriding IRLUME_STATE_DIR must fail closed even after state is migrated
        # (or empty) because systemd would re-apply the drop-in over the new unit on restart.
        proc_dropin_migrated, _, calls_dm, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-dropin-migrated",
            populate_legacy_state=True,
            populate_var_lib_state=True,
            existing_unit_text="[Service]\nExecStart=/usr/local/bin/irlumed\n",
            dropin_files={
                "10-state.conf": '[Service]\nEnvironment="IRLUME_STATE_DIR={root}/legacy-dropin-migrated"\n',
            },
        )
        self.assertNotEqual(proc_dropin_migrated.returncode, 0)
        self.assertIn("Remove or update that drop-in", proc_dropin_migrated.stderr)
        self.assertIn("10-state.conf", proc_dropin_migrated.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_dm)

        # Drop-in EnvironmentFile= overriding IRLUME_STATE_DIR must also fail closed when migrated.
        proc_dropin_envf, _, calls_de, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-dropin-envf",
            populate_legacy_state=True,
            populate_var_lib_state=True,
            existing_unit_text="[Service]\nExecStart=/usr/local/bin/irlumed\n",
            dropin_files={
                "20-envfile.conf": "[Service]\nEnvironmentFile={root}/dropin.env\n",
            },
            env_files={"dropin.env": "IRLUME_STATE_DIR={root}/legacy-dropin-envf\n"},
        )
        self.assertNotEqual(proc_dropin_envf.returncode, 0)
        self.assertIn("Remove or update that drop-in", proc_dropin_envf.stderr)
        self.assertIn("20-envfile.conf", proc_dropin_envf.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_de)

        # Non-absolute IRLUME_STATE_DIR must fail closed.
        proc_rel, _, calls_rel, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_text=(
                "[Service]\n"
                'Environment="IRLUME_STATE_DIR=relative/state"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            ),
        )
        self.assertNotEqual(proc_rel.returncode, 0)
        self.assertIn("non-absolute", proc_rel.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_rel)

        # Multiple trailing slashes on /var/lib/irlume/// normalize cleanly and succeed.
        proc_slashes_ok, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_text=(
                "[Service]\n"
                'Environment="IRLUME_STATE_DIR=/var/lib/irlume///"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            ),
        )
        self.assertEqual(proc_slashes_ok.returncode, 0, proc_slashes_ok.stderr)

        # Multiple trailing slashes on a legacy path still trip the migration guard cleanly.
        proc_slashes_legacy, _, calls_sl, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-slashes",
            populate_legacy_state=True,
            existing_unit_text=(
                "[Service]\n"
                'Environment="IRLUME_STATE_DIR={root}/legacy-slashes///"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            ),
        )
        self.assertNotEqual(proc_slashes_legacy.returncode, 0)
        self.assertIn("would be stranded", proc_slashes_legacy.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_sl)

        # Legacy unit installed under /usr/local/lib/systemd/system is also discovered.
        proc_usr_local, _, calls_ul, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-usr-local",
            existing_unit_rel="usr/local/lib/systemd/system/irlumed.service",
            populate_legacy_state=True,
        )
        self.assertNotEqual(proc_usr_local.returncode, 0)
        self.assertIn("would be stranded", proc_usr_local.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_ul)

    def test_reinstall_with_inplace_or_hardlinked_ort_does_not_self_delete(self):
        for mode in ("inplace", "hardlink"):
            with self.subTest(ort_mode=mode):
                proc, fs, _, _ = self._run_installer(
                    already_active=True,
                    apparmor_enabled=False,
                    with_companion_ort=True,
                    ort_mode=mode,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                ort_dest = fs / "usr/local/share/irlume/onnxruntime/libonnxruntime.so"
                comp_dest = fs / "usr/local/share/irlume/onnxruntime/libonnxruntime_providers_shared.so"
                self.assertEqual(ort_dest.read_bytes(), b"synthetic onnxruntime\n")
                self.assertEqual(comp_dest.read_bytes(), b"synthetic providers\n")
                self.assertEqual(stat.S_IMODE(ort_dest.stat().st_mode), 0o644)
                self.assertEqual(stat.S_IMODE(comp_dest.stat().st_mode), 0o644)
                self.assertEqual(ort_dest.stat().st_nlink, 1)
                self.assertEqual(comp_dest.stat().st_nlink, 1)
                leftovers = list((fs / "usr/local/share/irlume/onnxruntime").glob(".irlume-stage.*"))
                self.assertEqual(leftovers, [])

        # Symlink-to-directory at destination must be replaced atomically via mv -fT
        # rather than moving the staged file inside the symlink target directory.
        proc_sym, fs_sym, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            with_companion_ort=False,
            ort_mode="dest_symlink_to_dir",
        )
        self.assertEqual(proc_sym.returncode, 0, proc_sym.stderr)
        ort_dest_sym = fs_sym / "usr/local/share/irlume/onnxruntime/libonnxruntime.so"
        self.assertTrue(ort_dest_sym.is_file() and not ort_dest_sym.is_symlink())
        self.assertEqual(ort_dest_sym.read_bytes(), b"synthetic onnxruntime\n")
        self.assertEqual(stat.S_IMODE(ort_dest_sym.stat().st_mode), 0o644)
        decoy_dir = fs_sym.parent / "ort-decoy-dir"
        self.assertEqual(list(decoy_dir.iterdir()), [])

    def test_main_pid_verification_handles_zero_query_failure_and_systemd_executor(self):
        # MainPID=0 must never silently pass.
        proc_zero, _, _, _ = self._run_installer(already_active=True, apparmor_enabled=False, main_pid="0")
        self.assertNotEqual(proc_zero.returncode, 0)
        self.assertIn("MainPID=0", proc_zero.stderr)

        # Empty MainPID must fail closed immediately.
        proc_empty, _, _, _ = self._run_installer(already_active=True, apparmor_enabled=False, main_pid="")
        self.assertNotEqual(proc_empty.returncode, 0)
        self.assertIn("invalid MainPID", proc_empty.stderr)

        # Failed systemctl show query must fail closed immediately.
        proc_err, _, _, _ = self._run_installer(already_active=True, apparmor_enabled=False, show_fails=True)
        self.assertNotEqual(proc_err.returncode, 0)
        self.assertIn("failed to query irlumed.service MainPID", proc_err.stderr)

        # Transient MainPID=0 and systemd-executor transitioning to /usr/local/bin/irlumed succeeds.
        proc_trans, _, _, state_trans = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            main_pid_sequence=["0", "executor", "executor", "auto"],
        )
        self.assertEqual(proc_trans.returncode, 0, proc_trans.stderr)
        self.assertEqual(state_trans["show_index"], 4)

        # Stuck in systemd-executor past timeout fails with diagnostic.
        proc_stuck, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            main_pid_sequence=["executor"],
        )
        self.assertNotEqual(proc_stuck.returncode, 0)
        self.assertIn("systemd-executor", proc_stuck.stderr)

        # Transient activating state + systemd (<255) and deleted systemd-executor pre-exec
        # variants transition cleanly to active /usr/local/bin/irlumed.
        proc_variants, _, _, state_variants = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            active_sequence=["activating", "activating", "activating", "active"],
            main_pid_sequence=["0", "systemd", "executor_deleted", "auto"],
        )
        self.assertEqual(proc_variants.returncode, 0, proc_variants.stderr)
        self.assertEqual(state_variants["show_index"], 4)
        self.assertEqual(state_variants["active_index"], 4)

        # Stuck in activating state even with expected exe must fail closed on timeout.
        proc_activating_stuck, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            active_sequence=["activating"],
            main_pid="auto",
        )
        self.assertNotEqual(proc_activating_stuck.returncode, 0)
        self.assertIn("did not reach active state", proc_activating_stuck.stderr)

    def test_refuses_missing_libpam_irlume_so(self):
        proc, fs, calls, _ = self._run_installer(
            apparmor_enabled=False,
            omit_bins={"libpam_irlume.so"},
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("libpam_irlume.so", proc.stderr)
        self.assertFalse((fs / "usr/lib64/security/pam_irlume.so").exists())
        self.assertFalse((fs / "usr/lib64/security/pam_irlume_view.so").exists())
        self.assertNotIn(["systemctl", "daemon-reload"], calls)

    def test_refuses_group_writable_or_symlink_usr_local_ancestors(self):
        for label, rel, mode in (
            ("usr_local_2775_staff", "usr/local", 0o2775),
            ("usr_local_bin_0775", "usr/local/bin", 0o0775),
            ("usr_local_share_0777", "usr/local/share", 0o0777),
            ("usr_local_share_apps_0775", "usr/local/share/applications", 0o0775),
            ("usr_local_share_icons_0775", "usr/local/share/icons", 0o0775),
        ):
            with self.subTest(case=label):
                proc, fs, calls, _ = self._run_installer(
                    apparmor_enabled=False,
                    dir_modes={rel: mode},
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("group-writable or world-writable", proc.stderr)
                self.assertIn("local privilege escalation", proc.stderr)
                self.assertFalse((fs / "usr/local/bin/irlumed").exists())
                self.assertNotIn(["systemctl", "daemon-reload"], calls)

        for label, rel in (
            ("applications_symlink", "usr/local/share/applications"),
            ("icons_symlink", "usr/local/share/icons"),
        ):
            with self.subTest(case=label):
                proc, fs, calls, _ = self._run_installer(
                    apparmor_enabled=False,
                    dir_symlinks=[rel],
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("refusing symlink", proc.stderr)
                self.assertFalse((fs / "usr/local/bin/irlumed").exists())
                self.assertNotIn(["systemctl", "daemon-reload"], calls)

    def test_legacy_state_guard_rejects_systemd_specifiers_and_unescapes_double_percent(self):
        for label, unit_text in (
            ("unit_env_percent_p", '[Service]\nEnvironment="IRLUME_STATE_DIR=/var/lib/%p-legacy"\nExecStart=/usr/local/bin/irlumed\n'),
            ("unit_env_percent_i", '[Service]\nEnvironment="IRLUME_STATE_DIR=/var/lib/%i-legacy"\nExecStart=/usr/local/bin/irlumed\n'),
            ("unit_env_percent_t", '[Service]\nEnvironment="IRLUME_STATE_DIR=%t/irlume"\nExecStart=/usr/local/bin/irlumed\n'),
            ("unit_env_trailing_percent", '[Service]\nEnvironment="IRLUME_STATE_DIR=/var/lib/irlume%"\nExecStart=/usr/local/bin/irlumed\n'),
            ("unit_env_key_specifier", '[Service]\nEnvironment="%p_STATE_DIR=/var/lib/custom"\nExecStart=/usr/local/bin/irlumed\n'),
            ("envfile_optional_percent_p", '[Service]\nEnvironmentFile=-/etc/%p/irlume.env\nExecStart=/usr/local/bin/irlumed\n'),
        ):
            with self.subTest(case=label):
                proc, _, calls, _ = self._run_installer(
                    already_active=True,
                    apparmor_enabled=False,
                    existing_unit_text=unit_text,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("unresolved systemd specifier", proc.stderr)
                self.assertNotIn(["systemctl", "daemon-reload"], calls)

        # Unrelated Environment= assignments carrying systemd specifiers must not
        # block installation when IRLUME_STATE_DIR has no unresolved specifier.
        proc_unrelated, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_text=(
                "[Service]\n"
                'Environment="SERVICE_NAME=%p"\n'
                'Environment="IRLUME_STATE_DIR=/var/lib/irlume" "OTHER_TAG=%i"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            ),
        )
        self.assertEqual(proc_unrelated.returncode, 0, proc_unrelated.stderr)

        # Drop-in with unresolved specifier must also fail closed.
        proc_dropin, _, calls_dropin, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_text="[Service]\nExecStart=/usr/local/bin/irlumed\n",
            dropin_files={
                "10-spec.conf": '[Service]\nEnvironment="IRLUME_STATE_DIR=/var/lib/%p-dropin"\n',
            },
        )
        self.assertNotEqual(proc_dropin.returncode, 0)
        self.assertIn("unresolved systemd specifier", proc_dropin.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_dropin)

        # Escaped %% unescapes to literal % and detects real legacy state in that directory.
        proc_esc, _, calls_esc, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-100%-state",
            populate_legacy_state=True,
            populate_var_lib_state=False,
            existing_unit_text=(
                "[Service]\n"
                'Environment="IRLUME_STATE_DIR={root}/legacy-100%%-state"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            ),
        )
        self.assertNotEqual(proc_esc.returncode, 0)
        self.assertIn("would be stranded", proc_esc.stderr)
        self.assertIn("legacy-100%-state", proc_esc.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_esc)

        # Once that literal % legacy state is migrated, %% succeeds cleanly.
        proc_esc_ok, _, _, _ = self._run_installer(
            already_active=True,
            apparmor_enabled=False,
            existing_unit_state_dir="legacy-100%-state",
            populate_legacy_state=True,
            populate_var_lib_state=True,
            existing_unit_text=(
                "[Service]\n"
                'Environment="IRLUME_STATE_DIR={root}/legacy-100%%-state"\n'
                "ExecStart=/usr/local/bin/irlumed\n"
            ),
        )
        self.assertEqual(proc_esc_ok.returncode, 0, proc_esc_ok.stderr)

    def test_cargo_artifact_directory_binding(self):
        # 1. CARGO_TARGET_DIR + CARGO_BUILD_TARGET installs bound binaries and runs bound probe,
        # ignoring stale flat $REPO/target/release artifacts.
        proc_env, fs_env, _, _ = self._run_installer(
            apparmor_enabled=False,
            target_triple="x86_64-unknown-linux-gnu",
            use_external_target_dir=True,
            plant_stale_flat=True,
            with_tflite_so=True,
            extra_env={
                "CARGO_TARGET_DIR": "{ext_target}",
                "CARGO_BUILD_TARGET": "x86_64-unknown-linux-gnu",
            },
        )
        self.assertEqual(proc_env.returncode, 0, proc_env.stderr)
        self.assertEqual((fs_env / "usr/local/bin/irlume").read_bytes(), b"bound irlume\n")
        self.assertEqual((fs_env / "usr/lib64/security/pam_irlume.so").read_bytes(), b"bound libpam_irlume.so\n")
        self.assertEqual((fs_env.parent / "probe-ran.txt").read_text().strip(), "bound")

        # 2. .cargo/config.toml [build] target-dir and target bind both binaries and probe.
        proc_cfg, fs_cfg, _, _ = self._run_installer(
            apparmor_enabled=False,
            target_triple="x86_64-unknown-linux-gnu",
            use_external_target_dir=True,
            plant_stale_flat=True,
            with_tflite_so=True,
            cargo_config='[build]\ntarget-dir = "{ext_target}"\ntarget = "x86_64-unknown-linux-gnu"\n',
        )
        self.assertEqual(proc_cfg.returncode, 0, proc_cfg.stderr)
        self.assertEqual((fs_cfg / "usr/local/bin/irlume").read_bytes(), b"bound irlume\n")
        self.assertEqual((fs_cfg.parent / "probe-ran.txt").read_text().strip(), "bound")

        # 3. Explicit --target-dir and --target CLI flags work under sudo (no env needed).
        proc_cli, fs_cli, _, _ = self._run_installer(
            apparmor_enabled=False,
            target_triple="x86_64-unknown-linux-gnu",
            use_external_target_dir=True,
            plant_stale_flat=True,
            extra_args=["--target-dir", "{ext_target}", "--target", "x86_64-unknown-linux-gnu"],
        )
        self.assertEqual(proc_cli.returncode, 0, proc_cli.stderr)
        self.assertEqual((fs_cli / "usr/local/bin/irlume").read_bytes(), b"bound irlume\n")

        # 4. Ambiguous checkout with both flat target/release and target/<triple>/release refuses.
        proc_amb, _, calls_amb, _ = self._run_installer(
            apparmor_enabled=False,
            target_triple="x86_64-unknown-linux-gnu",
            plant_stale_flat=True,
        )
        self.assertNotEqual(proc_amb.returncode, 0)
        self.assertIn("ambiguous Cargo release artifacts", proc_amb.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_amb)

    def test_pam_module_dir_merged_usr_and_ancestor_validation(self):
        # 1. Group-writable PAM module directory must fail closed before writing anything.
        proc_gw, fs_gw, calls_gw, _ = self._run_installer(
            apparmor_enabled=False,
            dir_modes={"usr/lib64/security": 0o0775},
        )
        self.assertNotEqual(proc_gw.returncode, 0)
        self.assertIn("group-writable or world-writable", proc_gw.stderr)
        self.assertFalse((fs_gw / "usr/local/bin/irlumed").exists())
        self.assertNotIn(["systemctl", "daemon-reload"], calls_gw)

        # 2. Symlink at leaf PAM module directory (/usr/lib64/security) must fail closed.
        proc_leaf_sym, fs_leaf, calls_leaf, _ = self._run_installer(
            apparmor_enabled=False,
            pam_security_symlink="{root}/fs/usr/lib64/security",
        )
        self.assertNotEqual(proc_leaf_sym.returncode, 0)
        self.assertIn("refusing symlink", proc_leaf_sym.stderr)
        self.assertFalse((fs_leaf / "usr/local/bin/irlumed").exists())
        self.assertNotIn(["systemctl", "daemon-reload"], calls_leaf)

        # 3. Intermediate /usr/lib64 symlink pointing into a group-writable directory must fail closed.
        proc_bad_target, fs_bt, calls_bt, _ = self._run_installer(
            apparmor_enabled=False,
            dir_modes={"usr/lib64": 0o0775},
            lib64_symlink_override="{root}/fs/usr/lib64",
        )
        self.assertNotEqual(proc_bad_target.returncode, 0)
        self.assertIn("group-writable or world-writable", proc_bad_target.stderr)
        self.assertFalse((fs_bt / "usr/local/bin/irlumed").exists())
        self.assertNotIn(["systemctl", "daemon-reload"], calls_bt)

    def test_cargo_config_security_and_edge_cases(self):
        # 1. World-writable ancestor .cargo/config.toml must be skipped (cannot hijack install).
        proc_anc, fs_anc, _, _ = self._run_installer(
            apparmor_enabled=False,
            repo_subdir="untrusted-parent/repo",
            ancestor_cargo_config=(
                "untrusted-parent",
                0o0777,
                '[build]\ntarget-dir = "/nonexistent-attacker-target"\n',
            ),
        )
        self.assertEqual(proc_anc.returncode, 0, proc_anc.stderr)
        self.assertIn("skipping untrusted ancestor Cargo config", proc_anc.stderr)
        self.assertEqual((fs_anc / "usr/local/bin/irlume").read_bytes(), b"bound irlume\n")

        # 2. Symlinked in-repo .cargo/config.toml must fail closed.
        proc_sym, _, calls_sym, _ = self._run_installer(
            apparmor_enabled=False,
            cargo_config='[build]\ntarget = "x86_64-unknown-linux-gnu"\n',
            cargo_config_symlink=True,
        )
        self.assertNotEqual(proc_sym.returncode, 0)
        self.assertIn("refusing untrusted in-repo Cargo config", proc_sym.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_sym)

        # 3. Unsupported top-level build.*, inline build table, and unescaped internal quotes fail closed.
        for label, bad_cfg in (
            ("top_level_dotted", 'build.target-dir = "/tmp/x"\n'),
            ("top_level_inline_table", 'build = {{ target = "x86_64-unknown-linux-gnu" }}\n'),
            ("unescaped_internal_quotes", '[build]\ntarget-dir = "/a" "b"\n'),
        ):
            with self.subTest(case=label):
                proc_bad, _, calls_bad, _ = self._run_installer(
                    apparmor_enabled=False,
                    cargo_config=bad_cfg,
                )
                self.assertNotEqual(proc_bad.returncode, 0)
                self.assertIn("failed to parse [build] settings", proc_bad.stderr)
                self.assertNotIn(["systemctl", "daemon-reload"], calls_bad)

        # 4. Closer multi-target config must not be shadowed by an ancestor single-target config.
        proc_multi, _, calls_multi, _ = self._run_installer(
            apparmor_enabled=False,
            repo_subdir="trusted-parent/repo",
            cargo_config='[build]\ntarget = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"]\n',
            ancestor_cargo_config=(
                "trusted-parent",
                0o0755,
                '[build]\ntarget = "x86_64-unknown-linux-gnu"\n',
            ),
        )
        self.assertNotEqual(proc_multi.returncode, 0)
        self.assertIn("multiple [build].target triples", proc_multi.stderr)
        self.assertNotIn(["systemctl", "daemon-reload"], calls_multi)

        # 5. Relative target-dir in CARGO_HOME always resolves relative to dirname(CARGO_HOME),
        # regardless of whether basename(CARGO_HOME) is ".cargo".
        proc_ch1, fs_ch1, _, _ = self._run_installer(
            apparmor_enabled=False,
            cargo_home_rel="home-dotcargo/.cargo",
            cargo_home_config='[build]\ntarget-dir = "rel-target"\n',
            cargo_home_rel_target_dir="home-dotcargo/rel-target",
        )
        self.assertEqual(proc_ch1.returncode, 0, proc_ch1.stderr)
        self.assertEqual((fs_ch1 / "usr/local/bin/irlume").read_bytes(), b"cargo-home-rel irlume\n")

        proc_ch2, fs_ch2, _, _ = self._run_installer(
            apparmor_enabled=False,
            cargo_home_rel="custom-parent/custom-cargo-home",
            cargo_home_config='[build]\ntarget-dir = "rel-target"\n',
            cargo_home_rel_target_dir="custom-parent/rel-target",
        )
        self.assertEqual(proc_ch2.returncode, 0, proc_ch2.stderr)
        self.assertEqual((fs_ch2 / "usr/local/bin/irlume").read_bytes(), b"cargo-home-rel irlume\n")

        # 6. Cargo config precedence: extensionless `config` wins over `config.toml`
        # in both `.cargo/` and `$CARGO_HOME/`.
        proc_prec1, fs_prec1, _, _ = self._run_installer(
            apparmor_enabled=False,
            target_triple="x86_64-unknown-linux-gnu",
            use_external_target_dir=True,
            cargo_config_legacy='[build]\ntarget-dir = "{ext_target}"\ntarget = "x86_64-unknown-linux-gnu"\n',
            cargo_config='[build]\ntarget-dir = "/nonexistent-toml-loser"\n',
        )
        self.assertEqual(proc_prec1.returncode, 0, proc_prec1.stderr)
        self.assertEqual((fs_prec1 / "usr/local/bin/irlume").read_bytes(), b"bound irlume\n")

        proc_prec2, fs_prec2, _, _ = self._run_installer(
            apparmor_enabled=False,
            cargo_home_rel="prec-home/.cargo",
            cargo_home_config_legacy='[build]\ntarget-dir = "legacy-target"\n',
            cargo_home_config='[build]\ntarget-dir = "/nonexistent-toml-loser"\n',
            cargo_home_rel_target_dir="prec-home/legacy-target",
        )
        self.assertEqual(proc_prec2.returncode, 0, proc_prec2.stderr)
        self.assertEqual((fs_prec2 / "usr/local/bin/irlume").read_bytes(), b"cargo-home-rel irlume\n")


if __name__ == "__main__":
    unittest.main()

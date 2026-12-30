# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Shared bubblewrap mount helpers for isolated installer regression tests."""

import functools
import os
from pathlib import Path
import subprocess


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

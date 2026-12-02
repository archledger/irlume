#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Check an Arch capable base package built with IRLUME_LITERT_CAPABLE=1.

  python3 -B packaging/arch/test-litert-packages.py --base BASE.pkg.tar.zst
  python3 -B packaging/arch/test-litert-packages.py --self-test

The base must carry the activation receipt the daemon reads
(usr/share/irlume/backend-activation-v1.json) in Debian's one-line form
(packaging/debian/build-deb.sh), with hashes equal to the archive's own
daemon, service, socket and ORT drop-in; the units and the drop-in must be
the repository's; .PKGINFO must provide exactly one
irlume-backend-activation-v1-<sha256 of the receipt> and exactly one
irlume-litert-abi-v1=<MAJOR.MINOR.PATCH>, the Cargo application version the
payload marker is written from; and the daemon must be stripped (no .symtab),
so the hash is the installed file's. Archives are read
with bsdtar and the daemon with readelf.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DROP_IN = ROOT / "packaging" / "arch" / "10-ort.conf"
SERVICE = ROOT / "packaging" / "systemd" / "irlumed.service"
SOCKET = ROOT / "packaging" / "systemd" / "irlumed.socket"

DAEMON_PATH = "usr/bin/irlumed"
SERVICE_PATH = "usr/lib/systemd/system/irlumed.service"
SOCKET_PATH = "usr/lib/systemd/system/irlumed.socket"
DROP_IN_PATH = "usr/lib/systemd/system/irlumed.service.d/10-ort.conf"
RECEIPT_PATH = "usr/share/irlume/backend-activation-v1.json"
CAPABILITY = "irlume-backend-activation-v1-"
ABI = "irlume-litert-abi-v1"
# The Cargo application version the base was built from, never its pkgver:
# MAJOR.MINOR.PATCH, as the PKGBUILD's _irlume_app_version accepts it.
ABI_PROVIDE = re.compile(rf"{re.escape(ABI)}=(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
RECEIPT_KEYS = ("version", "daemon_sha256", "service_sha256", "socket_sha256", "ort_drop_in_sha256")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def receipt_line(daemon: str, service: str, socket: str, drop_in: str) -> bytes:
    """The receipt as build-deb.sh writes it: one line and a newline."""
    return (
        f'{{"version":1,"daemon_sha256":"{daemon}","service_sha256":"{service}",'
        f'"socket_sha256":"{socket}","ort_drop_in_sha256":"{drop_in}"}}\n'
    ).encode()


def modes(archive: Path) -> dict[str, int]:
    """Each regular file's mode in `archive`, from bsdtar's mtree view."""
    listing = subprocess.run(
        ["bsdtar", "-cf", "-", "--format=mtree", "--options", "!all,type,mode", f"@{archive}"],
        check=True, capture_output=True, text=True,
    ).stdout
    result = {}
    for line in listing.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#") or "type=file" not in fields:
            continue
        mode = next(f for f in fields if f.startswith("mode="))
        result[fields[0].removeprefix("./")] = int(mode.removeprefix("mode="), 8)
    return result


def check_base(archive: Path) -> list[str]:
    """Every way `archive` is not a correct capable base, as a sentence."""
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        subprocess.run(["bsdtar", "-xf", str(archive), "-C", tmp], check=True)

        def read(path: str) -> bytes | None:
            file = tree / path
            if file.is_symlink() or not file.is_file():
                problems.append(f"{path} is missing or not a regular file")
                return None
            return file.read_bytes()

        daemon, service, socket, drop_in, receipt, pkginfo = (
            read(p) for p in (DAEMON_PATH, SERVICE_PATH, SOCKET_PATH, DROP_IN_PATH, RECEIPT_PATH, ".PKGINFO")
        )
        if None in (daemon, service, socket, drop_in, receipt, pkginfo):
            return problems
        assert daemon and service and socket and drop_in and receipt and pkginfo is not None

        if service != SERVICE.read_bytes():
            problems.append(f"{SERVICE_PATH} differs from packaging/systemd/irlumed.service")
        if socket != SOCKET.read_bytes():
            problems.append(f"{SOCKET_PATH} differs from packaging/systemd/irlumed.socket")
        if drop_in != DROP_IN.read_bytes():
            problems.append(f"{DROP_IN_PATH} differs from packaging/arch/10-ort.conf")

        try:
            decoded = json.loads(receipt)
        except ValueError as error:
            problems.append(f"the receipt does not decode: {error}")
            decoded = None
        if decoded is not None:
            if not isinstance(decoded, dict) or tuple(decoded) != RECEIPT_KEYS or decoded["version"] != 1:
                problems.append(f"the receipt's fields are not exactly {', '.join(RECEIPT_KEYS)} with version 1")
            for key, data in (
                ("daemon_sha256", daemon),
                ("service_sha256", service),
                ("socket_sha256", socket),
                ("ort_drop_in_sha256", drop_in),
            ):
                if isinstance(decoded, dict) and decoded.get(key) != sha256(data):
                    problems.append(f"the receipt's {key} is not the archive's file")
        expected = receipt_line(sha256(daemon), sha256(service), sha256(socket), sha256(drop_in))
        if receipt != expected:
            problems.append("the receipt is not Debian's one-line form with the archive's hashes")

        mode = modes(archive)
        for path in (RECEIPT_PATH, DROP_IN_PATH):
            if mode.get(path) != 0o644:
                problems.append(f"{path} has mode {oct(mode.get(path, 0))}, not 0o644")

        provides = [
            line.split(" = ", 1)[1]
            for line in pkginfo.decode().splitlines()
            if line.startswith("provides = ")
        ]
        capabilities = [value for value in provides if value.startswith(CAPABILITY)]
        if capabilities != [CAPABILITY + sha256(receipt)]:
            problems.append(
                f".PKGINFO provides {capabilities}, not exactly one {CAPABILITY}<sha256 of the receipt>"
            )

        abi = [value for value in provides if value.startswith(ABI)]
        if len(abi) != 1:
            problems.append(f".PKGINFO provides {abi}, not exactly one {ABI}=<application version>")
        elif not ABI_PROVIDE.fullmatch(abi[0]):
            problems.append(f".PKGINFO provides {abi[0]!r}, not {ABI}=<MAJOR.MINOR.PATCH application version>")

        sections = subprocess.run(
            ["readelf", "-S", "-W", str(tree / DAEMON_PATH)], capture_output=True, text=True,
        )
        if sections.returncode != 0:
            problems.append(f"readelf cannot read {DAEMON_PATH}: {sections.stderr.strip()}")
        elif ".symtab" in sections.stdout:
            problems.append(f"{DAEMON_PATH} has a .symtab: it was not stripped")
    return problems


def synthetic_elf(symtab: bool) -> bytes:
    """A small x86-64 ELF, with or without a .symtab section."""
    if not symtab:
        return b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
            "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0
        )
    names = b"\0.shstrtab\0.symtab\0"
    symbols = bytes(24)
    names_at = 64
    symbols_at = names_at + len(names)
    headers_at = symbols_at + len(symbols)
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, headers_at, 0, 64, 56, 0, 64, 3, 1
    )
    section = struct.Struct("<IIQQQQIIQQ")
    table = (
        section.pack(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        + section.pack(1, 3, 0, 0, names_at, len(names), 0, 0, 1, 0)
        + section.pack(11, 2, 0, 0, symbols_at, len(symbols), 1, 1, 8, 24)
    )
    return header + names + symbols + table


def build_archive(
    directory: Path,
    name: str,
    *,
    wrong_drop_in: bool = False,
    symtab: bool = False,
    abi: tuple[str, ...] = (f"{ABI}=0.16.0",),
) -> Path:
    """A synthetic capable base package built with bsdtar."""
    tree = directory / name
    daemon = synthetic_elf(symtab)
    files = {
        DAEMON_PATH: (daemon, 0o755),
        SERVICE_PATH: (SERVICE.read_bytes(), 0o644),
        SOCKET_PATH: (SOCKET.read_bytes(), 0o644),
        DROP_IN_PATH: (DROP_IN.read_bytes(), 0o644),
    }
    drop_in_hash = sha256(b"a different drop-in\n") if wrong_drop_in else sha256(DROP_IN.read_bytes())
    receipt = receipt_line(sha256(daemon), sha256(SERVICE.read_bytes()), sha256(SOCKET.read_bytes()), drop_in_hash)
    files[RECEIPT_PATH] = (receipt, 0o644)
    files[".PKGINFO"] = (
        (
            f"pkgname = irlume-git\npkgver = 0.16.0.r139.g3a88567d-1\narch = x86_64\n"
            f"provides = irlume=0.16.0.r139.g3a88567d\nprovides = {CAPABILITY}{sha256(receipt)}\n"
            + "".join(f"provides = {value}\n" for value in abi)
        ).encode(),
        0o644,
    )
    for path, (data, mode) in files.items():
        file = tree / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        file.chmod(mode)
    archive = directory / f"{name}.pkg.tar.zst"
    subprocess.run(["bsdtar", "--zstd", "-cf", str(archive), "-C", str(tree), ".PKGINFO", "usr"], check=True)
    return archive


PKGBUILD = ROOT / "packaging" / "arch" / "PKGBUILD"
HASH_REFUSAL = "is not 64 lowercase hexadecimal characters"


def run_pkgbuild_helper(script: str, *args: str, path: str | None = None) -> subprocess.CompletedProcess[str]:
    """`script` in bash with errexit, as makepkg runs package(), after sourcing the PKGBUILD."""
    env = None
    if path is not None:
        env = {"PATH": path, "LC_ALL": "C"}
    return subprocess.run(
        [shutil.which("bash") or "bash", "-c", f"set -o errexit -o errtrace; source \"$1\"; shift; {script}", "bash", str(PKGBUILD), *args],
        capture_output=True, text=True, env=env,
    )


def pkgbuild_failures(directory: Path) -> list[str]:
    """The capable block's helpers: one well-formed application version, and only 64-hex hashes."""
    failures = []
    show_version = '_irlume_app_version found "$1"; printf "%s" "$found"'
    good = '[package]\nversion = "9.9.9"\n\n[workspace.package]\nversion = "0.16.0"\nedition = "2021"\n' \
        '\n[workspace.dependencies]\nfoo = { version = "1.2.3" }\n[other]\nversion = "7.7.7"\n'
    cases = [
        ("version-correct", good, 0, "0.16.0"),
        ("version-missing", '[workspace.package]\nedition = "2021"\n[package]\nversion = "0.16.0"\n', 1, None),
        ("version-duplicate", '[workspace.package]\nversion = "0.16.0"\nversion = "0.16.1"\n', 1, None),
        ("version-empty", '[workspace.package]\nversion = ""\n', 1, None),
        ("version-short", '[workspace.package]\nversion = "0.16"\n', 1, None),
        ("version-prerelease", '[workspace.package]\nversion = "0.16.0-rc.1"\n', 1, None),
        ("version-leading-zero", '[workspace.package]\nversion = "0.016.0"\n', 1, None),
        ("version-trailing", '[workspace.package]\nversion = "0.16.0" # x\n', 1, None),
    ]
    for name, text, expected, output in cases:
        manifest = directory / f"{name}.toml"
        manifest.write_text(text)
        result = run_pkgbuild_helper(show_version, str(manifest))
        if result.returncode != expected:
            failures.append(f"{name}: exit {result.returncode}, expected {expected}\n{result.stderr}")
        elif expected == 0 and result.stdout != output:
            failures.append(f"{name}: printed {result.stdout!r}, expected {output!r}")
        elif expected != 0 and "[workspace.package] version" not in result.stderr:
            failures.append(f"{name}: refused without naming [workspace.package] version\n{result.stderr}")
    result = run_pkgbuild_helper(show_version, str(directory / "absent.toml"))
    if result.returncode != 1 or "[workspace.package] version" not in result.stderr:
        failures.append(f"version-absent-file: exit {result.returncode}\n{result.stderr}")

    # Exit 1 and the guard's own sentence: "command not found" (127) is not a refusal.
    show_hash = '_irlume_sha256 digest "$1"; printf "%s" "$digest"'
    data = directory / "hashed"
    data.write_bytes(b"irlume\n")
    result = run_pkgbuild_helper(show_hash, str(data))
    if result.returncode != 0 or result.stdout != sha256(b"irlume\n"):
        failures.append(f"hash-correct: exit {result.returncode}, printed {result.stdout!r}\n{result.stderr}")
    result = run_pkgbuild_helper(show_hash, str(directory / "absent"))
    if result.returncode != 1 or HASH_REFUSAL not in result.stderr:
        failures.append(f"hash-absent-file: exit {result.returncode}\n{result.stderr}")
    bin_dir = directory / "fake-bin"
    bin_dir.mkdir()
    for tool in ("cut", "awk", "cat"):
        real = shutil.which(tool)
        if real is None:
            failures.append(f"hash fixtures need {tool}")
            return failures
        (bin_dir / tool).symlink_to(real)
    for name, body in (
        ("hash-empty", "exit 0"),
        ("hash-uppercase", f"printf '%s  -\\n' {sha256(b'x').upper()}"),
        ("hash-short", "printf 'abc  -\\n'"),
        ("hash-failed", "exit 1"),
    ):
        fake = bin_dir / "sha256sum"
        fake.write_text(f"#!/bin/bash\ncat > /dev/null\n{body}\n")
        fake.chmod(0o755)
        result = run_pkgbuild_helper(show_hash, str(data), path=str(bin_dir))
        if result.returncode != 1 or HASH_REFUSAL not in result.stderr:
            failures.append(f"{name}: exit {result.returncode}, printed {result.stdout!r}\n{result.stderr}")
    return failures


def self_test() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        # (name, options, exit, a diagnostic the refusal must print). A
        # traceback is not a refusal: each refusal must name its reason.
        for name, options, expected, diagnostic in (
            ("correct", {}, 0, None),
            ("wrong-drop-in", {"wrong_drop_in": True}, 1, "the receipt's ort_drop_in_sha256 is not the archive's file"),
            ("unstripped", {"symtab": True}, 1, f"{DAEMON_PATH} has a .symtab"),
            ("abi-missing", {"abi": ()}, 1, ABI),
            ("abi-duplicate", {"abi": (f"{ABI}=0.16.0", f"{ABI}=0.16.0")}, 1, ABI),
            ("abi-empty", {"abi": (f"{ABI}=",)}, 1, ABI),
            ("abi-bare", {"abi": (ABI,)}, 1, ABI),
            ("abi-package-version", {"abi": (f"{ABI}=0.16.0.r139.g3a88567d",)}, 1, ABI),
            ("abi-release", {"abi": (f"{ABI}=0.16.0-1",)}, 1, ABI),
        ):
            archive = build_archive(directory, name, **options)
            result = subprocess.run(
                [sys.executable, "-B", __file__, "--base", str(archive)], capture_output=True, text=True,
            )
            if result.returncode != expected:
                failures.append(f"{name}: exit {result.returncode}, expected {expected}\n{result.stderr}")
            elif "Traceback" in result.stderr:
                failures.append(f"{name}: the checker raised\n{result.stderr}")
            elif expected == 0 and result.stdout != "ok\n":
                failures.append(f"{name}: printed {result.stdout!r}, expected 'ok'")
            elif diagnostic is not None and not any(
                line.startswith("test-litert-packages: ") and diagnostic in line
                for line in result.stderr.splitlines()
            ):
                failures.append(f"{name}: refused without the diagnostic {diagnostic!r}\n{result.stderr}")
        failures += pkgbuild_failures(directory)
    for failure in failures:
        print(f"self-test: {failure}", file=sys.stderr)
    if not failures:
        print("self-test: ok")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--base", type=Path, help="the capable base package (.pkg.tar.zst)")
    group.add_argument("--self-test", action="store_true", help="check this checker on synthetic archives")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    problems = check_base(args.base)
    for problem in problems:
        print(f"test-litert-packages: {problem}", file=sys.stderr)
    if not problems:
        print("ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

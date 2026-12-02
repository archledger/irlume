#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Check an Arch capable base package built with IRLUME_LITERT_CAPABLE=1.

  python3 -B packaging/arch/test-litert-packages.py --base BASE.pkg.tar.zst
  python3 -B packaging/arch/test-litert-packages.py --base BASE.pkg.tar.zst --payload PAYLOAD.pkg.tar.zst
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

With --payload, the LiteRT payload built by
packaging/debian/build-litert-backend.sh --format archlinux must carry the
base's full version ([epoch:]pkgver-pkgrel) as its own pkgver and once in its
file name, depend on exactly irlume=<that version> and the base's capability,
hold exactly the manifest's files, and mark payload-abi with the base's
application version (its irlume-litert-abi-v1 provide). Its runtime must be an
x86-64 ET_DYN with no text relocation, no ISA need above x86-64-baseline and
no GLIBC_, GLIBCXX_ or CXXABI_ need above the arch floor in
packaging/litert-symbol-floors.json; only then is it loaded with dlopen and
TfLiteVersion called.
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

MANIFEST = ROOT / "packaging" / "debian" / "nfpm-litert-backend.yaml"
FLOORS = ROOT / "packaging" / "litert-symbol-floors.json"
FAMILY = "arch"
PAYLOAD_NAME = "irlume-litert-backend"
RUNTIME_PATH = "usr/lib/irlume/litert-v1/libtensorflowlite_c.so"
PAYLOAD_ABI_PATH = "usr/share/irlume/litert-v1/payload-abi"
# The synthetic base's full version: a nightly pkgver whose VCS suffix makes
# it differ from the 0.16.0 application version, and its pkgrel.
BASE_VERSION = "0.16.0.r139.g3a88567d-1"


def manifest_destinations() -> set[str]:
    """The manifest's contents destinations, without the leading slash."""
    return {
        line.split("dst: /", 1)[1].strip()
        for line in MANIFEST.read_text().splitlines()
        if line.strip().startswith("dst: /")
    }


def needed_versions(readelf_v: str) -> list[str]:
    """The Name: entries of the version needs section in `readelf -V --wide` output."""
    names, inside = [], False
    for line in readelf_v.splitlines():
        if line.startswith("Version ") and " section " in line:
            inside = line.startswith("Version needs section")
        elif inside and (match := re.search(r"\bName: (\S+)", line)):
            names.append(match.group(1))
    return names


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


def pkginfo_values(pkginfo: str, key: str) -> list[str]:
    """Every value of `key` in a .PKGINFO, in order."""
    return [line.split(" = ", 1)[1] for line in pkginfo.splitlines() if line.startswith(f"{key} = ")]


PT_DYNAMIC, PT_NOTE = 2, 4
DT_TEXTREL, DT_FLAGS, DF_TEXTREL = 22, 30, 0x4
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_X86_ISA_1_NEEDED = 0xC0008002
# The pre-2.36 binutils ISA property, whose bits are not the x86-64 levels.
GNU_PROPERTY_X86_ISA_1_NEEDED_OLD = 0xC0000002
X86_ISA_1_BASELINE = 0x1


def elf_problems(data: bytes) -> list[str]:
    """How `data` is not an x86-64 ELF shared object with no text relocation and a baseline ISA."""
    name = RUNTIME_PATH
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return [f"{name} is not a little-endian ELF64 file"]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    problems = []
    if e_type != 3:
        problems.append(f"{name} has ELF type {e_type}, not ET_DYN (a shared object)")
    if e_machine != 62:
        problems.append(f"{name} has ELF machine {e_machine}, not x86-64")
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    segments = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize) for i in range(phnum)]
    try:
        for p_type, _, p_offset, _, _, p_filesz, _, p_align in segments:
            if p_type == PT_DYNAMIC:
                for at in range(p_offset, p_offset + p_filesz, 16):
                    tag, value = struct.unpack_from("<qQ", data, at)
                    if tag == 0:
                        break
                    if tag == DT_TEXTREL or (tag == DT_FLAGS and value & DF_TEXTREL):
                        problems.append(f"{name} has a text relocation (DT_TEXTREL or DF_TEXTREL)")
            elif p_type == PT_NOTE:
                problems += isa_problems(data[p_offset:p_offset + p_filesz], 8 if p_align == 8 else 4)
    except struct.error:
        problems.append(f"{name} has a truncated dynamic or note segment")
    return problems


def isa_problems(notes: bytes, align: int) -> list[str]:
    """ISA-needed properties above x86-64-baseline in one PT_NOTE segment."""
    problems, at = [], 0
    pad = lambda n: (n + align - 1) & ~(align - 1)  # noqa: E731
    while at + 12 <= len(notes):
        namesz, descsz, kind = struct.unpack_from("<III", notes, at)
        owner = notes[at + 12:at + 12 + namesz]
        # Offsets from the aligned segment start: an 8-aligned note's
        # descriptor follows "GNU\0" at 16, not at 12 + pad(4) = 20.
        desc_at = pad(at + 12 + namesz)
        desc = notes[desc_at:desc_at + descsz]
        at = pad(desc_at + descsz)
        if owner != b"GNU\0" or kind != NT_GNU_PROPERTY_TYPE_0:
            continue
        position = 0
        while position + 8 <= len(desc):
            pr_type, pr_datasz = struct.unpack_from("<II", desc, position)
            value = desc[position + 8:position + 8 + pr_datasz]
            position += 8 + ((pr_datasz + 7) & ~7)
            if pr_type == GNU_PROPERTY_X86_ISA_1_NEEDED and len(value) >= 4:
                needed, = struct.unpack_from("<I", value)
                if needed & ~X86_ISA_1_BASELINE:
                    problems.append(
                        f"{RUNTIME_PATH} declares an x86 ISA need {needed:#x} above the x86-64 baseline"
                    )
            elif pr_type == GNU_PROPERTY_X86_ISA_1_NEEDED_OLD:
                problems.append(f"{RUNTIME_PATH} declares a pre-x86-64-level ISA need, which is not read")
    return problems


SYMBOL_VERSION = re.compile(r"(GLIBCXX|GLIBC|CXXABI)_(.+)")


def floor_problems(library: Path) -> list[str]:
    """Each GLIBC_, GLIBCXX_ or CXXABI_ need of `library` above the family's floor."""
    floors = json.loads(FLOORS.read_text())[FAMILY]
    result = subprocess.run(
        ["readelf", "-V", "--wide", str(library)], capture_output=True, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    if result.returncode != 0:
        return [f"readelf -V cannot read {RUNTIME_PATH}: {result.stderr.strip()}"]
    problems = []
    for name in needed_versions(result.stdout):
        match = SYMBOL_VERSION.fullmatch(name)
        if match is None:
            continue
        floor = floors[match.group(1).lower()]
        if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", match.group(2)):
            problems.append(f"{RUNTIME_PATH} needs {name}, which is not a dotted version to compare with the {FAMILY} floor")
            continue
        if tuple(map(int, match.group(2).split("."))) > tuple(map(int, floor.split("."))):
            problems.append(f"{RUNTIME_PATH} needs {name} above the {FAMILY} floor {floor}")
    return problems


LOAD = """\
import ctypes, sys
library = ctypes.CDLL(sys.argv[1])
version = library.TfLiteVersion
version.restype = ctypes.c_char_p
answer = version()
if not answer:
    sys.exit("TfLiteVersion returned nothing")
print(answer.decode())
"""


def load_problems(library: Path) -> list[str]:
    """dlopen `library` in a child and call TfLiteVersion, so a crash is a refusal."""
    result = subprocess.run([sys.executable, "-I", "-B", "-c", LOAD, str(library)], capture_output=True, text=True)
    if result.returncode != 0 or not result.stdout.strip():
        detail = (result.stderr.strip().splitlines() or [f"exit {result.returncode}"])[-1]
        return [f"dlopen of {RUNTIME_PATH} and its TfLiteVersion call failed: {detail}"]
    return []


def entries(archive: Path) -> dict[str, str]:
    """Each member of `archive` and its type, from bsdtar's mtree view."""
    listing = subprocess.run(
        ["bsdtar", "-cf", "-", "--format=mtree", "--options", "!all,type", f"@{archive}"],
        check=True, capture_output=True, text=True,
    ).stdout
    result = {}
    for line in listing.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        kind = next((f.removeprefix("type=") for f in fields if f.startswith("type=")), "")
        result[fields[0].removeprefix("./")] = kind
    return result


def check_payload(base: Path, payload: Path) -> list[str]:
    """Every way `payload` is not this base's LiteRT payload, as a sentence."""
    base_info = subprocess.run(["bsdtar", "-xOf", str(base), ".PKGINFO"], capture_output=True, text=True)
    if base_info.returncode != 0:
        return [f"cannot read the base's .PKGINFO: {base_info.stderr.strip()}"]
    versions = pkginfo_values(base_info.stdout, "pkgver")
    provides = pkginfo_values(base_info.stdout, "provides")
    capabilities = [value for value in provides if value.startswith(CAPABILITY)]
    abi = [value for value in provides if value.startswith(ABI)]
    if len(versions) != 1 or len(capabilities) != 1 or len(abi) != 1 or not ABI_PROVIDE.fullmatch(abi[0]):
        return ["the base does not have one pkgver, one capability and one well-formed ABI provide"]
    full, capability = versions[0], capabilities[0]
    app_version = abi[0].removeprefix(f"{ABI}=")
    upstream = full.split(":", 1)[-1].rsplit("-", 1)[0]

    problems: list[str] = []
    expected_name = f"{PAYLOAD_NAME}-{full}-x86_64.pkg.tar.zst"
    if payload.name != expected_name:
        problems.append(f"the payload's file name is {payload.name}, not {expected_name}")
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        subprocess.run(["bsdtar", "-xf", str(payload), "-C", tmp], check=True)
        info_file = tree / ".PKGINFO"
        if info_file.is_symlink() or not info_file.is_file():
            return problems + ["the payload has no .PKGINFO"]
        info = info_file.read_text()
        for key, expected in (("pkgname", [PAYLOAD_NAME]), ("pkgver", [full]), ("arch", ["x86_64"])):
            if pkginfo_values(info, key) != expected:
                problems.append(f"the payload's .PKGINFO {key} is {pkginfo_values(info, key)}, not {expected}")
        depends = pkginfo_values(info, "depend")
        if sorted(depends) != sorted([f"irlume={full}", capability]):
            problems.append(f"the payload's .PKGINFO depend is {depends}, not irlume={full} and {capability}")

        kinds = entries(payload)
        files = {path for path, kind in kinds.items() if kind == "file" and not path.startswith(".")}
        others = sorted(path for path, kind in kinds.items() if kind not in ("file", "dir"))
        if others:
            problems.append(f"the payload has members that are not files or directories: {others}")
        destinations = manifest_destinations()
        if files != destinations:
            problems.append(
                f"the payload's files differ from the manifest's contents: extra {sorted(files - destinations)},"
                f" missing {sorted(destinations - files)}"
            )

        marker = tree / PAYLOAD_ABI_PATH
        expected_marker = f"irlume-litert-v1 {app_version}\n".encode()
        if marker.is_symlink() or not marker.is_file():
            problems.append(f"{PAYLOAD_ABI_PATH} is missing or not a regular file")
        elif marker.read_bytes() != expected_marker:
            problems.append(f"{PAYLOAD_ABI_PATH} is {marker.read_bytes()!r}, not {expected_marker!r}")
            if upstream != app_version and marker.read_bytes() == f"irlume-litert-v1 {upstream}\n".encode():
                problems.append(f"{PAYLOAD_ABI_PATH} carries the package version {upstream}, not the application version")

        runtime = tree / RUNTIME_PATH
        if runtime.is_symlink() or not runtime.is_file():
            problems.append(f"{RUNTIME_PATH} is missing or not a regular file")
            return problems
        # The load runs only on a runtime that passed every static check.
        static = elf_problems(runtime.read_bytes())
        static += floor_problems(runtime) if not static else []
        problems += static or load_problems(runtime)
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
    pkgver: str = BASE_VERSION,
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
            f"pkgname = irlume-git\npkgver = {pkgver}\narch = x86_64\n"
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


def base_capability(base: Path) -> str:
    """The base's capability provide, read back from its .PKGINFO."""
    pkginfo = subprocess.run(["bsdtar", "-xOf", str(base), ".PKGINFO"], check=True, capture_output=True, text=True)
    return next(
        line.removeprefix("provides = ")
        for line in pkginfo.stdout.splitlines()
        if line.startswith(f"provides = {CAPABILITY}")
    )


class FixtureError(Exception):
    """A self-test fixture could not be built: the self-test fails, never skips."""


def compile_runtime(directory: Path, name: str, source: str, *flags: str) -> Path:
    """`source` built with the system C compiler; a missing compiler fails the self-test."""
    compiler = shutil.which("cc")
    if compiler is None:
        raise FixtureError("the ELF fixtures need the system C compiler (cc), which is missing")
    source_file = directory / f"{name}.c"
    source_file.write_text(source)
    output = directory / f"{name}.so"
    result = subprocess.run([compiler, *flags, "-o", str(output), str(source_file)], capture_output=True, text=True)
    if result.returncode != 0 or not output.is_file():
        raise FixtureError(f"cc could not build the {name} fixture:\n{result.stderr}")
    return output


def section_range(data: bytes, wanted: str) -> tuple[int, int]:
    """The file offsets [start, end) of the ELF64 section named `wanted`."""
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    header = struct.Struct("<IIQQQQIIQQ")
    names_at = header.unpack_from(data, shoff + shstrndx * shentsize)[4]
    for index in range(shnum):
        name, _, _, _, offset, size, *_ = header.unpack_from(data, shoff + index * shentsize)
        if data[names_at + name:].split(b"\0", 1)[0].decode() == wanted:
            return offset, offset + size
    raise FixtureError(f"no {wanted} section")


def version_needs(library: Path) -> list[str]:
    """The names readelf -V --wide lists in `library`'s .gnu.version_r section."""
    result = subprocess.run(["readelf", "-V", "--wide", str(library)], capture_output=True, text=True)
    if result.returncode != 0:
        raise FixtureError(f"readelf -V cannot read {library}: {result.stderr}")
    return needed_versions(result.stdout)


# pthread_create's default version is GLIBC_2.34 (glibc 2.34 moved it into
# libc), so this runtime needs exactly the Arch floor; it exports
# TfLiteVersion, so the correct payload loads and answers.
RUNTIME_SOURCE = """\
#include <pthread.h>
static void *run(void *arg) { return arg; }
int irlume_fixture_thread(void) { pthread_t t; if (pthread_create(&t, 0, run, 0)) return 1; return pthread_join(t, 0); }
const char *TfLiteVersion(void) { return "2.19.0"; }
"""
# Non-PIC large-model code takes the variable's absolute address in .text.
TEXTREL_SOURCE = """\
int counter;
int *counter_address(void) { return &counter; }
const char *TfLiteVersion(void) { return "2.19.0"; }
"""
NO_VERSION_SOURCE = "const char *TfLiteRuntimeName(void) { return \"none\"; }\n"


def runtimes(directory: Path) -> dict[str, Path]:
    """Each synthetic runtime the payload self-test packs, by case name."""
    directory.mkdir()
    built = {
        "at-floor": compile_runtime(directory, "at-floor", RUNTIME_SOURCE, "-shared", "-fPIC"),
        "textrel": compile_runtime(
            directory, "textrel", TEXTREL_SOURCE, "-shared", "-fno-pic", "-mcmodel=large", "-Wl,-z,notext"
        ),
        "isa-v3": compile_runtime(directory, "isa-v3", RUNTIME_SOURCE, "-shared", "-fPIC", "-Wl,-z,x86-64-v3"),
        "relocatable": compile_runtime(directory, "relocatable", RUNTIME_SOURCE, "-c", "-fPIC"),
        "no-version": compile_runtime(directory, "no-version", NO_VERSION_SOURCE, "-shared", "-fPIC"),
    }
    # The symbol-floor fixture: the at-floor runtime with its GLIBC_2.34 need
    # renamed in place to GLIBC_2.35, one minor above the Arch floor.
    floor = json.loads(FLOORS.read_text())["arch"]["glibc"]
    major, minor = floor.split(".")
    at_floor, above = f"GLIBC_{floor}", f"GLIBC_{major}.{int(minor) + 1}"
    if len(at_floor) != len(above):
        raise FixtureError(f"{at_floor} and {above} differ in length")
    before = version_needs(built["at-floor"])
    if at_floor not in before:
        raise FixtureError(f"the at-floor runtime does not need {at_floor}; it needs {before}")
    data = bytearray(built["at-floor"].read_bytes())
    start, end = section_range(bytes(data), ".dynstr")
    # The name as a whole .dynstr string: preceded by its NUL, ended by one.
    needle = b"\0" + at_floor.encode() + b"\0"
    count = data[start:end].count(needle)
    at = data.find(needle, start, end)
    if count != 1:
        raise FixtureError(f".dynstr holds {count} copies of {at_floor}, expected 1")
    data[at:at + len(needle)] = b"\0" + above.encode() + b"\0"
    rewritten = directory / "above-floor.so"
    rewritten.write_bytes(bytes(data))
    after = version_needs(rewritten)
    if above not in after or at_floor in after:
        raise FixtureError(f"rewriting {at_floor} in .dynstr left the needs {after}")
    built["above-floor"] = rewritten
    return built


def build_payload(
    directory: Path,
    name: str,
    runtime: Path,
    capability: str,
    *,
    pkgver: str = BASE_VERSION,
    depends: tuple[str, ...] | None = None,
    marker: bytes = b"irlume-litert-v1 0.16.0\n",
    file_version: str | None = None,
    extra: str | None = None,
) -> Path:
    """A synthetic payload package, as nFPM's archlinux packager lays it out."""
    tree = directory / name / "tree"
    files = {dst: f"synthetic {dst}\n".encode() for dst in manifest_destinations()}
    files[RUNTIME_PATH] = runtime.read_bytes()
    files[PAYLOAD_ABI_PATH] = marker
    if extra is not None:
        files[extra] = b"not in the manifest\n"
    if depends is None:
        depends = (f"irlume={BASE_VERSION}", capability)
    files[".PKGINFO"] = (
        f"pkgname = {PAYLOAD_NAME}\npkgver = {pkgver}\narch = x86_64\n"
        + "".join(f"depend = {value}\n" for value in depends)
    ).encode()
    for path, data in files.items():
        file = tree / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        file.chmod(0o644)
    archive = directory / name / f"{PAYLOAD_NAME}-{file_version or pkgver}-x86_64.pkg.tar.zst"
    subprocess.run(["bsdtar", "--zstd", "-cf", str(archive), "-C", str(tree), ".PKGINFO", "usr"], check=True)
    return archive


def payload_failures(directory: Path) -> list[str]:
    """Each payload case against the synthetic base: exit code and its named reason."""
    base = build_archive(directory, "payload-base")
    capability = base_capability(base)
    try:
        runtime = runtimes(directory / "runtimes")
    except FixtureError as error:
        return [f"payload fixtures: {error}"]
    good = runtime["at-floor"]
    debian_depend = (f"irlume (= {BASE_VERSION})", capability)
    cases: tuple[tuple[str, dict, int, str | None, str | None], ...] = (
        # (name, build_payload options, exit, diagnostic, text the refusal must not print)
        ("payload-correct", {"runtime": good}, 0, None, None),
        ("payload-debian-depend", {"runtime": good, "depends": debian_depend}, 1, "depend", None),
        (
            "payload-package-version-marker",
            {"runtime": good, "marker": b"irlume-litert-v1 0.16.0.r139.g3a88567d\n"},
            1, "payload-abi", None,
        ),
        ("payload-double-release", {"runtime": good, "pkgver": f"{BASE_VERSION}-1"}, 1, "pkgver", None),
        (
            "payload-file-name",
            {"runtime": good, "file_version": f"{BASE_VERSION}-1"}, 1, "file name", None,
        ),
        (
            "payload-extra-file",
            {"runtime": good, "extra": "usr/share/irlume/litert-v1/extra"}, 1, "manifest", None,
        ),
        ("runtime-textrel", {"runtime": runtime["textrel"]}, 1, "text relocation", "dlopen"),
        ("runtime-isa-v3", {"runtime": runtime["isa-v3"]}, 1, "ISA", "dlopen"),
        ("runtime-not-shared-object", {"runtime": runtime["relocatable"]}, 1, "ET_DYN", "dlopen"),
        ("runtime-above-floor", {"runtime": runtime["above-floor"]}, 1, "GLIBC_2.35 above the arch floor 2.34", "dlopen"),
        ("runtime-no-tflite-version", {"runtime": runtime["no-version"]}, 1, "TfLiteVersion", None),
    )
    failures = []
    for name, options, expected, diagnostic, absent in cases:
        options = dict(options)
        payload = build_payload(directory, name, options.pop("runtime"), capability, **options)
        result = subprocess.run(
            [sys.executable, "-B", __file__, "--base", str(base), "--payload", str(payload)],
            capture_output=True, text=True,
        )
        failures += refusal_failures(name, result, expected, diagnostic)
        if absent is not None and absent in result.stderr:
            failures.append(f"{name}: printed {absent!r}; it must be refused before that\n{result.stderr}")
    return failures


def refusal_failures(
    name: str, result: subprocess.CompletedProcess[str], expected: int, diagnostic: str | None,
    prefix: str = "test-litert-packages: ",
) -> list[str]:
    """`result` exited `expected`; a pass printed ok; a refusal named its reason, not a traceback."""
    if result.returncode != expected:
        return [f"{name}: exit {result.returncode}, expected {expected}\n{result.stderr}"]
    if "Traceback" in result.stderr:
        return [f"{name}: the checker raised\n{result.stderr}"]
    if expected == 0 and prefix == "test-litert-packages: " and result.stdout != "ok\n":
        return [f"{name}: printed {result.stdout!r}, expected 'ok'"]
    if diagnostic is not None and not any(
        line.startswith(prefix) and diagnostic in line for line in result.stderr.splitlines()
    ):
        return [f"{name}: refused without the diagnostic {diagnostic!r}\n{result.stderr}"]
    return []


BUILD_SCRIPT = ROOT / "packaging" / "debian" / "build-litert-backend.sh"


def script_failures(directory: Path) -> list[str]:
    """build-litert-backend.sh --format archlinux refuses a bad base before any payload work."""
    bin_dir = directory / "script-bin"
    bin_dir.mkdir()
    marker = directory / "nfpm-ran"
    stub = bin_dir / "nfpm"
    stub.write_text(f"#!/bin/sh\ntouch '{marker}'\necho 'stub nfpm must not run' >&2\nexit 99\n")
    stub.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "LC_ALL": "C", "HOME": str(directory)}
    payload, offer = directory / "script-payload", directory / "script-offer"
    payload.mkdir()
    offer.mkdir()
    cases = (
        # (name, base options, exit, a diagnostic the script must print, or None)
        ("script-abi-missing", {"abi": ()}, 1, ABI),
        ("script-abi-duplicate", {"abi": (f"{ABI}=0.16.0", f"{ABI}=0.16.0")}, 1, ABI),
        ("script-abi-empty", {"abi": (f"{ABI}=",)}, 1, ABI),
        ("script-abi-package-version", {"abi": (f"{ABI}=0.16.0.r139.g3a88567d",)}, 1, ABI),
        ("script-abi-release", {"abi": (f"{ABI}=0.16.0-1",)}, 1, ABI),
        ("script-abi-leading-zero", {"abi": (f"{ABI}=0.016.0",)}, 1, ABI),
        ("script-pkgver-without-release", {"pkgver": "0.16.0.r139.g3a88567d"}, 1, "pkgrel"),
        ("script-pkgrel-not-integer", {"pkgver": f"{BASE_VERSION}.1"}, 1, "pkgrel"),
    )
    failures = []
    for name, options, expected, diagnostic in cases + (("script-good-base", {}, None, None),):
        base = build_archive(directory, name, **options)
        out = directory / f"{name}-out"
        out.mkdir(mode=0o700)
        out.chmod(0o700)
        result = subprocess.run(
            ["bash", str(BUILD_SCRIPT), "--format", "archlinux", str(base), str(payload), str(offer), str(out)],
            capture_output=True, text=True, env=env,
        )
        if marker.exists():
            failures.append(f"{name}: the script reached nfpm\n{result.stderr}")
            marker.unlink()
        if expected is None:
            # The control: a good base passes every base check and stops at the
            # historical offer's pins, which this empty directory lacks.
            if result.returncode == 0 or ABI in result.stderr or "SHA256SUMS" not in result.stderr:
                failures.append(f"{name}: expected a refusal at the offer pins only\n{result.stderr}")
            continue
        failures += refusal_failures(name, result, expected, diagnostic, prefix="build-litert-backend.sh: ")
    return failures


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
        failures += payload_failures(directory)
        failures += script_failures(directory)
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
    parser.add_argument("--payload", type=Path, help="the LiteRT payload package built for --base")
    args = parser.parse_args()
    if args.self_test:
        if args.payload is not None:
            parser.error("--payload needs --base")
        return self_test()
    problems = check_base(args.base)
    if args.payload is not None and not problems:
        problems = check_payload(args.base, args.payload)
    for problem in problems:
        print(f"test-litert-packages: {problem}", file=sys.stderr)
    if not problems:
        print("ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

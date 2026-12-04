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
hold exactly the manifest's files plus nFPM's .PKGINFO and .MTREE (no
provides, conflicts, replaces, backup or install script), account for those
files in .MTREE, and mark
payload-abi with the base's application version (its irlume-litert-abi-v1
provide); pacman must accept the base for irlume=<that version>. The runtime
and six models must be the repository's pinned files (the Debian contract's
ASSETS, the build script's member pins). The runtime must be an x86-64 ET_DYN
with no text relocation, declare no x86 ISA need above the x86-64 baseline
(an absent property passes and proves nothing about the code), and have no
GLIBC_, GLIBCXX_ or CXXABI_ need above the arch floor in
packaging/litert-symbol-floors.json, its DT_VERNEED agreeing with readelf -V.
Only when every check has passed is it loaded with dlopen and TfLiteVersion
called, as an ordinary user, in a child with a clean environment and a time
limit.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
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
# The runtime and six models whose staged bytes must equal the repository's pins.
PINNED_ASSET_PATHS = (
    RUNTIME_PATH,
    *(
        f"usr/share/irlume/litert-v1/{name}.tflite"
        for name in (
            "face_detection_yunet_2023mar_float32", "glintr100_float32", "face_landmarks_detector",
            "blaze_face_short_range_float32", "liveness_vit_float32", "flir_float32",
        )
    ),
)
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
    listing = bsdtar("-cf", "-", "--format=mtree", "--options", "!all,type,mode", f"@{archive}")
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
        bsdtar("-xf", str(archive), "-C", tmp)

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
        assert daemon is not None and service is not None and socket is not None
        assert drop_in is not None and receipt is not None and pkginfo is not None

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

        info = pkginfo.decode()
        arch = pkginfo_values(info, "arch")
        if arch != ["x86_64"]:
            problems.append(f"the base's .PKGINFO arch is {arch}, not exactly one x86_64")
        provides = pkginfo_values(info, "provides")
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


class Refusal(Exception):
    """An archive or ELF file that cannot be read as one: refused with this sentence."""


def bsdtar(*args: str) -> str:
    """bsdtar's output, or a Refusal naming why it could not read the archive."""
    result = subprocess.run(["bsdtar", *args], capture_output=True, text=True)
    if result.returncode != 0:
        detail = (result.stderr.strip().splitlines() or [f"exit {result.returncode}"])[-1]
        raise Refusal(f"bsdtar cannot read the archive: {detail}")
    return result.stdout


# include/elf/common.h (binutils) and elf/elf.h (glibc).
PT_LOAD, PT_DYNAMIC, PT_NOTE, PT_GNU_PROPERTY = 1, 2, 4, 0x6474E553
DT_STRTAB, DT_STRSZ, DT_TEXTREL, DT_FLAGS = 5, 10, 22, 30
DT_VERNEED, DT_VERNEEDNUM = 0x6FFFFFFE, 0x6FFFFFFF
DF_TEXTREL = 0x4
NT_GNU_PROPERTY_TYPE_0 = 5
# CET (IBT, SHSTK), which is not an ISA need; glibc's loader reads it.
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
# Each ISA-needed property: its name and the bits an x86-64 baseline CPU has.
# ISA_1_NEEDED is what glibc's loader checks (sysdeps/x86/dl-prop.h); the two
# legacy forms are older binutils' and are read with their own bit meanings:
# COMPAT_ISA_1 486, 586, 686, SSE and SSE2; COMPAT_2_ISA_1 CMOV, SSE and SSE2.
ISA_NEEDS = {
    0xC0008002: ("x86 ISA need (GNU_PROPERTY_X86_ISA_1_NEEDED)", 0x1),
    0xC0000001: ("legacy x86 ISA need (GNU_PROPERTY_X86_COMPAT_ISA_1_NEEDED)", 0x1F),
    0xC0008000: ("legacy x86 ISA need (GNU_PROPERTY_X86_COMPAT_2_ISA_1_NEEDED)", 0x7),
}
# glibc refuses these unless their data is exactly 4 bytes.
FOUR_BYTE_PROPERTIES = {GNU_PROPERTY_X86_FEATURE_1_AND, *ISA_NEEDS}


def unpack(data: bytes, layout: str, at: int) -> tuple[int, ...]:
    """struct.unpack_from with a Refusal, not a raise, past the end of `data`."""
    size = struct.calcsize(layout)
    if at < 0 or at + size > len(data):
        raise Refusal(f"{RUNTIME_PATH} is truncated or malformed: {size} bytes at offset {at} are past its end")
    return struct.unpack_from(layout, data, at)


def segments(data: bytes) -> list[tuple[int, ...]]:
    """Each program header as (type, flags, offset, vaddr, paddr, filesz, memsz, align)."""
    phoff, = unpack(data, "<Q", 0x20)
    phentsize, phnum = unpack(data, "<HH", 0x36)
    if phnum and phentsize != 56:
        raise Refusal(f"{RUNTIME_PATH} is malformed: program headers of {phentsize} bytes")
    found = [unpack(data, "<IIQQQQQQ", phoff + i * 56) for i in range(phnum)]
    for kind, _, offset, _, _, filesz, *_ in found:
        if kind in (PT_DYNAMIC, PT_NOTE, PT_GNU_PROPERTY) and offset + filesz > len(data):
            raise Refusal(f"{RUNTIME_PATH} is truncated: a segment ends past the file")
    return found


def file_offset(found: list[tuple[int, ...]], vaddr: int) -> int:
    """The file offset of `vaddr` through the PT_LOAD segment holding it."""
    for kind, _, offset, start, _, filesz, *_ in found:
        if kind == PT_LOAD and start <= vaddr < start + filesz:
            return offset + vaddr - start
    raise Refusal(f"{RUNTIME_PATH} is malformed: address {vaddr:#x} is in no loaded segment")


def string(data: bytes, start: int, size: int, index: int) -> str:
    """The NUL-ended string at `index` of the string table at `start`."""
    end = data.find(b"\0", start + index, start + size)
    if index >= size or end < 0:
        raise Refusal(f"{RUNTIME_PATH} is malformed: a string is outside its table")
    try:
        return data[start + index:end].decode("ascii")
    except UnicodeDecodeError as error:
        raise Refusal(f"{RUNTIME_PATH} is malformed: a version name is not ASCII") from error


def dynamic_version_needs(data: bytes, found: list[tuple[int, ...]], tags: dict[int, int]) -> list[str]:
    """The version names DT_VERNEED holds: the needs the loader checks, read
    without section headers, which readelf -V uses and the loader ignores."""
    count = tags.get(DT_VERNEEDNUM, 0)
    if DT_VERNEED not in tags:
        if count:
            raise Refusal(f"{RUNTIME_PATH} is malformed: DT_VERNEEDNUM without DT_VERNEED")
        return []
    strtab, strsz = file_offset(found, tags.get(DT_STRTAB, -1)), tags.get(DT_STRSZ, 0)
    names, at = [], file_offset(found, tags[DT_VERNEED])
    for index in range(count):
        _, entries, _, aux, following = unpack(data, "<HHIII", at)
        cursor = at + aux
        for entry in range(entries):
            _, _, _, name, step = unpack(data, "<IHHII", cursor)
            names.append(string(data, strtab, strsz, name))
            if entry + 1 < entries and step == 0:
                raise Refusal(f"{RUNTIME_PATH} is malformed: its version needs end early")
            cursor += step
        if index + 1 < count and following == 0:
            raise Refusal(f"{RUNTIME_PATH} is malformed: its version needs end early")
        at += following
    return names


def property_problems(notes: bytes, align: int) -> list[str]:
    """ISA needs above the x86-64 baseline and malformed known properties in one note segment.

    An absent ISA property passes: it declares nothing, which is not proof of
    the instructions the code uses.
    """
    problems, at = [], 0
    pad = lambda n: (n + align - 1) & ~(align - 1)  # noqa: E731
    while at < len(notes):
        namesz, descsz, kind = unpack(notes, "<III", at)
        owner = notes[at + 12:at + 12 + namesz]
        # Offsets from the aligned segment start: an 8-aligned note's
        # descriptor follows "GNU\0" at 16, not at 12 + pad(4) = 20.
        desc_at = pad(at + 12 + namesz)
        if desc_at + descsz > len(notes):
            raise Refusal(f"{RUNTIME_PATH} is truncated: a note runs past its segment")
        desc = notes[desc_at:desc_at + descsz]
        at = pad(desc_at + descsz)
        if owner != b"GNU\0" or kind != NT_GNU_PROPERTY_TYPE_0:
            continue
        position = 0
        while position < len(desc):
            pr_type, pr_datasz = unpack(desc, "<II", position)
            if position + 8 + pr_datasz > len(desc):
                raise Refusal(f"{RUNTIME_PATH} is truncated: a GNU property runs past its note")
            value = desc[position + 8:position + 8 + pr_datasz]
            position += 8 + ((pr_datasz + 7) & ~7)
            if pr_type in FOUR_BYTE_PROPERTIES and pr_datasz != 4:
                problems.append(f"{RUNTIME_PATH} has a malformed GNU property {pr_type:#x} of {pr_datasz} bytes, not 4")
            elif pr_type in ISA_NEEDS:
                label, baseline = ISA_NEEDS[pr_type]
                needed, = struct.unpack("<I", value)
                if needed & ~baseline:
                    problems.append(f"{RUNTIME_PATH} declares a {label} {needed:#x} above the x86-64 baseline")
    return problems


def elf_problems(data: bytes) -> tuple[list[str], list[str]]:
    """How `data` is not an x86-64 ELF shared object with no text relocation and
    no ISA need above the baseline, and the version names its DT_VERNEED holds."""
    name = RUNTIME_PATH
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return [f"{name} is not a little-endian ELF64 file"], []
    e_type, e_machine = unpack(data, "<HH", 16)
    problems = []
    if e_type != 3:
        problems.append(f"{name} has ELF type {e_type}, not ET_DYN (a shared object)")
    if e_machine != 62:
        problems.append(f"{name} has ELF machine {e_machine}, not x86-64")
    found = segments(data)
    tags: dict[int, int] = {}
    for kind, _, offset, _, _, filesz, _, align in found:
        if kind == PT_DYNAMIC:
            for at in range(offset, offset + filesz - 15, 16):
                tag, value = unpack(data, "<qQ", at)
                if tag == 0:
                    break
                tags.setdefault(tag, value)
                if tag == DT_TEXTREL or (tag == DT_FLAGS and value & DF_TEXTREL):
                    problems.append(f"{name} has a text relocation (DT_TEXTREL or DF_TEXTREL)")
        elif kind in (PT_NOTE, PT_GNU_PROPERTY):
            # The loader reads PT_GNU_PROPERTY; the same note is usually also
            # under a PT_NOTE, so a refusal found through both is named once.
            for problem in property_problems(data[offset:offset + filesz], 8 if align == 8 else 4):
                if problem not in problems:
                    problems.append(problem)
    needs = dynamic_version_needs(data, found, tags) if e_type == 3 else []
    return problems, needs


SYMBOL_VERSION = re.compile(r"(GLIBCXX|GLIBC|CXXABI)_(.+)")


def floor_problems(library: Path, dynamic_needs: list[str]) -> list[str]:
    """readelf -V's version needs must be the ones DT_VERNEED holds; each
    GLIBC_, GLIBCXX_ or CXXABI_ need must be at or below the family's floor."""
    floors = json.loads(FLOORS.read_text())[FAMILY]
    result = subprocess.run(
        ["readelf", "-V", "--wide", str(library)], capture_output=True, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    if result.returncode != 0:
        return [f"readelf -V cannot read {RUNTIME_PATH}: {result.stderr.strip()}"]
    listed = needed_versions(result.stdout)
    if sorted(listed) != sorted(dynamic_needs):
        return [
            f"readelf -V lists the version needs {sorted(listed)} for {RUNTIME_PATH}, but its DT_VERNEED holds"
            f" {sorted(dynamic_needs)}"
        ]
    problems = []
    for name in dynamic_needs:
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
LOAD_TIMEOUT = 60


def load_environment() -> dict[str, str]:
    """The load's whole environment: no LD_PRELOAD, LD_LIBRARY_PATH or other loader override."""
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def load_problems(library: Path) -> list[str]:
    """dlopen `library` in an unprivileged, time-bounded child and call TfLiteVersion."""
    if os.geteuid() == 0:
        return [f"refusing to dlopen {RUNTIME_PATH} as root; run the checker as an ordinary user"]
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", LOAD, str(library)],
            capture_output=True, text=True, env=load_environment(), timeout=LOAD_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return [f"dlopen of {RUNTIME_PATH} and its TfLiteVersion call did not finish within {LOAD_TIMEOUT} s"]
    if result.returncode != 0 or not result.stdout.strip():
        detail = (result.stderr.strip().splitlines() or [f"exit {result.returncode}"])[-1]
        return [f"dlopen of {RUNTIME_PATH} and its TfLiteVersion call failed: {detail}"]
    return []


DEBIAN_CONTRACT = ROOT / "packaging" / "debian" / "test-litert-backend-package.py"
# The runtime and six model pins, read from the Debian contract's ASSETS (the
# same digests the build script pins); a test seam sets it, never the CLI.
TRUSTED_ASSETS: dict[str, str] | None = None


def trusted_assets() -> dict[str, str]:
    """The repository's pinned sha256 of the runtime and the six models, by path."""
    spec = importlib.util.spec_from_file_location("irlume_debian_litert_contract", DEBIAN_CONTRACT)
    if spec is None or spec.loader is None:
        raise Refusal(f"cannot read the pins in {DEBIAN_CONTRACT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return dict(module.ASSETS)


def entries(archive: Path) -> dict[str, str]:
    """Each member of `archive` and its type, from bsdtar's mtree view."""
    result = {}
    for line in bsdtar("-cf", "-", "--format=mtree", "--options", "!all,type", f"@{archive}").splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        kind = next((f.removeprefix("type=") for f in fields if f.startswith("type=")), "")
        result[fields[0].removeprefix("./")] = kind
    return result


# What nFPM 2.47.0's archlinux packager writes besides the manifest's files
# (observed in the Step 4 payload): its two metadata members and these keys.
PAYLOAD_METADATA = {".PKGINFO", ".MTREE"}
PAYLOAD_KEYS = {"pkgname", "pkgbase", "pkgver", "pkgdesc", "url", "builddate", "packager", "size", "arch", "depend"}
MTREE_LIMIT = 64 * 1024
MTREE_RECORD = re.compile(
    rb"\./([a-zA-Z0-9_.+/-]+) time=-?[0-9]+\.0 mode=[0-7]+ "
    rb"(?:type=dir|size=[0-9]+ (type=file) md5digest=[0-9a-f]{32} sha256digest=[0-9a-f]{64})"
)


def mtree_files(path: Path) -> set[str]:
    """Read nFPM's flat records as data: bsdtar @mtree enables disk lookups."""
    if path.stat().st_size > MTREE_LIMIT:
        raise Refusal(f".MTREE exceeds {MTREE_LIMIT} compressed bytes")
    with gzip.open(path, "rb") as index:
        data = index.read(MTREE_LIMIT + 1)
    if len(data) > MTREE_LIMIT:
        raise Refusal(f".MTREE exceeds {MTREE_LIMIT} decompressed bytes")
    header, _, records = data.partition(b"\n")
    if header != b"#mtree":
        raise Refusal("missing mtree header")
    files = set()
    for number, line in enumerate(records.splitlines(), start=2):
        match = MTREE_RECORD.fullmatch(line)
        if match is None:
            raise Refusal(f"invalid nFPM mtree record on line {number}")
        if match[2]:
            files.add(match[1].decode("ascii"))
    return files


def pairing_problems(pkginfo: str, full: str) -> list[str]:
    """Whether pacman accepts the base for the payload's irlume=<full> dependency
    (libalpm deps.c: the package's own name and version, or a provision with
    a version, compared with alpm_pkg_vercmp)."""
    names = pkginfo_values(pkginfo, "pkgname")
    if names == ["irlume"]:
        return []
    if names != ["irlume-git"]:
        return [f"the base is {names}, not irlume or irlume-git"]
    provided = [value.removeprefix("irlume=") for value in pkginfo_values(pkginfo, "provides") if value.startswith("irlume=")]
    if len(provided) != 1:
        return [f"the irlume-git base provides {provided}, not exactly one irlume=<version>"]
    vercmp = shutil.which("vercmp")
    if vercmp is None:
        return ["pacman's vercmp is missing, so the base's irlume provision cannot be compared"]
    compared = subprocess.run([vercmp, provided[0], full], capture_output=True, text=True)
    if compared.returncode != 0 or compared.stdout.strip() != "0":
        return [
            f"pacman does not accept the base's provision irlume={provided[0]} for irlume={full}"
            f" (vercmp {compared.stdout.strip() or compared.returncode}): the payload could not be installed with it"
        ]
    return []


def check_payload(base: Path, payload: Path) -> list[str]:
    """Every way `payload` is not this base's LiteRT payload, as a sentence.

    The runtime is loaded only when every package, archive, digest and ELF
    check has passed.
    """
    try:
        return payload_problems(base, payload)
    except Refusal as refusal:
        return [str(refusal)]


def payload_problems(base: Path, payload: Path) -> list[str]:
    base_info = bsdtar("-xOf", str(base), ".PKGINFO")
    versions = pkginfo_values(base_info, "pkgver")
    provides = pkginfo_values(base_info, "provides")
    capabilities = [value for value in provides if value.startswith(CAPABILITY)]
    abi = [value for value in provides if value.startswith(ABI)]
    if len(versions) != 1 or len(capabilities) != 1 or len(abi) != 1 or not ABI_PROVIDE.fullmatch(abi[0]):
        return ["the base does not have one pkgver, one capability and one well-formed ABI provide"]
    full, capability = versions[0], capabilities[0]
    app_version = abi[0].removeprefix(f"{ABI}=")
    upstream = full.split(":", 1)[-1].rsplit("-", 1)[0]

    problems = pairing_problems(base_info, full)
    expected_name = f"{PAYLOAD_NAME}-{full}-x86_64.pkg.tar.zst"
    if payload.name != expected_name:
        problems.append(f"the payload's file name is {payload.name}, not {expected_name}")
    pins = TRUSTED_ASSETS if TRUSTED_ASSETS is not None else trusted_assets()
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp)
        bsdtar("-xf", str(payload), "-C", tmp)
        kinds = entries(payload)
        metadata = {path for path in kinds if path.startswith(".") and path != "."}
        for member in sorted(metadata - PAYLOAD_METADATA):
            problems.append(f"the payload has the metadata member {member}, which nFPM does not write")
        for member in sorted(PAYLOAD_METADATA - metadata):
            problems.append(f"the payload has no {member}")
        info_file = tree / ".PKGINFO"
        if info_file.is_symlink() or not info_file.is_file():
            return problems + ["the payload's .PKGINFO is not a regular file"]
        info = info_file.read_text(errors="replace")
        for line in info.splitlines():
            if not line or line.startswith("#"):
                continue
            key = line.split(" = ", 1)[0] if " = " in line else None
            if key not in PAYLOAD_KEYS:
                problems.append(f"the payload's .PKGINFO has {line.split(' ', 1)[0]!r}, which this payload must not declare")
        for key, expected in (("pkgname", [PAYLOAD_NAME]), ("pkgver", [full]), ("arch", ["x86_64"])):
            if pkginfo_values(info, key) != expected:
                problems.append(f"the payload's .PKGINFO {key} is {pkginfo_values(info, key)}, not {expected}")
        depends = pkginfo_values(info, "depend")
        if sorted(depends) != sorted([f"irlume={full}", capability]):
            problems.append(f"the payload's .PKGINFO depend is {depends}, not irlume={full} and {capability}")

        files = {path for path, kind in kinds.items() if kind == "file" and path not in metadata}
        others = sorted(path for path, kind in kinds.items() if kind not in ("file", "dir") and path not in metadata)
        if others:
            problems.append(f"the payload has members that are not files or directories: {others}")
        destinations = manifest_destinations()
        mtree = tree / ".MTREE"
        if ".MTREE" in metadata:
            if mtree.is_symlink() or not mtree.is_file():
                problems.append("the payload's .MTREE is not a regular file")
            else:
                try:
                    indexed_files = mtree_files(mtree)
                except (EOFError, OSError, Refusal, zlib.error) as refusal:
                    problems.append(f"the payload's .MTREE is unreadable: {refusal}")
                else:
                    if indexed_files != destinations | {".PKGINFO"}:
                        problems.append("the payload's .MTREE file records differ from .PKGINFO and the manifest")
        if files != destinations:
            problems.append(
                f"the payload's files differ from the manifest's contents: extra {sorted(files - destinations)},"
                f" missing {sorted(destinations - files)}"
            )
        parents = {str(Path(path).parents[i]) for path in destinations for i in range(len(Path(path).parents) - 1)}
        stray = sorted(path.rstrip("/") for path, kind in kinds.items() if kind == "dir" and path.rstrip("/") not in parents | {"."})
        if stray:
            problems.append(f"the payload has directories no manifest file is in: {stray}")

        marker = tree / PAYLOAD_ABI_PATH
        expected_marker = f"irlume-litert-v1 {app_version}\n".encode()
        if marker.is_symlink() or not marker.is_file():
            problems.append(f"{PAYLOAD_ABI_PATH} is missing or not a regular file")
        elif marker.read_bytes() != expected_marker:
            problems.append(f"{PAYLOAD_ABI_PATH} is {marker.read_bytes()!r}, not {expected_marker!r}")
            if upstream != app_version and marker.read_bytes() == f"irlume-litert-v1 {upstream}\n".encode():
                problems.append(f"{PAYLOAD_ABI_PATH} carries the package version {upstream}, not the application version")

        # The staged bytes against the repository's pins, never the archive's
        # own SHA256SUMS. A refusal names only the fixed asset path, never a
        # pin entry or a digest: the pins only answer whether the bytes match.
        if set(pins) != set(PINNED_ASSET_PATHS):
            problems.append("the pinned asset set is not exactly the runtime and the six models")
        for path in PINNED_ASSET_PATHS:
            staged = tree / path
            if staged.is_symlink() or not staged.is_file():
                problems.append(f"{path} is missing or not a regular file")
            elif sha256(staged.read_bytes()) != pins.get(path):
                problems.append(f"{path} is not the pinned file: its sha256 differs from the repository pin")

        runtime = tree / RUNTIME_PATH
        if runtime.is_symlink() or not runtime.is_file():
            return problems
        static, needs = elf_problems(runtime.read_bytes())
        problems += static
        if not static:
            problems += floor_problems(runtime, needs)
        # The load runs only when nothing above refused the package.
        if not problems:
            problems += load_problems(runtime)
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
    empty_receipt: bool = False,
    symtab: bool = False,
    abi: tuple[str, ...] = (f"{ABI}=0.16.0",),
    pkgver: str = BASE_VERSION,
    pkgname: str = "irlume-git",
    arch: str = "x86_64",
    capability: str = "one",
    extra: str = "",
) -> Path:
    """A synthetic capable base package built with bsdtar.

    `capability` is one (the receipt's), none, two (it twice) or wrong (another
    hash); `extra` is appended to .PKGINFO as it is.
    """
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
    files[RECEIPT_PATH] = (b"" if empty_receipt else receipt, 0o644)
    capabilities = {
        "one": [sha256(receipt)],
        "none": [],
        "two": [sha256(receipt)] * 2,
        "wrong": [sha256(b"another receipt\n")],
    }[capability]
    files[".PKGINFO"] = (
        (
            f"pkgname = {pkgname}\npkgver = {pkgver}\n"
            + (f"arch = {arch}\n" if arch else "")
            + "provides = irlume=0.16.0.r139.g3a88567d\n"
            + "".join(f"provides = {CAPABILITY}{value}\n" for value in capabilities)
            + "".join(f"provides = {value}\n" for value in abi)
            + extra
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


def section_header(data: bytes, wanted: str) -> tuple[int, int, int]:
    """(header offset, file offset, size) of the ELF64 section named `wanted`."""
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    header = struct.Struct("<IIQQQQIIQQ")
    names_at = header.unpack_from(data, shoff + shstrndx * shentsize)[4]
    for index in range(shnum):
        name, _, _, _, offset, size, *_ = header.unpack_from(data, shoff + index * shentsize)
        if data[names_at + name:].split(b"\0", 1)[0].decode() == wanted:
            return shoff + index * shentsize, offset, size
    raise FixtureError(f"no {wanted} section")


def section_range(data: bytes, wanted: str) -> tuple[int, int]:
    """The file offsets [start, end) of the ELF64 section named `wanted`."""
    _, offset, size = section_header(data, wanted)
    return offset, offset + size


def readelf(*args: str) -> str:
    result = subprocess.run(["readelf", *args], capture_output=True, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    if result.returncode != 0:
        raise FixtureError(f"readelf {' '.join(args)} failed: {result.stderr}")
    return result.stdout


def version_needs(library: Path) -> list[str]:
    """The names readelf -V --wide lists in `library`'s .gnu.version_r section."""
    return needed_versions(readelf("-V", "--wide", str(library)))


def patched(source: Path, target: Path, old: bytes, new: bytes) -> Path:
    """`source` with its one copy of `old` replaced in place by the same-length `new`."""
    data = source.read_bytes()
    if len(old) != len(new) or data.count(old) != 1:
        raise FixtureError(f"{source.name} holds {data.count(old)} copies of the bytes to patch, expected 1")
    target.write_bytes(data.replace(old, new))
    return target


def program_headers(data: bytes) -> list[tuple[int, tuple[int, ...]]]:
    """Each program header's file offset and its fields."""
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    return [
        (phoff + i * phentsize, struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)) for i in range(phnum)
    ]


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
# Built by the self-test itself; it only blocks, to prove the load timeout.
HANG_SOURCE = "#include <unistd.h>\nconst char *TfLiteVersion(void) { for (;;) pause(); }\n"
# The x86 ISA-needed property as GNU ld writes it for -z x86-64-v3: type,
# datasz 4, value (GNU_PROPERTY_X86_ISA_1_V3), 4 bytes of padding.
ISA_V3_PROPERTY = struct.pack("<IIII", 0xC0008002, 4, 0x4, 0)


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
        "hang": compile_runtime(directory, "hang", HANG_SOURCE, "-shared", "-fPIC"),
        "cet": compile_runtime(
            directory, "cet", RUNTIME_SOURCE, "-shared", "-fPIC", "-fcf-protection=full",
            "-Wl,-z,ibt", "-Wl,-z,shstk",
        ),
    }
    # CET is GNU_PROPERTY_X86_FEATURE_1_AND (0xc0000002), not an ISA need;
    # readelf, not this checker's parser, confirms the property is present.
    notes = readelf("-n", "--wide", str(built["cet"]))
    if "x86 feature: IBT, SHSTK" not in notes:
        raise FixtureError(f"the CET fixture has no IBT and SHSTK property:\n{notes}")
    if "x86 ISA needed: x86-64-v3" not in readelf("-n", "--wide", str(built["isa-v3"])):
        raise FixtureError("the ISA fixture has no x86-64-v3 need")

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

    # Legacy ISA needs, written over the v3 property (same size, same place):
    # COMPAT_ISA_1_NEEDED 0xc0000001 (486, 586, 686, SSE, SSE2 = 0x1f is the
    # x86-64 baseline; AVX is bit 9) and COMPAT_2_ISA_1_NEEDED 0xc0008000
    # (CMOV, SSE, SSE2 = 0x7; AVX is bit 7), binutils include/elf/common.h.
    v3 = built["isa-v3"]
    for name, kind, value in (
        ("compat-avx", 0xC0000001, 1 << 9),
        ("compat-baseline", 0xC0000001, 0x1F),
        ("compat2-avx", 0xC0008000, 1 << 7),
        ("compat2-baseline", 0xC0008000, 0x7),
    ):
        built[name] = patched(v3, directory / f"{name}.so", ISA_V3_PROPERTY, struct.pack("<IIII", kind, 4, value, 0))
    # A known ISA property whose size is not 4, which glibc's loader rejects.
    built["isa-short"] = patched(v3, directory / "isa-short.so", ISA_V3_PROPERTY, struct.pack("<IIII", 0xC0008002, 2, 0x4, 0))

    # The v3 runtime whose property is reachable only through PT_GNU_PROPERTY:
    # the PT_NOTE header over the same bytes becomes PT_NULL.
    data = bytearray(v3.read_bytes())
    headers = program_headers(bytes(data))
    property_offsets = {fields[2] for _, fields in headers if fields[0] == 0x6474E553}
    retyped = [at for at, fields in headers if fields[0] == 4 and fields[2] in property_offsets]
    if len(property_offsets) != 1 or len(retyped) != 1:
        raise FixtureError(f"the v3 runtime's notes are not one PT_NOTE over one PT_GNU_PROPERTY: {headers}")
    struct.pack_into("<I", data, retyped[0], 0)
    built["property-segment-only"] = directory / "property-segment-only.so"
    built["property-segment-only"].write_bytes(bytes(data))

    # Version needs hidden from readelf -V: the .gnu.version_r section header
    # is retyped to SHT_PROGBITS, while DT_VERNEED still makes the loader
    # check them.
    data = bytearray(built["at-floor"].read_bytes())
    header_at, _, _ = section_header(bytes(data), ".gnu.version_r")
    if struct.unpack_from("<I", data, header_at + 4)[0] != 0x6FFFFFFE:
        raise FixtureError(".gnu.version_r is not SHT_GNU_verneed")
    struct.pack_into("<I", data, header_at + 4, 1)
    built["hidden-needs"] = directory / "hidden-needs.so"
    built["hidden-needs"].write_bytes(bytes(data))
    if version_needs(built["hidden-needs"]):
        raise FixtureError("readelf -V still lists the hidden-needs runtime's needs")

    # A runtime cut inside its program headers.
    built["truncated"] = directory / "truncated.so"
    built["truncated"].write_bytes(built["at-floor"].read_bytes()[:200])
    return built


PINNED_MODELS = (
    "face_detection_yunet_2023mar_float32", "glintr100_float32", "face_landmarks_detector",
    "blaze_face_short_range_float32", "liveness_vit_float32", "flir_float32",
)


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
    metadata: dict[str, bytes] | None = None,
    mtree_is_tar: bool = False,
    mtree_comment: bytes = b"",
    pkginfo_extra: str = "",
    corrupt: bool = False,
) -> tuple[Path, dict[str, str]]:
    """A synthetic payload package, as nFPM's archlinux packager lays it out,
    and pins equal to its own runtime and model bytes (a test seam only)."""
    tree = directory / name / "tree"
    files = {dst: f"synthetic {dst}\n".encode() for dst in manifest_destinations()}
    files[RUNTIME_PATH] = runtime.read_bytes()
    files[PAYLOAD_ABI_PATH] = marker
    if extra is not None:
        files[extra] = b"not in the manifest\n"
    if depends is None:
        depends = (f"irlume={pkgver}", capability)
    files[".PKGINFO"] = (
        f"# Generated by nfpm\npkgname = {PAYLOAD_NAME}\npkgbase = {PAYLOAD_NAME}\npkgver = {pkgver}\n"
        f"pkgdesc = synthetic\nurl = https://example.invalid\nbuilddate = 0\npackager = synthetic\nsize = 1\n"
        f"arch = x86_64\n"
        + "".join(f"depend = {value}\n" for value in depends)
        + pkginfo_extra
    ).encode()
    mtree = "#mtree\n" + "".join(
        f"./{path} time=0.0 mode=644 size={len(data)} type=file "
        f"md5digest={hashlib.md5(data).hexdigest()} sha256digest={sha256(data)}\n"
        for path, data in files.items()
    )
    files.update({".MTREE": gzip.compress(mtree.encode() + mtree_comment)} if metadata is None else metadata)
    for path, data in files.items():
        file = tree / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        file.chmod(0o644)
    if mtree_is_tar:
        subprocess.run(["bsdtar", "-czf", str(tree / ".MTREE"), "-C", str(tree), ".PKGINFO", "usr"], check=True)
    archive = directory / name / f"{PAYLOAD_NAME}-{file_version or pkgver}-x86_64.pkg.tar.zst"
    if corrupt:
        archive.write_bytes(b"this is not a package archive\n")
    else:
        members = sorted(path for path in files if "/" not in path) + ["usr"]
        members = [path for path in dict.fromkeys(members) if (tree / path).exists()]
        subprocess.run(["bsdtar", "--zstd", "-cf", str(archive), "-C", str(tree), *members], check=True)
    pins = {path: sha256(files[path]) for path in [RUNTIME_PATH, *(f"usr/share/irlume/litert-v1/{m}.tflite" for m in PINNED_MODELS)]}
    return archive, pins


class Loads:
    """The load seam: counts calls; `real` runs the real load, else answers []."""

    def __init__(self, real: bool) -> None:
        self.real = real
        self.calls = 0
        self.load = globals()["load_problems"]

    def __call__(self, library: Path) -> list[str]:
        self.calls += 1
        return self.load(library) if self.real else []


def in_process(base: Path, payload: Path, pins: dict[str, str], loads: Loads, **seams: object) -> list[str] | str:
    """check_payload with test-internal pins and load seam; a raise is returned as text."""
    names = ("TRUSTED_ASSETS", "load_problems", *seams)
    saved = {name: globals().get(name) for name in names}
    globals().update(TRUSTED_ASSETS=pins, load_problems=loads, **seams)
    try:
        return check_payload(base, payload)
    except Exception as error:  # noqa: BLE001 - a raise is a failed refusal
        return f"raised {type(error).__name__}: {error}"
    finally:
        globals().update(saved)


def payload_failures(directory: Path) -> list[str]:
    """Each payload case against a synthetic base: verdict, reason and whether it loaded."""
    base = build_archive(directory, "payload-base")
    capability = base_capability(base)
    epoch_git = build_archive(directory, "epoch-git-base", pkgver=f"1:{BASE_VERSION}")
    epoch_irlume = build_archive(directory, "epoch-irlume-base", pkgver=f"1:{BASE_VERSION}", pkgname="irlume")
    try:
        runtime = runtimes(directory / "runtimes")
    except FixtureError as error:
        return [f"payload fixtures: {error}"]
    good = runtime["at-floor"]
    debian_depend = (f"irlume (= {BASE_VERSION})", capability)
    model = f"usr/share/irlume/litert-v1/{PINNED_MODELS[0]}.tflite"
    epoch = f"1:{BASE_VERSION}"
    # (name, payload options, None for a pass or the reason, load: real, stub or never, extra)
    cases: tuple[tuple[str, dict, str | None, str, dict], ...] = (
        ("payload-correct", {"runtime": good}, None, "real", {}),
        ("payload-debian-depend", {"runtime": good, "depends": debian_depend}, "depend", "never", {}),
        ("payload-package-version-marker",
         {"runtime": good, "marker": b"irlume-litert-v1 0.16.0.r139.g3a88567d\n"}, "payload-abi", "never", {}),
        ("payload-double-release", {"runtime": good, "pkgver": f"{BASE_VERSION}-1"}, "pkgver", "never", {}),
        ("payload-file-name", {"runtime": good, "file_version": f"{BASE_VERSION}-1"}, "file name", "never", {}),
        ("payload-extra-file", {"runtime": good, "extra": "usr/share/irlume/litert-v1/extra"}, "manifest", "never", {}),
        ("runtime-textrel", {"runtime": runtime["textrel"]}, "text relocation", "never", {}),
        ("runtime-isa-v3", {"runtime": runtime["isa-v3"]}, "x86 ISA", "never", {}),
        ("runtime-not-shared-object", {"runtime": runtime["relocatable"]}, "ET_DYN", "never", {}),
        ("runtime-above-floor", {"runtime": runtime["above-floor"]}, "GLIBC_2.35 above the arch floor 2.34", "never", {}),
        ("runtime-no-tflite-version", {"runtime": runtime["no-version"]}, "TfLiteVersion", "real", {}),
        # F1: CET is not an ISA need; legacy ISA needs are read with their own bits.
        ("F1-runtime-cet", {"runtime": runtime["cet"]}, None, "real", {}),
        ("F1-legacy-isa-avx", {"runtime": runtime["compat-avx"]}, "legacy x86 ISA", "never", {}),
        ("F1-legacy-isa-baseline", {"runtime": runtime["compat-baseline"]}, None, "stub", {}),
        ("F1-legacy2-isa-avx", {"runtime": runtime["compat2-avx"]}, "legacy x86 ISA", "never", {}),
        ("F1-legacy2-isa-baseline", {"runtime": runtime["compat2-baseline"]}, None, "stub", {}),
        # F2: digest pins per asset class; nothing loads after any refusal.
        ("F2-runtime-digest", {"runtime": good}, "pinned", "never", {"pin": RUNTIME_PATH}),
        ("F2-model-digest", {"runtime": good}, "pinned", "never", {"pin": model}),
        # A pin set that is not exactly the runtime and six models is refused
        # without echoing the unexpected entry.
        ("F2-pin-set", {"runtime": good}, "pinned asset set", "never",
         {"extra_pin": "usr/share/irlume/litert-v1/unexpected-asset.tflite"}),
        ("F2-timeout", {"runtime": runtime["hang"]}, "did not finish", "real", {"LOAD_TIMEOUT": 2}),
        # F3: only nFPM's own metadata members and keys.
        ("F3-install-member", {"runtime": good, "metadata": {".MTREE": b"#mtree\n", ".INSTALL": b"post_install() { :; }\n"}},
         ".INSTALL", "never", {}),
        ("F3-buildinfo-member", {"runtime": good, "metadata": {".MTREE": b"#mtree\n", ".BUILDINFO": b"format = 2\n"}},
         ".BUILDINFO", "never", {}),
        ("F3-missing-mtree", {"runtime": good, "metadata": {}}, ".MTREE", "never", {}),
        ("F3-empty-mtree", {"runtime": good, "metadata": {".MTREE": gzip.compress(b"#mtree\n")}},
         ".MTREE", "never", {}),
        ("F3-partial-mtree", {"runtime": good, "metadata": {
            ".MTREE": gzip.compress(b"#mtree\n./.PKGINFO type=file mode=644\n")}},
         ".MTREE", "never", {}),
        ("F3-wrong-mtree-format", {"runtime": good, "mtree_is_tar": True}, ".MTREE", "never", {}),
        ("F3-bad-mtree-compression", {"runtime": good, "metadata": {
            ".MTREE": b"\x1f\x8b\x08\0" + bytes(6) + b"\x07" + bytes(8)}},
         ".MTREE", "never", {}),
        ("F3-large-mtree", {"runtime": good, "mtree_comment": b"#" + b" " * (64 * 1024) + b"\n"},
         ".MTREE exceeds", "never", {}),
        *(
            (f"F3-pkginfo-{key}", {"runtime": good, "pkginfo_extra": f"{key} = {value}\n"}, key, "never", {})
            for key, value in (("provides", "irlume"), ("conflicts", "irlume"), ("replaces", "irlume"),
                               ("backup", "usr/share/irlume/litert-v1/payload-abi"))
        ),
        # F4: malformed archives and ELF files are refused with a sentence.
        ("F4-corrupt-archive", {"runtime": good, "corrupt": True}, "cannot", "never", {}),
        ("F4-truncated-elf", {"runtime": runtime["truncated"]}, "truncated", "never", {}),
        # F5: PT_GNU_PROPERTY alone, and a known ISA property of the wrong size.
        ("F5-property-segment-only", {"runtime": runtime["property-segment-only"]}, "x86 ISA", "never", {}),
        ("F5-isa-property-short", {"runtime": runtime["isa-short"]}, "malformed", "never", {}),
        # F6: needs the loader checks but readelf -V does not list.
        ("F6-hidden-version-needs", {"runtime": runtime["hidden-needs"]}, "version needs", "never", {}),
        # F7: an epoch irlume-git provides irlume=<pkgver>, which pacman's
        # vercmp ranks below irlume=1:<pkgver>-1; the irlume package pairs.
        ("F7-epoch-irlume-git", {"runtime": good, "pkgver": epoch}, "pacman", "never", {"base": epoch_git}),
        ("F7-epoch-irlume", {"runtime": good, "pkgver": epoch}, None, "real", {"base": epoch_irlume}),
    )
    failures = []
    for name, options, reason, load, extra in cases:
        options = dict(options)
        payload_base = extra.get("base", base)
        archive, pins = build_payload(
            directory, name, options.pop("runtime"), base_capability(payload_base), **options
        )
        # Digests a refusal must never print: the pins and the staged files'.
        hidden = set(pins.values())
        if "pin" in extra:
            pins[extra["pin"]] = "0" * 64
            hidden.add("0" * 64)
        if "extra_pin" in extra:
            pins[extra["extra_pin"]] = "1" * 64
            hidden.update({"1" * 64, extra["extra_pin"]})
        seams = {key: value for key, value in extra.items() if key not in ("pin", "extra_pin", "base")}
        loads = Loads(real=load == "real")
        problems = in_process(payload_base, archive, pins, loads, **seams)
        if isinstance(problems, str):
            failures.append(f"{name}: {problems}")
            continue
        if reason is None and problems:
            failures.append(f"{name}: refused, expected a pass: {problems}")
        elif reason is not None and not any(reason in problem for problem in problems):
            failures.append(f"{name}: not refused for {reason!r}: {problems}")
        if load == "never" and loads.calls:
            failures.append(f"{name}: the runtime was loaded {loads.calls} time(s) after a refusal")
        if ("pin" in extra or "extra_pin" in extra) and any(value in problem for value in hidden for problem in problems):
            failures.append(f"{name}: a refusal printed a pinned or staged digest or a pin entry")
        if load != "never" and reason is None and loads.calls != 1:
            failures.append(f"{name}: the load ran {loads.calls} time(s), expected 1")

    # F2: the load runs without the caller's loader overrides, and never as root.
    saved = {key: os.environ.get(key) for key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT")}
    os.environ.update(LD_PRELOAD="/nonexistent/preload.so", LD_LIBRARY_PATH="/nonexistent", LD_AUDIT="/nonexistent")
    try:
        environment = globals().get("load_environment")
        leaked = sorted(key for key in (environment() if environment else os.environ) if key.startswith("LD_"))
        if environment is None or leaked:
            failures.append(f"F2-load-environment: the load would inherit {leaked or 'everything'}")
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    real_geteuid = os.geteuid
    os.geteuid = lambda: 0
    try:
        refused = load_problems(good)
    finally:
        os.geteuid = real_geteuid
    if not any("root" in problem for problem in refused):
        failures.append(f"F2-load-as-root: not refused: {refused}")

    # F2: the command line uses the repository's pins, which no synthetic
    # runtime matches, so it refuses before any load.
    archive, staged = build_payload(directory, "F2-cli-pins", good, capability)
    result = subprocess.run(
        [sys.executable, "-B", __file__, "--base", str(base), "--payload", str(archive)], capture_output=True, text=True,
    )
    failures += refusal_failures("F2-cli-pins", result, 1, "pinned")
    repository_pins = globals()["trusted_assets"]()
    if any(value in result.stderr for value in {*repository_pins.values(), *staged.values()}):
        failures.append("F2-cli-pins: the refusal printed a pinned or staged sha256")
    if "dlopen" in result.stderr:
        failures.append(f"F2-cli-pins: printed 'dlopen'; it must be refused before that\n{result.stderr}")
    # F4: the command line on an archive that is not one.
    garbage = directory / "garbage.pkg.tar.zst"
    garbage.write_bytes(b"this is not a package archive\n")
    for name, arguments in (
        ("F4-cli-corrupt-payload", ["--base", str(base), "--payload", str(garbage)]),
        ("F4-cli-corrupt-base", ["--base", str(garbage)]),
    ):
        result = subprocess.run([sys.executable, "-B", __file__, *arguments], capture_output=True, text=True)
        failures += refusal_failures(name, result, 1, "cannot")

    # F2: the pins are the build script's member pins and the Debian contract's.
    assets = globals().get("trusted_assets")
    script = BUILD_SCRIPT.read_text().split("<<'MEMBERS'\n", 1)[1].split("\nMEMBERS\n", 1)[0]
    members = {}
    for line in script.splitlines():
        digest, member = line.split()
        members[member.replace("models/", "usr/share/irlume/litert-v1/", 1)
                .replace("runtime/", "usr/lib/irlume/litert-v1/", 1)] = digest
    if assets is None or assets() != members or set(members) != {RUNTIME_PATH, *(
        f"usr/share/irlume/litert-v1/{m}.tflite" for m in PINNED_MODELS
    )}:
        failures.append("F2-pins: the checker's pins are not the build script's seven member pins")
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
    epoch = f"1:{BASE_VERSION}"
    cases = (
        # (name, base options, exit, a diagnostic the script must print, or None for the control)
        ("script-abi-missing", {"abi": ()}, 1, ABI),
        ("script-abi-duplicate", {"abi": (f"{ABI}=0.16.0", f"{ABI}=0.16.0")}, 1, ABI),
        ("script-abi-empty", {"abi": (f"{ABI}=",)}, 1, ABI),
        ("script-abi-package-version", {"abi": (f"{ABI}=0.16.0.r139.g3a88567d",)}, 1, ABI),
        ("script-abi-release", {"abi": (f"{ABI}=0.16.0-1",)}, 1, ABI),
        ("script-abi-leading-zero", {"abi": (f"{ABI}=0.016.0",)}, 1, ABI),
        ("script-pkgver-without-release", {"pkgver": "0.16.0.r139.g3a88567d"}, 1, "pkgrel"),
        ("script-pkgrel-not-integer", {"pkgver": f"{BASE_VERSION}.1"}, 1, "pkgrel"),
        # F8: capability and metadata.
        ("F8-capability-missing", {"capability": "none"}, 1, CAPABILITY),
        ("F8-capability-duplicate", {"capability": "two"}, 1, CAPABILITY),
        ("F8-capability-wrong", {"capability": "wrong"}, 1, CAPABILITY),
        ("F8-pkgname-wrong", {"pkgname": "irlume-kcm-git"}, 1, "irlume-kcm-git"),
        ("F8-arch-wrong", {"arch": "aarch64"}, 1, "x86_64"),
        ("F8-pkgver-duplicate", {"extra": f"pkgver = {BASE_VERSION}\n"}, 1, "pkgver"),
        ("F8-pkgname-duplicate", {"extra": "pkgname = irlume-git\n"}, 1, "pkgname"),
        # F7: pacman cannot pair an epoch irlume-git with irlume=<epoch>:...
        ("F7-epoch-irlume-git", {"pkgver": epoch}, 1, "pacman"),
    )
    controls = (
        ("script-good-base", {}),
        ("F7-epoch-irlume", {"pkgver": epoch, "pkgname": "irlume"}),
    )
    failures = []
    for name, options, expected, diagnostic in cases + tuple((n, o, None, None) for n, o in controls):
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
            # A control: a good base passes every base check and stops at the
            # historical offer's pins, which this empty directory lacks.
            if result.returncode == 0 or "build-litert-backend.sh:" in result.stderr or "SHA256SUMS" not in result.stderr:
                failures.append(f"{name}: expected a refusal at the offer pins only\n{result.stderr}")
            continue
        failures += refusal_failures(name, result, expected, diagnostic, prefix="build-litert-backend.sh: ")
    return failures


PKGBUILD = ROOT / "packaging" / "arch" / "PKGBUILD"
HASH_REFUSAL = "is not 64 lowercase hexadecimal characters"


def run_pkgbuild_helper(script: str, *args: str, path: str | None = None) -> subprocess.CompletedProcess[str]:
    """`script` in bash with errexit, as makepkg runs package(), after sourcing the PKGBUILD."""
    env = os.environ.copy()
    env.pop("IRLUME_LITERT_CAPABLE", None)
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
            ("empty-receipt", {"empty_receipt": True}, 1, "the receipt does not decode"),
            ("base-arch-wrong", {"arch": "aarch64"}, 1, "x86_64"),
            ("base-arch-missing", {"arch": ""}, 1, "x86_64"),
            ("base-arch-duplicate", {"extra": "arch = x86_64\n"}, 1, "x86_64"),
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
    try:
        problems = check_base(args.base)
    except Refusal as refusal:
        problems = [f"the base: {refusal}"]
    if args.payload is not None and not problems:
        problems = check_payload(args.base, args.payload)
    for problem in problems:
        print(f"test-litert-packages: {problem}", file=sys.stderr)
    if not problems:
        print("ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

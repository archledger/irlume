#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright the irlume contributors.
"""Strictly read-only passive hardware and software inventory collector for Book 2 (#1379).

Safety contract (enforced by code and audited by test_passive_inventory.py):
- Every filesystem and device open uses O_RDONLY | O_NONBLOCK | O_CLOEXEC only.
- Zero writes, zero O_RDWR / O_WRONLY opens, zero file creation or mutation.
- Strict read-only ioctl allowlist: MEDIA_IOC_DEVICE_INFO, MEDIA_IOC_G_TOPOLOGY,
  VIDIOC_QUERYCAP, VIDIOC_QUERYCTRL, VIDIOC_QUERY_EXT_CTRL, VIDIOC_G_CTRL.
- Never opens MEDIA_ENT_F_LENS (dw9719) subdevice nodes because dw9719_open()
  triggers pm_runtime_resume_and_get() and I2C writes even on O_RDONLY.
- Never imports, loads, or invokes libcamera or CameraManager; inspects ELF
  symbols, ipaModuleInfo, and RSA-2048 PKCS#1 v1.5 signatures via read-only I/O.
- Never reads DMI serials, UUIDs, asset tags, frames, or pixel buffers, and
  refuses output if the built-in share-safety validator detects forbidden PII.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import fcntl
import fnmatch
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
from typing import Any, Callable

sys.dont_write_bytecode = True

SCHEMA_VERSION = "book2-passive-inventory-v1"

# Strictly read-only open flags: zero write, create, or truncate bits.
READONLY_OPEN_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
READONLY_DIR_OPEN_FLAGS = READONLY_OPEN_FLAGS | os.O_DIRECTORY
READONLY_DIR_NOFOLLOW_OPEN_FLAGS = READONLY_DIR_OPEN_FLAGS | os.O_NOFOLLOW
READONLY_NOFOLLOW_OPEN_FLAGS = READONLY_OPEN_FLAGS | os.O_NOFOLLOW
MAX_SYMLINK_DEPTH = 40

# Kernel UAPI constants verified against pinned Linux v7.3.5 (988117cc).
MEDIA_IOC_DEVICE_INFO = 0xC1007C00
MEDIA_IOC_G_TOPOLOGY = 0xC0487C04
VIDIOC_QUERYCAP = 0x80685600
VIDIOC_QUERYCTRL = 0xC0445624
VIDIOC_QUERY_EXT_CTRL = 0xC0E85667
VIDIOC_G_CTRL = 0xC008561B

ALLOWED_READONLY_IOCTLS = frozenset({
    MEDIA_IOC_DEVICE_INFO,
    MEDIA_IOC_G_TOPOLOGY,
    VIDIOC_QUERYCAP,
    VIDIOC_QUERYCTRL,
    VIDIOC_QUERY_EXT_CTRL,
    VIDIOC_G_CTRL,
})

# Media entity functions (include/uapi/linux/media.h).
MEDIA_ENT_F_IO_V4L = 0x00010001
MEDIA_ENT_F_CAM_SENSOR = 0x00020001
MEDIA_ENT_F_LENS = 0x00020003
MEDIA_ENT_F_VID_IF_BRIDGE = 0x00005002
MEDIA_ENT_F_PROC_VIDEO_STATISTICS = 0x00004006

# Media interface types.
MEDIA_INTF_T_V4L_VIDEO = 0x00000200
MEDIA_INTF_T_V4L_SUBDEV = 0x00000203

# Media pad flags.
MEDIA_PAD_FL_SINK = 1 << 0
MEDIA_PAD_FL_SOURCE = 1 << 1
MEDIA_PAD_FL_MUST_CONNECT = 1 << 2

# Media link flags: top nibble is link kind, never a single low bit.
MEDIA_LNK_FL_ENABLED = 1 << 0
MEDIA_LNK_FL_IMMUTABLE = 1 << 1
MEDIA_LNK_FL_DYNAMIC = 1 << 2
MEDIA_LNK_FL_LINK_TYPE = 0xF << 28
MEDIA_LNK_FL_DATA_LINK = 0 << 28
MEDIA_LNK_FL_INTERFACE_LINK = 1 << 28
MEDIA_LNK_FL_ANCILLARY_LINK = 2 << 28

MAX_TOPOLOGY_OBJECTS = 4096
MAX_READ_BYTES = 32 * 1024 * 1024

# V4L2 control IDs (include/uapi/linux/v4l2-controls.h).
V4L2_CID_EXPOSURE = 0x00980911
V4L2_CID_GAIN = 0x00980913
V4L2_CID_CAMERA_ORIENTATION = 0x009A0922
V4L2_CID_CAMERA_SENSOR_ROTATION = 0x009A0923
V4L2_CID_FLASH_STROBE_OE = 0x009C090E
V4L2_CID_VBLANK = 0x009E0901
V4L2_CID_ANALOGUE_GAIN = 0x009E0903

QUERIED_SENSOR_CONTROLS = (
    ("V4L2_CID_FLASH_STROBE_OE", V4L2_CID_FLASH_STROBE_OE),
    ("V4L2_CID_GAIN", V4L2_CID_GAIN),
    ("V4L2_CID_ANALOGUE_GAIN", V4L2_CID_ANALOGUE_GAIN),
    ("V4L2_CID_EXPOSURE", V4L2_CID_EXPOSURE),
    ("V4L2_CID_VBLANK", V4L2_CID_VBLANK),
    ("V4L2_CID_CAMERA_ORIENTATION", V4L2_CID_CAMERA_ORIENTATION),
    ("V4L2_CID_CAMERA_SENSOR_ROTATION", V4L2_CID_CAMERA_SENSOR_ROTATION),
)

# DMI strict allowlist (mode 0444 non-unique board/firmware fields).
DMI_ALLOWLIST = (
    "sys_vendor",
    "product_name",
    "product_sku",
    "product_version",
    "product_family",
    "board_vendor",
    "board_name",
    "board_version",
    "bios_vendor",
    "bios_version",
    "bios_date",
    "bios_release",
    "ec_firmware_release",
)

# Hard PII denylist: never read from DMI and never permitted as JSON keys.
DMI_DENYLIST = frozenset({
    "product_serial",
    "product_uuid",
    "board_serial",
    "chassis_serial",
    "board_asset_tag",
    "chassis_asset_tag",
})

FORBIDDEN_SHARE_KEYS = DMI_DENYLIST | frozenset({
    "serial",
    "uuid",
    "hostname",
    "username",
    "pixel",
    "pixels",
    "frame_bytes",
    "raw_frame",
})

TARGET_MODULES = (
    "ipu3_cio2",
    "ipu3_imgu",
    "ipu_bridge",
    "intel_skl_int3472_discrete",
    "intel_skl_int3472_tps68470",
    "intel_skl_int3472_common",
    "ov5693",
    "ov8865",
    "ov7251",
    "dw9719",
    "videodev",
    "mc",
)

ACPI_CAMERA_PREFIXES = ("INT33BE:", "INT347A:", "INT347E:", "INT3472:", "MSFT0101:")

LIBCAMERA_ENV_VARS = (
    "LIBCAMERA_IPA_FORCE_ISOLATION",
    "LIBCAMERA_IPA_MODULE_PATH",
    "LIBCAMERA_IPA_PROXY_PATH",
    "LIBCAMERA_IPA_CONFIG_PATH",
    "LIBCAMERA_PIPELINES_MATCH_LIST",
    "LIBCAMERA_IPU3_TUNING_FILE",
    "LIBCAMERA_SOFTISP_MODE",
    "LIBCAMERA_LOG_LEVELS",
)

# 294-byte DER RSA-2048 SubjectPublicKeyInfo header (libcamera gen-ipa-priv-key.sh).
RSA2048_SPKI_PREFIX = bytes.fromhex(
    "30820122300d06092a864886f70d01010105000382010f00"
)
RSA2048_SPKI_LEN = 294
SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
LIBCAMERA_PUBKEY_SYMBOL = "_ZN9libcamera10IPAManager14publicKeyData_E"

UUID_RE = re.compile(
    r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])"
)
HOME_PATH_RE = re.compile(r"/(?:home|Users)/[^/\s:\"']+")
PROC_VERSION_BUILDER_RE = re.compile(r"\([^()\s]+@[^()\s]+\)")


class ShareSafetyError(ValueError):
    """Raised when collected output fails share-safety redaction checks."""


def _relative_parts_under_root(path: Path, root: Path, root_resolved: Path) -> tuple[str, ...]:
    """Extract lexical path components relative to root without resolving symlinks on disk."""
    for base in (root, root_resolved):
        try:
            return path.relative_to(base).parts
        except ValueError:
            continue
    if path.is_absolute():
        try:
            return path.relative_to(root.absolute()).parts
        except ValueError:
            pass
    raise PermissionError("path escapes synthetic root")


def _ensure_within_root(path: Path, root: Path | None) -> Path:
    """Block symlink or path escapes outside root whenever root != /."""
    if root is None:
        return path
    root_resolved = Path(os.path.realpath(root))
    if root_resolved == Path("/"):
        return path
    resolved = Path(os.path.realpath(path))
    if not resolved.is_relative_to(root_resolved):
        raise PermissionError("path escapes synthetic root")
    return resolved


def _open_root_fd(root_resolved: Path) -> int:
    """Open synthetic root directory fd by walking every component from / with O_NOFOLLOW."""
    if not root_resolved.is_absolute():
        raise PermissionError("synthetic root must be absolute")
    cur_fd = os.open("/", READONLY_DIR_OPEN_FLAGS)
    try:
        for comp in root_resolved.parts[1:]:
            if comp in ("", "."):
                continue
            if comp == "..":
                raise PermissionError("synthetic root path cannot contain parent traversal")
            try:
                next_fd = os.open(comp, READONLY_DIR_NOFOLLOW_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    try:
                        st = os.lstat(comp, dir_fd=cur_fd)
                    except OSError:
                        st = None
                    if st is not None and stat.S_ISLNK(st.st_mode):
                        raise PermissionError("synthetic root component replaced by symlink") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        if not stat.S_ISDIR(os.fstat(cur_fd).st_mode):
            raise NotADirectoryError(errno.ENOTDIR, "synthetic root is not a directory")
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _open_readonly(path: Path, *, root: Path | None = None) -> int:
    """Open path strictly read-only with O_RDONLY | O_NONBLOCK | O_CLOEXEC.

    When root is a synthetic root (root != /), walks every component of root_resolved
    from / with O_NOFOLLOW via _open_root_fd(), then walks every relative component
    from root_fd using dir_fd + O_NOFOLLOW, resolving only relative symlinks within
    root_fd up to MAX_SYMLINK_DEPTH so symlink races cannot escape root.
    Normal host symlinks are preserved when root is None or /.
    """
    if root is None:
        return os.open(os.fspath(path), READONLY_OPEN_FLAGS)
    root_resolved = Path(os.path.realpath(root))
    if root_resolved == Path("/"):
        return os.open(os.fspath(path), READONLY_OPEN_FLAGS)

    rel_parts = _relative_parts_under_root(path, root, root_resolved)
    root_fd = _open_root_fd(root_resolved)
    dir_stack: list[int] = [root_fd]
    pending: list[str] = [p for p in rel_parts if p not in ("", ".")]
    symlinks_followed = 0
    try:
        if not pending:
            return os.open(".", READONLY_OPEN_FLAGS, dir_fd=root_fd)
        while pending:
            comp = pending.pop(0)
            if comp in ("", "."):
                continue
            if comp == "..":
                if len(dir_stack) == 1:
                    raise PermissionError("path escapes synthetic root")
                os.close(dir_stack.pop())
                continue
            is_last = not pending
            cur_fd = dir_stack[-1]
            try:
                if is_last:
                    next_fd = os.open(comp, READONLY_NOFOLLOW_OPEN_FLAGS, dir_fd=cur_fd)
                else:
                    next_fd = os.open(comp, READONLY_DIR_NOFOLLOW_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                    raise
                try:
                    st = os.lstat(comp, dir_fd=cur_fd)
                except OSError:
                    raise exc from None
                if not stat.S_ISLNK(st.st_mode):
                    raise
                symlinks_followed += 1
                if symlinks_followed > MAX_SYMLINK_DEPTH:
                    raise PermissionError("symlink loop in synthetic root") from exc
                target = os.readlink(comp, dir_fd=cur_fd)
                if not target or os.path.isabs(target):
                    raise PermissionError("symlink escapes synthetic root") from exc
                target_parts = [p for p in Path(target).parts if p not in ("", ".")]
                pending = target_parts + pending
                continue
            if is_last:
                return next_fd
            dir_stack.append(next_fd)
        return os.open(".", READONLY_OPEN_FLAGS, dir_fd=dir_stack[-1])
    finally:
        for fd in dir_stack:
            os.close(fd)


def _is_dir_within_root(path: Path, root: Path | None) -> bool:
    try:
        fd = _open_readonly(path, root=root)
    except OSError:
        return False
    try:
        return stat.S_ISDIR(os.fstat(fd).st_mode)
    except OSError:
        return False
    finally:
        os.close(fd)


def _is_file_within_root(path: Path, root: Path | None) -> bool:
    try:
        fd = _open_readonly(path, root=root)
    except OSError:
        return False
    try:
        return stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        return False
    finally:
        os.close(fd)


def _read_fd_bounded(fd: int, *, max_bytes: int, name: str) -> bytes:
    """Read up to max_bytes from an already-open read-only file descriptor."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte read limit: {name}")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_bytes_readonly(path: Path, max_bytes: int = MAX_READ_BYTES, *, root: Path | None = None) -> bytes:
    """Read up to max_bytes from path using _open_readonly."""
    fd = _open_readonly(path, root=root)
    try:
        return _read_fd_bounded(fd, max_bytes=max_bytes, name=path.name)
    finally:
        os.close(fd)


def _read_text_optional(
    path: Path,
    max_bytes: int = 65536,
    *,
    root: Path | None = None,
) -> tuple[str | None, str | None]:
    """Read UTF-8 text from path; returns (text, error_tag)."""
    try:
        raw = _read_bytes_readonly(path, max_bytes=max_bytes, root=root)
    except FileNotFoundError:
        return None, "missing"
    except PermissionError:
        return None, "permission_denied"
    except ValueError:
        return None, "exceeds_read_limit"
    except OSError as exc:
        return None, f"os_error:{exc.errno}"
    return raw.decode("utf-8", errors="replace").strip(), None


def _ioctl_readonly(fd: int, request: int, buf: bytearray) -> int:
    """Execute a strictly allowlisted read-only ioctl."""
    if request not in ALLOWED_READONLY_IOCTLS:
        raise PermissionError(f"refused non-allowlisted ioctl 0x{request:x}")
    return fcntl.ioctl(fd, request, buf, True)


def _c_str(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def parse_elf_build_id_note(data: bytes) -> str | None:
    """Parse Linux /sys/module/<m>/notes/.note.gnu.build-id or /sys/kernel/notes.

    Note format: array of 12-byte Elf32_Nhdr (namesz, descsz, type) followed by
    4-byte-aligned name and 4-byte-aligned desc. NT_GNU_BUILD_ID has name 'GNU\\0'
    and type 3.
    """
    offset = 0
    length = len(data)
    while offset + 12 <= length:
        namesz, descsz, note_type = struct.unpack_from("<III", data, offset)
        offset += 12
        name_end = offset + namesz
        desc_start = (name_end + 3) & ~3
        desc_end = desc_start + descsz
        next_off = (desc_end + 3) & ~3
        if desc_end > length:
            break
        name = data[offset:name_end]
        if note_type == 3 and name == b"GNU\x00" and descsz > 0:
            return data[desc_start:desc_end].hex()
        if next_off <= offset:
            break
        offset = next_off
    return None


def _elf_vaddr_to_offset(data: bytes, phoff: int, phentsize: int, phnum: int, vaddr: int, size: int) -> int | None:
    """Translate an ELF64 virtual address to a file offset via PT_LOAD headers."""
    for idx in range(phnum):
        off = phoff + idx * phentsize
        if off + 56 > len(data):
            break
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type == 1 and p_vaddr <= vaddr and (vaddr - p_vaddr) + size <= p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def parse_elf64_symbol_bytes(data: bytes, symbol_name: str) -> bytes | None:
    """Extract raw bytes of a defined symbol from an ELF64 little-endian .dynsym/.symtab."""
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    _e_type, _e_machine, _e_version, _e_entry, e_phoff, e_shoff, _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from(
        "<HHIQQQIHHHHHH", data, 16
    )
    if e_shoff == 0 or e_shentsize < 64 or e_shnum == 0:
        return None
    sections: list[tuple[int, int, int, int, int, int, int]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        if off + 64 > len(data):
            return None
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, _sh_info, _sh_addralign, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, off
        )
        sections.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))

    # Prefer SHT_DYNSYM (11), fall back to SHT_SYMTAB (2).
    for want_type in (11, 2):
        for _sh_name, sh_type, _sh_addr, sh_offset, sh_size, sh_link, sh_entsize in sections:
            if sh_type != want_type or sh_entsize < 24 or sh_link >= len(sections):
                continue
            str_off = sections[sh_link][3]
            str_size = sections[sh_link][4]
            if str_off + str_size > len(data):
                continue
            strtab = data[str_off : str_off + str_size]
            count = sh_size // sh_entsize
            for i in range(count):
                sym_off = sh_offset + i * sh_entsize
                if sym_off + 24 > len(data):
                    break
                st_name, _st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    "<IBBHQQ", data, sym_off
                )
                if st_name >= len(strtab) or st_shndx == 0 or st_size == 0:
                    continue
                end = strtab.find(b"\x00", st_name)
                name = strtab[st_name : end if end != -1 else len(strtab)].decode("utf-8", errors="replace")
                if name != symbol_name:
                    continue
                if st_shndx < len(sections):
                    target_sec = sections[st_shndx]
                    sec_addr, sec_off, sec_size = target_sec[2], target_sec[3], target_sec[4]
                    if st_value >= sec_addr and (st_value - sec_addr) + st_size <= sec_size:
                        file_off = sec_off + (st_value - sec_addr)
                        if file_off + st_size <= len(data):
                            return data[file_off : file_off + st_size]
                file_off_opt = _elf_vaddr_to_offset(data, e_phoff, e_phentsize, e_phnum, st_value, st_size)
                if file_off_opt is not None and file_off_opt + st_size <= len(data):
                    return data[file_off_opt : file_off_opt + st_size]
    return None


def _der_read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one DER TLV element, returning (tag, value_bytes, next_offset)."""
    if offset + 2 > len(data):
        raise ValueError("truncated DER TLV")
    tag = data[offset]
    first_len = data[offset + 1]
    pos = offset + 2
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or pos + num_octets > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[pos : pos + num_octets], "big")
        pos += num_octets
    if pos + length > len(data):
        raise ValueError("DER value exceeds input")
    return tag, data[pos : pos + length], pos + length


def parse_rsa_spki_der(der: bytes) -> tuple[int, int]:
    """Parse DER SubjectPublicKeyInfo for rsaEncryption, returning (modulus_n, exponent_e)."""
    tag, spki_body, end = _der_read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("SPKI is not a single DER SEQUENCE")
    alg_tag, alg_body, pos = _der_read_tlv(spki_body, 0)
    if alg_tag != 0x30:
        raise ValueError("SPKI AlgorithmIdentifier missing")
    oid_tag, oid_val, _ = _der_read_tlv(alg_body, 0)
    # 1.2.840.113549.1.1.1 (rsaEncryption)
    if oid_tag != 0x06 or oid_val != bytes.fromhex("2a864886f70d010101"):
        raise ValueError("SPKI algorithm is not rsaEncryption")
    bs_tag, bs_body, pos2 = _der_read_tlv(spki_body, pos)
    if bs_tag != 0x03 or pos2 != len(spki_body) or len(bs_body) < 2 or bs_body[0] != 0x00:
        raise ValueError("SPKI subjectPublicKey BIT STRING invalid")
    pk_tag, pk_body, pk_end = _der_read_tlv(bs_body[1:], 0)
    if pk_tag != 0x30 or pk_end != len(bs_body) - 1:
        raise ValueError("RSAPublicKey is not a DER SEQUENCE")
    n_tag, n_bytes, pk_pos = _der_read_tlv(pk_body, 0)
    e_tag, e_bytes, pk_pos2 = _der_read_tlv(pk_body, pk_pos)
    if n_tag != 0x02 or e_tag != 0x02 or pk_pos2 != len(pk_body):
        raise ValueError("RSAPublicKey integers malformed")
    n = int.from_bytes(n_bytes, "big")
    e = int.from_bytes(e_bytes, "big")
    if n <= 0 or n.bit_length() != 2048 or e < 3 or (e & 1) == 0:
        raise ValueError("RSAPublicKey must be a 2048-bit RSA modulus with odd exponent >= 3")
    return n, e


def verify_rsa_sha256_pkcs1v15(spki_der: bytes, payload: bytes, signature: bytes) -> bool:
    """Verify raw 256-byte PKCS#1 v1.5 RSA-2048 SHA-256 signature in pure Python stdlib (RFC 8017)."""
    try:
        n, e = parse_rsa_spki_der(spki_der)
    except ValueError:
        return False
    k = (n.bit_length() + 7) // 8
    if n.bit_length() != 2048 or k != 256 or len(signature) != 256:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n:
        return False
    em = pow(sig_int, e, n).to_bytes(k, "big")
    digest_info = SHA256_DER_PREFIX + hashlib.sha256(payload).digest()
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        return False
    expected = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    return hmac.compare_digest(em, expected)


def extract_libcamera_pubkey(libcamera_bytes: bytes) -> tuple[bytes | None, str]:
    """Locate libcamera's embedded RSA-2048 DER public key via .dynsym or DER-prefix scan."""
    sym_bytes = parse_elf64_symbol_bytes(libcamera_bytes, LIBCAMERA_PUBKEY_SYMBOL)
    if sym_bytes is not None:
        try:
            parse_rsa_spki_der(sym_bytes)
            return sym_bytes, "dynsym"
        except ValueError:
            pass
    idx = libcamera_bytes.find(RSA2048_SPKI_PREFIX)
    while idx != -1 and idx + RSA2048_SPKI_LEN <= len(libcamera_bytes):
        candidate = libcamera_bytes[idx : idx + RSA2048_SPKI_LEN]
        try:
            parse_rsa_spki_der(candidate)
            return candidate, "rodata_der_scan"
        except ValueError:
            idx = libcamera_bytes.find(RSA2048_SPKI_PREFIX, idx + 1)
    return None, "absent"


def parse_ipa_module_info(ipa_bytes: bytes) -> dict[str, Any] | None:
    """Parse libcamera struct IPAModuleInfo (264-byte v0.8.0+ or 520-byte <= v0.7) from ipa_ipu3.so."""
    raw = parse_elf64_symbol_bytes(ipa_bytes, "ipaModuleInfo")
    if raw is None or len(raw) < 264:
        return None
    api_ver, pipeline_ver = struct.unpack_from("<iI", raw, 0)
    if len(raw) >= 520:
        pipeline_name: str | None = _c_str(raw[8:264])
        name = _c_str(raw[264:520])
        layout = "v0.7_520b"
    elif len(raw) == 264:
        pipeline_name = None
        name = _c_str(raw[8:264])
        layout = "v0.8_264b"
    else:
        return None
    return {
        "layout": layout,
        "module_api_version": api_ver,
        "pipeline_version": pipeline_ver,
        "pipeline_name": pipeline_name,
        "name": name,
    }


def redact_path(raw: str, *, home_dir: str | None = None, username: str | None = None) -> str:
    """Redact user home directory prefixes and usernames from path strings."""
    result = raw
    if home_dir:
        norm_home = home_dir.rstrip("/")
        if norm_home and (result == norm_home or result.startswith(norm_home + "/")):
            result = "$HOME" + result[len(norm_home) :]
    result = HOME_PATH_RE.sub("$HOME", result)
    if username and len(username) >= 2:
        result = re.sub(rf"(?<=/){re.escape(username)}(?=/|$)", "<user>", result)
    return result


def collect_dmi(root: Path) -> dict[str, Any]:
    """Read allowlisted non-PII DMI fields only (never serials, UUIDs, or asset tags)."""
    dmi_dir = root / "sys/class/dmi/id"
    fields: dict[str, str] = {}
    errors: dict[str, str] = {}
    for name in DMI_ALLOWLIST:
        assert name not in DMI_DENYLIST
        text, err = _read_text_optional(dmi_dir / name, max_bytes=4096, root=root)
        if text is not None:
            fields[name] = text
        elif err and err != "missing":
            errors[name] = err
    return {
        "allowlist": list(DMI_ALLOWLIST),
        "excluded_pii_fields": sorted(DMI_DENYLIST),
        "fields": fields,
        "errors": errors,
    }


def collect_kernel_posture(root: Path) -> dict[str, Any]:
    """Collect kernel release, version, taint, lockdown, sig_enforce, and build-ID."""
    osrelease, osrelease_err = _read_text_optional(root / "proc/sys/kernel/osrelease", 4096, root=root)
    version, version_err = _read_text_optional(root / "proc/version", 4096, root=root)
    if version is not None:
        version = PROC_VERSION_BUILDER_RE.sub("(<builder-redacted>)", version)
    tainted_raw, tainted_err = _read_text_optional(root / "proc/sys/kernel/tainted", 256, root=root)
    lockdown, lockdown_err = _read_text_optional(root / "sys/kernel/security/lockdown", 256, root=root)
    sig_enforce, sig_enforce_err = _read_text_optional(
        root / "sys/module/module/parameters/sig_enforce", 256, root=root
    )

    kernel_build_id: str | None = None
    kernel_notes_err: str | None = None
    try:
        notes_bytes = _read_bytes_readonly(root / "sys/kernel/notes", max_bytes=1024 * 1024, root=root)
        kernel_build_id = parse_elf_build_id_note(notes_bytes)
    except FileNotFoundError:
        kernel_notes_err = "missing"
    except PermissionError:
        kernel_notes_err = "permission_denied"
    except ValueError:
        kernel_notes_err = "exceeds_read_limit"
    except OSError as exc:
        kernel_notes_err = f"os_error:{exc.errno}"

    tainted_int: int | None = None
    if tainted_raw is not None:
        try:
            tainted_int = int(tainted_raw, 10)
        except ValueError:
            tainted_int = None

    return {
        "osrelease": osrelease,
        "version": version,
        "tainted": tainted_int,
        "tainted_raw": tainted_raw,
        "lockdown": lockdown,
        "sig_enforce": sig_enforce,
        "kernel_build_id": kernel_build_id,
        "errors": {
            k: v
            for k, v in (
                ("osrelease", osrelease_err),
                ("version", version_err),
                ("tainted", tainted_err),
                ("lockdown", lockdown_err),
                ("sig_enforce", sig_enforce_err),
                ("kernel_notes", kernel_notes_err),
            )
            if v is not None
        },
    }


def collect_modules(root: Path, module_names: tuple[str, ...] = TARGET_MODULES) -> dict[str, Any]:
    """Collect loaded sysfs metadata, ELF build-ID notes, and readable parameters."""
    modules_dir = root / "sys/module"
    out: dict[str, Any] = {}
    for mod in module_names:
        mod_dir = modules_dir / mod
        if not _is_dir_within_root(mod_dir, root):
            out[mod] = {"loaded": False}
            continue
        info: dict[str, Any] = {"loaded": True}
        for attr in ("srcversion", "taint", "version", "initstate", "refcnt", "coresize"):
            val, err = _read_text_optional(mod_dir / attr, 4096, root=root)
            if val is not None:
                info[attr] = val
            elif err and err != "missing":
                info[f"{attr}_error"] = err

        build_id_path = mod_dir / "notes/.note.gnu.build-id"
        try:
            note_bytes = _read_bytes_readonly(build_id_path, max_bytes=65536, root=root)
            info["build_id"] = parse_elf_build_id_note(note_bytes)
        except FileNotFoundError:
            info["build_id"] = None
        except PermissionError:
            info["build_id_error"] = "permission_denied"
        except ValueError:
            info["build_id_error"] = "exceeds_read_limit"
        except OSError as exc:
            info["build_id_error"] = f"os_error:{exc.errno}"

        params: dict[str, Any] = {}
        param_dir = mod_dir / "parameters"
        param_names: list[str] = []
        pfd: int | None = None
        try:
            pfd = _open_readonly(param_dir, root=root)
        except FileNotFoundError:
            pfd = None
        except PermissionError:
            info["parameters_error"] = "permission_denied"
        except OSError as exc:
            if exc.errno != errno.ENOTDIR:
                info["parameters_error"] = f"os_error:{exc.errno}"
        if pfd is not None:
            try:
                if stat.S_ISDIR(os.fstat(pfd).st_mode):
                    param_names = sorted(os.listdir(pfd))
            except PermissionError:
                info["parameters_error"] = "permission_denied"
            except OSError as exc:
                info["parameters_error"] = f"os_error:{exc.errno}"
            finally:
                os.close(pfd)
        for pname in param_names:
            val, err = _read_text_optional(param_dir / pname, 4096, root=root)
            if val is not None:
                params[pname] = val
            elif err:
                params[pname] = f"<{err}>"
        info["parameters"] = params
        out[mod] = info
    return out


def _safe_iterdir(directory: Path, *, root: Path | None = None) -> list[Path]:
    try:
        fd = _open_readonly(directory, root=root)
    except OSError:
        return []
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            return []
        names = sorted(os.listdir(fd))
    except OSError:
        return []
    finally:
        os.close(fd)
    return [directory / name for name in names]


def _safe_glob(directory: Path, pattern: str, *, root: Path | None = None) -> list[Path]:
    return [p for p in _safe_iterdir(directory, root=root) if fnmatch.fnmatchcase(p.name, pattern)]


def _readlink_name(path: Path, *, root: Path | None = None) -> str | None:
    """Read a symlink basename confined to synthetic root via dir_fd without opening the target."""
    if root is None or Path(os.path.realpath(root)) == Path("/"):
        try:
            return Path(os.readlink(path)).name
        except OSError:
            return None
    try:
        parent_fd = _open_readonly(path.parent, root=root)
    except OSError:
        return None
    try:
        if not stat.S_ISDIR(os.fstat(parent_fd).st_mode):
            return None
        return Path(os.readlink(path.name, dir_fd=parent_fd)).name
    except OSError:
        return None
    finally:
        os.close(parent_fd)


def collect_acpi_i2c_power(root: Path) -> dict[str, Any]:
    """Collect read-only ACPI camera/INT3472/TPM, I2C, regulator, and privacy-LED sysfs facts."""
    acpi_devices: dict[str, Any] = {}
    acpi_dir = root / "sys/bus/acpi/devices"
    if _is_dir_within_root(acpi_dir, root):
        for entry in _safe_iterdir(acpi_dir, root=root):
            if not entry.name.startswith(ACPI_CAMERA_PREFIXES):
                continue
            item: dict[str, Any] = {}
            for attr in ("hid", "cid", "uid", "path", "status", "modalias", "power_state", "real_power_state"):
                val, _ = _read_text_optional(entry / attr, 4096, root=root)
                if val is not None:
                    item[attr] = val
            phys = _readlink_name(entry / "physical_node", root=root)
            if phys is not None:
                item["physical_node"] = phys
            acpi_devices[entry.name] = item

    i2c_devices: dict[str, Any] = {}
    i2c_dir = root / "sys/bus/i2c/devices"
    if _is_dir_within_root(i2c_dir, root):
        for entry in _safe_iterdir(i2c_dir, root=root):
            name_val, _ = _read_text_optional(entry / "name", 1024, root=root)
            is_camera = entry.name.startswith(("i2c-INT33BE", "i2c-INT347A", "i2c-INT347E", "i2c-INT3472")) or (
                name_val in ("ov5693", "ov8865", "ov7251", "dw9719", "tps68470")
            )
            if not is_camera:
                continue
            item = {
                "name": name_val,
                "modalias": _read_text_optional(entry / "modalias", 1024, root=root)[0],
                "driver": _readlink_name(entry / "driver", root=root),
                "firmware_node": _readlink_name(entry / "firmware_node", root=root),
                "runtime_status": _read_text_optional(entry / "power/runtime_status", 256, root=root)[0],
                "autosuspend_delay_ms": _read_text_optional(entry / "power/autosuspend_delay_ms", 256, root=root)[0],
            }
            phys_loc: dict[str, str] = {}
            pl_dir = entry / "physical_location"
            if _is_dir_within_root(pl_dir, root):
                for pl_attr in ("panel", "vertical_position", "horizontal_position", "dock", "lid"):
                    val, _ = _read_text_optional(pl_dir / pl_attr, 256, root=root)
                    if val is not None:
                        phys_loc[pl_attr] = val
            item["physical_location"] = phys_loc

            suppliers: list[str] = []
            consumers: list[str] = []
            for child in _safe_iterdir(entry, root=root):
                if child.name.startswith("supplier:"):
                    suppliers.append(child.name)
                elif child.name.startswith("consumer:"):
                    consumers.append(child.name)
            item["suppliers"] = suppliers
            item["consumers"] = consumers
            i2c_devices[entry.name] = item

    def _driver_bound(driver_path: Path) -> list[str]:
        if not _is_dir_within_root(driver_path, root):
            return []
        bound: list[str] = []
        for child in _safe_iterdir(driver_path, root=root):
            if child.is_symlink() and child.name != "module":
                bound.append(child.name)
        return bound

    int3472_bindings = {
        "int3472_discrete_devices": _driver_bound(root / "sys/bus/platform/drivers/int3472-discrete"),
        "int3472_tps68470_devices": _driver_bound(root / "sys/bus/i2c/drivers/int3472-tps68470"),
    }

    regulators: dict[str, Any] = {}
    reg_dir = root / "sys/class/regulator"
    if _is_dir_within_root(reg_dir, root):
        for entry in _safe_iterdir(reg_dir, root=root):
            if not entry.name.startswith("regulator."):
                continue
            rname = _read_text_optional(entry / "name", 1024, root=root)[0]
            r_consumers: list[str] = []
            for child in _safe_iterdir(entry, root=root):
                if child.is_symlink() and "-" in child.name and child.name not in ("device", "subsystem"):
                    r_consumers.append(child.name)
            camera_consumers = [
                c
                for c in r_consumers
                if any(tok in c for tok in ("INT33BE", "INT347A", "INT347E", "INT3472", "ov5693", "ov8865", "ov7251", "dw9719"))
            ]
            if rname == "regulator-dummy" or camera_consumers or (rname and "int3472" in rname.lower()) or (rname and "tps68470" in rname.lower()):
                regulators[entry.name] = {
                    "name": rname,
                    "state": _read_text_optional(entry / "state", 256, root=root)[0],
                    "status": _read_text_optional(entry / "status", 256, root=root)[0],
                    "type": _read_text_optional(entry / "type", 256, root=root)[0],
                    "num_users": _read_text_optional(entry / "num_users", 256, root=root)[0],
                    "microvolts": _read_text_optional(entry / "microvolts", 256, root=root)[0],
                    "camera_consumers": camera_consumers,
                }

    privacy_leds: dict[str, Any] = {}
    leds_dir = root / "sys/class/leds"
    if _is_dir_within_root(leds_dir, root):
        for entry in _safe_iterdir(leds_dir, root=root):
            if "privacy_led" not in entry.name:
                continue
            privacy_leds[entry.name] = {
                "brightness": _read_text_optional(entry / "brightness", 128, root=root)[0],
                "max_brightness": _read_text_optional(entry / "max_brightness", 128, root=root)[0],
            }

    tpm_devices: dict[str, Any] = {}
    tpm_dir = root / "sys/class/tpm"
    if _is_dir_within_root(tpm_dir, root):
        for entry in _safe_iterdir(tpm_dir, root=root):
            if not entry.name.startswith("tpm"):
                continue
            tpm_devices[entry.name] = {
                "tpm_version_major": _read_text_optional(entry / "tpm_version_major", 128, root=root)[0],
                "enabled": _read_text_optional(entry / "enabled", 128, root=root)[0],
            }

    return {
        "acpi_devices": acpi_devices,
        "i2c_devices": i2c_devices,
        "int3472_bindings": int3472_bindings,
        "regulators": regulators,
        "privacy_leds": privacy_leds,
        "tpm_devices": tpm_devices,
    }


def decode_media_topology(
    device_info_buf: bytes,
    topology_version: int,
    entities_buf: bytes,
    interfaces_buf: bytes,
    pads_buf: bytes,
    links_buf: bytes,
) -> dict[str, Any]:
    """Decode MEDIA_IOC_DEVICE_INFO + MEDIA_IOC_G_TOPOLOGY binary buffers.

    Explicitly classifies links by (flags & MEDIA_LNK_FL_LINK_TYPE):
    - MEDIA_LNK_FL_DATA_LINK (0x0): pad_id -> pad_id
    - MEDIA_LNK_FL_INTERFACE_LINK (0x10000000): interface_id -> entity_id
    - MEDIA_LNK_FL_ANCILLARY_LINK (0x20000000): primary entity_id -> ancillary entity_id
    Drops raw media_device_info.serial (records only serial_present boolean).
    """
    if len(device_info_buf) != 256:
        raise ValueError(f"unexpected media_device_info size: {len(device_info_buf)}")
    driver = _c_str(device_info_buf[0:16])
    model = _c_str(device_info_buf[16:48])
    raw_serial = _c_str(device_info_buf[48:88])
    bus_info = _c_str(device_info_buf[88:120])
    media_version, hw_revision, driver_version = struct.unpack_from("<III", device_info_buf, 120)

    entities: list[dict[str, Any]] = []
    entity_by_id: dict[int, dict[str, Any]] = {}
    if len(entities_buf) % 96 != 0:
        raise ValueError("entities buffer length not a multiple of 96")
    for off in range(0, len(entities_buf), 96):
        ent_id = struct.unpack_from("<I", entities_buf, off)[0]
        ent_name = _c_str(entities_buf[off + 4 : off + 68])
        ent_func, ent_flags = struct.unpack_from("<II", entities_buf, off + 68)
        item = {
            "id": ent_id,
            "name": ent_name,
            "function": f"0x{ent_func:x}",
            "function_int": ent_func,
            "flags": f"0x{ent_flags:x}",
        }
        entities.append(item)
        entity_by_id[ent_id] = item

    interfaces: list[dict[str, Any]] = []
    interface_by_id: dict[int, dict[str, Any]] = {}
    if len(interfaces_buf) % 112 != 0:
        raise ValueError("interfaces buffer length not a multiple of 112")
    for off in range(0, len(interfaces_buf), 112):
        intf_id, intf_type, intf_flags = struct.unpack_from("<III", interfaces_buf, off)
        major, minor = struct.unpack_from("<II", interfaces_buf, off + 48)
        item = {
            "id": intf_id,
            "intf_type": f"0x{intf_type:x}",
            "intf_type_int": intf_type,
            "flags": f"0x{intf_flags:x}",
            "major": major,
            "minor": minor,
        }
        interfaces.append(item)
        interface_by_id[intf_id] = item

    pads: list[dict[str, Any]] = []
    pad_by_id: dict[int, dict[str, Any]] = {}
    if len(pads_buf) % 32 != 0:
        raise ValueError("pads buffer length not a multiple of 32")
    for off in range(0, len(pads_buf), 32):
        pad_id, entity_id, pad_flags, pad_index = struct.unpack_from("<IIII", pads_buf, off)
        item = {
            "id": pad_id,
            "entity_id": entity_id,
            "index": pad_index,
            "flags": f"0x{pad_flags:x}",
            "flags_int": pad_flags,
        }
        pads.append(item)
        pad_by_id[pad_id] = item

    data_links: list[dict[str, Any]] = []
    interface_links: list[dict[str, Any]] = []
    ancillary_links: list[dict[str, Any]] = []
    unknown_links: list[dict[str, Any]] = []

    if len(links_buf) % 40 != 0:
        raise ValueError("links buffer length not a multiple of 40")
    for off in range(0, len(links_buf), 40):
        link_id, source_id, sink_id, flags = struct.unpack_from("<IIII", links_buf, off)
        kind = flags & MEDIA_LNK_FL_LINK_TYPE
        if kind == MEDIA_LNK_FL_DATA_LINK:
            src_pad = pad_by_id.get(source_id)
            dst_pad = pad_by_id.get(sink_id)
            src_ent = entity_by_id.get(src_pad["entity_id"]) if src_pad else None
            dst_ent = entity_by_id.get(dst_pad["entity_id"]) if dst_pad else None
            data_links.append({
                "id": link_id,
                "source_pad_id": source_id,
                "sink_pad_id": sink_id,
                "source_entity": src_ent["name"] if src_ent else None,
                "source_pad_index": src_pad["index"] if src_pad else None,
                "sink_entity": dst_ent["name"] if dst_ent else None,
                "sink_pad_index": dst_pad["index"] if dst_pad else None,
                "flags": f"0x{flags:x}",
                "enabled": bool(flags & MEDIA_LNK_FL_ENABLED),
                "immutable": bool(flags & MEDIA_LNK_FL_IMMUTABLE),
                "dynamic": bool(flags & MEDIA_LNK_FL_DYNAMIC),
            })
        elif kind == MEDIA_LNK_FL_INTERFACE_LINK:
            intf = interface_by_id.get(source_id)
            ent = entity_by_id.get(sink_id)
            interface_links.append({
                "id": link_id,
                "interface_id": source_id,
                "entity_id": sink_id,
                "entity_name": ent["name"] if ent else None,
                "major": intf["major"] if intf else None,
                "minor": intf["minor"] if intf else None,
                "intf_type": intf["intf_type"] if intf else None,
                "flags": f"0x{flags:x}",
            })
        elif kind == MEDIA_LNK_FL_ANCILLARY_LINK:
            primary = entity_by_id.get(source_id)
            ancillary = entity_by_id.get(sink_id)
            ancillary_links.append({
                "id": link_id,
                "primary_entity_id": source_id,
                "ancillary_entity_id": sink_id,
                "primary_entity": primary["name"] if primary else None,
                "ancillary_entity": ancillary["name"] if ancillary else None,
                "ancillary_function": ancillary["function"] if ancillary else None,
                "flags": f"0x{flags:x}",
                "enabled": bool(flags & MEDIA_LNK_FL_ENABLED),
                "immutable": bool(flags & MEDIA_LNK_FL_IMMUTABLE),
            })
        else:
            unknown_links.append({
                "id": link_id,
                "source_id": source_id,
                "sink_id": sink_id,
                "flags": f"0x{flags:x}",
                "link_type": f"0x{kind:x}",
            })

    return {
        "driver": driver,
        "model": model,
        "bus_info": bus_info,
        "serial_present": bool(raw_serial),
        "media_version": f"0x{media_version:x}",
        "hw_revision": f"0x{hw_revision:x}",
        "driver_version": f"0x{driver_version:x}",
        "topology_version": topology_version,
        "entities": entities,
        "interfaces": interfaces,
        "pads": pads,
        "data_links": data_links,
        "interface_links": interface_links,
        "ancillary_links": ancillary_links,
        "unknown_links": unknown_links,
    }


def _verify_char_devnode_path(dev_path: Path, expected_devt: tuple[int, int] | None) -> None:
    """Verify dev_path is a char device with expected major:minor BEFORE opening it."""
    if expected_devt is None:
        raise ValueError(f"missing expected devt for {dev_path.name}")
    st = os.stat(dev_path)
    if not stat.S_ISCHR(st.st_mode):
        raise ValueError(f"not a character device: {dev_path.name}")
    if (os.major(st.st_rdev), os.minor(st.st_rdev)) != expected_devt:
        raise ValueError(f"devnode mismatch for {dev_path.name}")


def _verify_char_devnode_fd(fd: int, dev_path: Path, expected_devt: tuple[int, int] | None) -> None:
    """Re-verify opened descriptor via fstat to close pre-open TOCTOU."""
    if expected_devt is None:
        raise ValueError(f"missing expected devt for {dev_path.name}")
    st = os.fstat(fd)
    if not stat.S_ISCHR(st.st_mode):
        raise ValueError(f"not a character device: {dev_path.name}")
    if (os.major(st.st_rdev), os.minor(st.st_rdev)) != expected_devt:
        raise ValueError(f"devnode mismatch for {dev_path.name}")


def _read_media_device_topology(
    dev_path: Path,
    *,
    expected_devt: tuple[int, int] | None = None,
    open_fn: Callable[[Path], int] = _open_readonly,
    ioctl_fn: Callable[[int, int, bytearray], int] = _ioctl_readonly,
    verify_chr: bool = True,
    root: Path | None = None,
) -> dict[str, Any]:
    """Read media device info and topology strictly via O_RDONLY + read-only ioctls."""
    _ensure_within_root(dev_path, root)
    if verify_chr:
        _verify_char_devnode_path(dev_path, expected_devt)
    fd = _open_readonly(dev_path, root=root) if open_fn is _open_readonly else open_fn(dev_path)
    try:
        if verify_chr:
            _verify_char_devnode_fd(fd, dev_path, expected_devt)
        info_buf = bytearray(256)
        ioctl_fn(fd, MEDIA_IOC_DEVICE_INFO, info_buf)

        for _ in range(4):
            topo_buf = bytearray(72)
            try:
                ioctl_fn(fd, MEDIA_IOC_G_TOPOLOGY, topo_buf)
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    continue
                raise
            version, num_ent, _, _, num_intf, _, _, num_pad, _, _, num_lnk, _, _ = struct.unpack("<QIIQIIQIIQIIQ", topo_buf)
            if max(num_ent, num_intf, num_pad, num_lnk) > MAX_TOPOLOGY_OBJECTS:
                raise ValueError("media topology object count exceeds safety bound")

            ent_arr = (ctypes.c_ubyte * max(1, num_ent * 96))()
            intf_arr = (ctypes.c_ubyte * max(1, num_intf * 112))()
            pad_arr = (ctypes.c_ubyte * max(1, num_pad * 32))()
            lnk_arr = (ctypes.c_ubyte * max(1, num_lnk * 40))()

            fill_buf = bytearray(
                struct.pack(
                    "<QIIQIIQIIQIIQ",
                    0,
                    num_ent,
                    0,
                    ctypes.addressof(ent_arr) if num_ent else 0,
                    num_intf,
                    0,
                    ctypes.addressof(intf_arr) if num_intf else 0,
                    num_pad,
                    0,
                    ctypes.addressof(pad_arr) if num_pad else 0,
                    num_lnk,
                    0,
                    ctypes.addressof(lnk_arr) if num_lnk else 0,
                )
            )
            try:
                ioctl_fn(fd, MEDIA_IOC_G_TOPOLOGY, fill_buf)
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    continue
                raise
            f_ver, f_ent, _, _, f_intf, _, _, f_pad, _, _, f_lnk, _, _ = struct.unpack("<QIIQIIQIIQIIQ", fill_buf)
            if (f_ver, f_ent, f_intf, f_pad, f_lnk) == (version, num_ent, num_intf, num_pad, num_lnk):
                return decode_media_topology(
                    bytes(info_buf),
                    version,
                    bytes(ent_arr)[: num_ent * 96],
                    bytes(intf_arr)[: num_intf * 112],
                    bytes(pad_arr)[: num_pad * 32],
                    bytes(lnk_arr)[: num_lnk * 40],
                )
        raise OSError(errno.EAGAIN, "topology changed across 4 read attempts")
    finally:
        os.close(fd)


def _query_video_caps(
    dev_path: Path,
    *,
    expected_devt: tuple[int, int] | None = None,
    open_fn: Callable[[Path], int] = _open_readonly,
    ioctl_fn: Callable[[int, int, bytearray], int] = _ioctl_readonly,
    verify_chr: bool = True,
    root: Path | None = None,
) -> dict[str, Any]:
    """Run read-only VIDIOC_QUERYCAP on a verified MEDIA_ENT_F_IO_V4L video node."""
    _ensure_within_root(dev_path, root)
    if verify_chr:
        _verify_char_devnode_path(dev_path, expected_devt)
    fd = _open_readonly(dev_path, root=root) if open_fn is _open_readonly else open_fn(dev_path)
    try:
        if verify_chr:
            _verify_char_devnode_fd(fd, dev_path, expected_devt)
        buf = bytearray(104)
        ioctl_fn(fd, VIDIOC_QUERYCAP, buf)
        driver = _c_str(bytes(buf[0:16]))
        card = _c_str(bytes(buf[16:48]))
        bus_info = _c_str(bytes(buf[48:80]))
        version, capabilities, device_caps = struct.unpack_from("<III", buf, 80)
        return {
            "driver": driver,
            "card": card,
            "bus_info": bus_info,
            "version": f"0x{version:x}",
            "capabilities": f"0x{capabilities:x}",
            "device_caps": f"0x{device_caps:x}",
        }
    finally:
        os.close(fd)


def _query_sensor_controls(
    dev_path: Path,
    *,
    expected_devt: tuple[int, int] | None = None,
    open_fn: Callable[[Path], int] = _open_readonly,
    ioctl_fn: Callable[[int, int, bytearray], int] = _ioctl_readonly,
    verify_chr: bool = True,
    root: Path | None = None,
) -> dict[str, Any]:
    """Run strictly read-only QUERY_EXT_CTRL/QUERYCTRL + G_CTRL on a verified sensor subdev."""
    _ensure_within_root(dev_path, root)
    if verify_chr:
        _verify_char_devnode_path(dev_path, expected_devt)
    fd = _open_readonly(dev_path, root=root) if open_fn is _open_readonly else open_fn(dev_path)
    try:
        if verify_chr:
            _verify_char_devnode_fd(fd, dev_path, expected_devt)
        controls: dict[str, Any] = {}
        for cname, cid in QUERIED_SENSOR_CONTROLS:
            entry: dict[str, Any] = {"id": f"0x{cid:x}", "present": False}
            qec = bytearray(232)
            struct.pack_into("<I", qec, 0, cid)
            queried = False
            try:
                ioctl_fn(fd, VIDIOC_QUERY_EXT_CTRL, qec)
                _, ctype = struct.unpack_from("<II", qec, 0)
                label = _c_str(bytes(qec[8:40]))
                minimum, maximum, step, default_val, flags = struct.unpack_from("<qqQqI", qec, 40)
                entry.update({
                    "present": True,
                    "query_ioctl": "VIDIOC_QUERY_EXT_CTRL",
                    "type": ctype,
                    "name": label,
                    "minimum": minimum,
                    "maximum": maximum,
                    "step": step,
                    "default_value": default_val,
                    "flags": f"0x{flags:x}",
                })
                queried = True
            except OSError as exc:
                if exc.errno in (errno.ENOTTY, errno.ENOSYS):
                    qc = bytearray(68)
                    struct.pack_into("<I", qc, 0, cid)
                    try:
                        ioctl_fn(fd, VIDIOC_QUERYCTRL, qc)
                        _, ctype = struct.unpack_from("<II", qc, 0)
                        label = _c_str(bytes(qc[8:40]))
                        minimum, maximum, step, default_val, flags = struct.unpack_from("<iiiiI", qc, 40)
                        entry.update({
                            "present": True,
                            "query_ioctl": "VIDIOC_QUERYCTRL",
                            "type": ctype,
                            "name": label,
                            "minimum": minimum,
                            "maximum": maximum,
                            "step": step,
                            "default_value": default_val,
                            "flags": f"0x{flags:x}",
                        })
                        queried = True
                    except OSError as qc_exc:
                        if qc_exc.errno != errno.EINVAL:
                            entry["query_error"] = f"errno:{qc_exc.errno}"
                elif exc.errno != errno.EINVAL:
                    entry["query_error"] = f"errno:{exc.errno}"

            if queried:
                gc = bytearray(8)
                struct.pack_into("<Ii", gc, 0, cid, 0)
                try:
                    ioctl_fn(fd, VIDIOC_G_CTRL, gc)
                    _, cur_val = struct.unpack_from("<Ii", gc, 0)
                    entry["current_value"] = cur_val
                except OSError as gc_exc:
                    entry["g_ctrl_error"] = f"errno:{gc_exc.errno}"
            controls[cname] = entry
        return controls
    finally:
        os.close(fd)


def _resolve_v4l_devnode_path(root: Path, major: int, minor: int) -> Path | None:
    """Locate /dev/<name> for (major, minor) via /sys/dev/char/<maj>:<min>/uevent."""
    uevent, _ = _read_text_optional(root / f"sys/dev/char/{major}:{minor}/uevent", 4096, root=root)
    if uevent is not None:
        for line in uevent.splitlines():
            if line.startswith("DEVNAME="):
                devname = line.removeprefix("DEVNAME=").strip()
                if devname and not devname.startswith("/") and ".." not in Path(devname).parts:
                    return root / "dev" / devname
    return None


def collect_media_and_v4l2(
    root: Path,
    *,
    open_fn: Callable[[Path], int] = _open_readonly,
    ioctl_fn: Callable[[int, int, bytearray], int] = _ioctl_readonly,
    verify_chr: bool = True,
) -> dict[str, Any]:
    """Enumerate media devices and run strictly read-only topology/V4L2 queries.

    Refuses to open MEDIA_ENT_F_LENS (dw9719) or any non-sensor subdev so
    drivers whose .open wakes runtime PM (dw9719_open) are never triggered.
    """
    media_bus = root / "sys/bus/media/devices"
    media_devices: list[dict[str, Any]] = []
    video_caps: dict[str, Any] = {}
    sensor_controls: dict[str, Any] = {}
    skipped_subdevs: list[dict[str, Any]] = []

    if not _is_dir_within_root(media_bus, root):
        return {
            "media_devices": media_devices,
            "video_caps": video_caps,
            "sensor_controls": sensor_controls,
            "skipped_subdevs": skipped_subdevs,
        }

    for entry in _safe_iterdir(media_bus, root=root):
        if not entry.name.startswith("media"):
            continue
        dev_attr, _ = _read_text_optional(entry / "dev", 64, root=root)
        expected_devt: tuple[int, int] | None = None
        if dev_attr and ":" in dev_attr:
            a, b = dev_attr.split(":", 1)
            if a.isdigit() and b.isdigit():
                expected_devt = (int(a), int(b))
        model_sysfs, _ = _read_text_optional(entry / "model", 256, root=root)
        dev_path = root / "dev" / entry.name
        record: dict[str, Any] = {
            "sysfs_name": entry.name,
            "sysfs_model": model_sysfs,
            "devt": f"{expected_devt[0]}:{expected_devt[1]}" if expected_devt else None,
        }
        if expected_devt is None:
            record["error"] = "missing_or_invalid_devt"
            media_devices.append(record)
            continue
        try:
            topo = _read_media_device_topology(
                dev_path,
                expected_devt=expected_devt,
                open_fn=open_fn,
                ioctl_fn=ioctl_fn,
                verify_chr=verify_chr,
                root=root,
            )
            record["topology"] = topo
        except PermissionError:
            record["error"] = "permission_denied"
            media_devices.append(record)
            continue
        except OSError as exc:
            record["error"] = f"os_error:{exc.errno}"
            media_devices.append(record)
            continue
        except ValueError as exc:
            record["error"] = f"value_error:{exc}"
            media_devices.append(record)
            continue

        media_devices.append(record)

        # Inspect only verified IPU3 media graphs' video nodes and CAM_SENSOR subdevs.
        if topo["driver"] not in ("ipu3-cio2", "ipu3-imgu"):
            continue

        entity_by_id = {e["id"]: e for e in topo["entities"]}
        for ilink in topo["interface_links"]:
            ent = entity_by_id.get(ilink["entity_id"])
            if ent is None or ilink["major"] is None or ilink["minor"] is None:
                continue
            func = ent["function_int"]
            major, minor = int(ilink["major"]), int(ilink["minor"])
            node_path = _resolve_v4l_devnode_path(root, major, minor)
            intf_type_hex = ilink["intf_type"]

            if intf_type_hex == f"0x{MEDIA_INTF_T_V4L_SUBDEV:x}":
                if func == MEDIA_ENT_F_LENS:
                    skipped_subdevs.append({
                        "entity": ent["name"],
                        "function": ent["function"],
                        "reason": "pm_resume_hazard_lens_never_opened",
                    })
                    continue
                if func != MEDIA_ENT_F_CAM_SENSOR:
                    skipped_subdevs.append({
                        "entity": ent["name"],
                        "function": ent["function"],
                        "reason": "non_sensor_subdev_not_opened",
                    })
                    continue
                if node_path is None:
                    sensor_controls[ent["name"]] = {"error": "devnode_unresolved"}
                    continue
                try:
                    sensor_controls[ent["name"]] = _query_sensor_controls(
                        node_path,
                        expected_devt=(major, minor),
                        open_fn=open_fn,
                        ioctl_fn=ioctl_fn,
                        verify_chr=verify_chr,
                        root=root,
                    )
                except PermissionError:
                    sensor_controls[ent["name"]] = {"error": "permission_denied"}
                except OSError as exc:
                    sensor_controls[ent["name"]] = {"error": f"os_error:{exc.errno}"}
                except ValueError as exc:
                    sensor_controls[ent["name"]] = {"error": f"value_error:{exc}"}
            elif intf_type_hex == f"0x{MEDIA_INTF_T_V4L_VIDEO:x}" and func == MEDIA_ENT_F_IO_V4L:
                if node_path is None:
                    video_caps[ent["name"]] = {"error": "devnode_unresolved"}
                    continue
                try:
                    video_caps[ent["name"]] = _query_video_caps(
                        node_path,
                        expected_devt=(major, minor),
                        open_fn=open_fn,
                        ioctl_fn=ioctl_fn,
                        verify_chr=verify_chr,
                        root=root,
                    )
                except PermissionError:
                    video_caps[ent["name"]] = {"error": "permission_denied"}
                except OSError as exc:
                    video_caps[ent["name"]] = {"error": f"os_error:{exc.errno}"}
                except ValueError as exc:
                    video_caps[ent["name"]] = {"error": f"value_error:{exc}"}

    return {
        "media_devices": media_devices,
        "video_caps": video_caps,
        "sensor_controls": sensor_controls,
        "skipped_subdevs": skipped_subdevs,
    }


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted trailing # comment from a YAML line."""
    in_single = False
    in_double = False
    escape = False
    for idx, ch in enumerate(line):
        if escape:
            escape = False
            continue
        if in_double and ch == "\\":
            escape = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _unquote_yaml_scalar(raw: str) -> str | None:
    """Unquote a simple single- or double-quoted YAML scalar, or return raw if plain."""
    s = raw.strip()
    if not s:
        return None
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if len(s) < 2:
            return None
        return s[1:-1]
    if s[0] in ("&", "*", "{", "[", "!", "|", ">"):
        return None
    return s


def _parse_yaml_flow_list(raw: str) -> tuple[list[str], bool]:
    """Parse a flat YAML flow list like '[/a, "/b"]'; returns (items, ambiguous)."""
    s = raw.strip()
    if not (s.startswith("[") and s.endswith("]")):
        return [], True
    inner = s[1:-1].strip()
    if not inner:
        return [], False
    items: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escape = False
    for ch in inner:
        if escape:
            cur.append(ch)
            escape = False
            continue
        if in_double and ch == "\\":
            cur.append(ch)
            escape = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
        elif ch in ("[", "]", "{", "}") and not in_single and not in_double:
            return [], True
        elif ch == "," and not in_single and not in_double:
            val = _unquote_yaml_scalar("".join(cur))
            if val is None:
                return [], True
            items.append(val)
            cur = []
        else:
            cur.append(ch)
    if in_single or in_double:
        return [], True
    val = _unquote_yaml_scalar("".join(cur))
    if val is None:
        return [], True
    items.append(val)
    return items, False


def _parse_simple_yaml_ipa_config(text: str) -> dict[str, Any]:
    """Indentation-aware YAML parser for libcamera v0.8.0 configuration.yaml (no PyYAML).

    Matches libcamera v0.8.0 global_configuration.cpp:229-234:
    - Accepts configuration ONLY when top-level `version` is exact integer `1`
      (rejects `version: 1.0`, `version: 2`, missing `version`, etc.).
    - Reads `force_isolation`, `module_paths`, `proxy_paths`, `config_paths` ONLY under
      `configuration.ipa`, and `pipelines_match_list` ONLY under `configuration`.
    """
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    version_seen = 0
    version_raw: str | None = None
    version_valid = False
    force_isolation = False
    force_isolation_ambiguous = False
    ipa_lists: dict[str, list[str]] = {
        "module_paths": [],
        "proxy_paths": [],
        "config_paths": [],
    }
    ipa_ambiguous: dict[str, bool] = {
        "module_paths": False,
        "proxy_paths": False,
        "config_paths": False,
    }
    has_ipa_paths = False
    has_pipelines_match_list = False

    stack: list[tuple[int, str]] = []
    active_list_key: str | None = None
    active_list_indent = -1

    for raw_line in text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            # Tabs in YAML indentation are invalid; fail closed inside configuration/IPA blocks.
            if active_list_key is not None:
                ipa_ambiguous[active_list_key] = True
            cur_path = tuple(k for _, k in stack)
            if cur_path[:1] == ("configuration",):
                force_isolation_ambiguous = True
            continue
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        stripped = cleaned.lstrip(" ")
        if stripped in ("---", "..."):
            continue
        indent = len(cleaned) - len(stripped)

        if active_list_key is not None:
            if stripped.startswith("-") and (len(stripped) == 1 or stripped[1].isspace()) and indent >= active_list_indent:
                item_raw = stripped[1:].strip()
                item_val = _unquote_yaml_scalar(item_raw)
                if item_val is None:
                    ipa_ambiguous[active_list_key] = True
                else:
                    ipa_lists[active_list_key].append(item_val)
                continue
            if indent > active_list_indent:
                # Unexpected nested/complex content inside IPA path list.
                ipa_ambiguous[active_list_key] = True
                continue
            active_list_key = None
            active_list_indent = -1

        while stack and stack[-1][0] >= indent:
            stack.pop()

        if stripped.startswith("-") and (len(stripped) == 1 or stripped[1].isspace()):
            # Sequence item outside configuration.ipa.{module,proxy,config}_paths.
            continue

        if ":" not in stripped:
            continue
        key_part, val_part = stripped.split(":", 1)
        key = key_part.strip()
        if (key.startswith('"') and key.endswith('"')) or (key.startswith("'") and key.endswith("'")):
            key = key[1:-1]
        val = val_part.strip()
        parent_path = tuple(k for _, k in stack)

        if not parent_path and indent == 0 and key == "version":
            version_seen += 1
            version_raw = val
            # libcamera v0.8.0 yaml_parser.cpp:200-204,264-267 & value_node.cpp:208-214
            # decode quoted or unquoted scalar "1" as integer 1, rejecting "1.0" / 1.0.
            ver_scalar = _unquote_yaml_scalar(val)
            version_valid = (
                version_seen == 1 and ver_scalar is not None and re.fullmatch(r"1", ver_scalar) is not None
            )
            continue

        if not val:
            if parent_path == ("configuration", "ipa") and key in ipa_lists:
                has_ipa_paths = True
                active_list_key = key
                active_list_indent = indent
            elif parent_path == ("configuration",) and key == "pipelines_match_list":
                has_pipelines_match_list = True
            stack.append((indent, key))
            continue

        # Key with inline value.
        if parent_path == () and key == "configuration" and val.startswith(("{", "&", "*")):
            force_isolation_ambiguous = True
            for k in ipa_ambiguous:
                ipa_ambiguous[k] = True
        elif parent_path == ("configuration",) and key == "ipa" and val.startswith(("{", "&", "*")):
            force_isolation_ambiguous = True
            for k in ipa_ambiguous:
                ipa_ambiguous[k] = True
        elif parent_path == ("configuration", "ipa") and key == "force_isolation":
            if val.startswith(("{", "[", "&", "*")):
                force_isolation_ambiguous = True
            else:
                # libcamera v0.8.0 src/libcamera/value_node.cpp:176-181:
                # ValueNode::Accessor<bool>::get() accepts ONLY exact case-sensitive
                # "true" / "false"; values like "yes", "on", "1", or "True" return
                # std::nullopt -> forceIsolation_ defaults to false (threaded).
                scalar = _unquote_yaml_scalar(val)
                if scalar == "true":
                    force_isolation = True
                elif scalar == "false":
                    force_isolation = False
                else:
                    force_isolation = False
        elif parent_path == ("configuration", "ipa") and key in ipa_lists:
            has_ipa_paths = True
            if val.startswith("["):
                parsed_list, ambig = _parse_yaml_flow_list(val)
                if ambig:
                    ipa_ambiguous[key] = True
                else:
                    ipa_lists[key].extend(parsed_list)
            else:
                ipa_ambiguous[key] = True
        elif parent_path == ("configuration",) and key == "pipelines_match_list":
            has_pipelines_match_list = True

    if not version_valid:
        return {
            "version_valid": False,
            "version_raw": version_raw,
            "force_isolation": False,
            "force_isolation_ambiguous": False,
            "module_paths": [],
            "module_paths_ambiguous": False,
            "proxy_paths": [],
            "proxy_paths_ambiguous": False,
            "config_paths": [],
            "config_paths_ambiguous": False,
            "mentions_ipa_paths": False,
            "mentions_pipelines_match_list": False,
            "sha256": sha,
        }
    return {
        "version_valid": True,
        "version_raw": version_raw,
        "force_isolation": force_isolation,
        "force_isolation_ambiguous": force_isolation_ambiguous,
        "module_paths": ipa_lists["module_paths"],
        "module_paths_ambiguous": ipa_ambiguous["module_paths"],
        "proxy_paths": ipa_lists["proxy_paths"],
        "proxy_paths_ambiguous": ipa_ambiguous["proxy_paths"],
        "config_paths": ipa_lists["config_paths"],
        "config_paths_ambiguous": ipa_ambiguous["config_paths"],
        "mentions_ipa_paths": has_ipa_paths,
        "mentions_pipelines_match_list": has_pipelines_match_list,
        "sha256": sha,
    }


def _confine_path_to_root(candidate: Path, root_resolved: Path, is_synthetic_root: bool) -> Path | None:
    """Confine environment- or config-derived paths lexically under root when --root != /."""
    if not is_synthetic_root:
        return candidate
    if not candidate.is_absolute():
        return None
    norm = Path(os.path.normpath(os.fspath(candidate)))
    try:
        rel = norm.relative_to(root_resolved)
        return root_resolved / rel
    except ValueError:
        pass
    rel_str = os.fspath(norm).lstrip("/")
    return root_resolved / rel_str if rel_str else root_resolved


def _dedupe_paths(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    out: list[Path] = []
    for p in paths:
        key = os.fspath(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def collect_libcamera_posture(
    root: Path,
    *,
    env: dict[str, str] | None = None,
    libcamera_paths: tuple[Path, ...] | None = None,
    ipa_paths: tuple[Path, ...] | None = None,
    proxy_paths: tuple[Path, ...] | None = None,
    ipa_config_dirs: tuple[Path, ...] | None = None,
) -> dict[str, Any]:
    """Inspect libcamera IPA signature and isolation posture strictly via read-only file I/O."""
    eff_env = dict(os.environ) if env is None else dict(env)
    home_dir = eff_env.get("HOME")
    username = eff_env.get("USER")
    root_resolved = Path(os.path.realpath(root))
    is_synthetic_root = root_resolved != Path("/")

    # Environment overrides (libcamera global_configuration.cpp:99-125, 167-181).
    env_state: dict[str, Any] = {}
    env_force_isolation = False
    for var in LIBCAMERA_ENV_VARS:
        val = eff_env.get(var)
        if val is None:
            continue
        if var == "LIBCAMERA_IPA_FORCE_ISOLATION":
            # Any non-empty string (including "0") forces isolation in libcamera v0.8.0.
            env_force_isolation = len(val) > 0
            env_state[var] = {"set": True, "non_empty": env_force_isolation}
        else:
            env_state[var] = redact_path(val, home_dir=home_dir, username=username)

    # Global configuration YAML search order (first match wins, global_configuration.cpp:31-34).
    config_candidates: list[Path] = []
    xdg = eff_env.get("XDG_CONFIG_HOME")
    if xdg:
        confined = _confine_path_to_root(Path(xdg) / "libcamera/configuration.yaml", root_resolved, is_synthetic_root)
        if confined is not None:
            config_candidates.append(confined)
    elif home_dir:
        confined = _confine_path_to_root(
            Path(home_dir) / ".config/libcamera/configuration.yaml", root_resolved, is_synthetic_root
        )
        if confined is not None:
            config_candidates.append(confined)
    config_candidates.extend([
        root / "etc/libcamera/configuration.yaml",
        root / "usr/share/libcamera/configuration.yaml",
    ])

    active_config: dict[str, Any] | None = None
    config_unreadable = False
    config_force_isolation = False
    config_force_isolation_ambiguous = False
    config_module_paths: list[str] = []
    config_module_paths_ambiguous = False
    config_proxy_paths: list[str] = []
    config_proxy_paths_ambiguous = False
    config_ipa_config_paths: list[str] = []
    config_ipa_config_paths_ambiguous = False
    for cfg in config_candidates:
        text, err = _read_text_optional(cfg, max_bytes=262144, root=root)
        if text is not None:
            parsed = _parse_simple_yaml_ipa_config(text)
            config_force_isolation = parsed["force_isolation"]
            config_force_isolation_ambiguous = bool(parsed["force_isolation_ambiguous"])
            config_module_paths = list(parsed["module_paths"])
            config_module_paths_ambiguous = bool(parsed["module_paths_ambiguous"])
            config_proxy_paths = list(parsed["proxy_paths"])
            config_proxy_paths_ambiguous = bool(parsed["proxy_paths_ambiguous"])
            config_ipa_config_paths = list(parsed["config_paths"])
            config_ipa_config_paths_ambiguous = bool(parsed["config_paths_ambiguous"])
            redacted_parsed = dict(parsed)
            redacted_parsed["module_paths"] = [
                redact_path(p, home_dir=home_dir, username=username) for p in config_module_paths
            ]
            redacted_parsed["proxy_paths"] = [
                redact_path(p, home_dir=home_dir, username=username) for p in config_proxy_paths
            ]
            redacted_parsed["config_paths"] = [
                redact_path(p, home_dir=home_dir, username=username) for p in config_ipa_config_paths
            ]
            active_config = {
                "path": redact_path(str(cfg), home_dir=home_dir, username=username),
                **redacted_parsed,
            }
            break
        # Match libcamera global_configuration.cpp:210-239: fall through ONLY on ENOENT ("missing").
        if err is not None and err != "missing":
            config_unreadable = True
            active_config = {
                "path": redact_path(str(cfg), home_dir=home_dir, username=username),
                "error": err,
            }
            break

    # Locate libcamera.so*, ipa_ipu3.so, ipa_ipu3.so.sign, ipu3_ipa_proxy, and IPU3 IPA configs.
    if libcamera_paths is None:
        lib_candidates: list[Path] = []
        for libdir in (root / "usr/lib", root / "usr/lib64", root / "usr/lib/x86_64-linux-gnu"):
            if _is_dir_within_root(libdir, root):
                for match in _safe_glob(libdir, "libcamera.so*", root=root):
                    if _is_file_within_root(match, root):
                        lib_candidates.append(match)
        libcamera_paths = tuple(lib_candidates)

    env_ipa_dir = eff_env.get("LIBCAMERA_IPA_MODULE_PATH")
    effective_module_paths_ambiguous = False
    if ipa_paths is None:
        ipa_candidates: list[Path] = []
        # Precedence (global_configuration.cpp:167-181 & ipa_manager.cpp:122-155):
        # non-empty LIBCAMERA_IPA_MODULE_PATH overrides configuration.ipa.module_paths;
        # either is searched before the installed default IPA_MODULE_DIR.
        if env_ipa_dir:
            for item in env_ipa_dir.split(":"):
                if item:
                    confined = _confine_path_to_root(Path(item) / "ipa_ipu3.so", root_resolved, is_synthetic_root)
                    if confined is not None:
                        ipa_candidates.append(confined)
        elif config_module_paths_ambiguous:
            effective_module_paths_ambiguous = True
        elif config_module_paths:
            for item in config_module_paths:
                if item:
                    confined = _confine_path_to_root(Path(item) / "ipa_ipu3.so", root_resolved, is_synthetic_root)
                    if confined is not None:
                        ipa_candidates.append(confined)
        for base in (
            root / "usr/lib/libcamera/ipa",
            root / "usr/lib64/libcamera/ipa",
            root / "usr/lib/x86_64-linux-gnu/libcamera/ipa",
        ):
            ipa_candidates.append(base / "ipa_ipu3.so")
        ipa_paths = tuple(_dedupe_paths(ipa_candidates))

    env_proxy_dir = eff_env.get("LIBCAMERA_IPA_PROXY_PATH")
    effective_proxy_paths_ambiguous = False
    if proxy_paths is None:
        proxy_candidates: list[Path] = []
        # Precedence (global_configuration.cpp envListOption & ipa_proxy.cpp resolvePath):
        # non-empty LIBCAMERA_IPA_PROXY_PATH overrides configuration.ipa.proxy_paths;
        # either is searched before installed IPA_PROXY_DIR defaults.
        if env_proxy_dir:
            for item in env_proxy_dir.split(":"):
                if item:
                    confined = _confine_path_to_root(Path(item) / "ipu3_ipa_proxy", root_resolved, is_synthetic_root)
                    if confined is not None:
                        proxy_candidates.append(confined)
        elif config_proxy_paths_ambiguous:
            effective_proxy_paths_ambiguous = True
        elif config_proxy_paths:
            for item in config_proxy_paths:
                if item:
                    confined = _confine_path_to_root(Path(item) / "ipu3_ipa_proxy", root_resolved, is_synthetic_root)
                    if confined is not None:
                        proxy_candidates.append(confined)
        proxy_candidates.extend([
            root / "usr/lib/libcamera/ipu3_ipa_proxy",
            root / "usr/libexec/libcamera/ipu3_ipa_proxy",
            root / "usr/lib/x86_64-linux-gnu/libcamera/ipu3_ipa_proxy",
        ])
        proxy_paths = tuple(_dedupe_paths(proxy_candidates))

    env_tuning_file = eff_env.get("LIBCAMERA_IPU3_TUNING_FILE")
    env_config_dir = eff_env.get("LIBCAMERA_IPA_CONFIG_PATH")
    effective_config_paths_ambiguous = False
    if ipa_config_dirs is None:
        cfg_dir_candidates: list[Path] = []
        # Precedence (global_configuration.cpp envListOption & ipa_proxy.cpp:53-60):
        # non-empty LIBCAMERA_IPA_CONFIG_PATH overrides configuration.ipa.config_paths;
        # each configured root searches its `ipu3/` subdirectory before system defaults.
        if env_config_dir:
            for item in env_config_dir.split(":"):
                if item:
                    confined = _confine_path_to_root(Path(item), root_resolved, is_synthetic_root)
                    if confined is not None:
                        cfg_dir_candidates.append(confined / "ipu3")
        elif config_ipa_config_paths_ambiguous:
            effective_config_paths_ambiguous = True
        elif config_ipa_config_paths:
            for item in config_ipa_config_paths:
                if item:
                    confined = _confine_path_to_root(Path(item), root_resolved, is_synthetic_root)
                    if confined is not None:
                        cfg_dir_candidates.append(confined / "ipu3")
        cfg_dir_candidates.extend([
            root / "etc/libcamera/ipa/ipu3",
            root / "usr/share/libcamera/ipa/ipu3",
            root / "usr/local/share/libcamera/ipa/ipu3",
        ])
        ipa_config_dirs = tuple(_dedupe_paths(cfg_dir_candidates))

    pubkey_der: bytes | None = None
    pubkey_source = "absent"
    libcamera_found: dict[str, Any] | None = None
    for cand in libcamera_paths:
        try:
            raw = _read_bytes_readonly(cand, max_bytes=MAX_READ_BYTES, root=root)
        except (OSError, ValueError):
            continue
        if not raw.startswith(b"\x7fELF"):
            continue
        pk, source = extract_libcamera_pubkey(raw)
        libcamera_found = {
            "path": redact_path(str(cand), home_dir=home_dir, username=username),
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "pubkey_present": pk is not None,
            "pubkey_source": source,
            "pubkey_sha256": hashlib.sha256(pk).hexdigest() if pk is not None else None,
        }
        pubkey_der = pk
        pubkey_source = source
        break

    ipa_found: dict[str, Any] | None = None
    sig_valid: bool | None = None
    for cand in ipa_paths:
        try:
            ipa_raw = _read_bytes_readonly(cand, max_bytes=MAX_READ_BYTES, root=root)
        except (OSError, ValueError):
            continue
        if not ipa_raw.startswith(b"\x7fELF"):
            continue
        sign_path = Path(str(cand) + ".sign")
        sign_raw: bytes | None = None
        sign_err: str | None = None
        try:
            sign_raw = _read_bytes_readonly(sign_path, max_bytes=4096, root=root)
        except FileNotFoundError:
            sign_err = "missing"
        except PermissionError:
            sign_err = "permission_denied"
        except ValueError:
            sign_err = "exceeds_read_limit"
        except OSError as exc:
            sign_err = f"os_error:{exc.errno}"

        if pubkey_der is not None and sign_raw is not None:
            sig_valid = verify_rsa_sha256_pkcs1v15(pubkey_der, ipa_raw, sign_raw)
        else:
            sig_valid = False

        ipa_found = {
            "path": redact_path(str(cand), home_dir=home_dir, username=username),
            "size": len(ipa_raw),
            "sha256": hashlib.sha256(ipa_raw).hexdigest(),
            "module_info": parse_ipa_module_info(ipa_raw),
            "sign_present": sign_raw is not None,
            "sign_size": len(sign_raw) if sign_raw is not None else None,
            "sign_sha256": hashlib.sha256(sign_raw).hexdigest() if sign_raw is not None else None,
            "sign_error": sign_err,
            "signature_valid": sig_valid,
        }
        break

    proxy_present_paths: list[str] = []
    effective_proxy: dict[str, Any] | None = None
    for p in proxy_paths:
        try:
            pfd = _open_readonly(p, root=root)
        except OSError:
            continue
        redacted_p = redact_path(str(p), home_dir=home_dir, username=username)
        try:
            st = os.fstat(pfd)
            if not stat.S_ISREG(st.st_mode):
                continue
            proxy_present_paths.append(redacted_p)
            if effective_proxy is not None:
                continue
            # Require execute permission via confined fstat (plus os.access on live host /).
            is_exec = bool(st.st_mode & 0o111) and (is_synthetic_root or os.access(p, os.X_OK))
            if not is_exec:
                continue
            proxy_raw = _read_fd_bounded(pfd, max_bytes=MAX_READ_BYTES, name=p.name)
            effective_proxy = {
                "path": redacted_p,
                "size": len(proxy_raw),
                "sha256": hashlib.sha256(proxy_raw).hexdigest(),
            }
        except PermissionError:
            effective_proxy = {"path": redacted_p, "error": "permission_denied"}
        except ValueError:
            effective_proxy = {"path": redacted_p, "error": "exceeds_read_limit"}
        except OSError as exc:
            effective_proxy = {"path": redacted_p, "error": f"os_error:{exc.errno}"}
        finally:
            os.close(pfd)

    ipu3_tuning_file_override: dict[str, Any] | None = None
    ipu3_config_files: list[dict[str, Any]] = []
    if env_tuning_file:
        # Match ipa_proxy.cpp:33-48: LIBCAMERA_IPU3_TUNING_FILE overrides config search
        # directly without substituting another tuning file if missing or unreadable.
        confined_tuning = _confine_path_to_root(Path(env_tuning_file), root_resolved, is_synthetic_root)
        if confined_tuning is None:
            ipu3_tuning_file_override = {
                "name": Path(env_tuning_file).name,
                "path": redact_path(env_tuning_file, home_dir=home_dir, username=username),
                "error": "unconfined_or_relative_path",
            }
        else:
            redacted_t = redact_path(str(confined_tuning), home_dir=home_dir, username=username)
            try:
                tfd = _open_readonly(confined_tuning, root=root)
            except FileNotFoundError:
                ipu3_tuning_file_override = {"name": confined_tuning.name, "path": redacted_t, "error": "missing"}
            except PermissionError:
                ipu3_tuning_file_override = {
                    "name": confined_tuning.name,
                    "path": redacted_t,
                    "error": "permission_denied",
                }
            except OSError as exc:
                ipu3_tuning_file_override = {
                    "name": confined_tuning.name,
                    "path": redacted_t,
                    "error": f"os_error:{exc.errno}",
                }
            else:
                try:
                    st_t = os.fstat(tfd)
                    if not stat.S_ISREG(st_t.st_mode):
                        ipu3_tuning_file_override = {
                            "name": confined_tuning.name,
                            "path": redacted_t,
                            "error": "not_regular_file",
                        }
                    else:
                        t_raw = _read_fd_bounded(tfd, max_bytes=262144, name=confined_tuning.name)
                        ipu3_tuning_file_override = {
                            "name": confined_tuning.name,
                            "path": redacted_t,
                            "size": len(t_raw),
                            "sha256": hashlib.sha256(t_raw).hexdigest(),
                        }
                except ValueError:
                    ipu3_tuning_file_override = {
                        "name": confined_tuning.name,
                        "path": redacted_t,
                        "error": "exceeds_read_limit",
                    }
                except OSError as exc:
                    ipu3_tuning_file_override = {
                        "name": confined_tuning.name,
                        "path": redacted_t,
                        "error": f"os_error:{exc.errno}",
                    }
                finally:
                    os.close(tfd)
        ipu3_config_files.append(ipu3_tuning_file_override)
    else:
        seen_cfg_files: set[str] = set()
        for cfg_dir in ipa_config_dirs:
            if not _is_dir_within_root(cfg_dir, root):
                continue
            for entry in _safe_iterdir(cfg_dir, root=root):
                if entry.suffix.lower() not in (".yaml", ".yml", ".json"):
                    continue
                if not _is_file_within_root(entry, root):
                    continue
                key = os.fspath(entry)
                if key in seen_cfg_files:
                    continue
                seen_cfg_files.add(key)
                redacted_e = redact_path(str(entry), home_dir=home_dir, username=username)
                try:
                    cfg_raw = _read_bytes_readonly(entry, max_bytes=262144, root=root)
                    ipu3_config_files.append({
                        "name": entry.name,
                        "path": redacted_e,
                        "size": len(cfg_raw),
                        "sha256": hashlib.sha256(cfg_raw).hexdigest(),
                    })
                except PermissionError:
                    ipu3_config_files.append({"name": entry.name, "path": redacted_e, "error": "permission_denied"})
                except ValueError:
                    ipu3_config_files.append({"name": entry.name, "path": redacted_e, "error": "exceeds_read_limit"})
                except OSError as exc:
                    ipu3_config_files.append({"name": entry.name, "path": redacted_e, "error": f"os_error:{exc.errno}"})

    force_isolation = env_force_isolation or config_force_isolation
    if config_unreadable and not env_force_isolation:
        predicted_mode = "indeterminate_unreadable_configuration"
    elif config_force_isolation_ambiguous and not env_force_isolation:
        predicted_mode = "indeterminate_ambiguous_force_isolation"
    elif effective_module_paths_ambiguous and not force_isolation:
        predicted_mode = "indeterminate_configured_module_paths"
    elif libcamera_found is None or ipa_found is None:
        predicted_mode = "indeterminate_missing_files"
    elif (pubkey_der is None) or force_isolation or (sig_valid is not True):
        predicted_mode = "isolated"
    else:
        predicted_mode = "threaded"

    return {
        "env_overrides": env_state,
        "active_configuration": active_config,
        "libcamera_library": libcamera_found,
        "ipa_ipu3": ipa_found,
        "ipu3_ipa_proxy_paths": proxy_present_paths,
        "effective_ipu3_ipa_proxy": effective_proxy,
        "proxy_paths_ambiguous": effective_proxy_paths_ambiguous,
        "ipu3_tuning_file_override": ipu3_tuning_file_override,
        "ipu3_ipa_config_files": ipu3_config_files,
        "config_paths_ambiguous": effective_config_paths_ambiguous,
        "pubkey_source": pubkey_source,
        "force_isolation": force_isolation,
        "force_isolation_ambiguous": config_force_isolation_ambiguous,
        "predicted_ipa_mode": predicted_mode,
    }


UPSTREAM_OSRELEASE_TOKENS = (
    "linux",
    "arch",
    "surface",
    "lts",
    "generic",
    "ubuntu",
    "fedora",
    "zen",
    "hardened",
)
UPSTREAM_OSRELEASE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(UPSTREAM_OSRELEASE_TOKENS) + r")(?![A-Za-z0-9])"
)
KERNEL_VERSION_RELEASE_PREFIX_RE = re.compile(r"^(Linux version )(\S+)")

# Parent paths whose immediate children are dynamic keys (device names, module names,
# parameter names, sensor/control labels, etc.).
DYNAMIC_KEY_CONTAINER_PATHS: frozenset[tuple[str, ...]] = frozenset({
    ("dmi", "fields"),
    ("dmi", "errors"),
    ("kernel", "errors"),
    ("modules",),
    ("modules", "*", "parameters"),
    ("acpi_i2c_power", "acpi_devices"),
    ("acpi_i2c_power", "i2c_devices"),
    ("acpi_i2c_power", "regulators"),
    ("acpi_i2c_power", "privacy_leds"),
    ("acpi_i2c_power", "tpm_devices"),
    ("media_v4l2", "video_caps"),
    ("media_v4l2", "sensor_controls"),
    ("media_v4l2", "sensor_controls", "*"),
    ("libcamera", "env_overrides"),
})

# Static schema key names (safe constant keys, never user/host dynamic strings).
STATIC_SCHEMA_KEYS: frozenset[str] = frozenset({
    "schema", "read_only_contract", "open_flags", "allowed_ioctls",
    "lens_subdev_open_policy", "libcamera_loaded", "dmi", "allowlist",
    "excluded_pii_fields", "fields", "errors", "kernel", "osrelease", "version",
    "tainted", "tainted_raw", "lockdown", "sig_enforce", "kernel_build_id",
    "modules", "loaded", "srcversion", "srcversion_error", "taint", "taint_error",
    "version_error", "initstate", "initstate_error", "refcnt", "refcnt_error",
    "coresize", "coresize_error", "build_id", "build_id_error", "parameters",
    "parameters_error", "acpi_i2c_power", "acpi_devices", "i2c_devices",
    "int3472_bindings", "int3472_discrete_devices", "int3472_tps68470_devices",
    "regulators", "privacy_leds", "tpm_devices", "hid", "cid", "uid", "path",
    "status", "modalias", "power_state", "real_power_state", "physical_node",
    "name", "driver", "firmware_node", "runtime_status", "autosuspend_delay_ms",
    "physical_location", "panel", "vertical_position", "horizontal_position",
    "dock", "lid", "suppliers", "consumers", "state", "type", "num_users",
    "microvolts", "camera_consumers", "brightness", "max_brightness",
    "tpm_version_major", "enabled", "media_v4l2", "media_devices", "video_caps",
    "sensor_controls", "skipped_subdevs", "sysfs_name", "sysfs_model", "devt",
    "topology", "error", "model", "bus_info", "driver_version", "media_version",
    "hw_revision", "serial_present", "topology_version", "entities", "interfaces",
    "pads", "data_links", "interface_links", "ancillary_links", "unknown_links",
    "id", "function", "function_int", "flags", "flags_int", "intf_type",
    "intf_type_int", "interface_id", "major", "minor", "entity_id", "entity_name",
    "index", "source_id", "sink_id", "source_pad_id", "sink_pad_id",
    "source_entity", "source_pad_index", "sink_entity", "sink_pad_index",
    "immutable", "dynamic", "entity", "primary_entity_id", "ancillary_entity_id",
    "primary_entity", "ancillary_entity", "ancillary_function", "link_type",
    "card", "capabilities", "device_caps", "present", "query_ioctl", "minimum",
    "maximum", "step", "default_value", "current_value", "query_error",
    "g_ctrl_error", "reason", "libcamera", "env_overrides",
    "active_configuration", "libcamera_library", "ipa_ipu3",
    "ipu3_ipa_proxy_paths", "effective_ipu3_ipa_proxy", "proxy_paths_ambiguous",
    "ipu3_tuning_file_override", "ipu3_ipa_config_files", "config_paths_ambiguous",
    "pubkey_source", "force_isolation", "force_isolation_ambiguous",
    "predicted_ipa_mode", "set", "non_empty", "version_valid",
    "version_raw", "module_paths", "module_paths_ambiguous", "proxy_paths",
    "config_paths", "mentions_ipa_paths",
    "mentions_pipelines_match_list", "sha256", "size", "pubkey_present",
    "pubkey_sha256", "module_info", "layout", "module_api_version",
    "pipeline_version", "pipeline_name", "sign_present", "sign_size",
    "sign_sha256", "sign_error", "signature_valid",
})

# Exact fixed schema/contract and kernel hardware-identifier leaf paths exempt from
# bare hostname/username literal matching. NEVER exempts parameters.*, error/*_error,
# free-form consumer/path strings, kernel.osrelease, kernel.version, dmi.fields, or libcamera.*.
EXACT_NON_PII_LEAF_PATHS: frozenset[tuple[str, ...]] = frozenset({
    ("schema",),
    ("read_only_contract", "open_flags"),
    ("read_only_contract", "allowed_ioctls", "*"),
    ("read_only_contract", "lens_subdev_open_policy"),
    ("dmi", "allowlist", "*"),
    ("dmi", "excluded_pii_fields", "*"),
    ("modules", "*", "initstate"),
    ("modules", "*", "taint"),
    ("modules", "*", "srcversion"),
    ("modules", "*", "build_id"),
    ("modules", "*", "coresize"),
    ("modules", "*", "refcnt"),
    ("acpi_i2c_power", "acpi_devices", "*", "hid"),
    ("acpi_i2c_power", "acpi_devices", "*", "cid"),
    ("acpi_i2c_power", "acpi_devices", "*", "uid"),
    ("acpi_i2c_power", "acpi_devices", "*", "modalias"),
    ("acpi_i2c_power", "acpi_devices", "*", "status"),
    ("acpi_i2c_power", "acpi_devices", "*", "power_state"),
    ("acpi_i2c_power", "acpi_devices", "*", "real_power_state"),
    ("acpi_i2c_power", "i2c_devices", "*", "name"),
    ("acpi_i2c_power", "i2c_devices", "*", "modalias"),
    ("acpi_i2c_power", "i2c_devices", "*", "driver"),
    ("acpi_i2c_power", "i2c_devices", "*", "firmware_node"),
    ("acpi_i2c_power", "i2c_devices", "*", "runtime_status"),
    ("acpi_i2c_power", "i2c_devices", "*", "autosuspend_delay_ms"),
    ("acpi_i2c_power", "i2c_devices", "*", "physical_location", "panel"),
    ("acpi_i2c_power", "i2c_devices", "*", "physical_location", "vertical_position"),
    ("acpi_i2c_power", "i2c_devices", "*", "physical_location", "horizontal_position"),
    ("acpi_i2c_power", "i2c_devices", "*", "physical_location", "dock"),
    ("acpi_i2c_power", "i2c_devices", "*", "physical_location", "lid"),
    ("acpi_i2c_power", "regulators", "*", "name"),
    ("acpi_i2c_power", "regulators", "*", "state"),
    ("acpi_i2c_power", "regulators", "*", "status"),
    ("acpi_i2c_power", "regulators", "*", "type"),
    ("acpi_i2c_power", "regulators", "*", "num_users"),
    ("acpi_i2c_power", "regulators", "*", "microvolts"),
    ("acpi_i2c_power", "tpm_devices", "*", "tpm_version_major"),
    ("acpi_i2c_power", "tpm_devices", "*", "enabled"),
    ("media_v4l2", "media_devices", "*", "sysfs_name"),
    ("media_v4l2", "media_devices", "*", "sysfs_model"),
    ("media_v4l2", "media_devices", "*", "devt"),
    ("media_v4l2", "media_devices", "*", "topology", "driver"),
    ("media_v4l2", "media_devices", "*", "topology", "model"),
    ("media_v4l2", "media_devices", "*", "topology", "bus_info"),
    ("media_v4l2", "media_devices", "*", "topology", "driver_version"),
    ("media_v4l2", "media_devices", "*", "topology", "media_version"),
    ("media_v4l2", "media_devices", "*", "topology", "hw_revision"),
    ("media_v4l2", "media_devices", "*", "topology", "entities", "*", "name"),
    ("media_v4l2", "media_devices", "*", "topology", "entities", "*", "function"),
    ("media_v4l2", "media_devices", "*", "topology", "entities", "*", "flags"),
    ("media_v4l2", "media_devices", "*", "topology", "interfaces", "*", "intf_type"),
    ("media_v4l2", "media_devices", "*", "topology", "pads", "*", "flags"),
    ("media_v4l2", "media_devices", "*", "topology", "data_links", "*", "source_entity"),
    ("media_v4l2", "media_devices", "*", "topology", "data_links", "*", "sink_entity"),
    ("media_v4l2", "media_devices", "*", "topology", "data_links", "*", "flags"),
    ("media_v4l2", "media_devices", "*", "topology", "interface_links", "*", "entity_name"),
    ("media_v4l2", "media_devices", "*", "topology", "interface_links", "*", "intf_type"),
    ("media_v4l2", "media_devices", "*", "topology", "interface_links", "*", "flags"),
    ("media_v4l2", "media_devices", "*", "topology", "ancillary_links", "*", "primary_entity"),
    ("media_v4l2", "media_devices", "*", "topology", "ancillary_links", "*", "ancillary_entity"),
    ("media_v4l2", "media_devices", "*", "topology", "ancillary_links", "*", "ancillary_function"),
    ("media_v4l2", "media_devices", "*", "topology", "ancillary_links", "*", "flags"),
    ("media_v4l2", "media_devices", "*", "topology", "unknown_links", "*", "link_type"),
    ("media_v4l2", "media_devices", "*", "topology", "unknown_links", "*", "flags"),
    ("media_v4l2", "video_caps", "*", "driver"),
    ("media_v4l2", "video_caps", "*", "card"),
    ("media_v4l2", "video_caps", "*", "bus_info"),
    ("media_v4l2", "video_caps", "*", "version"),
    ("media_v4l2", "video_caps", "*", "capabilities"),
    ("media_v4l2", "video_caps", "*", "device_caps"),
    ("media_v4l2", "sensor_controls", "*", "*", "id"),
    ("media_v4l2", "sensor_controls", "*", "*", "query_ioctl"),
    ("media_v4l2", "sensor_controls", "*", "*", "name"),
    ("media_v4l2", "sensor_controls", "*", "*", "flags"),
    ("media_v4l2", "skipped_subdevs", "*", "entity"),
    ("media_v4l2", "skipped_subdevs", "*", "function"),
    ("media_v4l2", "skipped_subdevs", "*", "reason"),
})


def _mask_upstream_osrelease_tokens(release_str: str) -> str:
    return UPSTREAM_OSRELEASE_TOKEN_RE.sub("<tok>", release_str)


def validate_share_safe(
    payload: Any,
    *,
    forbidden_literals: tuple[str, ...] = (),
) -> list[str]:
    """Verify payload keys and values contain zero forbidden PII, UUIDs, home paths, or host/user leaks.

    FORBIDDEN_SHARE_KEYS, UUID_RE, HOME_PATH_RE, and path-like literals (such as $HOME)
    are enforced globally on both dictionary keys and string values. Bare hostname/username
    literals are checked on all dynamic dictionary keys and all non-fixed leaf values
    (including modules.*.parameters.*, all error fields, dmi.fields.*, kernel.osrelease,
    kernel.version, and libcamera.*), exempting only EXACT_NON_PII_LEAF_PATHS and masking
    only known upstream release tokens in kernel.osrelease / kernel.version's release prefix
    and x86_64-linux-gnu in libcamera.* paths. Diagnostics never echo rejected dynamic keys.
    """
    findings: list[str] = []
    global_path_literals = tuple(
        lit.rstrip("/")
        for lit in forbidden_literals
        if lit and lit.startswith("/") and len(lit.rstrip("/")) >= 2
    )
    bare_literals = tuple(
        (lit.lower(), re.compile(rf"(?<![A-Za-z0-9]){re.escape(lit)}(?![A-Za-z0-9])"))
        for lit in forbidden_literals
        if lit and not lit.startswith("/") and len(lit) >= 2
    )

    def _walk(node: Any, diag_path: str, schema_path: tuple[str, ...]) -> None:
        if isinstance(node, dict):
            is_dynamic_parent = schema_path in DYNAMIC_KEY_CONTAINER_PATHS
            for idx, (key, value) in enumerate(node.items()):
                key_str = str(key)
                key_l = key_str.lower()
                is_static_key = (not is_dynamic_parent) and (key_str in STATIC_SCHEMA_KEYS)
                key_diag = f"{diag_path}.{key_str}" if is_static_key else f"{diag_path}[key#{idx}]"
                if key_l in FORBIDDEN_SHARE_KEYS:
                    findings.append(f"forbidden key at {key_diag}")
                if UUID_RE.search(key_str):
                    findings.append(f"UUID pattern in key at {key_diag}")
                if HOME_PATH_RE.search(key_str):
                    findings.append(f"unredacted home path in key at {key_diag}")
                for path_lit in global_path_literals:
                    if path_lit in key_str:
                        findings.append(f"forbidden path literal in key at {key_diag}")
                if not is_static_key:
                    for _, lit_re in bare_literals:
                        if lit_re.search(key_str):
                            findings.append(f"forbidden host/user literal in key at {key_diag}")
                child_schema = schema_path + ("*" if is_dynamic_parent else key_str,)
                child_diag = f"{diag_path}.{key_str}" if is_static_key else f"{diag_path}[entry#{idx}]"
                _walk(value, child_diag, child_schema)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{diag_path}[{idx}]", schema_path + ("*",))
        elif isinstance(node, str):
            if UUID_RE.search(node):
                findings.append(f"UUID pattern detected at {diag_path}")
            if HOME_PATH_RE.search(node):
                findings.append(f"unredacted home path detected at {diag_path}")
            for path_lit in global_path_literals:
                if path_lit in node:
                    findings.append(f"forbidden path literal detected at {diag_path}")
            if schema_path not in EXACT_NON_PII_LEAF_PATHS:
                version_prefix_masked: str | None = None
                libcamera_triplet_masked: str | None = None
                for lit_lower, lit_re in bare_literals:
                    if schema_path == ("kernel", "osrelease"):
                        # Exempt ONLY an exact single-token match in UPSTREAM_OSRELEASE_TOKENS;
                        # match compound hostnames (e.g. "my-linux-box") against the original string.
                        if lit_lower in UPSTREAM_OSRELEASE_TOKENS:
                            continue
                        checked = node
                    elif schema_path == ("kernel", "version"):
                        if lit_lower in UPSTREAM_OSRELEASE_TOKENS:
                            if version_prefix_masked is None:
                                version_prefix_masked = KERNEL_VERSION_RELEASE_PREFIX_RE.sub(
                                    lambda m: m.group(1) + _mask_upstream_osrelease_tokens(m.group(2)),
                                    node,
                                )
                            checked = version_prefix_masked
                        else:
                            checked = node
                    elif schema_path and schema_path[0] == "libcamera" and lit_lower in ("x86_64", "linux", "gnu"):
                        if libcamera_triplet_masked is None:
                            libcamera_triplet_masked = re.sub(r"x86_64-linux-gnu", "<triplet>", node)
                        checked = libcamera_triplet_masked
                    else:
                        checked = node
                    if lit_re.search(checked):
                        findings.append(f"forbidden host/user literal detected at {diag_path}")

    _walk(payload, "$", ())
    return findings


def collect_inventory(
    root: Path = Path("/"),
    *,
    env: dict[str, str] | None = None,
    open_fn: Callable[[Path], int] = _open_readonly,
    ioctl_fn: Callable[[int, int, bytearray], int] = _ioctl_readonly,
    verify_chr: bool = True,
    libcamera_paths: tuple[Path, ...] | None = None,
    ipa_paths: tuple[Path, ...] | None = None,
    proxy_paths: tuple[Path, ...] | None = None,
    forbidden_literals: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Collect complete read-only passive inventory and validate share safety."""
    eff_env = dict(os.environ) if env is None else dict(env)
    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "read_only_contract": {
            "open_flags": "O_RDONLY|O_NONBLOCK|O_CLOEXEC",
            "allowed_ioctls": sorted(f"0x{req:x}" for req in ALLOWED_READONLY_IOCTLS),
            "lens_subdev_open_policy": "never_open_MEDIA_ENT_F_LENS",
            "libcamera_loaded": False,
        },
        "dmi": collect_dmi(root),
        "kernel": collect_kernel_posture(root),
        "modules": collect_modules(root),
        "acpi_i2c_power": collect_acpi_i2c_power(root),
        "media_v4l2": collect_media_and_v4l2(
            root,
            open_fn=open_fn,
            ioctl_fn=ioctl_fn,
            verify_chr=verify_chr,
        ),
        "libcamera": collect_libcamera_posture(
            root,
            env=eff_env,
            libcamera_paths=libcamera_paths,
            ipa_paths=ipa_paths,
            proxy_paths=proxy_paths,
        ),
    }

    if forbidden_literals is None:
        lits: list[str] = []
        try:
            host = socket.gethostname()
            if host and host not in ("localhost", "localhost.localdomain"):
                lits.append(host)
        except OSError:
            pass
        user = eff_env.get("USER")
        if user and user not in ("root", "nobody"):
            lits.append(user)
        home = eff_env.get("HOME")
        if home and home != "/":
            lits.append(home)
        forbidden_literals = tuple(lits)

    findings = validate_share_safe(report, forbidden_literals=forbidden_literals)
    if findings:
        raise ShareSafetyError("share-safety validation failed: " + "; ".join(findings))
    return report


def format_inventory_json(report: dict[str, Any]) -> str:
    """Serialize report as deterministic, share-safe JSON."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only passive hardware/software inventory collector for Book 2 (#1379)."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("/"),
        help="Optional synthetic sysfs/procfs/dev root directory (default: /).",
    )
    args = parser.parse_args(argv)
    try:
        report = collect_inventory(root=args.root)
    except ShareSafetyError as exc:
        print(f"PASSIVE INVENTORY REFUSED: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(format_inventory_json(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
